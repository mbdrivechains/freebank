// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2017 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <crypto/common.h>   // ReadLE32
#include <validation.h>
#include <miner.h>   // the inclusion log (7j)

#include <arith_uint256.h>
#include <asset.h>
#include <base58.h>
#include <bmmcache.h>
#include <chain.h>
#include <chainparams.h>
#include <checkpoints.h>
#include <checkqueue.h>
#include <creditbind.h>
#include <consensus/consensus.h>
#include <consensus/merkle.h>
#include <consensus/params.h>
#include <consensus/tx_verify.h>
#include <consensus/validation.h>
#include <core_io.h>
#include <cuckoocache.h>
#include <hash.h>
#include <init.h>
#include <net.h>
#include <policy/fees.h>
#include <policy/policy.h>
#include <policy/rbf.h>
#include <policy/withdrawalbundle.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <random.h>
#include <reverse_iterator.h>
#include <script/script.h>
#include <script/sigcache.h>
#include <mainchainaddress.h>
#include <script/standard.h>
#include <bill.h>
#include <houserate.h>
#include <crypto/sha256.h>
#include <house.h>
#include <note.h>
#include <token.h>
#include <cashu.h>
#include <deposit.h>
#include <pool.h>
#include <settle.h>
#include <sidechainclient.h>
#include <l1client.h>

#include <functional>
#include <timedata.h>
#include <tinyformat.h>
#include <txdb.h>
#include <units.h>
#include <issued.h>
#include <txmempool.h>
#include <ui_interface.h>
#include <undo.h>
#include <util.h>
#include <utilmoneystr.h>
#include <utilstrencodings.h>
#include <validationinterface.h>
#include <warnings.h>

#include <future>
#include <unistd.h>   // _exit (-testcrashpoint)
#include <sstream>

#include <boost/algorithm/string/replace.hpp>
#include <boost/algorithm/string/join.hpp>
#include <boost/thread.hpp>
#include <boost/bind/placeholders.hpp>
#include <validation_credit.h>

/** The escrow change list after an op that spends escrow inputs and may return change at vout[nChange] (the note
 * claim's rule): drop change coins the tx consumed, add its own. */
static bool TrackEscrowChange(CHouse& house, const CTransaction& tx, bool fChange, uint32_t nChange,
                              CValidationState& state)
{
    house.EscrowListRemoveSpent(HOUSE_ESCROW_LIST_CHANGE, tx);
    return !fChange || ListEscrowChange(house, tx, nChange, state);   // change must carry value
}

bool CheckTokenOperationAtTip(const CTransaction& tx, CValidationState& state)
{
    AssertLockHeld(cs_main);
    if (!CheckNoteTransactionShape(tx, state))
        return false;
    auto fnGetHouse = [](uint32_t nID, CHouse& house) { return phousetree->GetHouse(nID, house); };
    auto fnGetCoin = TipCoin;   // a coin unspent at the tip
    TokenEffects eff;
    CHouse houseOut;
    bool fChanged = false;
    return CheckTokenOperation(tx, state, chainActive.Height() + 1, fnGetHouse, fnGetCoin, ConfirmedTokenView(), eff,
                               houseOut, fChanged);
}

/** The token holders' claim at a failed house (token.h; gateway/docs/freebank/TOKEN_CLAIM_DESIGN.md; overriding rule
 * "keep noteholders whole"). The confirmed token records come from view (in
 * ConnectBlock with the block's earlier POST and CLAIM records staged in); what the op writes goes to eff. KEYSET,
 * POST and CLAIM take no house slot (a CLAIM's totals are staged in eff and added at the block's end); COLLECT takes
 * the house slot. */
bool CheckTokenOperation(const CTransaction& tx, CValidationState& state, int nHeight,
                         const std::function<bool(uint32_t, CHouse&)>& fnGetHouse,
                         const std::function<bool(const COutPoint&, Coin&)>& fnGetCoin,
                         const TokenView& view, TokenEffects& eff,
                         CHouse& houseOut, bool& fHouseChanged, bool fMempool,
                         const std::vector<CPubKey>* pvClaimY, bool fSkipStateFree)
{
    // fSkipStateFree (the mempool's stale sweep, MP2-5): the op passed this check at admission, so the checks the chain
    // can't change (curve points, the posting signature, the claim's proofs) are skipped; every record and status
    // check still runs. Never on a block's path.
    const MempoolRefusalScoresZero scoreZero(state, fMempool);   // no ban on the mempool path
    fHouseChanged = false;

    if (tx.nNoteOp == NOTE_OP_TOKEN_KEYSET) {
        NoteTokenKeyset ks;
        if (!DecodeNotePayload(tx.vchNotePayload, ks))
            return state.DoS(100, false, REJECT_INVALID, "bad-token-keyset-payload");
        CHouse house;
        if (!fnGetHouse(ks.nHouseID, house))
            return state.DoS(100, false, REJECT_INVALID, "bad-note-unknown-house");
        if (house.IsMembersOnly())
            return state.DoS(100, false, REJECT_INVALID, "bad-token-keyset-members-only");   // tokens are bearer
        const char status = HouseEffectiveStatus(house, nHeight);
        if (status == HOUSE_STATUS_INSOLVENT || status == HOUSE_STATUS_WOUNDDOWN)
            return state.DoS(10, false, REJECT_INVALID, "bad-token-keyset-house-status");
        const uint64_t nKeysetID = TokenKeysetID(ks.vKey);
        CTokenKeyset existing;
        if (view.fnGetKeyset(ks.nHouseID, nKeysetID, existing))
            return state.DoS(10, false, REJECT_INVALID, "bad-token-keyset-exists");
        // Keys are unique within a keyset (the shape check), not across houses: mint
        // keys are public, so a chain-wide rule would let another house squat a mint's keys. A house that copies
        // another's keys only pays its own backing out to the other's token holders.
        if (!VerifyHouseApprovers(house, ks.vApproverIndex, ks.vApproverSig, TokenKeysetSigHash(tx, house.houseID),
                house.nThresholdM, state, "bad-token-keyset-approver"))
            return false;
        // Each key a real point (the shape check reads bytes only): a state-free refusal, which keeps its ban score in
        // the mempool too (DoSStateIndependent), so it comes after the approvers' signatures.
        for (const TokenKey& k : ks.vKey) {
            if (!fSkipStateFree && !CPubKey(k.vchPubKey).IsFullyValid())
                return state.DoSStateIndependent(100, false, REJECT_INVALID, "bad-token-keyset-key");   // after the approvers
        }
        CTokenKeyset rec;
        rec.nHeight = (uint32_t)nHeight;
        rec.txid = tx.GetHash();
        rec.vchPostingPubKey = ks.vchPostingPubKey;
        rec.vKey = ks.vKey;
        // The same keyset twice in one block: the first record stands (undo erases only its own), as for a POST.
        eff.mapKeyset.insert(std::make_pair(std::make_pair(ks.nHouseID, nKeysetID), rec));
        return true;
    }

    if (tx.nNoteOp == NOTE_OP_TOKEN_POST) {
        NoteTokenPost post;
        if (!DecodeNotePayload(tx.vchNotePayload, post))
            return state.DoS(100, false, REJECT_INVALID, "bad-token-post-payload");
        CHouse house;
        if (!fnGetHouse(post.nHouseID, house))
            return state.DoS(100, false, REJECT_INVALID, "bad-note-unknown-house");
        // Refused once insolvent (no grace): a failed mint can't mark unspent tokens spent, nor add issues.
        const char status = HouseEffectiveStatus(house, nHeight);
        if (status == HOUSE_STATUS_INSOLVENT || status == HOUSE_STATUS_WOUNDDOWN)
            return state.DoS(10, false, REJECT_INVALID, "bad-token-post-house-status");
        CTokenKeyset ks;
        if (!view.fnGetKeyset(post.nHouseID, post.nKeysetID, ks))
            return state.DoS(10, false, REJECT_INVALID, "bad-token-post-keyset");
        if (fSkipStateFree)
            return true;   // the sweep: the keyset is a fixed record, so the rest (amounts, which marks are new) is too
        if (!FbVerifyStrict(CPubKey(ks.vchPostingPubKey), TokenPostSigHash(tx), post.vchSig))
            return state.DoS(100, false, REJECT_INVALID, "bad-token-post-sig");
        // Each issued B is a real point (the shape check reads its bytes only), checked after the signature.
        for (const TokenIssued& iss : post.vIssued) {
            if (!CPubKey(iss.vchB).IsFullyValid())   // state-free, after the posting key (standing)
                return state.DoSStateIndependent(100, false, REJECT_INVALID, "bad-token-post-issued");
        }
        CTokenMark mark;
        mark.nHeight = (uint32_t)nHeight;
        mark.txid = tx.GetHash();
        for (const TokenIssued& iss : post.vIssued) {
            CPubKey key;
            if (!ks.KeyFor(iss.nAmount, key))
                return state.DoS(100, false, REJECT_INVALID, "bad-token-post-amount");
            CTokenMark cur;
            if (view.fnGetIssued(post.nHouseID, iss.vchB, cur))
                continue;   // already posted: ignored (undo erases only its own records)
            CTokenMark m = mark;
            m.nKeysetID = post.nKeysetID;
            m.nAmount = iss.nAmount;
            eff.mapIssued[std::make_pair(post.nHouseID, iss.vchB)] = m;
        }
        for (const uint256& y : post.vSpent) {
            CTokenMark cur;
            if (view.fnGetSpent(post.nHouseID, y, cur))
                continue;
            eff.mapSpent[std::make_pair(post.nHouseID, y)] = mark;
        }
        return true;
    }

    if (tx.nNoteOp == NOTE_OP_TOKEN_CLAIM) {
        NoteTokenClaim claim;
        if (!DecodeNotePayload(tx.vchNotePayload, claim))
            return state.DoS(100, false, REJECT_INVALID, "bad-token-claim-payload");
        CHouse house;
        if (!fnGetHouse(claim.nHouseID, house))
            return state.DoS(100, false, REJECT_INVALID, "bad-note-unknown-house");
        const uint32_t nE = HouseInsolventSince(house, nHeight);
        if (nE == 0)
            return state.DoS(10, false, REJECT_INVALID, "bad-token-claim-not-insolvent");
        if ((uint32_t)nHeight >= ClockDeadlineHeight(nE, Params().GetConsensus().nTokenClaimWindow, nHeight))
            return state.DoS(10, false, REJECT_INVALID, "bad-token-claim-window-closed");

        // Record checks first, the elliptic-curve work last (a bad claim costs little).
        struct Checked { uint256 y; CPubKey Y; CPubKey A; };
        std::vector<Checked> vChecked;
        std::set<uint256> setY;
        uint64_t nSum = 0;
        if (pvClaimY && pvClaimY->size() != claim.vEntry.size())
            return state.Error("CheckTokenOperation: precomputed Ys don't match the claim");
        for (size_t nEntry = 0; nEntry < claim.vEntry.size(); nEntry++) {
            const TokenClaimEntry& e = claim.vEntry[nEntry];
            CTokenKeyset ks;
            if (!view.fnGetKeyset(claim.nHouseID, e.nKeysetID, ks) || ks.nHeight >= nE)
                return state.DoS(10, false, REJECT_INVALID, "bad-token-claim-keyset");
            Checked c;
            if (!ks.KeyFor(e.nAmount, c.A))
                return state.DoS(100, false, REJECT_INVALID, "bad-token-claim-amount");
            if (IsTokenConditionSecret(e.vchSecret))
                return state.DoS(100, false, REJECT_INVALID, "bad-token-claim-condition");
            if (pvClaimY)
                c.Y = (*pvClaimY)[nEntry];   // ATMP hashed each secret once, within its try budget
            else if (!CashuHashToCurve(e.vchSecret, c.Y))
                return state.DoS(100, false, REJECT_INVALID, "bad-token-claim-secret");
            c.y = TokenYID(c.Y);
            if (!setY.insert(c.y).second)
                return state.DoS(100, false, REJECT_INVALID, "bad-token-claim-duplicate");
            CTokenMark issued;
            if (!view.fnGetIssued(claim.nHouseID, e.vchB, issued) || issued.nHeight >= nE ||
                    issued.nKeysetID != e.nKeysetID || issued.nAmount != e.nAmount)
                return state.DoS(10, false, REJECT_INVALID, "bad-token-claim-not-issued");
            CTokenMark spent;
            if (view.fnGetSpent(claim.nHouseID, c.y, spent))
                return state.DoS(10, false, REJECT_INVALID, "bad-token-claim-spent");
            CTokenClaim prior;
            if (view.fnGetClaim(claim.nHouseID, c.y, prior))
                return state.DoS(10, false, REJECT_INVALID, "bad-token-claim-claimed");
            nSum += e.nAmount;   // <= 64 x 2^50: no overflow
            vChecked.push_back(c);
        }
        // A bound on T against the CONFIRMED total only (the same verdict in the mempool and in any block order).
        // nSum <= 64 x 2^50. A block's staged claims are bounded by its weight, and the gap to the
        // flush limit (token.h) is wider than a maximum-weight block of claims (pinned in token_tests).
        if (house.nTokenClaimed > MAX_TOKEN_CLAIM_CONFIRMED_TOTAL - nSum)
            return state.DoS(10, false, REJECT_INVALID, "bad-token-claim-total");
        for (size_t i = 0; i < claim.vEntry.size(); i++) {
            const TokenClaimEntry& e = claim.vEntry[i];
            const Checked& c = vChecked[i];
            const CPubKey B(e.vchB.begin(), e.vchB.end()), C(e.vchC.begin(), e.vchC.end());
            if (!fSkipStateFree) {   // the proofs are state-free, checked at admission
                // B and C real points (the shape check reads bytes only): state-free, checked after the fee floor.
                if (!B.IsFullyValid() || !C.IsFullyValid())
                    return state.DoSStateIndependent(100, false, REJECT_INVALID, "bad-token-claim-proof");
                // The holder's signature under P = B_ - Y (private key r): a copier learns the secret, not r.
                CPubKey P;
                if (!CashuPointSub(B, c.Y, P) ||
                        !FbVerifyStrict(P, TokenClaimSigHash(claim.nHouseID, c.y, e.vchPayoutScript, e.nFeeBps, e.vchRelayerScript), e.vchSig))
                    return state.DoSStateIndependent(100, false, REJECT_INVALID, "bad-token-claim-sig");
                // The mint signed B_ with the keyset's key for this amount (NUT-12 DLEQ).
                CashuScalar es, ss;
                memcpy(es.data(), e.vchE.data(), 32);
                memcpy(ss.data(), e.vchS.data(), 32);
                if (!FbVerifyDLEQ(c.A, B, C, es, ss))   // cached in mempool scope only
                    return state.DoSStateIndependent(100, false, REJECT_INVALID, "bad-token-claim-dleq");
            }
            CTokenClaim rec;
            rec.nAmount = e.nAmount;
            rec.vchPayoutScript = e.vchPayoutScript;
            rec.nFeeBps = e.nFeeBps;
            rec.vchRelayerScript = e.vchRelayerScript;
            rec.nHeight = (uint32_t)nHeight;
            eff.mapClaim[std::make_pair(claim.nHouseID, c.y)] = rec;
        }
        auto& totals = eff.mapClaimTotals[claim.nHouseID];
        totals.first += nSum;
        totals.second += (uint32_t)claim.vEntry.size();
        return true;   // no house record written here (fHouseChanged stays false)
    }

    if (tx.nNoteOp == NOTE_OP_TOKEN_COLLECT) {
        NoteTokenCollect col;
        if (!DecodeNotePayload(tx.vchNotePayload, col))
            return state.DoS(100, false, REJECT_INVALID, "bad-token-collect-payload");
        CHouse house;
        if (!fnGetHouse(col.nHouseID, house))
            return state.DoS(100, false, REJECT_INVALID, "bad-note-unknown-house");
        const uint32_t nE = HouseInsolventSince(house, nHeight);
        if (nE == 0)
            return state.DoS(10, false, REJECT_INVALID, "bad-token-collect-not-insolvent");
        if ((uint32_t)nHeight < ClockDeadlineHeight(nE, Params().GetConsensus().nTokenClaimWindow, nHeight))
            return state.DoS(10, false, REJECT_INVALID, "bad-token-collect-window-open");
        // As the note claim (FAILED_HOUSE_DESIGN.md B, E).
        if (HouseClosed(house))
            return state.DoS(10, false, REJECT_INVALID, "bad-token-collect-house-closed");
        if (!HouseCollectionDone(house, nHeight))
            return state.DoS(10, false, REJECT_INVALID, "bad-token-collect-collecting");
        if (col.vY.empty())
            return state.DoS(100, false, REJECT_INVALID, "bad-token-collect-empty");

        // The payout is a waterfall op: the first one materializes the pro-rata snapshot (as a note claim does).
        if (house.status != HOUSE_STATUS_INSOLVENT) {
            if (!InsolvencySwapsSettled(house, nHeight))   // no snapshot while a pending swap can settle
                return state.DoS(0, false, REJECT_INVALID, "bad-token-collect-swaps-pending");
            if (!MaterializeInsolvency(house, nHeight, fnGetCoin, fMempool))
                return state.DoS(0, false, REJECT_INVALID, "bad-token-collect-no-price");
        }
        if (house.nTokenBaseHeight == 0) {
            house.nTokenBase = house.nTokenUnits;   // nothing moves nTokenUnits once insolvent but collects
            house.nTokenBaseHeight = (uint32_t)nHeight;
        }
        const uint64_t nBase = house.nTokenBase, nClaimed = house.nTokenClaimed;
        size_t o = col.fEscrowChange ? 1 : 0;
        uint64_t nUnitsPaid = 0;
        CAmount amountDue = 0;
        std::set<uint256> setY;
        for (const uint256& y : col.vY) {
            if (!setY.insert(y).second)
                return state.DoS(100, false, REJECT_INVALID, "bad-token-collect-duplicate");
            CTokenClaim c;
            if (!view.fnGetClaim(col.nHouseID, y, c))
                return state.DoS(10, false, REJECT_INVALID, "bad-token-collect-unknown");
            if (c.nCollectHeight != 0)
                return state.DoS(10, false, REJECT_INVALID, "bad-token-collect-collected");
            const uint64_t u = TokenClaimUnits(c.nAmount, nBase, nClaimed);
            // The same share a note gets (keep note holders whole): the snapshot pot over the snapshot units, no more
            // than par at the snapshot rate (no gold on FreeBank).
            const CAmount amountEnt = ClaimSatsEntitlement(u, 0, house.amountInsolventPot, house.nInsolventUnits,
                                                           house.nInsolventSatsPerGram);
            // S1X-51: a sub-dust relayer fee folds into the payout, and the payout carries at least what is owed (the
            // collector may top up a sub-dust one from its own coins, so it can be relayed; the escrow still pays no
            // more than the entitlement, bad-token-collect-over-entitlement below)
            CAmount amountPay = 0, amountFee = 0;
            TokenCollectSplit(amountEnt, c.nFeeBps, CScript(c.vchRelayerScript.begin(), c.vchRelayerScript.end()),
                              amountPay, amountFee);
            if (amountPay > 0) {
                const CScript scriptPay(c.vchPayoutScript.begin(), c.vchPayoutScript.end());
                if (o >= tx.vout.size() || tx.vout[o].scriptPubKey != scriptPay || tx.vout[o].nValue < amountPay)
                    return state.DoS(100, false, REJECT_INVALID, "bad-token-collect-payout");
                o++;
            }
            if (amountFee > 0) {
                const CScript scriptFee(c.vchRelayerScript.begin(), c.vchRelayerScript.end());
                if (o >= tx.vout.size() || tx.vout[o].scriptPubKey != scriptFee || tx.vout[o].nValue != amountFee)
                    return state.DoS(100, false, REJECT_INVALID, "bad-token-collect-fee");
                o++;
            }
            nUnitsPaid += u;
            amountDue += amountEnt;
            c.nCollectHeight = (uint32_t)nHeight;
            eff.mapClaim[std::make_pair(col.nHouseID, y)] = c;
        }

        // Escrow accounting, as the note claim's: only this house's escrow, change only at vout[0].
        CAmount amountEscrowIn = 0;
        for (const CTxIn& in : tx.vin) {
            Coin coin;
            if (fnGetCoin(in.prevout, coin) && !coin.IsSpent() && coin.fHouseEscrow) {
                if (coin.nHouseID != col.nHouseID)
                    return state.DoS(100, false, REJECT_INVALID, "bad-token-collect-other-escrow");
                amountEscrowIn += coin.out.nValue;
            }
        }
        const CScript scriptEscrow = HouseEscrowScript(house.houseID);
        CAmount amountEscrowChange = 0;
        if (col.fEscrowChange) {
            if (tx.vout.empty() || tx.vout[0].scriptPubKey != scriptEscrow)
                return state.DoS(100, false, REJECT_INVALID, "bad-token-collect-escrow-script");
            amountEscrowChange = tx.vout[0].nValue;
        }
        for (size_t n = 0; n < tx.vout.size(); n++) {
            if ((n != 0 || !col.fEscrowChange) && tx.vout[n].scriptPubKey == scriptEscrow)
                return state.DoS(100, false, REJECT_INVALID, "bad-token-collect-stray-escrow");
        }
        if (amountEscrowChange > amountEscrowIn)
            return state.DoS(100, false, REJECT_INVALID, "bad-token-collect-escrow-inflation");
        if (amountEscrowIn - amountEscrowChange > amountDue)
            return state.DoS(100, false, REJECT_INVALID, "bad-token-collect-over-entitlement");
        if (house.nTokenUnits < nUnitsPaid || house.nMintedUnits < nUnitsPaid)
            return state.DoS(100, false, REJECT_INVALID, "bad-token-collect-underflow");
        house.nTokenUnits -= nUnitsPaid;
        house.nMintedUnits -= nUnitsPaid;
        house.nTokenPaid += nUnitsPaid;
        house.nTokenCollected += (uint32_t)col.vY.size();
        // Rounding: when claims exceeded the backing (T > B) every unit of it was claimed, and the floors of the
        // pro-rata cut leave a little; when the last claim is collected that dust is written off so the residual
        // settle (nMintedUnits == 0) can run. Backing nobody claimed (T < B) is NOT written off: it stays like an
        // unclaimed note, so partners gain nothing by not posting what their mint issued.
        if (house.nTokenCollected == house.nTokenClaims && house.nTokenWriteOffHeight == 0 &&
                house.nTokenClaimed > house.nTokenBase) {
            const uint64_t w = house.nTokenUnits;
            if (house.nMintedUnits < w)
                return state.DoS(100, false, REJECT_INVALID, "bad-token-collect-underflow");
            house.nMintedUnits -= w;
            house.nTokenUnits = 0;
            house.nTokenWriteOff = w;
            house.nTokenWriteOffHeight = (uint32_t)nHeight;
        }
        if (!TrackEscrowChange(house, tx, col.fEscrowChange, 0, state))
            return false;
        houseOut = house;
        fHouseChanged = true;
        return true;
    }

    return state.DoS(100, false, REJECT_INVALID, "bad-token-op");
}
