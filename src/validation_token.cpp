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
#include <consensus_ops.h>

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
                               houseOut, fChanged, OpPath::ATMP);   // a tip pre-check: its score reaches no peer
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
                         CHouse& houseOut, bool& fHouseChanged, OpPath path,
                         const std::vector<CPubKey>* pvClaimY, TokenKeysetMemo* pKeysets, size_t* pnPinnedPayouts)
{
    return CheckTokenOperation(tx, state, nHeight, fnGetHouse, HouseHeaderVia(fnGetHouse), fnGetCoin, view, eff,
                               houseOut, fHouseChanged, path, pvClaimY, pKeysets, pnPinnedPayouts);
}

bool CheckTokenOperation(const CTransaction& tx, CValidationState& state, int nHeight,
                         const std::function<bool(uint32_t, CHouse&)>& fnGetHouse,
                         const std::function<bool(uint32_t, CHouseHeader&)>& fnGetHouseHeader,
                         const std::function<bool(const COutPoint&, Coin&)>& fnGetCoin,
                         const TokenView& view, TokenEffects& eff,
                         CHouse& houseOut, bool& fHouseChanged, OpPath path,
                         const std::vector<CPubKey>* pvClaimY, TokenKeysetMemo* pKeysets, size_t* pnPinnedPayouts)
{
    if (pnPinnedPayouts)
        *pnPinnedPayouts = 0;
    // On SWEEP (the mempool's stale sweep, MP2-5) the op passed this check at admission, so the checks the chain
    // can't change (curve points, the claim holder's signature under P = B_ - Y) are skipped; every record and status
    // check still runs, and so does every check whose key comes from a keyset record (a POST's posting signature and
    // its amounts' keys, a CLAIM's DLEQ): TokenKeysetID hashes only the mint keys, so a reorg can put another record
    // (another posting key, other amounts) under the same id (from the family rules' switch a CLAIM names its record's
    // txid, so another record is refused first, as stale state). While the record is unchanged those checks come from
    // the sweep's caches (FbSigCacheScope), and not at all while each record is the one they last passed against
    // (pKeysets, keyset memo). Never on a block's path.
    const MempoolRefusalScoresZero scoreZero(state, path);   // no ban on the mempool's paths
    OpStages stages(tx, path);   // RULE-A's stages (consensus_ops.h), as the note checker's
    const bool fSkipStateFree = (path == OpPath::SWEEP);
    fHouseChanged = false;

    if (tx.nNoteOp == NOTE_OP_TOKEN_KEYSET) {
        NoteTokenKeyset ks;
        if (!DecodeNotePayload(tx.vchNotePayload, ks))
            return state.DoS(100, false, REJECT_INVALID, "bad-token-keyset-payload");
        stages.Enter(OpStage::AUTH);
        CHouse house;
        if (!fnGetHouse(ks.nHouseID, house))
            return state.DoS(100, false, REJECT_INVALID, "bad-note-unknown-house");
        if (house.IsMembersOnly())
            return state.DoS(100, false, REJECT_INVALID, "bad-token-keyset-members-only");   // tokens are bearer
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
        stages.Authorized();
        stages.Enter(OpStage::GUARD);
        const char status = HouseEffectiveStatus(house, nHeight);
        if (status == HOUSE_STATUS_INSOLVENT || status == HOUSE_STATUS_WOUNDDOWN)
            return state.DoS(10, false, REJECT_INVALID, "bad-token-keyset-house-status");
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
        stages.Enter(OpStage::AUTH);
        CHouseHeader house;   // its header alone
        if (!fnGetHouseHeader(post.nHouseID, house))
            return state.DoS(100, false, REJECT_INVALID, "bad-note-unknown-house");
        CTokenKeyset ks;
        if (!view.fnGetKeyset(post.nHouseID, post.nKeysetID, ks))
            return state.DoS(10, false, REJECT_INVALID, "bad-token-post-keyset");
        // The posting key and each amount's key come from the keyset record, which a reorg can replace under the same id,
        // so the sweep checks both again, unless the record is the one they last passed against.
        bool fKeysetSeen = false;
        if (pKeysets) {
            CHashWriter hw(SER_GETHASH, 0);
            hw << std::string("fb-token-keysets") << ks;
            pKeysets->hashRead = hw.GetHash();
            fKeysetSeen = fSkipStateFree && pKeysets->Seen();
        }
        if (!fKeysetSeen && !FbVerifyStrict(CPubKey(ks.vchPostingPubKey), TokenPostSigHash(tx), post.vchSig))
            return state.DoS(100, false, REJECT_INVALID, "bad-token-post-sig");
        stages.Authorized();
        stages.Enter(OpStage::GUARD);
        // Refused once insolvent (no grace): a failed mint can't mark unspent tokens spent, nor add issues.
        const char status = HouseEffectiveStatus(house, nHeight);
        if (status == HOUSE_STATUS_INSOLVENT || status == HOUSE_STATUS_WOUNDDOWN)
            return state.DoS(10, false, REJECT_INVALID, "bad-token-post-house-status");
        // Each issued B is a real point (the shape check reads its bytes only), checked after the signature.
        for (const TokenIssued& iss : post.vIssued) {
            if (!fSkipStateFree && !CPubKey(iss.vchB).IsFullyValid())   // state-free, after the posting key (standing)
                return state.DoSStateIndependent(100, false, REJECT_INVALID, "bad-token-post-issued");
        }
        if (fKeysetSeen)
            return true;   // the sweep: its amounts' keys passed against this record; the marks below never refuse
        CTokenMark mark;
        mark.nHeight = (uint32_t)nHeight;
        mark.txid = tx.GetHash();
        for (const TokenIssued& iss : post.vIssued) {
            CPubKey key;
            if (!ks.KeyFor(iss.nAmount, key))
                return state.DoS(100, false, REJECT_INVALID, "bad-token-post-amount");
            if (fSkipStateFree)
                continue;   // the sweep: the marks below never refuse
            CTokenMark cur;
            if (view.fnGetIssued(post.nHouseID, iss.vchB, cur))
                continue;   // already posted: ignored (undo erases only its own records)
            CTokenMark m = mark;
            m.nKeysetID = post.nKeysetID;
            m.nAmount = iss.nAmount;
            eff.mapIssued[std::make_pair(post.nHouseID, iss.vchB)] = m;
        }
        if (fSkipStateFree)
            return true;   // the sweep: the spent marks never refuse either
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
        // From the family rules' switch each entry names its keyset record's txid (token.h), so the record a reorg puts
        // under the same id is refused as stale state, before the DLEQ (whose refusal bans) reads its keys. The trailer's
        // shape against the switch reads the payload alone: BYTES, where the approvals' expiry sits. Its compare with
        // each record stays in the record pass below.
        const bool fKeysetTxids = !claim.vKeysetTxid.empty();
        if (FamilyRulesOn(nHeight)) {
            if (claim.vKeysetTxid.size() != claim.vEntry.size())
                return state.DoS(100, false, REJECT_INVALID, "bad-token-claim-keyset-txids");
        } else if (fKeysetTxids) {
            return state.DoS(100, false, REJECT_INVALID, "bad-token-claim-trailer-early");
        }
        // A bearer claim: its proofs are signed over the token, not over this tx, so its records are read first (GUARD)
        // and its curve work comes last (WORK).
        stages.Enter(OpStage::GUARD);
        CHouseHeader house;   // its header alone
        if (!fnGetHouseHeader(claim.nHouseID, house))
            return state.DoS(100, false, REJECT_INVALID, "bad-note-unknown-house");
        const HouseClock hclock = DeriveHouseClock(house, nHeight);
        const uint32_t nE = hclock.E().ValueOr(DEADLINE_IF_UNKNOWN);
        if (nE == 0)
            return state.DoS(10, false, REJECT_INVALID, "bad-token-claim-not-insolvent");
        if (!HouseTokenClaimOpen(hclock).ValueOr(true))
            return state.DoS(10, false, REJECT_INVALID, "bad-token-claim-window-closed");

        // Record checks first, the elliptic-curve work last (a bad claim costs little).
        struct Checked { uint256 y; CPubKey Y; CPubKey A; };
        std::vector<Checked> vChecked;
        std::set<uint256> setY;
        uint64_t nSum = 0;
        CHashWriter hwKeysets(SER_GETHASH, 0);   // the records the DLEQs' keys come from (pKeysets only)
        if (pKeysets)
            hwKeysets << std::string("fb-token-keysets");
        if (pvClaimY && pvClaimY->size() != claim.vEntry.size())
            return state.Error("CheckTokenOperation: precomputed Ys don't match the claim");
        // From the family rules' switch (block cost, part 3), the claim's secrets hash to the curve within
        // TokenClaimBlockTryBudget tries in all, as its signature-check column counts them.
        const bool fTryBudget = FamilyRulesOn(nHeight);
        uint32_t nTriesLeft = TokenClaimBlockTryBudget(claim.vEntry.size());
        // Each keyset id read once for the op: nothing in the loop writes, so a second read of an id finds the record
        // (or its absence) the first did.
        std::map<uint64_t, std::pair<bool, CTokenKeyset>> mapKeyset;
        for (size_t nEntry = 0; nEntry < claim.vEntry.size(); nEntry++) {
            const TokenClaimEntry& e = claim.vEntry[nEntry];
            auto itKeyset = mapKeyset.find(e.nKeysetID);
            if (itKeyset == mapKeyset.end()) {
                std::pair<bool, CTokenKeyset> read;
                read.first = view.fnGetKeyset(claim.nHouseID, e.nKeysetID, read.second);
                itKeyset = mapKeyset.emplace(e.nKeysetID, read).first;
            }
            const CTokenKeyset& ks = itKeyset->second.second;
            if (!itKeyset->second.first || ks.nHeight >= nE || (fKeysetTxids && ks.txid != claim.vKeysetTxid[nEntry]))
                return state.DoS(10, false, REJECT_INVALID, "bad-token-claim-keyset");
            if (pKeysets)
                hwKeysets << ks;
            Checked c;
            if (!ks.KeyFor(e.nAmount, c.A))
                return state.DoS(100, false, REJECT_INVALID, "bad-token-claim-amount");
            if (IsTokenConditionSecret(e.vchSecret))
                return state.DoS(100, false, REJECT_INVALID, "bad-token-claim-condition");
            if (pvClaimY) {
                c.Y = (*pvClaimY)[nEntry];   // ATMP hashed each secret once, within its try budget
            } else {
                uint32_t nTriesSecret = 65536;   // below the switch, a secret's own bound (CashuHashToCurve's)
                const bool fHashed = CashuHashToCurveBudget(e.vchSecret, c.Y, fTryBudget ? nTriesLeft : nTriesSecret);
                if (!fHashed && fTryBudget)
                    return state.DoS(100, false, REJECT_INVALID, "bad-token-claim-tries");
                if (!fHashed)
                    return state.DoS(100, false, REJECT_INVALID, "bad-token-claim-secret");
            }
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
        // The sweep runs the DLEQs again only if a record changed since they last passed (each key's KeyFor above is a
        // scan of at most 64 keys, and can't refuse while the records match)
        bool fKeysetsSeen = false;
        if (pKeysets) {
            pKeysets->hashRead = hwKeysets.GetHash();
            fKeysetsSeen = fSkipStateFree && pKeysets->Seen();
        }
        stages.Enter(OpStage::WORK);
        for (size_t i = 0; i < claim.vEntry.size(); i++) {
            const TokenClaimEntry& e = claim.vEntry[i];
            const Checked& c = vChecked[i];
            const CPubKey B(e.vchB.begin(), e.vchB.end()), C(e.vchC.begin(), e.vchC.end());
            if (!fSkipStateFree) {   // state-free (the tx's own bytes), checked at admission
                // B and C real points (the shape check reads bytes only): state-free, checked after the fee floor.
                if (!B.IsFullyValid() || !C.IsFullyValid())
                    return state.DoSStateIndependent(100, false, REJECT_INVALID, "bad-token-claim-proof");
                // The holder's signature under P = B_ - Y (private key r): a copier learns the secret, not r.
                CPubKey P;
                if (!CashuPointSub(B, c.Y, P) ||
                        !FbVerifyStrict(P, TokenClaimSigHash(claim.nHouseID, c.y, e.vchPayoutScript, e.nFeeBps, e.vchRelayerScript), e.vchSig))
                    return state.DoSStateIndependent(100, false, REJECT_INVALID, "bad-token-claim-sig");
            }
            // The mint signed B_ with the keyset's key for this amount (NUT-12 DLEQ). A comes from the keyset record,
            // which a reorg can replace under the same id, so the sweep checks it again unless the records are the ones
            // it last passed against.
            if (!fKeysetsSeen) {
                CashuScalar es, ss;
                memcpy(es.data(), e.vchE.data(), 32);
                memcpy(ss.data(), e.vchS.data(), 32);
                if (!FbVerifyDLEQ(c.A, B, C, es, ss))   // cached in an FbSigCacheScope only (ATMP, the sweeps)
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
        stages.Enter(OpStage::GUARD);   // no authorizer: anyone may post the payout, its amounts fixed
        CHouse house;
        if (!fnGetHouse(col.nHouseID, house))
            return state.DoS(100, false, REJECT_INVALID, "bad-note-unknown-house");
        const HouseClock hclock = DeriveHouseClock(house, nHeight);   // one clock for the op (house_clock.h)
        const uint32_t nE = hclock.E().ValueOr(DEADLINE_IF_UNKNOWN);
        if (nE == 0)
            return state.DoS(10, false, REJECT_INVALID, "bad-token-collect-not-insolvent");
        if (HouseTokenClaimOpen(hclock).ValueOr(true))
            return state.DoS(10, false, REJECT_INVALID, "bad-token-collect-window-open");
        // As the note claim (FAILED_HOUSE_DESIGN.md B, E).
        if (HouseClosed(house))
            return state.DoS(10, false, REJECT_INVALID, "bad-token-collect-house-closed");
        if (!HouseCollectionDone(hclock, house).ValueOr(false))
            return state.DoS(10, false, REJECT_INVALID, "bad-token-collect-collecting");
        if (col.vY.empty())
            return state.DoS(100, false, REJECT_INVALID, "bad-token-collect-empty");

        // The payout is a waterfall op: the first one materializes the pro-rata snapshot (as a note claim does).
        stages.Enter(OpStage::WORK);
        if (house.status != HOUSE_STATUS_INSOLVENT) {
            if (!HouseSwapsSettled(hclock, house).ValueOr(false))   // no snapshot while a pending swap can settle
                return state.DoS(0, false, REJECT_INVALID, "bad-token-collect-swaps-pending");
            if (!MaterializeInsolvency(house, hclock, nHeight, fnGetCoin, path))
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
        if (!ApplyEscrowLists(house, tx, nHeight, state))
            return false;
        if (pnPinnedPayouts)
            *pnPinnedPayouts = o;   // the payouts and relayer fees: policy's dust waiver covers these alone, as COLLECT's
        houseOut = house;
        fHouseChanged = true;
        return true;
    }

    return state.DoS(100, false, REJECT_INVALID, "bad-token-op");
}
