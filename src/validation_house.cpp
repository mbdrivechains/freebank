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

/** True while the house's counted capital covers nUnits of notes and deposits plus what it owes outside notes, compared
 *  unclamped (D-2026-11-29-1). CapitalCapUnits clamps capacity minus owed at 0, so with no notes or deposits left a
 *  clamped "0 > 0" would never refuse, even with owed above capacity, and a tail pledge could leave while pending swaps
 *  and live shortfalls still need it. A house with no rate has no capacity: it covers only nothing. */
static bool CapitalCoversUnits(const CHouse& house, int nHeight, uint64_t nUnits)
{
    CHouseCapital cap;
    const uint64_t nCap = HouseCapitalForChecks(house, nHeight, 0, cap) ? cap.nCapacityMg : 0;
    const unsigned __int128 nNeed = (unsigned __int128)nUnits + HouseOwedOutsideNotesMg(house, nHeight);
    return nNeed <= (unsigned __int128)nCap;
}

/** Member-list ops: MEMBER_ADD, MEMBER_REMOVE, MEMBER_PURGE of a members-only house, approved by
 * its M-of-N over the inputs (no replay). Every prior and the count prior must equal the CONFIRMED records: the
 * callers' fnGetHouse / fnGetMember / fnGetCount read the DB only, never this block's staged changes, so the op's
 * validity does not depend on its place in the block (one member op per house per block keeps the priors exact).
 * effOut gets the records and count this op writes. */
bool CheckHouseMemberOperation(const CTransaction& tx, CValidationState& state, int nHeight,
                                      const std::function<bool(uint32_t, CHouse&)>& fnGetHouse,
                                      const std::function<bool(uint32_t, const uint160&, CHouseMember&)>& fnGetMember,
                                      const std::function<uint32_t(uint32_t)>& fnGetCount,
                                      HouseMemberEffects& effOut, bool fMempool)
{
    const MempoolRefusalScoresZero scoreZero(state, fMempool);   // no ban on the mempool path
    HouseMemberOp op;
    if (!IsHouseMemberOp(tx.nHouseOp) || !DecodeHousePayload(tx.vchHousePayload, op))
        return state.DoS(100, false, REJECT_INVALID, "bad-house-member-payload");
    CHouse house;
    if (!fnGetHouse(op.nHouseID, house))
        return state.DoS(100, false, REJECT_INVALID, "bad-house-unknown");
    if (!house.IsMembersOnly())
        return state.DoS(100, false, REJECT_INVALID, "bad-house-member-open-house");
    // Stale-state refusals (count, priors, record state) score 10, not 100: an honest peer can
    // relay a correctly signed op that a block has just made stale. The cheap count read goes before the signatures.
    if (op.nPrevCount != fnGetCount(op.nHouseID))
        return state.DoS(10, false, REJECT_INVALID, "bad-house-member-prior-count");
    const uint256 sighash = HouseMemberSigHash(tx, house.houseID);
    if (!VerifyHouseApprovers(house, op.vApproverIndex, op.vApproverSig, sighash, house.nThresholdM, state,
                              "bad-house-member-approver"))
        return false;

    const std::vector<uint160> vOwn = HouseOwnKeyIDs(house);
    const uint32_t nH = (uint32_t)nHeight;
    uint32_t nCount = op.nPrevCount;
    effOut = HouseMemberEffects();
    for (size_t i = 0; i < op.vKeyID.size(); i++) {
        const uint160& key = op.vKeyID[i];
        HouseMemberPrior cur;
        cur.fPresent = fnGetMember(op.nHouseID, key, cur.rec) ? 1 : 0;
        if (!(cur == op.vPrior[i]))
            return state.DoS(10, false, REJECT_INVALID, "bad-house-member-prior");
        // The house's own keys are members already (implicit, never stored)
        if (tx.nHouseOp == HOUSE_OP_MEMBER_ADD && std::find(vOwn.begin(), vOwn.end(), key) != vOwn.end())
            return state.DoS(100, false, REJECT_INVALID, "bad-house-member-own-key");
        HouseMemberPrior next;
        std::string strReject;
        if (!HouseMemberNext(tx.nHouseOp, cur, nH, next, strReject))
            return state.DoS(10, false, REJECT_INVALID, strReject);
        if (tx.nHouseOp == HOUSE_OP_MEMBER_ADD && !cur.fPresent)
            nCount++;
        else if (tx.nHouseOp == HOUSE_OP_MEMBER_PURGE)
            nCount--;
        effOut.mapRecord[std::make_pair(op.nHouseID, key)] = next;
    }
    if (nCount > MAX_HOUSE_MEMBERS)
        return state.DoS(100, false, REJECT_INVALID, "bad-house-member-cap");
    effOut.mapCount[op.nHouseID] = nCount;
    return true;
}

/** House on-chain liabilities: outstanding note units, term deposits and pending swaps. Backs the WINDDOWN gate so a
 *  house cannot abandon live claims and reclaim its escrow. */
static CAmount GetHouseLiabilities(const CHouse& house)
{
    // Notes (N) + term deposits (D): both are on-chain liabilities the WINDDOWN / final-settle gates must see as
    // outstanding, and so are pending swaps: their notes left circulation but the house still owes them, so a house
    // can't wind down past them.
    return (CAmount)house.nMintedUnits + (CAmount)house.nDepositUnits +
           (CAmount)HousePendingSwapUnitsForChecks(house.nHouseID);
}

bool CheckHouseOperation(const CTransaction& tx, CValidationState& state, int nHeight,
                         const std::function<bool(uint32_t, CHouse&)>& fnGetHouse,
                         const std::function<bool(const uint256&)>& fnHaveHouseHash,
                         const std::function<bool(const std::string&)>& fnHaveClassID,
                         const std::function<bool(const COutPoint&, Coin&)>& fnGetProofCoin,
                         const std::function<bool(uint32_t, uint256&)>& fnGetBlockHash,
                         CHouse& houseOut, bool fMempool, size_t* pnPinnedPayouts)
{
    const MempoolRefusalScoresZero scoreZero(state, fMempool);   // no ban on the mempool path
    if (pnPinnedPayouts)
        *pnPinnedPayouts = 0;
    // Member-list ops change no house record; their callers route them to CheckHouseMemberOperation
    if (IsHouseMemberOp(tx.nHouseOp))
        return state.DoS(100, false, REJECT_INVALID, "bad-house-member-op-route");

    if (IsHouseRegisterOp(tx.nHouseOp)) {
        HouseRegister reg;
        uint8_t nFlags = 0;
        if (!DecodeHouseRegisterAny(tx, reg, nFlags))
            return state.DoS(100, false, REJECT_INVALID, "bad-house-register-payload");
        // Each key a real point: the shape check reads bytes only. State-free, so it keeps its score.
        if (!CPubKey(reg.vchRedemptionDestPK).IsFullyValid())
            return state.DoSStateIndependent(100, false, REJECT_INVALID, "bad-house-register-redemptionpk");
        for (const std::vector<unsigned char>& vchKey : reg.vPartnerPubKey) {
            if (!CPubKey(vchKey).IsFullyValid())
                return state.DoSStateIndependent(100, false, REJECT_INVALID, "bad-house-register-pubkey");
        }

        const uint256 houseID = HouseIDFromDeclaration(reg, nFlags);
        if (fnHaveHouseHash(houseID))
            return state.DoS(100, false, REJECT_INVALID, "bad-house-duplicate");
        if (fnHaveClassID(reg.strClassID))
            return state.DoS(100, false, REJECT_INVALID, "bad-house-classid-taken");

        // Founding-partner signatures: each binds the full declaration plus
        // that partner's own pledge (index + amount). These N ECDSA verifies
        // run here - contextually, AFTER Consensus::CheckTxInputs - so orphan
        // v12 spam cannot force free signature work (Bills DoS pricing).
        const uint256 declDigest = HouseDeclarationDigest(reg, nFlags);
        for (size_t i = 0; i < reg.vPartnerPubKey.size(); i++) {
            const uint256 sighash = HouseRegisterSigHash(declDigest, i, reg.vPledgeAmount[i]);
            // State-free (the declaration and the pledge only), and on the mempool path checked after every pledge
            // input's script (ATMP), so it keeps its score there.
            if (!FbVerifyStrict(CPubKey(reg.vPartnerPubKey[i]), sighash, reg.vPartnerSig[i]))
                return state.DoSStateIndependent(100, false, REJECT_INVALID, "bad-house-register-sig");
        }

        houseOut = CHouse();
        houseOut.houseID = houseID;
        houseOut.nTier = reg.nTier;
        houseOut.nThresholdM = reg.nThresholdM;
        houseOut.strClassID = reg.strClassID;
        houseOut.nDenomMgGold = reg.nDenomMgGold;
        houseOut.vchRedemptionDestPK = reg.vchRedemptionDestPK;
        houseOut.nFlags = nFlags;   // immutable from here
        houseOut.status = HOUSE_STATUS_OPEN;
        houseOut.nRegisteredHeight = nHeight;
        // Attestation clock starts at registration: the house has one full
        // miss-window (MISS_N * CADENCE blocks) of grace before lazy stress.
        houseOut.nLastAttestHeight = nHeight;
        houseOut.txidRegister = tx.GetHash();
        for (size_t i = 0; i < reg.vPartnerPubKey.size(); i++) {
            HousePartner partner;
            partner.vchPubKey = reg.vPartnerPubKey[i];
            partner.amountPledge = reg.vPledgeAmount[i];
            partner.vOutPledge.push_back(COutPoint(tx.GetHash(), i));
            partner.status = HOUSE_PARTNER_ACTIVE;
            houseOut.vPartner.push_back(partner);
            houseOut.vEscrowTranche.emplace_back((uint32_t)i, reg.vPledgeAmount[i], (uint32_t)nHeight);   // the ramp
        }
        return true;
    }

    if (tx.nHouseOp == HOUSE_OP_TOPUP) {
        HouseTopup topup;
        if (!DecodeHousePayload(tx.vchHousePayload, topup))
            return state.DoS(100, false, REJECT_INVALID, "bad-house-topup-payload");

        CHouse house;
        if (!fnGetHouse(topup.nHouseID, house))
            return state.DoS(100, false, REJECT_INVALID, "bad-house-unknown");
        // Top-up is RECOVERY CAPITAL: allowed while effectively Open, Stressed
        // OR Deferred (restoring the house is the entire purpose of the
        // suspension window), blocked once wound down or (lazily) insolvent.
        {
            const char chEff = HouseEffectiveStatus(house, nHeight);
            if (chEff != HOUSE_STATUS_OPEN && chEff != HOUSE_STATUS_STRESSED &&
                    chEff != HOUSE_STATUS_DEFERRED)
                return state.DoS(100, false, REJECT_INVALID, "bad-house-topup-closed");
        }
        if (topup.nPartnerIndex >= house.vPartner.size())
            return state.DoS(100, false, REJECT_INVALID, "bad-house-topup-partner");
        HousePartner& partner = house.vPartner[topup.nPartnerIndex];
        if (partner.status != HOUSE_PARTNER_ACTIVE)
            return state.DoS(100, false, REJECT_INVALID, "bad-house-topup-partner-tail");
        // Bound pledge outpoints per partner (record size + RECLAIM scan)
        if (partner.vOutPledge.size() >= MAX_HOUSE_PLEDGE_OUTPOINTS)
            return state.DoS(100, false, REJECT_INVALID, "bad-house-topup-outpoint-cap");

        if (tx.vout[0].scriptPubKey != HouseEscrowScript(house.houseID))
            return state.DoS(100, false, REJECT_INVALID, "bad-house-topup-escrow");
        // Bound the tranches (D-2026-11-29-1; the pledge minimum is in the shape check).
        // While the partner's newest tranche is still in its first ramp period (1x), a TOPUP must merge INTO it, and
        // only then: the merged tranche starts at the amount-weighted mean of the two starts, rounded up
        // (HouseTopupMergedStart), so a partner gains at most one tranche per ramp period and new money is at most one
        // doubling ahead of its own age. The payload names the tranche as it stands (its prior), so a stale or replayed
        // TOPUP fails; the block's undo record restores it on a disconnect. A pooled merge that ages past the period is
        // refused at the next tip's re-check (EvictStaleHouseNoteOps).
        size_t nNewest = 0;
        uint32_t nMergedStart = 0;
        const bool fMergeRequired = HouseTopupMergeRequired(house, topup.nPartnerIndex, nHeight, nNewest);
        if (topup.amountMergePrior != 0) {
            if (!fMergeRequired)
                return state.DoS(100, false, REJECT_INVALID, "bad-house-topup-merge-not-young");
            if (house.vEscrowTranche[nNewest].amount != topup.amountMergePrior ||
                    house.vEscrowTranche[nNewest].nStartHeight != topup.nMergePriorStart ||
                    !HouseTopupMergedStart(topup.amountMergePrior, topup.nMergePriorStart, tx.vout[0].nValue,
                                           (uint32_t)nHeight, nMergedStart))
                return state.DoS(100, false, REJECT_INVALID, "bad-house-topup-merge-prior");
        } else if (fMergeRequired) {
            return state.DoS(100, false, REJECT_INVALID, "bad-house-topup-merge-required");
        }

        // Signature binds the exact output set (escrow value + destination)
        const uint256 sighash = HouseTopupSigHash(tx, house.houseID);
        if (!FbVerifyStrict(CPubKey(partner.vchPubKey), sighash, topup.vchSig))
            return state.DoS(100, false, REJECT_INVALID, "bad-house-topup-sig");

        partner.amountPledge += tx.vout[0].nValue;
        partner.vOutPledge.push_back(COutPoint(tx.GetHash(), 0));
        if (topup.amountMergePrior != 0) {   // the merge: the grown tranche at the weighted start
            CEscrowTranche& tr = house.vEscrowTranche[nNewest];
            tr.amount += tx.vout[0].nValue;
            tr.nStartHeight = nMergedStart;
        } else {
            house.vEscrowTranche.emplace_back(topup.nPartnerIndex, tx.vout[0].nValue, (uint32_t)nHeight);   // the ramp: new escrow at 1x
        }
        // Canonical order: a pledge list is kept sorted on every write path, so
        // every node holds the same record bytes for the same house.
        std::sort(partner.vOutPledge.begin(), partner.vOutPledge.end());
        houseOut = house;
        return true;
    }

    if (tx.nHouseOp == HOUSE_OP_ADMIT) {
        HouseAdmit admit;
        if (!DecodeHousePayload(tx.vchHousePayload, admit))
            return state.DoS(100, false, REJECT_INVALID, "bad-house-admit-payload");
        if (!CPubKey(admit.vchNewPubKey).IsFullyValid())   // a real point
            return state.DoSStateIndependent(100, false, REJECT_INVALID, "bad-house-admit-pubkey");

        CHouse house;
        if (!fnGetHouse(admit.nHouseID, house))
            return state.DoS(100, false, REJECT_INVALID, "bad-house-unknown");
        // Membership changes not mid-stress: effective Open strictly
        if (HouseEffectiveStatus(house, nHeight) != HOUSE_STATUS_OPEN)
            return state.DoS(100, false, REJECT_INVALID, "bad-house-admit-closed");
        // Admission gate is the tier-3 mechanism; tier 2 sets are immutable
        if (house.nTier != HOUSE_TIER_MULTI_PARTNER)
            return state.DoS(100, false, REJECT_INVALID, "bad-house-admit-tier");
        if (house.vPartner.size() >= MAX_HOUSE_PARTNERS)
            return state.DoS(100, false, REJECT_INVALID, "bad-house-admit-full");
        for (const HousePartner& p : house.vPartner) {
            if (p.vchPubKey == admit.vchNewPubKey)
                return state.DoS(100, false, REJECT_INVALID, "bad-house-admit-already-partner");
        }
        if (tx.vout[0].scriptPubKey != HouseEscrowScript(house.houseID))
            return state.DoS(100, false, REJECT_INVALID, "bad-house-admit-escrow");

        // The approval expires, and names a height at most HOUSE_ADMIT_APPROVAL_MAX_BLOCKS ahead.
        if ((uint32_t)nHeight > admit.nExpiryHeight)
            return state.DoS(fMempool ? 0 : 100, false, REJECT_INVALID, "bad-house-admit-expired");
        if ((uint64_t)admit.nExpiryHeight > (uint64_t)nHeight + HOUSE_ADMIT_APPROVAL_MAX_BLOCKS)
            return state.DoS(100, false, REJECT_INVALID, "bad-house-admit-expiry-far");
        // New partner accepts (binds own key + pledge); M active partners approve
        const uint256 sighash = HouseAdmitSigHash(house.houseID, admit.vchNewPubKey, tx.vout[0].nValue, admit.nExpiryHeight);
        if (!FbVerifyStrict(CPubKey(admit.vchNewPubKey), sighash, admit.vchNewSig))
            return state.DoS(100, false, REJECT_INVALID, "bad-house-admit-new-sig");
        if (!VerifyHouseApprovers(house, admit.vApproverIndex, admit.vApproverSig, sighash,
                house.nThresholdM, state, "bad-house-admit-approver"))
            return false;

        HousePartner partner;
        partner.vchPubKey = admit.vchNewPubKey;
        partner.amountPledge = tx.vout[0].nValue;
        partner.vOutPledge.push_back(COutPoint(tx.GetHash(), 0));
        house.vEscrowTranche.emplace_back((uint32_t)house.vPartner.size(), tx.vout[0].nValue, (uint32_t)nHeight);   // the ramp
        partner.status = HOUSE_PARTNER_ACTIVE;
        house.vPartner.push_back(partner);
        houseOut = house;
        return true;
    }

    if (tx.nHouseOp == HOUSE_OP_EXIT) {
        HouseExit ex;
        if (!DecodeHousePayload(tx.vchHousePayload, ex))
            return state.DoS(100, false, REJECT_INVALID, "bad-house-exit-payload");

        CHouse house;
        if (!fnGetHouse(ex.nHouseID, house))
            return state.DoS(100, false, REJECT_INVALID, "bad-house-unknown");
        // No partner leaves mid-stress (escrow is the loss-absorbing layer
        // the stress machinery exists to hold in place): effective Open only
        if (HouseEffectiveStatus(house, nHeight) != HOUSE_STATUS_OPEN)
            return state.DoS(100, false, REJECT_INVALID, "bad-house-exit-closed");
        // Individual exit is a tier-3 affordance (tier-2 sets are fixed;
        // solo houses leave via WINDDOWN)
        if (house.nTier != HOUSE_TIER_MULTI_PARTNER)
            return state.DoS(100, false, REJECT_INVALID, "bad-house-exit-tier");
        if (ex.nPartnerIndex >= house.vPartner.size())
            return state.DoS(100, false, REJECT_INVALID, "bad-house-exit-partner");
        HousePartner& partner = house.vPartner[ex.nPartnerIndex];
        if (partner.status != HOUSE_PARTNER_ACTIVE)
            return state.DoS(100, false, REJECT_INVALID, "bad-house-exit-partner-tail");
        // The house must stay able to act: never drop below M active partners.
        // Signed comparison - ActivePartnerCount()-1 must not underflow (it
        // can't reach here since the partner above is ACTIVE, but keep it safe).
        if (house.ActivePartnerCount() - 1 < (int)house.nThresholdM)
            return state.DoS(100, false, REJECT_INVALID, "bad-house-exit-below-threshold");

        // Voluntary (partner's own signature) OR expulsion (M-of-N approvers) - exactly one (the shape check refuses
        // both too; this keeps the arm self-contained): a partner-signed exit with approver entries would skip them
        // below, so junk entries could make a new txid.
        if (!ex.vchPartnerSig.empty() && !(ex.vApproverIndex.empty() && ex.vApproverSig.empty()))
            return state.DoS(100, false, REJECT_INVALID, "bad-house-exit-twoauth");
        // Binds the output set so a leaked/dropped exit sig is not replayable.
        const uint256 sighash = HouseExitSigHash(tx, house.houseID);
        bool fAuthorized = false;
        if (!ex.vchPartnerSig.empty()) {
            if (!FbVerifyStrict(CPubKey(partner.vchPubKey), sighash, ex.vchPartnerSig))
                return state.DoS(100, false, REJECT_INVALID, "bad-house-exit-sig");
            fAuthorized = true;
        }
        if (!fAuthorized) {
            if (!VerifyHouseApprovers(house, ex.vApproverIndex, ex.vApproverSig, sighash,
                    house.nThresholdM, state, "bad-house-exit-approver"))
                return false;
            fAuthorized = true;
        }

        // After the authorization: the capital read walks the tranches and the rate days, so a signature check comes
        // first. Cap consistency: an exit moves this pledge out of the ACTIVE cap escrow, so the cap must hold after
        // the exit: the active partners' counted gold capital, without this partner's, must still cover notes and
        // deposits at the 10% floor. The pledge itself stays TAIL-locked as waterfall backing. (Capacity also falls
        // with a lower rate or a protest's ramp restart; those block issuing only.)
        {
            CHouse houseAfter = house;
            houseAfter.vPartner[ex.nPartnerIndex].status = HOUSE_PARTNER_TAIL;
            // Owed counts too, unclamped (CapitalCoversUnits), so EXIT refuses even with N + D == 0.
            if (!CapitalCoversUnits(houseAfter, nHeight, house.nMintedUnits + house.nDepositUnits))
                return state.DoS(0, false, REJECT_INVALID, "bad-house-exit-cap");
        }

        // Tail liability: the pledge leaves the cap escrow at once (only active partners' escrow counts toward the cap)
        // but stays locked as real on-chain backing, reachable by the insolvency waterfall, for HOUSE_TAIL_BLOCKS
        // before RECLAIM.
        partner.status = HOUSE_PARTNER_TAIL;
        partner.nTailUnlockHeight = (uint32_t)nHeight + HOUSE_TAIL_BLOCKS;
        houseOut = house;
        return true;
    }

    if (tx.nHouseOp == HOUSE_OP_WINDDOWN) {
        HouseWinddown wd;
        if (!DecodeHousePayload(tx.vchHousePayload, wd))
            return state.DoS(100, false, REJECT_INVALID, "bad-house-winddown-payload");

        CHouse house;
        if (!fnGetHouse(wd.nHouseID, house))
            return state.DoS(100, false, REJECT_INVALID, "bad-house-unknown");
        // Voluntary close from effective Open only (a stressed house resolves
        // through recovery or the waterfall, never a quiet exit)
        if (HouseEffectiveStatus(house, nHeight) != HOUSE_STATUS_OPEN)
            return state.DoS(100, false, REJECT_INVALID, "bad-house-winddown-closed");

        // House on-chain liabilities must be zero (a house cannot abandon
        // outstanding notes, deposits or pending swaps and reclaim its backing).
        if (GetHouseLiabilities(house) != 0)
            return state.DoS(100, false, REJECT_INVALID, "bad-house-winddown-liabilities");
        // D-2026-11-20-2 (switch-on): not while the house owes a swap shortfall claim (one paid in the last
        // nShortfallLapseSecs), solo or multi-partner. It stays Open, so if it fails within the lapse the waterfall
        // pays the claim; once wound down nothing would reach its escrow or a tail-locked pledge. The residual settle's
        // check.
        {
            const int64_t nLapse = (int64_t)Params().GetConsensus().GramAt(nHeight).nShortfallLapseSecs / 600;
            if (HouseLiveShortfallMgForChecks(house.nHouseID, ClockAtHeight(nHeight), nLapse) != 0)
                return state.DoS(10, false, REJECT_INVALID, "bad-house-winddown-shortfall");   // 10: it lapses with time
        }
        // The loan book must be empty, as at CLOSE and the residual settle. A wound-down house never fails, so ops 10
        // and 11 (the failed-house routes anyone can drive) never open for a bill left in its book, and a defaulted
        // one's bond and title could stay stuck. Score 10: the book empties with time (the drawee repays, or the house
        // claims the bond).
        if (house.nLoanBookFace != 0)
            return state.DoS(10, false, REJECT_INVALID, "bad-house-winddown-book-open");

        // Binds the output set so a leaked/dropped winddown sig is not replayable.
        const uint256 sighash = HouseWinddownSigHash(tx, house.houseID);
        if (!VerifyHouseApprovers(house, wd.vApproverIndex, wd.vApproverSig, sighash,
                house.nThresholdM, state, "bad-house-winddown-approver"))
            return false;

        // Solo houses have no tail (single issuer): pledge unlocks
        // at this height. Multi-partner pledges take the full tail.
        const bool fSolo = (house.nTier == HOUSE_TIER_BONDED_SOLO ||
                            house.nTier == HOUSE_TIER_ENCUMBERED_SOLO);
        house.status = HOUSE_STATUS_WOUNDDOWN;
        for (HousePartner& p : house.vPartner) {
            if (p.status == HOUSE_PARTNER_ACTIVE) {
                p.status = HOUSE_PARTNER_TAIL;
                p.nTailUnlockHeight = fSolo ? (uint32_t)nHeight : (uint32_t)nHeight + HOUSE_TAIL_BLOCKS;
            }
        }
        houseOut = house;
        return true;
    }

    if (tx.nHouseOp == HOUSE_OP_CLOSE) {
        // CLOSE (gateway/docs/freebank/FAILED_HOUSE_DESIGN.md E). The partners' settle
        // with three differences: anyone may submit it (every output is pinned, so no signature is needed), it may run
        // with claims still outstanding once the 2-year window has closed, and partners get EXACTLY their residual -
        // no sweep. Everything else goes to the mutual fund output, and the house is closed for good.
        HouseClose cl;
        if (!DecodeHousePayload(tx.vchHousePayload, cl))
            return state.DoS(100, false, REJECT_INVALID, "bad-house-close-payload");
        CHouse house;
        if (!fnGetHouse(cl.nHouseID, house))
            return state.DoS(100, false, REJECT_INVALID, "bad-house-unknown");
        if (HouseEffectiveStatus(house, nHeight) != HOUSE_STATUS_INSOLVENT)
            return state.DoS(100, false, REJECT_INVALID, "bad-house-close-not-insolvent");
        if (HouseClosed(house))
            return state.DoS(100, false, REJECT_INVALID, "bad-house-close-closed");
        const uint32_t nCloses = HouseClaimWindowCloses(house, nHeight);
        if (nCloses == 0 || nHeight < 0 || (uint32_t)nHeight < nCloses)
            return state.DoS(10, false, REJECT_INVALID, "bad-house-close-window-open");
        if (!HouseCollectionDone(house, nHeight))
            return state.DoS(10, false, REJECT_INVALID, "bad-house-close-collecting");
        // Every bill must have left the book first: once closed, ops 10/11 refuse, so a bill left in the book would be
        // stuck for good. By now every bill is past maturity + grace (the discount tenor cap), so anyone can clear it
        // with op 11.
        if (house.nLoanBookFace != 0)
            return state.DoS(10, false, REJECT_INVALID, "bad-house-close-book-open");
        // No claim ever came: CLOSE is the first waterfall op and takes the snapshot itself.
        if (house.status != HOUSE_STATUS_INSOLVENT) {
            if (!InsolvencySwapsSettled(house, nHeight))   // no snapshot while a pending swap can settle
                return state.DoS(0, false, REJECT_INVALID, "bad-house-close-swaps-pending");
            if (!MaterializeInsolvency(house, nHeight, fnGetProofCoin, fMempool))
                return state.DoS(0, false, REJECT_INVALID, "bad-house-close-no-price");
        }

        // The partners' residual (escrow -> deposits -> notes loss order), in value: what the pot keeps after notes and
        // deposits take par, gold first, the rest in sECX at the snapshot price.
        const CAmount amountSenior = SeniorSatsReserved(house.nInsolventUnits + house.nInsolventDepositPrincipal,
                                                        house.nInsolventGoldMg, house.amountInsolventPot,
                                                        house.nInsolventSatsPerGram);
        const CAmount amountResidual =
                house.amountInsolventPot > amountSenior ? house.amountInsolventPot - amountSenior : 0;

        // Every still-live escrow coin must be spent by THIS tx - and no escrow coin the house does not list (its
        // value would count toward nothing and leave as the closer's change). CLOSE has no signature, so the tx's own
        // inputs are checked first and the lists walked lazily, stopping at the first live coin it leaves: a refused
        // CLOSE costs what it spends, a valid one pays for the walk with its inputs.
        CAmount amountLive = 0;
        std::string strEscrowReject;
        if (!HouseTxSpendsEveryLiveEscrow(house, tx, fnGetProofCoin, amountLive, strEscrowReject, true, fMempool))
            return state.DoS(100, false, REJECT_INVALID, "bad-house-close-" + strEscrowReject);

        // Shares by frozen pledge over every unsettled partner, floor only: no last-share sweep. Review round 1 (G3a):
        // of the snapshot residual, at most what is still live - claims may have taken more sECX than the snapshot's
        // ranking assumed (gold frozen or left unclaimed), and a CLOSE that could never be built strands everything.
        const CAmount amountResidualPaid = std::min(amountResidual, amountLive);
        std::vector<std::pair<size_t, CAmount>> vShare;
        CAmount amountShareSum = 0;
        HouseResidualShares(house, amountResidualPaid, vShare, amountShareSum);
        if (amountLive < amountShareSum)
            return state.DoS(100, false, REJECT_INVALID, "bad-house-close-underfunded");
        const CAmount amountFund = amountLive - amountShareSum;

        // Pinned layout: vout[k] pays partner k's share exactly, then the fund output carries the rest exactly.
        const size_t nPinned = vShare.size() + (amountFund > 0 ? 1 : 0);
        if (tx.vout.size() < nPinned)
            return state.DoS(100, false, REJECT_INVALID, "bad-house-close-vout");
        if (pnPinnedPayouts)
            *pnPinnedPayouts = nPinned;   // policy's dust waiver covers these alone (MP1-13)
        for (size_t k = 0; k < vShare.size(); k++) {
            const CScript expected = NoteScriptForPubKey(house.vPartner[vShare[k].first].vchPubKey);
            if (tx.vout[k].scriptPubKey != expected || tx.vout[k].nValue != vShare[k].second)
                return state.DoS(100, false, REJECT_INVALID, "bad-house-close-payout");
        }
        if (amountFund > 0) {
            const CTxOut& outFund = tx.vout[vShare.size()];
            if (!IsMutualFundScript(outFund.scriptPubKey) || outFund.nValue != amountFund)
                return state.DoS(100, false, REJECT_INVALID, "bad-house-close-fund");
        }
        // Past the pinned outputs only the closer's change: no escrow-shaped coin (it would enter the UTXO set
        // untagged) and no second sECX fund output.
        for (size_t o = nPinned; o < tx.vout.size(); o++) {
            if (IsHouseEscrowScript(tx.vout[o].scriptPubKey) || IsMutualFundScript(tx.vout[o].scriptPubKey))
                return state.DoS(100, false, REJECT_INVALID, "bad-house-close-stray");
        }

        // Closed: every partner settles at once (the partners' settle's marker; its undo reverts them).
        for (HousePartner& p : house.vPartner)
            if (p.status != HOUSE_PARTNER_SETTLED)
                p.status = HOUSE_PARTNER_SETTLED;
        houseOut = house;
        return true;
    }

    if (tx.nHouseOp == HOUSE_OP_RECLAIM) {
        HouseReclaim rec;
        if (!DecodeHousePayload(tx.vchHousePayload, rec))
            return state.DoS(100, false, REJECT_INVALID, "bad-house-reclaim-payload");

        CHouse house;
        if (!fnGetHouse(rec.nHouseID, house))
            return state.DoS(100, false, REJECT_INVALID, "bad-house-unknown");
        if (rec.nPartnerIndex >= house.vPartner.size())
            return state.DoS(100, false, REJECT_INVALID, "bad-house-reclaim-partner");
        HousePartner& partner = house.vPartner[rec.nPartnerIndex];

        const char chEff = HouseEffectiveStatus(house, nHeight);

        // No escrow leaves during the stress window - the pledge layer is
        // exactly what the window exists to hold in place. A suspension is the
        // sharpest case of all: the house has stopped paying its holders, so
        // partners certainly may not be walking capital out.
        if (chEff == HOUSE_STATUS_STRESSED || chEff == HOUSE_STATUS_DEFERRED)
            return state.DoS(100, false, REJECT_INVALID, "bad-house-reclaim-stressed");

        if (chEff == HOUSE_STATUS_INSOLVENT) {
            // WHOLE-HOUSE RESIDUAL SETTLE. One op, triggered by any unsettled
            // partner, spends EVERY remaining escrow coin and pays each partner
            // their pro-rata residual share at FORCED P2PKH outputs - no
            // per-partner change mechanism, no stranded dust. Valid only after
            // every claim has been paid (holders are senior to partners; only
            // CLOSE, after the claim window, ends a house with claims still
            // outstanding); tail locks are moot once insolvency has settled
            // (the tail exists to keep pledges reachable for exactly this event).
            if (partner.status == HOUSE_PARTNER_SETTLED)
                return state.DoS(100, false, REJECT_INVALID, "bad-house-settle-already");
            // Both note AND deposit holders are senior to partners: the
            // whole-house residual settle is valid only after every note unit
            // AND every deposit has been claimed.
            if (house.nMintedUnits != 0 || house.nDepositUnits != 0)
                return state.DoS(100, false, REJECT_INVALID, "bad-house-settle-notes-outstanding");
            // Pending swaps and the shortfalls the snapshot counted rank with the notes, so the partners wait for those
            // claims too (CLOSE still ends a house whose claimants never come).
            {
                const uint32_t nEs = HouseInsolventSince(house, nHeight);
                const int64_t nLapse = (int64_t)Params().GetConsensus().GramAt(nHeight).nShortfallLapseSecs / 600;
                if (HousePendingSwapUnitsForChecks(house.nHouseID) != 0 ||
                        HouseLiveShortfallMgForChecks(house.nHouseID, ClockAtHeight(nEs ? (int)nEs : nHeight), nLapse) != 0)
                    return state.DoS(10, false, REJECT_INVALID, "bad-house-settle-swaps-outstanding");
            }
            // Collect, then pay (FAILED_HOUSE_DESIGN.md B): the partners come last, after the book has run off too.
            if (!HouseCollectionDone(house, nHeight))
                return state.DoS(10, false, REJECT_INVALID, "bad-house-settle-collecting");
            // As CLOSE: the book must be empty (anyone clears a defaulted bill with op 11), or a bill would be stuck.
            if (house.nLoanBookFace != 0)
                return state.DoS(10, false, REJECT_INVALID, "bad-house-settle-book-open");
            // A zero-liability house can reach (lazy) insolvency with no note
            // claim ever possible - the settle is then the FIRST waterfall op
            // and materializes the snapshot itself (deadlock escape).
            if (house.status != HOUSE_STATUS_INSOLVENT) {
                if (!InsolvencySwapsSettled(house, nHeight))   // no snapshot while a pending swap can settle
                    return state.DoS(0, false, REJECT_INVALID, "bad-house-settle-swaps-pending");
                if (!MaterializeInsolvency(house, nHeight, fnGetProofCoin, fMempool))
                    return state.DoS(0, false, REJECT_INVALID, "bad-house-settle-no-price");
            }

            // Partners take what is left AFTER the senior note par tranche AND the
            // junior deposit tranche (escrow -> deposits -> notes loss order), in value at the snapshot price.
            const CAmount amountSenior = SeniorSatsReserved(house.nInsolventUnits + house.nInsolventDepositPrincipal,
                                                            house.nInsolventGoldMg, house.amountInsolventPot,
                                                            house.nInsolventSatsPerGram);
            const CAmount amountResidual =
                house.amountInsolventPot > amountSenior
                    ? house.amountInsolventPot - amountSenior : 0;
            if (amountResidual <= 0)
                return state.DoS(100, false, REJECT_INVALID, "bad-house-settle-no-residual");

            // The trigger partner signs the exact (forced) output set
            const uint256 sighash = HouseReclaimSigHash(tx, house.houseID);
            if (!FbVerifyStrict(CPubKey(partner.vchPubKey), sighash, rec.vchSig))
                return state.DoS(100, false, REJECT_INVALID, "bad-house-reclaim-sig");

            // Every still-live escrow coin (pledges + claim change + the reserve lock) must be spent by THIS tx, and
            // (HR1-2) an escrow input the house doesn't list is refused, as CLOSE refuses it: its value would count
            // toward nothing and leave as the trigger partner's change. The same lazy walk as CLOSE.
            CAmount amountLive = 0;
            std::string strEscrowReject;
            if (!HouseTxSpendsEveryLiveEscrow(house, tx, fnGetProofCoin, amountLive, strEscrowReject, true, fMempool))
                return state.DoS(100, false, REJECT_INVALID, "bad-house-settle-" + strEscrowReject);

            // Pro-rata shares by pledge over ALL unsettled partners; the last
            // positive share sweeps the residual's rounding, and live escrow over
            // the residual goes to the mutual fund output (below), so nothing
            // strands.
            // Weights are the per-partner LIVE escrow frozen at
            // materialization, NOT amountPledge (which RECLAIM never
            // decrements - see HousePartner::amountInsolventPledge).
            std::vector<std::pair<size_t, CAmount>> vShare;
            CAmount amountShareSum = 0;
            HouseResidualShares(house, std::min(amountResidual, amountLive), vShare, amountShareSum);   // G3a
            if (vShare.empty())
                return state.DoS(100, false, REJECT_INVALID, "bad-house-settle-no-residual");
            // live >= residual >= sum-of-floor-shares, so the sweep is >= 0
            if (amountLive < amountShareSum)
                return state.DoS(100, false, REJECT_INVALID, "bad-house-settle-underfunded");
            // D-2026-11-27-2 (8): the last partner sweeps the residual's rounding only. Live escrow over the
            // residual (e.g. a bond collected after the snapshot) goes to the mutual fund output, as at CLOSE, so the
            // two endings agree.
            const CAmount amountToPartners = std::min(amountResidual, amountLive);
            vShare.back().second += amountToPartners - amountShareSum;
            const CAmount amountFund = amountLive - amountToPartners;

            // Forced payout layout: vout[k] pays partner vShare[k] exactly, then the fund output carries any excess
            const size_t nPinned = vShare.size() + (amountFund > 0 ? 1 : 0);
            if (tx.vout.size() < nPinned)
                return state.DoS(100, false, REJECT_INVALID, "bad-house-settle-vout");
            if (pnPinnedPayouts)
                *pnPinnedPayouts = nPinned;   // as at CLOSE (MP1-13)
            for (size_t k = 0; k < vShare.size(); k++) {
                const CScript expected = NoteScriptForPubKey(house.vPartner[vShare[k].first].vchPubKey);
                if (tx.vout[k].scriptPubKey != expected || tx.vout[k].nValue != vShare[k].second)
                    return state.DoS(100, false, REJECT_INVALID, "bad-house-settle-payout");
            }
            if (amountFund > 0) {
                const CTxOut& outFund = tx.vout[vShare.size()];
                if (!IsMutualFundScript(outFund.scriptPubKey) || outFund.nValue != amountFund)
                    return state.DoS(100, false, REJECT_INVALID, "bad-house-settle-fund");
            }
            // The settle terminates the pot - no output may re-create an
            // escrow-shaped coin (it would enter the UTXO set untagged), and no second fund output.
            for (size_t o = 0; o < tx.vout.size(); o++) {
                if (IsHouseEscrowScript(tx.vout[o].scriptPubKey) ||
                        (o >= nPinned && IsMutualFundScript(tx.vout[o].scriptPubKey)))
                    return state.DoS(100, false, REJECT_INVALID, "bad-house-settle-stray-escrow");
            }

            // Everyone settles at once. vOutPledge lists and amountPledge stay
            // untouched: the coins are spent, and the lists keep the originals
            // (the block's undo record restores the house on a disconnect).
            for (HousePartner& p : house.vPartner) {
                if (p.status != HOUSE_PARTNER_SETTLED)
                    p.status = HOUSE_PARTNER_SETTLED;
            }
            houseOut = house;
            return true;
        }

        // Effective Open or WoundDown: the tail-release path
        if (partner.status != HOUSE_PARTNER_TAIL)
            return state.DoS(100, false, REJECT_INVALID, "bad-house-reclaim-not-tail");
        if ((uint32_t)nHeight < partner.nTailUnlockHeight)
            return state.DoS(10, false, REJECT_INVALID, "bad-house-reclaim-early");

        // The partner signs the whole tx - destination is their choice. HR4-3 (Stage 0 rule A): the signature goes
        // first, before the other partners' outpoint set (up to 4,032 nodes), the two passes over vin with a proof-coin
        // read per input, and the capital read below. Before, an unsigned probe spending one of the house's own
        // anyone-can-spend pledges got all of that for nothing (mempool refusals score 0). Which reason a tx failing two
        // checks gets may change; whether it is refused does not (the checks it now precedes are DoS 100 too).
        const uint256 sighash = HouseReclaimSigHash(tx, house.houseID);
        if (!FbVerifyStrict(CPubKey(partner.vchPubKey), sighash, rec.vchSig))
            return state.DoS(100, false, REJECT_INVALID, "bad-house-reclaim-sig");

        // Whitelist the claiming partner's own pledge outpoints, and index
        // every OTHER partner's outpoints once. Then a single pass over vin:
        // an input matching another partner's outpoint is theft (reject); the
        // scan is O(Sigma-pledges + vin*log P), not O(vin * partners * pledges).
        std::set<COutPoint> setOwn(partner.vOutPledge.begin(), partner.vOutPledge.end());
        std::set<COutPoint> setOther;
        for (size_t j = 0; j < house.vPartner.size(); j++) {
            if (j == rec.nPartnerIndex)
                continue;
            for (const COutPoint& out : house.vPartner[j].vOutPledge)
                setOther.insert(out);
        }
        for (const CTxIn& in : tx.vin) {
            if (setOther.count(in.prevout))
                return state.DoS(100, false, REJECT_INVALID, "bad-house-reclaim-wrong-partner");
        }

        // A tail RECLAIM may spend ONLY the reclaiming partner's own pledge
        // coins. Every other house-escrow coin - the DEFER till (the reserve lock list)
        // and the brassage/claim change (the escrow change list) - is note-holder money
        // that leaves the pot only via HOUSE_OP_RELEASE or the NOTE_OP_CLAIM
        // waterfall. setOwn was indexed above precisely to enforce this; without
        // the check a former partner past its unlock height could sweep the till
        // and the brassage spread to itself (both are fHouseEscrow of
        // this house yet in no partner's vOutPledge, so setOther never catches
        // them).
        for (const CTxIn& in : tx.vin) {
            Coin coin;
            if (fnGetProofCoin(in.prevout, coin) && !coin.IsSpent() &&
                coin.fHouseEscrow && !setOwn.count(in.prevout))
                return state.DoS(100, false, REJECT_INVALID, "bad-house-reclaim-not-own-pledge");
        }

        // Cap consistency at effective Open: a tail pledge left the counted capital at exit but still backs claims,
        // so it may leave only while the house's counted gold capital covers notes and deposits at the floor, plus what
        // the house owes outside notes, unclamped and with no N + D != 0 skip (D-2026-11-29-1): with every note
        // swapped, pending swaps and live shortfalls still need the pledge. Wound-down houses proved zero liabilities
        // at WINDDOWN and cannot mint, so no check there.
        if (chEff == HOUSE_STATUS_OPEN) {
            if (!CapitalCoversUnits(house, nHeight, house.nMintedUnits + house.nDepositUnits))
                return state.DoS(0, false, REJECT_INVALID, "bad-house-reclaim-cap");
        }

        // Prune the reclaimed outpoints (those spent by this tx) from the
        // partner record, keeping the survivors sorted (one record bytes for one
        // house). amountPledge is deliberately NOT decremented: it is the
        // partner's cumulative pledge (register + topups), not its live escrow.
        std::set<COutPoint> setSpent;
        for (const CTxIn& in : tx.vin)
            setSpent.insert(in.prevout);
        std::vector<COutPoint> vRemaining;
        for (const COutPoint& out : partner.vOutPledge) {
            if (!setSpent.count(out))
                vRemaining.push_back(out);
        }
        std::sort(vRemaining.begin(), vRemaining.end());
        partner.vOutPledge = vRemaining;
        houseOut = house;
        return true;
    }

    if (tx.nHouseOp == HOUSE_OP_ATTEST) {
        HouseAttest att;
        if (!DecodeHousePayload(tx.vchHousePayload, att))
            return state.DoS(100, false, REJECT_INVALID, "bad-house-attest-payload");
        for (const AttestProof& p : att.vProofs) {   // real points (the shape check reads bytes only)
            if (!CPubKey(p.vchPubKey).IsFullyValid())
                return state.DoSStateIndependent(100, false, REJECT_INVALID, "bad-house-attest-proof-pubkey");
        }

        CHouse house;
        if (!fnGetHouse(att.nHouseID, house))
            return state.DoS(100, false, REJECT_INVALID, "bad-house-unknown");

        // Attestation is the health-reporting duty of a live house: valid at
        // effective Open, Stressed, or Deferred (the recovery path - and while
        // suspended the market needs the numbers MORE, not less), never once
        // wound down or (lazily) insolvent - effective 'i' must stay absorbing,
        // so nothing may move the derivation inputs after window expiry.
        const char chEffStatus = HouseEffectiveStatus(house, nHeight);
        if (chEffStatus != HOUSE_STATUS_OPEN && chEffStatus != HOUSE_STATUS_STRESSED &&
                chEffStatus != HOUSE_STATUS_DEFERRED)
            return state.DoS(100, false, REJECT_INVALID, "bad-house-attest-closed");

        // Freshness: as-of must be a real past height, within the staleness
        // window, and strictly after the last accepted attestation (monotone -
        // with the priors check below this makes a replay of the same tx
        // invalid; the approvers also sign the prevouts, so a displaced
        // ATTEST can't be re-funded with later priors).
        // Every as-of / cadence timing reject (here, DEFER, MINT, DISCOUNT and the reserve proofs) scores 0 in the
        // mempool and 100 at connect, as the oracle's do: a peer relaying an op across a cadence boundary, or one block
        // ahead of us, is honest, and any nonzero score would ban it after enough such relays.
        if (att.nAsOfHeight >= (uint32_t)nHeight)
            return state.DoS(fMempool ? 0 : 100, false, REJECT_INVALID, "bad-house-attest-future");
        if ((uint32_t)nHeight - att.nAsOfHeight > HOUSE_ATTEST_STALENESS)
            return state.DoS(fMempool ? 0 : 100, false, REJECT_INVALID, "bad-house-attest-stale");
        if (att.nAsOfHeight <= house.nLastAttestHeight)
            return state.DoS(fMempool ? 0 : 100, false, REJECT_INVALID, "bad-house-attest-monotone");   // stale after a newer ATTEST confirms

        // The priors must equal the house record, so a replayed or displaced
        // ATTEST fails.
        if (att.nPrevLastAttestHeight != house.nLastAttestHeight ||
                att.nPrevStressSince != house.nStressSinceHeight ||
                att.amountPrevReserves != house.amountLastAttestReserves ||
                att.nPrevDeferInvokedHeight != house.nDeferInvokedHeight ||
                att.nPrevDeferRenewals != house.nDeferRenewals ||
                att.nPrevDeferCumBlocks != house.nDeferCumBlocks ||
                att.nPrevDeferEndedHeight != house.nDeferEndedHeight || att.nPrevCureLeft != house.nCureLeft ||
                att.nPrevEpisodeDeferBlocks != house.nEpisodeDeferBlocks ||
                att.nPrevEpisodeFloorUsed != house.fEpisodeFloorUsed || att.nPrevDeferInEpisode != house.fDeferInEpisode)
            return state.DoS(fMempool ? 0 : 100, false, REJECT_INVALID, "bad-house-attest-priors");

        // The approvers first, then the reserve proofs (one signature and a coin read each): the cheaper check first.
        // M-of-N approval over the claim + proof set + exact output set
        const uint256 sighash = HouseAttestSigHash(tx, house.houseID);
        if (!VerifyHouseApprovers(house, att.vApproverIndex, att.vApproverSig, sighash,
                house.nThresholdM, state, "bad-house-attest-approver"))
            return false;

        // Per-proof verification against the PARENT-chain UTXO state (order-
        // independent within a block; the ConnectBlock closure recovers coins
        // spent earlier in the same block from the block's own undo data). The
        // proof primitive is shared with NOTE_OP_MINT and bill DISCOUNT.
        CAmount amountSum = 0;
        if (!VerifyReserveProofs(house.houseID, att.nAsOfHeight, att.vProofs, tx.vin,
                nHeight, fnGetProofCoin, fnGetBlockHash, amountSum, state, "bad-house-attest", fMempool))
            return false;
        if (amountSum != att.amountReserves)
            return state.DoS(100, false, REJECT_INVALID, "bad-house-attest-sum");

        // ATTEST never starts stress (a till below the floor only stops issuing). For a deferred house it is the
        // recovery test: the till this attestation proves (in mg at the house's 30-day highest ask) back at the floor,
        // with no restore buffer.
        uint32_t nNewStress = 0;
        if (house.nDeferInvokedHeight != 0) {
            uint64_t nTillMg = 0;   // the till alone, without the tranche walk
            const bool fCap = HouseTillMgForChecks(house, nHeight, amountSum, nTillMg);
            const Consensus::GramParams& gp = Params().GetConsensus().GramAt(nHeight);
            // The floor covers everything owed at the noteholders' rank - notes, pending swaps and live
            // shortfalls - so a run (holders swapping) can't lower it and lift the deferral while swaps are owed.
            const unsigned __int128 nFloor = ((unsigned __int128)house.nMintedUnits + HouseOwedOutsideNotesMg(house, nHeight)) *
                                             gp.nTillMinBps / 10000;
            if (!fCap || (unsigned __int128)nTillMg < nFloor)
                nNewStress = house.nStressSinceHeight ? house.nStressSinceHeight : (uint32_t)nHeight;
        }

        // Option clause: a RECOVERY attestation - one that
        // clears the stress origin, i.e. reaches the till floor (no buffer) -
        // LIFTS an invoked deferral. The episode closes and its length is added
        // to the published suspension ledger. An attestation that does NOT
        // recover leaves the clause running - and resets the silence clock (it
        // moves nLastAttestHeight below).
        if (house.nDeferInvokedHeight != 0 && nNewStress == 0) {
            // A live protest re-arms here (house.cpp) - the SAME demand, so the cure that ran when the suspension began
            // continues with the time it had left, floored at a day; never a fresh week, so defer / recover cycles
            // can't buy time. The cure's start was the protest or the previous re-arm. Switch-on: the floor applies
            // once per episode, and the suspended time counts against the episode's 12 months. (A suspension begun with
            // no protest live keeps its own per-deferral cap.)
            const bool fEpisode = house.fDeferInEpisode && HouseEpisodeCountersCurrent(house);
            if (house.ProtestLive()) {
                const bool fWasRearm = house.nDeferEndedHeight != 0 && house.nDeferEndedHeight > house.nProtestHeight;
                const uint32_t nCureStart = fWasRearm ? house.nDeferEndedHeight : house.nProtestHeight;
                const uint64_t nWindow = (fWasRearm && house.nCureLeft != 0) ? house.nCureLeft : HOUSE_STRESSED_WINDOW;
                const int64_t nElapsed = ClockSince(nCureStart, (int)house.nDeferInvokedHeight);
                const uint64_t nLeft = (int64_t)nWindow > nElapsed ? nWindow - (uint64_t)nElapsed : 0;
                const bool fFloorLeft = !(fEpisode && house.fEpisodeFloorUsed);
                const uint64_t nFloor = fFloorLeft ? std::min<uint64_t>(144, HOUSE_STRESSED_WINDOW) : 0;
                if (nLeft < nFloor && fEpisode)
                    house.fEpisodeFloorUsed = 1;
                // At least 1: nCureLeft == 0 would read as a fresh cure's full window (HouseCureWindow), so a cure with
                // no time left and no floor left runs out at the next block.
                house.nCureLeft = (uint32_t)std::max<uint64_t>(std::max(nLeft, nFloor), 1);
            }
            if (fEpisode) {
                const int64_t nSuspended = ClockSince(house.nDeferInvokedHeight, nHeight);
                const uint64_t nSum = (uint64_t)house.nEpisodeDeferBlocks + (uint64_t)std::max<int64_t>(nSuspended, 0);
                house.nEpisodeDeferBlocks = (uint32_t)std::min<uint64_t>(nSum, std::numeric_limits<uint32_t>::max());
            }
            // A suspension inside an episode whose protests were all paid while suspended ends
            // the episode here (the discharges could not: the house was suspended). Undone by the block record.
            if (house.fDeferInEpisode && house.nProtestOpen == 0)
                house.nEpisodeEndHeight = (uint32_t)nHeight;
            house.fDeferInEpisode = 0;
            house.nDeferCumBlocks += (uint32_t)nHeight > house.nDeferInvokedHeight
                                   ? (uint32_t)nHeight - house.nDeferInvokedHeight : 0;
            house.nDeferInvokedHeight = 0;
            house.nDeferRenewals = 0;
            // Stamp the episode end: a demanded note paid within nDemandWindow of
            // THIS height stops accruing here; one paid later accrues until paid
            // (NoteDemandAccrualWindow).
            house.nDeferEndedHeight = (uint32_t)nHeight;
        }

        house.nStressSinceHeight = nNewStress;
        house.nLastAttestHeight = (uint32_t)nHeight;
        house.amountLastAttestReserves = att.amountReserves;

        // Match-funding is NOT gated here: a house whose book has drifted
        // out of match must ALWAYS be able to publish its numbers. Gating
        // attestation on it would make an un-attestable deadlock, and coupling it
        // to the stress origin would put a fully-reserved house on a 1,008-block
        // clock to a waterfall with every cure closed. The rule lives only on the
        // two ops that MOVE an operand of it - BILL_OP_DISCOUNT and
        // DEPOSIT_OP_ORIGINATE - as a post-state gate. It is derived,
        // non-terminal and self-curing: withdrawal, redemption, exit and
        // attestation are never gated.

        houseOut = house;
        return true;
    }

    if (tx.nHouseOp == HOUSE_OP_DEFER) {
        HouseDefer def;
        if (!DecodeHousePayload(tx.vchHousePayload, def))
            return state.DoS(100, false, REJECT_INVALID, "bad-house-defer-payload");

        CHouse house;
        if (!fnGetHouse(def.nHouseID, house))
            return state.DoS(100, false, REJECT_INVALID, "bad-house-unknown");

        // The clause is a STRESSED-state tool. Not at Open (nothing to defer -
        // and suspending a healthy house would be pure expropriation), not at
        // Deferred (already invoked, and it has no end date to extend), and
        // never at Insolvent: insolvency goes to resolution, never to a
        // suspension (solvency is the effective status).
        if (HouseEffectiveStatus(house, nHeight) != HOUSE_STATUS_STRESSED)
            return state.DoS(100, false, REJECT_INVALID, "bad-house-defer-not-stressed");

        // Repeat suspensions are allowed. What limits them is the price:
        // the till is locked again, queued notes earn the scheduled rate, and
        // nDeferActivations / defer_suspended_blocks stay published.

        // The prior must equal the house record (as ATTEST's), so a replayed
        // invocation fails.
        if (def.nPrevLastActivation != house.nDeferLastActivation ||
                def.nPrevEpisodeAnchor != house.nEpisodeAnchor || def.nPrevEpisodeDeferBlocks != house.nEpisodeDeferBlocks ||
                def.nPrevEpisodeFloorUsed != house.fEpisodeFloorUsed || def.nPrevDeferInEpisode != house.fDeferInEpisode)
            return state.DoS(fMempool ? 0 : 100, false, REJECT_INVALID, "bad-house-defer-priors");
        // Switch-on: a DEFER while a protest is live belongs to that protest's episode.
        // Its suspended time is summed over every deferral in the episode and capped at nSuspensionCap: once the
        // episode has used its 12 months, the house can't suspend again until the protests are paid.
        const bool fInEpisode = house.ProtestLive();
        const bool fCountersCurrent = HouseEpisodeCountersCurrent(house);
        if (fInEpisode && fCountersCurrent &&
                (uint64_t)house.nEpisodeDeferBlocks >= (uint64_t)Params().GetConsensus().nSuspensionCap)
            return state.DoS(fMempool ? 0 : 100, false, REJECT_INVALID, "bad-house-defer-episode-cap");

        // THE TILL GOES INTO THE POT. A house that stops paying its holders
        // must put the reserves it last proved where those holders can reach
        // them: vout[0] must lock at least the house's ATTESTED reserves into
        // escrow custody, on a FRESH attestation. Consensus sees only what an
        // ATTEST proves, never coins held in plain keys.
        //
        // A house that attested reserves it no longer holds therefore cannot
        // suspend at all - it must first re-attest, truthfully and lower, and
        // lock what it actually has: reserves frozen on first detection, which
        // consensus can enforce only on escrow, never on plain key-signed coins.
        if (nHeight < 0 || (uint32_t)nHeight < house.nLastAttestHeight ||
                ClockSince(house.nLastAttestHeight, nHeight) > (int64_t)HOUSE_ATTEST_CADENCE)
            return state.DoS(fMempool ? 0 : 100, false, REJECT_INVALID, "bad-house-defer-attest-stale");
        if (tx.vout[0].scriptPubKey != HouseEscrowScript(house.houseID))
            return state.DoS(100, false, REJECT_INVALID, "bad-house-defer-lock-script");
        if (tx.vout[0].nValue < house.amountLastAttestReserves)
            return state.DoS(100, false, REJECT_INVALID, "bad-house-defer-lock-short");
        // Only vout[0] may carry the escrow script (any other would enter the
        // UTXO set untagged and anyone-can-spend).
        for (size_t o = 1; o < tx.vout.size(); o++) {
            if (tx.vout[o].scriptPubKey == HouseEscrowScript(house.houseID))
                return state.DoS(100, false, REJECT_INVALID, "bad-house-defer-stray-escrow");
        }

        const uint256 sighash = HouseDeferSigHash(tx, house.houseID);
        if (!VerifyHouseApprovers(house, def.vApproverIndex, def.vApproverSig, sighash,
                house.nThresholdM, state, "bad-house-defer-approver"))
            return false;

        house.nDeferInvokedHeight = (uint32_t)nHeight;
        house.nDeferRenewals = 0;
        house.nDeferActivations++;
        house.nDeferLastActivation = (uint32_t)nHeight;
        if (fInEpisode && !fCountersCurrent) {
            // The episode's first deferral: its counters start here (a stale anchor counted an older episode).
            house.nEpisodeAnchor = house.nProtestHeight;
            house.nEpisodeDeferBlocks = 0;
            house.fEpisodeFloorUsed = 0;
        }
        house.fDeferInEpisode = fInEpisode ? 1 : 0;
        house.EscrowListAdd(HOUSE_ESCROW_LIST_RESERVE, COutPoint(tx.GetHash(), 0));
        houseOut = house;
        return true;
    }

    if (tx.nHouseOp == HOUSE_OP_CHARTER) {
        // Gold B (GOLD_B.md §2): the charter's tokens. Approved here by the M-of-N; ConnectIssuedTx applies it to the
        // units DB (the add / remove / related rules). A live house only. The house record doesn't change.
        HouseCharter ch;
        if (!DecodeHousePayload(tx.vchHousePayload, ch))
            return state.DoS(100, false, REJECT_INVALID, "bad-house-charter-payload");
        CHouse house;
        if (!fnGetHouse(ch.nHouseID, house))
            return state.DoS(100, false, REJECT_INVALID, "bad-house-unknown");
        if (ch.houseID != house.houseID)   // signed for this house, not whichever holds the dense id now
            return state.DoS(fMempool ? 0 : 100, false, REJECT_INVALID, "bad-house-charter-house");
        const char chEffStatus = HouseEffectiveStatus(house, nHeight);
        if (chEffStatus != HOUSE_STATUS_OPEN && chEffStatus != HOUSE_STATUS_STRESSED &&
                chEffStatus != HOUSE_STATUS_DEFERRED)
            return state.DoS(100, false, REJECT_INVALID, "bad-house-charter-closed");
        if (!VerifyHouseApprovers(house, ch.vApproverIndex, ch.vApproverSig, HouseCharterSigHash(tx),
                                  house.nThresholdM, state, "bad-house-charter-approver"))
            return false;
        houseOut = house;
        return true;
    }

    if (tx.nHouseOp == HOUSE_OP_RATE) {
        // The house's own rate (D-2026-11-07-1). A live house posts it (its notes pay at the bid while it is
        // Stressed or Deferred too); SETKEY is approved here by the M-of-N. POST's rate-key signature, the spread, the
        // rise cap and the records are ConnectIssuedTx's (the key and the rate live in the units DB). The house record
        // doesn't change.
        HouseRate rate;
        if (!DecodeHousePayload(tx.vchHousePayload, rate))
            return state.DoS(100, false, REJECT_INVALID, "bad-house-rate-payload");
        if (rate.nKind == HOUSE_RATE_SETKEY && !CPubKey(rate.vchRatePubKey).IsFullyValid())   // a real point
            return state.DoSStateIndependent(100, false, REJECT_INVALID, "bad-house-rate-setkey");
        CHouse house;
        if (!fnGetHouse(rate.nHouseID, house))
            return state.DoS(100, false, REJECT_INVALID, "bad-house-unknown");
        if (rate.houseID != house.houseID)   // signed for this house, not whichever holds the dense id now
            return state.DoS(fMempool ? 0 : 100, false, REJECT_INVALID, "bad-house-rate-house");
        const char chEffStatus = HouseEffectiveStatus(house, nHeight);
        if (chEffStatus != HOUSE_STATUS_OPEN && chEffStatus != HOUSE_STATUS_STRESSED &&
                chEffStatus != HOUSE_STATUS_DEFERRED)
            return state.DoS(100, false, REJECT_INVALID, "bad-house-rate-closed");
        if (rate.nKind == HOUSE_RATE_SETKEY &&
                !VerifyHouseApprovers(house, rate.vApproverIndex, rate.vApproverSig,
                                      HouseRateSigHash(tx), house.nThresholdM, state,
                                      "bad-house-rate-approver"))
            return false;
        houseOut = house;
        return true;
    }

    if (tx.nHouseOp == HOUSE_OP_ESCROW_MERGE) {
        // Value-neutral consolidation of ONE list,
        // each list into its own kind (RELEASE frees the reserve on recovery; the change stays in the pot), checked by
        // outpoint membership and failing closed: every escrow input must be on that list, and vout[0] must be the
        // house's escrow holding exactly their sum. Any status: the money stays where the holders reach it.
        HouseEscrowMerge m;
        if (!DecodeHousePayload(tx.vchHousePayload, m))
            return state.DoS(100, false, REJECT_INVALID, "bad-house-merge-payload");
        CHouse house;
        if (!fnGetHouse(m.nHouseID, house))
            return state.DoS(100, false, REJECT_INVALID, "bad-house-unknown");
        const uint8_t nList = m.nList == HOUSE_ESCROW_LIST_RESERVE ? HOUSE_ESCROW_LIST_RESERVE : HOUSE_ESCROW_LIST_CHANGE;
        std::set<COutPoint> setMerged;
        CAmount nSum = 0;
        for (const CTxIn& in : tx.vin) {
            Coin coin;
            if (!fnGetProofCoin(in.prevout, coin) || coin.IsSpent()) {
                // In the pool: a plain fee coin from a pooled parent (an escrow coin can't be one: unconfirmed-credit-
                // parent). In a block every input is visible, so an unseen one fails closed.
                if (!fMempool)
                    return state.DoS(100, false, REJECT_INVALID, "bad-house-merge-input-unseen");
                continue;
            }
            if (!coin.fHouseEscrow)
                continue;
            // Security's note 3: the merged coin carries the escrow tag alone, so an input with any other tag (notes,
            // issued units, an asset colour) would lose it - refused, never merged.
            if (coin.fNote || coin.fIssued || coin.nIssuedUnits != 0 || coin.IsAssetColoured() || coin.fBill ||
                    coin.fBillEscrow || coin.fDeposit || coin.fPoolEscrow || coin.fLpShare || coin.fCustody)
                return state.DoS(100, false, REJECT_INVALID, "bad-house-merge-tagged-input");
            // One key read (no copy of the list).
            if (!house.EscrowListed(nList, in.prevout))
                return state.DoS(fMempool ? 0 : 100, false, REJECT_INVALID, "bad-house-merge-not-listed");
            setMerged.insert(in.prevout);
            nSum += coin.out.nValue;
            if (!MoneyRange(nSum))
                return state.DoS(100, false, REJECT_INVALID, "bad-house-merge-sum");
        }
        if (setMerged.size() < 2 || setMerged.size() > MAX_HOUSE_ESCROW_MERGE_INPUTS)
            return state.DoS(100, false, REJECT_INVALID, "bad-house-merge-inputs");
        if (tx.vout[0].scriptPubKey != HouseEscrowScript(house.houseID) || tx.vout[0].nValue != nSum)
            return state.DoS(100, false, REJECT_INVALID, "bad-house-merge-output");
        for (const COutPoint& out : setMerged)
            house.EscrowListRemove(nList, out);
        house.EscrowListAdd(nList, COutPoint(tx.GetHash(), 0));
        houseOut = house;
        return true;
    }

    if (tx.nHouseOp == HOUSE_OP_RELEASE) {
        HouseRelease rel;
        if (!DecodeHousePayload(tx.vchHousePayload, rel))
            return state.DoS(100, false, REJECT_INVALID, "bad-house-release-payload");

        CHouse house;
        if (!fnGetHouse(rel.nHouseID, house))
            return state.DoS(100, false, REJECT_INVALID, "bad-house-unknown");

        // The till comes back only once the clause has been LIFTED - i.e. the
        // house is effectively Open again and can pay its queue. While Stressed,
        // Deferred or Insolvent it stays where the holders can reach it.
        if (HouseEffectiveStatus(house, nHeight) != HOUSE_STATUS_OPEN)
            return state.DoS(100, false, REJECT_INVALID, "bad-house-release-not-open");
        if (house.EscrowListCount(HOUSE_ESCROW_LIST_RESERVE) == 0)
            return state.DoS(100, false, REJECT_INVALID, "bad-house-release-nothing-locked");

        // Spends ONLY reserve-lock coins (never a partner pledge, never the
        // brassage/claim escrow change - those belong to the pot for good).
        for (const CTxIn& in : tx.vin) {
            Coin coin;
            if (fnGetProofCoin(in.prevout, coin) && !coin.IsSpent() && coin.fHouseEscrow &&
                    !house.EscrowListed(HOUSE_ESCROW_LIST_RESERVE, in.prevout))
                return state.DoS(100, false, REJECT_INVALID, "bad-house-release-wrong-escrow");
        }
        // No output may re-create an escrow coin (it would be untracked).
        for (const CTxOut& out : tx.vout) {
            if (IsHouseEscrowScript(out.scriptPubKey))
                return state.DoS(100, false, REJECT_INVALID, "bad-house-release-stray-escrow");
        }

        const uint256 sighash = HouseReleaseSigHash(tx, house.houseID);
        if (!VerifyHouseApprovers(house, rel.vApproverIndex, rel.vApproverSig, sighash,
                house.nThresholdM, state, "bad-house-release-approver"))
            return false;

        // Drop the outpoints this tx actually spent (partial release is fine).
        house.EscrowListRemoveSpent(HOUSE_ESCROW_LIST_RESERVE, tx);
        houseOut = house;
        return true;
    }

    if (tx.nHouseOp == HOUSE_OP_RENEW) {
        // Retired (the shape check rejects it first; belt here so no path can
        // ever connect one).
        return state.DoS(100, false, REJECT_INVALID, "bad-house-renew-retired");
    }

    return state.DoS(100, false, REJECT_INVALID, "bad-house-op");
}
