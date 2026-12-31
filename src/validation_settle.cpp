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
#include <consensus_ops.h>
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

bool CheckSettleOperation(const CTransaction& tx, CValidationState& state, int nHeight,
                          const std::function<bool(uint32_t, CHouse&)>& fnGetHouse,
                          CHouse& houseAOut, CHouse& houseBOut, OpPath path);
bool CheckSettleNetOperation(const CTransaction& tx, CValidationState& state, int nHeight,
                             const std::function<bool(uint32_t, CHouse&)>& fnGetHouse,
                             std::vector<CHouse>& vHousesOut, OpPath path);
/** The settlement band of a set of houses (GOLD_B.md §3) - the lowest bid and the highest ask in effect.
 *  D-2026-11-11-2: false with fTooWide when the highest ask is more than SETTLE_MAX_BAND_BPS over the lowest
 *  bid - a house whose rate is out of line (a sock puppet, a stale post) makes the round invalid instead of moving it. */
static bool SettleBandForChecks(const std::vector<uint32_t>& vHouseID, int nHeight, uint64_t& nLo, uint64_t& nHi,
                                bool& fTooWide)
{
    nLo = 0;
    nHi = 0;
    fTooWide = false;
    for (const uint32_t nID : vHouseID) {
        uint64_t nBid = 0, nAsk = 0;
        if (!HouseRateForChecks(ReadView::SoFar, nID, nHeight, nBid, nAsk) || nBid == 0)
            return false;
        nLo = nLo == 0 ? nBid : std::min(nLo, nBid);
        nHi = std::max(nHi, nAsk);
    }
    if (nLo == 0)
        return false;
    if ((unsigned __int128)nHi * 10000 > (unsigned __int128)nLo * (10000 + SETTLE_MAX_BAND_BPS)) {
        fTooWide = true;
        return false;
    }
    return true;
}

/** Contextual checks for a v16 SETTLE_OP_EXCHANGE (PHASE3_7_SETTLEMENT.md s4
 * checks 8-13; check 14 - the dual house slots - is enforced at the
 * ConnectBlock/ATMP staging layer). Side-effect-free and fJustCheck-symmetric:
 * reads houses through the caller's closure, writes nothing. On success,
 * houseAOut/houseBOut carry the two mutated records (nMintedUnits -= units,
 * nLastSettleHeight = nHeight) for the caller to stage.
 *
 * Validity depends on NO non-input coin - no reserve proofs are carried
 * (deliberate: a proof coin is not an input, so a spend of it elsewhere
 * could leave an invalid settle in the block template; the attested till in
 * GoldParEligible, 0 once the attestation is stale, is the substitute). Its
 * state reads are the two CHouse records, covered by the dual slots + the
 * ATMP guards, and the units DB's rates and owed amounts (the band and
 * GoldParEligible). */
bool CheckSettleOperation(const CTransaction& tx, CValidationState& state, int nHeight,
                          const std::function<bool(uint32_t, CHouse&)>& fnGetHouse,
                          CHouse& houseAOut, CHouse& houseBOut, OpPath path)
{
    const bool fMempool = (path != OpPath::BLOCK);   // the mempool's paths (ATMP, the sweep)
    // RULE-A's stages (consensus_ops.h): the two records and the four signatures in AUTH (Authorized()), then the
    // eligibility, which walks each house's live shortfalls (WORK), the band, the cadence and the priors.
    OpStages stages(tx, path);
    if (tx.nSettleOp != SETTLE_OP_EXCHANGE)
        return state.DoS(100, false, REJECT_INVALID, "bad-settle-op");
    SettleExchange x;
    if (!DecodeSettlePayload(tx.vchSettlePayload, x))
        return state.DoS(100, false, REJECT_INVALID, "bad-settle-payload");

    stages.Enter(OpStage::AUTH);

    // (8) Both houses exist and are par-eligible (GoldParEligible):
    // effective-Open, and the attested till - counted only while the last
    // attestation is within HOUSE_ATTEST_STALENESS - at or above the till
    // floor of its notes plus what it owes outside notes.
    // Stressed/Deferred/Insolvent/Wounddown paper cannot par-exchange; it
    // clears through the status-ungated AMM at market.
    CHouse houseA, houseB;
    if (!fnGetHouse(x.nHouseA, houseA) || !fnGetHouse(x.nHouseB, houseB))
        return state.DoS(100, false, REJECT_INVALID, "bad-settle-unknown-house");
    // The approvers first, before any state read (GoldParEligible reads the till, not the capital walk): (13) four
    // signatures over ONE shared digest - atomic mutual consent:
    // both houses' M-of-N approver quorums (corporate consent) and both
    // presentment-key holders (coin authority; their P2PKH scriptSigs bind the
    // spend, this sig binds the op semantics - the standard double-binding).
    const uint256 sighash = SettleExchangeSigHash(tx, SettleHousesID({houseA.houseID, houseB.houseID}));
    if (!VerifyHouseApprovers(houseA, x.vApproverIndexA, x.vApproverSigA,
            sighash, houseA.nThresholdM, state, "bad-settle-approver"))
        return false;
    stages.Authorized();
    if (!VerifyHouseApprovers(houseB, x.vApproverIndexB, x.vApproverSigB,
            sighash, houseB.nThresholdM, state, "bad-settle-approver"))
        return false;
    stages.Authorized();
    if (!FbVerifyStrict(CPubKey(x.vchPresentKeyOfANotes), sighash, x.vchPresentSigOfANotes) ||
            !FbVerifyStrict(CPubKey(x.vchPresentKeyOfBNotes), sighash, x.vchPresentSigOfBNotes))
        return state.DoS(100, false, REJECT_INVALID, "bad-settle-presenter-sig-invalid");
    stages.Authorized();

    stages.Enter(OpStage::WORK);   // GoldParEligible walks the live shortfalls (HouseOwedOutsideNotesMg)
    if (!GoldParEligible(houseA, nHeight) || !GoldParEligible(houseB, nHeight))
        return state.DoS(100, false, REJECT_INVALID, "bad-settle-house-ineligible");
    // A residual (mode 1) is sECX between the lower bid and the higher ask of the two houses (GOLD_B.md §3); from the
    // family rules' switch, to the whole sat (SettleResidualInBand's fWide). A rate posted after signing can move the
    // band: no ban. The 5% band holds for a 1:1 swap (mode 0) too (D-2026-11-11-2, "a settlement (exchange op 1 and
    // netting op 4)") - it moves value whenever the two houses' rates differ.
    {
        uint64_t nLo = 0, nHi = 0;
        bool fTooWide = false;
        if (!SettleBandForChecks({x.nHouseA, x.nHouseB}, nHeight, nLo, nHi, fTooWide))
            return state.DoS(0, false, REJECT_INVALID, fTooWide ? "bad-settle-band-too-wide" : "bad-settle-no-rate");
        if (x.nMode == 1 && !SettleResidualInBand(x.nUnitsANotes, x.nUnitsBNotes, x.nMode, x.amountResidual, nLo, nHi,
                                                  FamilyRulesOn(nHeight)))
            return state.DoS(0, false, REJECT_INVALID, "bad-settle-band");
    }

    // (9) Per-house cadence: an eligibility comparison, never a sweep. A
    // settle needs prior==0 or height-prior >= cadence.
    const uint32_t nSettleCadence = Params().GetConsensus().nSettleCadence;
    auto fnCadenceOK = [nHeight, nSettleCadence](const CHouse& h) {
        if (h.nLastSettleHeight == 0) return true;
        if (nHeight < 0 || (uint32_t)nHeight < h.nLastSettleHeight) return false;
        return (uint32_t)nHeight - h.nLastSettleHeight >= nSettleCadence;
    };
    if (!fnCadenceOK(houseA) || !fnCadenceOK(houseB))
        return state.DoS(100, false, REJECT_INVALID, "bad-settle-cadence");

    // (10) Priors, BOTH houses (ATTEST pattern): each must equal the house
    // record, so a replayed or displaced settle fails.
    if (x.nPrevMintedUnitsA != houseA.nMintedUnits ||
            x.nPrevMintedUnitsB != houseB.nMintedUnits ||
            x.nPrevLastSettleHeightA != houseA.nLastSettleHeight ||
            x.nPrevLastSettleHeightB != houseB.nLastSettleHeight)
        return state.DoS(fMempool ? 0 : 100, false, REJECT_INVALID, "bad-settle-priors-mismatch");
    // Defensive: the burn cannot exceed outstanding liabilities (the input
    // layer's Sum(coins)==counter invariant makes this unreachable; belt-and-
    // braces so the counter can never wrap).
    if (x.nUnitsANotes > houseA.nMintedUnits || x.nUnitsBNotes > houseB.nMintedUnits)
        return state.DoS(100, false, REJECT_INVALID, "bad-settle-units-exceed-minted");

    // (11) Mode-1 creditor direction: dU > 0 means more of A's paper came home,
    // A is net debtor, the residual lands on B's consensus-declared redemption
    // key (mirror for dU < 0). Shape already pinned vout[0] as P2PKH with
    // nValue == amountResidual; here the EXACT destination is pinned.
    if (x.nMode == 1) {
        const CHouse& creditor = x.nUnitsANotes > x.nUnitsBNotes ? houseB : houseA;
        if (tx.vout.empty() ||
                tx.vout[0].scriptPubKey != NoteScriptForPubKey(creditor.vchRedemptionDestPK))
            return state.DoS(100, false, REJECT_INVALID, "bad-settle-residual-dest");
    }

    // (12) Expiry bounds a dangling co-signed authorization (wallet default
    // tip+72 - under HOUSE_ATTEST_STALENESS, so a floating settle can never
    // straddle an attestation deadline).
    if (x.nExpiryHeight != 0 && (nHeight < 0 || (uint32_t)nHeight > x.nExpiryHeight))
        return state.DoS(fMempool ? 0 : 100, false, REJECT_INVALID, "bad-settle-expired");   // timing, 0 in the mempool

    // (13) The four signatures: checked first, right after the two records (above).

    // Mutations for the caller to stage: REDEEM semantics, twice, atomically -
    // the counters only ever move against real burned coins (input layer).
    houseAOut = houseA;
    houseAOut.nMintedUnits -= x.nUnitsANotes;
    houseAOut.nLastSettleHeight = (uint32_t)nHeight;
    houseBOut = houseB;
    houseBOut.nMintedUnits -= x.nUnitsBNotes;
    houseBOut.nLastSettleHeight = (uint32_t)nHeight;
    return true;
}

/** Contextual checks for a v16 SETTLE_OP_NET round (gateway/docs/freebank/NETTING_DESIGN.md s2): the
 * exchange's checks for every house, with "has attested since its last settle" in place of the cadence. Side-effect
 * free; on success vHousesOut carries every mutated record (nMintedUnits -= its burn, nLastSettleHeight = nHeight),
 * parallel to the payload's vHouseID, for the caller to stage. The slots are the caller's (ConnectBlock / ATMP). */
bool CheckSettleNetOperation(const CTransaction& tx, CValidationState& state, int nHeight,
                             const std::function<bool(uint32_t, CHouse&)>& fnGetHouse,
                             std::vector<CHouse>& vHousesOut, OpPath path)
{
    const bool fMempool = (path != OpPath::BLOCK);   // the mempool's paths (ATMP, the sweep)
    // RULE-A's stages (consensus_ops.h): the round's records and every signature in AUTH, one key read a named house
    // (AllowAuthKeys, after the shape check bounds the count), then the band (GUARD) and the per-house eligibility,
    // which walks each house's live shortfalls (WORK).
    OpStages stages(tx, path);
    vHousesOut.clear();
    if (tx.nSettleOp != SETTLE_OP_NET)
        return state.DoS(100, false, REJECT_INVALID, "bad-settle-op");
    SettleNet n;
    if (!DecodeSettlePayload(tx.vchSettlePayload, n))
        return state.DoS(100, false, REJECT_INVALID, "bad-settle-payload");
    std::vector<int64_t> vNet;
    std::vector<uint64_t> vBurn;
    if (!SettleNetPositions(n, vNet, vBurn) || n.vPrevMintedUnits.size() != n.vHouseID.size() ||
            n.vPrevLastSettleHeight.size() != n.vHouseID.size() || n.vApproverIndex.size() != n.vHouseID.size() ||
            n.vApproverSig.size() != n.vHouseID.size() || n.vPresentKey.size() != n.vHouseID.size() ||
            n.vPresentSig.size() != n.vHouseID.size())
        return state.DoS(100, false, REJECT_INVALID, "bad-settle-net-shape");
    stages.AllowAuthKeys(n.vHouseID.size());
    if (nHeight < 0)
        return state.DoS(100, false, REJECT_INVALID, "bad-settle-net-not-attested");

    stages.Enter(OpStage::AUTH);

    // Each house's record, then every quorum and presenter signature, before the rate, eligibility and prior reads
    // (about 45 reads a house), so a round with forged signatures costs one record read a house.
    std::vector<CHouse> vHouse(n.vHouseID.size());
    for (size_t i = 0; i < n.vHouseID.size(); i++) {
        if (!fnGetHouse(n.vHouseID[i], vHouse[i]))
            return state.DoS(100, false, REJECT_INVALID, "bad-settle-unknown-house");
    }
    // One digest: every house's M-of-N quorum, and every presenting house's key.
    {
        std::vector<uint256> vCanonical;
        for (const CHouse& h : vHouse)
            vCanonical.push_back(h.houseID);
        const uint256 sighash = SettleNetSigHash(tx, SettleHousesID(vCanonical));   // the houses' permanent ids
        for (size_t i = 0; i < n.vHouseID.size(); i++) {
            if (!VerifyHouseApprovers(vHouse[i], n.vApproverIndex[i], n.vApproverSig[i],
                    sighash, vHouse[i].nThresholdM, state, "bad-settle-approver"))
                return false;
            stages.Authorized();
            if (!n.vPresentKey[i].empty() &&
                    !FbVerifyStrict(CPubKey(n.vPresentKey[i]), sighash, n.vPresentSig[i]))
                return state.DoS(100, false, REJECT_INVALID, "bad-settle-presenter-sig-invalid");
        }
    }

    stages.Enter(OpStage::GUARD);

    // Each net creditor's receipt is sECX between the lowest bid and the highest ask of the round's houses, times its
    // net (mg) (GOLD_B.md §3); from the family rules' switch, to the whole sat (SettleResidualInBand's fWide).
    {
        uint64_t nLo = 0, nHi = 0;
        bool fTooWide = false;
        if (!SettleBandForChecks(n.vHouseID, nHeight, nLo, nHi, fTooWide))
            return state.DoS(0, false, REJECT_INVALID, fTooWide ? "bad-settle-net-band-too-wide" : "bad-settle-net-no-rate");
        std::vector<int64_t> vNet;
        std::vector<uint64_t> vBurn;
        if (!SettleNetPositions(n, vNet, vBurn))
            return state.DoS(100, false, REJECT_INVALID, "bad-settle-units-range");
        for (size_t i = 0; i < vNet.size() && i < n.vReceive.size(); i++)
            if (vNet[i] > 0 && !SettleResidualInBand((uint64_t)vNet[i], 0, 1, n.vReceive[i], nLo, nHi,
                                                     FamilyRulesOn(nHeight)))
                return state.DoS(0, false, REJECT_INVALID, "bad-settle-band");
    }

    stages.Enter(OpStage::WORK);   // GoldParEligible walks the live shortfalls (HouseOwedOutsideNotesMg)
    for (size_t i = 0; i < n.vHouseID.size(); i++) {
        CHouse& h = vHouse[i];
        // Par-eligible, as for the exchange (effectively Open with its gold till at the floor).
        if (!GoldParEligible(h, nHeight))
            return state.DoS(100, false, REJECT_INVALID, "bad-settle-house-ineligible");
        // Never settled, or attested since its last settle (and this round is above that attestation).
        if (h.nLastSettleHeight != 0 &&
                (h.nLastAttestHeight <= h.nLastSettleHeight || (uint32_t)nHeight <= h.nLastAttestHeight))
            return state.DoS(100, false, REJECT_INVALID, "bad-settle-net-not-attested");
        // Priors equal to the record (ATTEST pattern), so a replayed or displaced round fails.
        if (n.vPrevMintedUnits[i] != h.nMintedUnits || n.vPrevLastSettleHeight[i] != h.nLastSettleHeight)
            return state.DoS(fMempool ? 0 : 100, false, REJECT_INVALID, "bad-settle-priors-mismatch");
        // Defensive, as for the exchange: the input layer's Sum(coins) == counter invariant makes this unreachable.
        if (vBurn[i] > h.nMintedUnits)
            return state.DoS(100, false, REJECT_INVALID, "bad-settle-units-exceed-minted");
    }

    // Each creditor's payment lands on its declared redemption key (shape pinned position, P2PKH and amount).
    size_t nOut = 0;
    for (size_t i = 0; i < n.vHouseID.size(); i++) {
        if (vNet[i] <= 0)
            continue;
        if (nOut >= tx.vout.size() ||
                tx.vout[nOut].scriptPubKey != NoteScriptForPubKey(vHouse[i].vchRedemptionDestPK))
            return state.DoS(100, false, REJECT_INVALID, "bad-settle-residual-dest");
        nOut++;
    }

    if (n.nExpiryHeight != 0 && (uint32_t)nHeight > n.nExpiryHeight)
        return state.DoS(fMempool ? 0 : 100, false, REJECT_INVALID, "bad-settle-expired");   // timing, 0 in the mempool

    for (size_t i = 0; i < n.vHouseID.size(); i++) {
        vHouse[i].nMintedUnits -= vBurn[i];
        vHouse[i].nLastSettleHeight = (uint32_t)nHeight;
    }
    vHousesOut = std::move(vHouse);
    return true;
}

/** Either settle op: the mutated house records, for the slot-staging callers. */
bool CheckSettleTx(const CTransaction& tx, CValidationState& state, int nHeight,
                          const std::function<bool(uint32_t, CHouse&)>& fnGetHouse,
                          std::vector<CHouse>& vHousesOut, OpPath path)
{
    const MempoolRefusalScoresZero scoreZero(state, path);   // no ban on the mempool's paths
    vHousesOut.clear();
    if (tx.nSettleOp == SETTLE_OP_NET)
        return CheckSettleNetOperation(tx, state, nHeight, fnGetHouse, vHousesOut, path);
    CHouse houseA, houseB;
    if (!CheckSettleOperation(tx, state, nHeight, fnGetHouse, houseA, houseB, path))
        return false;
    vHousesOut = {houseA, houseB};
    return true;
}
