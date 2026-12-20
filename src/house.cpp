// Copyright (c) 2016 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <house.h>
#include <issued.h>   // CreditTxSigHash

#include <algorithm>

#include <bill.h>
#include <chainparams.h>
#include <consensus_ops.h>
#include <consensus/validation.h>
#include <hash.h>
#include <pubkey.h>
#include <script/standard.h>
#include <streams.h>
#include <version.h>
#include <clientversion.h>   // the 'P' record's bytes, as HouseDB writes them
#include <util.h>            // LogPrintf (HouseBlockStage's BUG: line)

#include <limits>
#include <set>

// Consensus defaults; regtest-only init.cpp overrides (integration gates).
uint32_t HOUSE_ATTEST_CADENCE = 144;
uint32_t HOUSE_STRESSED_WINDOW = 1008;

uint256 HouseDeclarationDigest(const HouseRegister& reg, uint8_t nFlags)
{
    CHashWriter ss(SER_GETHASH, 0);
    // A REGISTER_MO declaration has its own tag and ends with its flags; an open house's digest has neither.
    ss << std::string(nFlags ? "FreeBankHouse/declaration-mo" : "FreeBankHouse/declaration");
    ss << reg.nTier;
    ss << reg.nThresholdM;
    ss << reg.strClassID;
    ss << reg.nDenomMgGold;
    ss << reg.vchRedemptionDestPK;
    ss << reg.vPartnerPubKey;
    ss << reg.vPledgeAmount;
    if (nFlags)
        ss << nFlags;
    return ss.GetHash();
}

bool DecodeHouseRegisterAny(const CTransaction& tx, HouseRegister& reg, uint8_t& nFlags)
{
    nFlags = 0;
    if (tx.nHouseOp == HOUSE_OP_REGISTER)
        return DecodeHousePayload(tx.vchHousePayload, reg);
    if (tx.nHouseOp == HOUSE_OP_REGISTER_MO) {
        HouseRegisterMO mo;
        if (!DecodeHousePayload(tx.vchHousePayload, mo))
            return false;
        reg = mo.reg;
        nFlags = mo.nFlags;
        return true;
    }
    return false;
}

/** Switch-on: every payload signature names its network - the genesis block's hash - right after its domain string.
 *  An op signed on easynet or regtest then never verifies on main, even where the same ids and keys exist on both (the
 *  app derives the same seed on every network). One helper, shared by every payload sighash (CreditTxSigHash and the
 *  rest), so none can be left out by accident; the wallet signs through the same functions. */
void HashNetworkTag(CHashWriter& ss)
{
    ss << Params().GenesisBlock().GetHash();
}

uint256 HouseMemberSigHash(const CTransaction& tx, const uint256& houseID)
{
    // The whole transaction except the signatures, and the house's canonical id.
    return CreditTxSigHash(tx, "FreeBankHouse/member", houseID);
}

bool HouseMemberNext(uint8_t nHouseOp, const HouseMemberPrior& cur, uint32_t nH, HouseMemberPrior& next, std::string& strReject)
{
    next = HouseMemberPrior();
    next.fPresent = 1;
    if (nHouseOp == HOUSE_OP_MEMBER_ADD) {
        if (!cur.fPresent)
            next.rec = CHouseMember(nH, 0);
        else if (cur.rec.nRemoveHeight == 0) {
            strReject = "bad-house-member-already";
            return false;
        } else if (cur.rec.nRemoveHeight > nH)
            next.rec = CHouseMember(cur.rec.nAddHeight, 0);   // a re-add cancels a pending removal
        else
            next.rec = CHouseMember(nH, 0);                   // the removal is final: a fresh add
        return true;
    }
    if (nHouseOp == HOUSE_OP_MEMBER_REMOVE) {
        if (!cur.fPresent || cur.rec.nRemoveHeight != 0) {
            strReject = "bad-house-member-not-active";
            return false;
        }
        next.rec = CHouseMember(cur.rec.nAddHeight, nH + MEMBER_REMOVE_DELAY);
        return true;
    }
    if (nHouseOp == HOUSE_OP_MEMBER_PURGE) {
        if (!cur.fPresent || cur.rec.nRemoveHeight == 0 || cur.rec.nRemoveHeight > nH) {
            strReject = "bad-house-member-not-final";
            return false;
        }
        next = HouseMemberPrior();   // erased
        return true;
    }
    strReject = "bad-house-member-op";
    return false;
}

std::vector<uint160> HouseOwnKeyIDs(const CHouse& house)
{
    // Only the redemption destination: it is fixed at registration, so the answer cannot change inside a block or
    // keep an exited partner's key a member forever. A partner who should hold notes is added with
    // MEMBER_ADD, and can be removed.
    return std::vector<uint160>(1, uint160(CPubKey(house.vchRedemptionDestPK).GetID()));
}

uint256 HouseIDFromDeclaration(const HouseRegister& reg, uint8_t nFlags)
{
    // Content-derived identity (the register txid cannot appear inside its own
    // outputs). Two registrations with identical declarations collide, but the
    // class-id uniqueness index rejects the second one anyway.
    return HouseDeclarationDigest(reg, nFlags);
}

uint256 HouseRegisterSigHash(const uint256& declDigest, uint32_t nPartnerIndex, const CAmount& amountPledge)
{
    CHashWriter ss(SER_GETHASH, 0);
    ss << std::string("FreeBankHouse/register");
    HashNetworkTag(ss);   // the network
    ss << declDigest;
    ss << nPartnerIndex;
    ss << amountPledge;   // binds the posted bond (Bills-ISSUE pattern)
    return ss.GetHash();
}

uint256 HouseTopupSigHash(const CTransaction& tx, const uint256& houseID)
{
    // The whole transaction except the signatures, and the house's canonical id.
    return CreditTxSigHash(tx, "FreeBankHouse/topup", houseID);
}

uint256 HouseAdmitSigHash(const uint256& houseID, const std::vector<unsigned char>& vchNewPubKey, const CAmount& amountPledge,
                          uint32_t nExpiryHeight)
{
    CHashWriter ss(SER_GETHASH, 0);
    ss << std::string("FreeBankHouse/admit");
    HashNetworkTag(ss);   // the network
    ss << houseID;
    ss << vchNewPubKey;
    ss << amountPledge;
    ss << nExpiryHeight;  // an approval the partners gave expires
    return ss.GetHash();
}

uint256 HouseExitSigHash(const CTransaction& tx, const uint256& houseID)
{
    // The whole transaction except the signatures, and the house's canonical id.
    return CreditTxSigHash(tx, "FreeBankHouse/exit", houseID);
}

uint256 HouseWinddownSigHash(const CTransaction& tx, const uint256& houseID)
{
    // The whole transaction except the signatures, and the house's canonical id.
    return CreditTxSigHash(tx, "FreeBankHouse/winddown", houseID);
}

uint256 HouseReclaimSigHash(const CTransaction& tx, const uint256& houseID)
{
    // The whole transaction except the signatures, and the house's canonical id.
    return CreditTxSigHash(tx, "FreeBankHouse/reclaim", houseID);
}

uint256 HouseDeferSigHash(const CTransaction& tx, const uint256& houseID)
{
    // The whole transaction except the signatures, and the house's canonical id.
    return CreditTxSigHash(tx, "FreeBankHouse/defer", houseID);
}

uint256 HouseRateSigHash(const CTransaction& tx)
{
    // The whole transaction except the signatures (the payload carries the house's canonical id).
    return CreditTxSigHash(tx, "FreeBankHouse/rate");
}

uint256 HouseCharterSigHash(const CTransaction& tx)
{
    // The whole transaction except the signatures (the payload carries the house's canonical id).
    return CreditTxSigHash(tx, "FreeBankHouse/charter");
}

uint256 HouseReleaseSigHash(const CTransaction& tx, const uint256& houseID)
{
    // The whole transaction except the signatures, and the house's canonical id.
    return CreditTxSigHash(tx, "FreeBankHouse/release", houseID);
}

uint256 HouseAttestChallenge(const uint256& houseID, uint32_t nAsOfHeight,
                             const uint256& hashAsOfBlock, const COutPoint& outpoint)
{
    CHashWriter ss(SER_GETHASH, 0);
    ss << std::string("FreeBankReserveProof");
    HashNetworkTag(ss);    // like every other FreeBank digest; the as-of block hash binds it already
    ss << houseID;         // cross-house proof replay bar
    ss << nAsOfHeight;
    ss << hashAsOfBlock;   // recency: reorg past nAsOfHeight kills every proof
    ss << outpoint;
    return ss.GetHash();
}

uint256 HouseAttestProofSetHash(const std::vector<AttestProof>& vProofs)
{
    CHashWriter ss(SER_GETHASH, 0);
    ss << std::string("FreeBankHouse/proofset");
    HashNetworkTag(ss);    // the network
    for (const AttestProof& p : vProofs) {
        ss << p.outpoint;
        ss << p.vchPubKey;   // deliberately NOT vchSig - sigs gathered after the set is fixed
    }
    return ss.GetHash();
}

uint256 HouseAttestSigHash(const CTransaction& tx, const uint256& houseID)
{
    // The whole transaction except the signatures, and the house's canonical id.
    return CreditTxSigHash(tx, "FreeBankHouse/attest", houseID);
}

CScript HouseEscrowScript(const uint256& houseID)
{
    return CScript() << std::vector<unsigned char>(houseID.begin(), houseID.end()) << OP_DROP << OP_TRUE;
}

bool IsHouseEscrowScript(const CScript& script)
{
    // <32-byte push> OP_DROP OP_TRUE - same family as the bill escrow; the
    // two are distinguished by the coin tags (fHouseEscrow vs fBillEscrow),
    // never by script inspection.
    return script.size() == 35 && script[0] == 0x20 &&
           script[33] == OP_DROP && script[34] == OP_TRUE;
}

CScript MutualFundScript()
{
    static const std::string strTag = "FreeBank mutual fund v1";
    return CScript() << std::vector<unsigned char>(strTag.begin(), strTag.end()) << OP_DROP << OP_TRUE;
}

bool IsMutualFundScript(const CScript& script)
{
    return script == MutualFundScript();
}

bool IsValidHouseClassID(const std::string& strClassID)
{
    if (strClassID.empty() || strClassID.size() > MAX_HOUSE_CLASS_ID_BYTES)
        return false;

    for (const char c : strClassID) {
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')))
            return false;
    }
    return true;
}

// The ATTEST-FAMILY origin: nStressSinceHeight, which ATTEST writes only
// while the house is suspended; an attestation short of the floor keeps its
// earliest value, so the window clock never resets without a real recovery
// (T4). Kept separate from the protest origin because the
// two have SEPARATE CLEARS: ATTEST may materialize or clear only this
// family (HouseAttestNewStressOrigin below must never see the protest
// origin - copying it into nStressSinceHeight would let a T4 recovery
// clear a protest, and folding it into the recovery test would make
// nNewStress != 0 whenever a protest lives, so a deferral could never be
// lifted and every protest-era episode would expire into insolvency).
static uint32_t AttestFamilyStressOrigin(const CHouse& house, int nHeight)
{
    // Stress starts only on unpaid demand - the protest origin (HouseStressOrigin). A missed attestation doesn't
    // start it, and ATTEST writes no origin for an open house (a till below the floor only stops issuing).
    // nStressSinceHeight is written only while a house is deferred, as its recovery test's "not yet"
    // (validation_house.cpp, ATTEST).
    (void)nHeight;
    return house.nStressSinceHeight;
}

uint32_t HouseStressOrigin(const CHouse& house, int nHeight)
{
    uint32_t nStress = AttestFamilyStressOrigin(house, nHeight);

    // The protest is the SECOND origin, merged earliest-wins with the first
    // but with its OWN clear - only a discharge that takes
    // nProtestOpen to zero removes it (the heights stay: CHouse, KEPT AT
    // ZERO). Reserves are not redemption.
    if (house.ProtestLive()) {
        uint32_t nProtest = house.nProtestHeight;
        // Option-clause overlap: a protest that rode through a LAWFUL
        // suspension re-arms at the recovery stamp instead of surfacing
        // pre-burnt, with the cure time it had left (HouseCureWindow). An
        // episode that ended before the protest existed extends nothing
        // (max). A suspended house may discharge and may suspend again; the
        // re-arm still holds - each re-suspension costs the house a till
        // lock, the lapsed demand keeps accruing interest throughout, and the
        // episode's suspended time is capped (nSuspensionCap).
        if (house.nDeferEndedHeight > nProtest)
            nProtest = house.nDeferEndedHeight;
        if (nProtest != 0 && (nStress == 0 || nProtest < nStress))
            nStress = nProtest;
    }
    return nStress;
}

uint32_t HouseFailingEpisodeStart(const CHouse& house, int nHeight)
{
    uint32_t nStart = 0;
    const auto take = [&nStart](uint32_t n) {
        if (n != 0 && (nStart == 0 || n < nStart))
            nStart = n;
    };
    if (house.nNoCureHeight != 0)
        take(house.nNoCureHeight - 1);   // the protest that found no cure (insolvent from the next block)
    take(HouseStressOrigin(house, nHeight));
    take(house.nDeferInvokedHeight);
    if (house.ProtestLive() || (house.fDeferInEpisode && house.nDeferInvokedHeight != 0))
        take(house.nProtestHeight);      // sticky-earliest within the episode; before any re-arm
    return nStart;
}

uint64_t HouseLateMoneyLookback(uint32_t nEpisodeStart)
{
    const Consensus::GramParams& gp = Params().GetConsensus().GramAt((int)nEpisodeStart);
    return ((uint64_t)gp.nSwapDeadlineSecs + 599) / 600 + (uint64_t)HOUSE_CURE_SPACING_BLOCKS;
}

bool HousePledgeCoinIsLate(uint32_t nCoinHeight, uint32_t nEpisodeStart, uint64_t nLookback)
{
    if (nEpisodeStart == 0)
        return false;
    return ClockSince(nCoinHeight, (int)nEpisodeStart) < (int64_t)nLookback;
}

char HouseEffectiveStatus(const CHouse& house, int nHeight)
{
    if (house.status == HOUSE_STATUS_WOUNDDOWN) return HOUSE_STATUS_WOUNDDOWN;
    if (house.status == HOUSE_STATUS_INSOLVENT) return HOUSE_STATUS_INSOLVENT; // materialized
    // D-2026-11-07-2/-3: an unpaid demand protested within 180 days of the last episode's end finds no cure - insolvent
    // from the next block, nNoCureHeight (HouseProtestEpisodeStart). A protest with a cure available is a stress origin
    // instead.
    if (house.nNoCureHeight != 0 && nHeight >= 0 && (uint32_t)nHeight >= house.nNoCureHeight)
        return HOUSE_STATUS_INSOLVENT;

    // Option clause: an invoked deferral REPLACES the ordinary stress
    // clock - the whole point is to stop the par drain and buy time for reflux
    // and recovery capital. The suspension has no fixed end date; the house
    // turns Insolvent by SILENCE - missing MISS_N attestation cadences starts
    // nDeferSilenceWindow (~4 weeks), and when that runs out it is Insolvent.
    // Attesting before then keeps it Deferred (the deadline is derived from
    // nLastAttestHeight). And no suspension outlasts nSuspensionCap
    // (FAILED_HOUSE_DESIGN.md C) - HouseDeferInsolventHeight is the earlier of
    // the two. Still fully lazy.
    if (house.nDeferInvokedHeight != 0) {
        if (nHeight >= 0 && (uint32_t)nHeight >= HouseDeferInsolventHeight(house, nHeight))
            return HOUSE_STATUS_INSOLVENT;   // went silent, or ran out its 12 months, while suspended
        return HOUSE_STATUS_DEFERRED;
    }

    // Stored status is 'o' and no deferral - the stress derivation
    const uint32_t nStress = HouseStressOrigin(house, nHeight);
    if (nStress == 0) return HOUSE_STATUS_OPEN;
    if (nHeight >= 0 && (uint32_t)nHeight >= ClockDeadlineHeight(nStress, HouseCureWindow(house, nStress), nHeight))
        return HOUSE_STATUS_INSOLVENT;                          // window expiry (clock time, GOLD_B §6)
    return HOUSE_STATUS_STRESSED;
}

uint64_t HouseCureWindow(const CHouse& house, uint32_t nStress)
{
    // A protest re-armed by a recovery continues its cure with the time it had left.
    if (house.nCureLeft != 0 && house.ProtestLive() && house.nDeferEndedHeight != 0 && nStress == house.nDeferEndedHeight)
        return house.nCureLeft;
    return HOUSE_STRESSED_WINDOW;
}

ClockAtFn g_fnClockAt = nullptr;

int64_t ClockAtHeight(int nHeight)
{
    if (nHeight <= 0)
        return 0;
    return g_fnClockAt ? g_fnClockAt(nHeight) : nHeight;
}

int64_t ClockSince(uint32_t nStart, int nNow)
{
    if (nNow <= (int64_t)nStart)
        return 0;
    const int64_t c0 = ClockAtHeight((int)nStart), c1 = ClockAtHeight(nNow);
    if (c0 < 0 || c1 < 0)
        return -1;   // a missing past clock record (g_fClockRecordMissing is set; the caller's result is discarded)
    const int64_t n = c1 - c0;
    return n > 0 ? n : 0;
}

bool HouseTopupMergeRequired(const CHouse& house, uint32_t nPartner, int nHeight, size_t& nNewestOut)
{
    nNewestOut = house.vEscrowTranche.size();
    for (size_t t = house.vEscrowTranche.size(); t-- > 0;) {
        if (house.vEscrowTranche[t].nPartner == nPartner) {
            nNewestOut = t;
            break;
        }
    }
    if (nNewestOut == house.vEscrowTranche.size())
        return false;
    const uint32_t nPeriod = Params().GetConsensus().GramAt(nHeight).nRampPeriodBlocks;
    if (nPeriod == 0)
        return false;   // no ramp: every tranche counts in full at once, so a new one costs no more than a merge
    // On the tranche's own start, in clock blocks: "under one period" in the ramp's units, whatever the protest state;
    // the ramp itself still applies max(start, protest, suspension end) afterwards. A missing clock record (-1) reads
    // as young; g_fClockRecordMissing is set and the caller's result is discarded.
    return ClockSince(house.vEscrowTranche[nNewestOut].nStartHeight, nHeight) < (int64_t)nPeriod;
}

bool HouseTopupMergedStart(CAmount amountOld, uint32_t nStartOld, CAmount amountNew, uint32_t nStartNew, uint32_t& nMergedOut)
{
    nMergedOut = 0;
    if (amountOld <= 0 || amountNew <= 0 || nStartOld > nStartNew || !MoneyRange(amountOld) || !MoneyRange(amountNew) ||
            !MoneyRange(amountOld + amountNew))
        return false;
    const unsigned __int128 nSum = (unsigned __int128)(uint64_t)amountOld + (uint64_t)amountNew;
    const unsigned __int128 nWeighted = (unsigned __int128)(uint64_t)amountOld * nStartOld +
                                        (unsigned __int128)(uint64_t)amountNew * nStartNew;
    const unsigned __int128 nMerged = (nWeighted + nSum - 1) / nSum;   // ceil
    if (nMerged < nStartOld || nMerged > nStartNew)
        return false;   // can't happen for these inputs; fail closed
    nMergedOut = (uint32_t)nMerged;
    return true;
}

uint32_t ClockDeadlineHeight(uint32_t nStart, uint64_t nSpan, int nNow)
{
    const int64_t nFrom = nStart;
    const int64_t nTo = nNow < nFrom ? nFrom : nNow;
    const int64_t c0 = ClockAtHeight((int)nFrom);
    const int64_t cTo = ClockAtHeight((int)nTo);
    if (c0 < 0 || cTo < 0)
        return std::numeric_limits<uint32_t>::max();   // a missing past clock record (the flag decides)
    const int64_t nElapsed = cTo - c0;
    if (nElapsed < 0 || (uint64_t)nElapsed < nSpan) {
        // Not run yet by nTo: the clock blocks still to run, one per block from here (exact when the clock is the height).
        const uint64_t n = (uint64_t)nTo + (nSpan - (uint64_t)std::max<int64_t>(nElapsed, 0));
        return n > std::numeric_limits<uint32_t>::max() ? std::numeric_limits<uint32_t>::max() : (uint32_t)n;
    }
    // Run by nTo: the first height in [nFrom, nTo] where it had (the clock never goes backwards).
    int64_t lo = nFrom, hi = nTo;
    while (lo < hi) {
        const int64_t mid = lo + (hi - lo) / 2;
        if ((uint64_t)std::max<int64_t>(ClockAtHeight((int)mid) - c0, 0) >= nSpan)
            hi = mid;
        else
            lo = mid + 1;
    }
    return (uint32_t)lo;
}

uint32_t TermDeadlineHeight(uint32_t nStart, uint32_t nTarget, uint64_t nAfter, int nNow)
{
    const uint32_t nFrom = (nStart != 0 && nStart <= nTarget) ? nStart : nTarget;
    return ClockDeadlineHeight(nFrom, (uint64_t)(nTarget - nFrom) + nAfter, nNow);
}

uint64_t TermClockMaturity(uint32_t nStart, uint32_t nTarget)
{
    if (nStart == 0 || nStart > nTarget)
        return nTarget;
    // A missing past record (-1) raises the flag the mempool and connect act on; the value is then moot.
    const int64_t c0 = std::max<int64_t>(ClockAtHeight((int)nStart), 0);
    return (uint64_t)c0 + (uint64_t)(nTarget - nStart);
}

uint32_t HouseDeferSilenceInsolventHeight(const CHouse& house, int nNow)
{
    if (house.nDeferInvokedHeight == 0)
        return 0;
    // The span after the last attestation, in clock blocks (GOLD_B §6); 64-bit, saturated in ClockDeadlineHeight.
    const uint64_t nSpan = (uint64_t)HOUSE_ATTEST_MISS_N * HOUSE_ATTEST_CADENCE + 1 +
                           (uint64_t)Params().GetConsensus().nDeferSilenceWindow;
    return ClockDeadlineHeight(house.nLastAttestHeight, nSpan, nNow);
}

uint32_t HouseDeferCapInsolventHeight(const CHouse& house, int nNow)
{
    if (house.nDeferInvokedHeight == 0)
        return 0;
    // Switch-on: a suspension inside a protest episode gets what is left of the episode's 12 months, however
    // many times the house has deferred and recovered in it (the unpaid demand's bound: 7 d cure + 12 months + 1 d).
    uint64_t nCap = Params().GetConsensus().nSuspensionCap;
    if (house.fDeferInEpisode && HouseEpisodeCountersCurrent(house))
        nCap = nCap > house.nEpisodeDeferBlocks ? nCap - house.nEpisodeDeferBlocks : 0;
    return ClockDeadlineHeight(house.nDeferInvokedHeight, nCap, nNow);
}

uint32_t HouseDeferInsolventHeight(const CHouse& house, int nNow)
{
    if (house.nDeferInvokedHeight == 0)
        return 0;
    return std::min(HouseDeferSilenceInsolventHeight(house, nNow), HouseDeferCapInsolventHeight(house, nNow));
}

// E for the failed-house windows (collection, claims): HouseInsolventSince, or - for a materialized house whose
// derivation inputs no longer yield an origin - the height it was materialized (never EARLIER than the true E, so no
// window closes early).
static uint32_t HouseWindowE(const CHouse& house, int nHeight)
{
    const uint32_t nE = HouseInsolventSince(house, nHeight);
    if (nE == 0 && house.status == HOUSE_STATUS_INSOLVENT)
        return house.nInsolventHeight;
    return nE;
}

bool HouseCollectionDone(const CHouse& house, int nHeight)
{
    const uint32_t nE = HouseWindowE(house, nHeight);
    if (nE == 0)
        return false;
    if (house.nLoanBookFace == 0)
        return true;
    // D-2026-11-27-1: a bill still in the book holds every payout, past the collection window
    // too, so its bond (op 11, open to anyone after maturity + grace, which the discount tenor cap keeps within
    // nCollectWindow) joins the pot before the first waterfall op snapshots it: nothing is collected after the snapshot
    // (FAILED_HOUSE_DESIGN B(i)). The backstop, nCollectBackstop past the window, keeps a book that can't empty from
    // stranding the claims.
    const Consensus::Params& c = Params().GetConsensus();
    return nHeight >= 0 &&
           (uint32_t)nHeight >= ClockDeadlineHeight(nE, (uint64_t)c.nCollectWindow + c.nCollectBackstop, nHeight);
}

uint32_t HouseClaimWindowCloses(const CHouse& house, int nHeight)
{
    const uint32_t nE = HouseWindowE(house, nHeight);
    if (nE == 0)
        return 0;
    return ClockDeadlineHeight(nE, Params().GetConsensus().nInsolventClaimWindow, nHeight);
}

bool HouseClosed(const CHouse& house)
{
    if (house.status != HOUSE_STATUS_INSOLVENT || house.vPartner.empty())
        return false;
    for (const HousePartner& p : house.vPartner)
        if (p.status != HOUSE_PARTNER_SETTLED)
            return false;
    return true;
}

uint32_t HouseInsolventSince(const CHouse& house, int nHeight)
{
    if (house.status == HOUSE_STATUS_WOUNDDOWN || HouseEffectiveStatus(house, nHeight) != HOUSE_STATUS_INSOLVENT)
        return 0;
    // Every protest is refused once a house is insolvent by any route, so a no-cure protest's height is the first. (A
    // protest with a cure is a stress origin: insolvent at the window's end, below.)
    if (house.nNoCureHeight != 0)
        return house.nNoCureHeight;
    if (house.nDeferInvokedHeight != 0)
        return HouseDeferInsolventHeight(house, nHeight);
    // The ordinary stress path: insolvent once the window has run from the stress origin (HouseEffectiveStatus), in
    // clock time (GOLD_B §6). The origin reads stored fields only, so it is the same at every height.
    const uint32_t nStress = HouseStressOrigin(house, nHeight);
    if (nStress == 0)
        return 0;   // unreachable for an insolvent house
    return ClockDeadlineHeight(nStress, HouseCureWindow(house, nStress), nHeight);
}

void HouseProtestEpisodeStart(CHouse& house, uint32_t nHeight)
{
    // D-2026-11-07-2/-3: one cure per 180 days. A cure is a protest episode; nProtestHeight still holds the last
    // episode's start (only protests write it, sticky-earliest within an episode, never cleared by a discharge). Called
    // by every protest op before it overwrites the heights, only when the episode is fresh (nProtestOpen was 0). A
    // protest is refused at an insolvent house, so nNoCureHeight is 0 before it.
    // Switch-on: counted from the END of the last episode - its last protest paid with the house not suspended, or the
    // recovery that ended the suspension it was paid in (nEpisodeEndHeight). A fresh protest needs the house at Open or
    // Stressed with nProtestOpen 0, so the previous episode has always ended by then. 0 = no earlier episode: no
    // spacing check.
    const uint32_t nRef = house.nEpisodeEndHeight;
    // D-2026-11-27-2 (3): a status change dated to its own block takes effect from the next block
    // for every reader, so a same-block reader (a TOKEN_POST at the block's start state) and the protest agree.
    if (nRef != 0 && nHeight >= nRef && ClockSince(nRef, (int)nHeight) < (int64_t)HOUSE_CURE_SPACING_BLOCKS)
        house.nNoCureHeight = nHeight + 1;
}

bool HouseLastEpisodeCureRuns(const CHouse& house, uint32_t nHeight)
{
    if (house.nProtestOpen != 0 || house.nProtestHeight == 0 || house.nEpisodeEndHeight == 0)
        return false;
    // The house as a continuation would leave it: the protest live again, its origin the episode's start (or the
    // recovery that re-armed it). Every protest form is refused unless the house is Open or Stressed, so no deferral
    // applies here and Stressed is exactly "not Insolvent at this block".
    CHouse houseCont = house;
    houseCont.nProtestOpen = 1;
    return HouseEffectiveStatus(houseCont, (int)nHeight) == HOUSE_STATUS_STRESSED;
}

void HouseRecordProtest(CHouse& house, uint32_t nHeight, uint32_t nMarks, uint32_t nDemandHeight, bool fOwedInLastEpisode)
{
    const bool fNoneOpen = house.nProtestOpen == 0;
    // A continued episode keeps its start (nProtestHeight, never cleared by a discharge) and its counters; only a
    // claim owed in an episode that existed continues one, and only while that episode's cure still runs at this block
    // (HouseLastEpisodeCureRuns), so the insolvency it may lead to dates from a later block. Once the cure has run out
    // a continuation would date the insolvency back to the cure's end, before this block (D-2026-11-27-2 (3)), so the
    // protest takes the fresh-episode rule: no cure inside the spacing (insolvent from the next block), a cure past it.
    const bool fContinues = fNoneOpen && fOwedInLastEpisode && HouseLastEpisodeCureRuns(house, nHeight);
    const bool fFreshEpisode = fNoneOpen && !fContinues;
    if (fFreshEpisode)
        HouseProtestEpisodeStart(house, nHeight);   // one cure per 180 days (D-2026-11-07-3)
    house.nProtestOpen += nMarks;   // bounded: <= MAX_NOTE_OUTPUTS per op, one op per house per block
    // A FRESH episode overwrites the heights (any present are inert leftovers of a paid queue); a live or continued one
    // takes sticky-earliest, so a later protest never advances the insolvency clock.
    if (fFreshEpisode || nHeight < house.nProtestHeight)
        house.nProtestHeight = nHeight;
    if (fFreshEpisode || nDemandHeight < house.nProtestDemandHeight)
        house.nProtestDemandHeight = nDemandHeight;
}

uint64_t HouseCapitalCapUnits(const CHouse& house)
{
    const uint32_t nTierIdx = house.nTier <= MAX_HOUSE_TIER ? house.nTier : 0;
    // lambdaX10 * E <= 30 * 2.1e15, inside u64
    return ((uint64_t)HOUSE_LAMBDA_X10[nTierIdx] * (uint64_t)house.ActiveEscrow()) / 10;
}

uint64_t HouseReserveCapUnits(const CHouse& house)
{
    // R * 100 <= MAX_MONEY * 100 = 2.1e17, inside u64
    return ((uint64_t)house.amountLastAttestReserves * 100) / HOUSE_RESERVE_FLOOR_PCT;
}

uint64_t HouseMintCapUnits(const CHouse& house)
{
    const uint64_t nCapital = HouseCapitalCapUnits(house);
    const uint64_t nReserve = HouseReserveCapUnits(house);
    return nCapital < nReserve ? nCapital : nReserve;
}

uint32_t HouseAttestedRatioBps(const CHouse& house)
{
    if (house.nMintedUnits == 0)
        return 10000;   // no liabilities -> fully covered by definition
    // R * 10000 <= MAX_MONEY * 10000 = 2.1e19 - that WOULD overflow u64
    // (1.8e19), so take the 128-bit path.
    const unsigned __int128 num = (unsigned __int128)(uint64_t)house.amountLastAttestReserves * 10000;
    const unsigned __int128 bps = num / (unsigned __int128)house.nMintedUnits;
    return bps > 10000 ? 10000 : (uint32_t)bps;
}

uint32_t BrassageBpsAt(uint32_t nRatio, uint32_t nRho)
{
    const uint32_t nTheta = nRho / 4;
    // At or above the floor: exact PAR.
    if (nRatio >= nRho)
        return 0;
    // At or below theta: the full spread.
    if (nRatio <= nTheta)
        return HOUSE_BRASSAGE_MAX_BPS;

    // Between: quadratic in proximity (the sim's prox^2 - zero first derivative
    // at rho, so the fee opens gently instead of with a cliff at the floor).
    const uint64_t nNum = nRho - nRatio;                   // 0 .. (rho - theta)
    const uint64_t nDen = nRho - nTheta;                   // rho - theta
    return (uint32_t)(((uint64_t)HOUSE_BRASSAGE_MAX_BPS * nNum * nNum) / (nDen * nDen));
}

uint32_t HouseBrassageBps(const CHouse& house)
{
    // The pre-gram curve on the attested ECX ratio against rho = 10% (theta = rho/4 = HOUSE_THETA_BPS). Consensus
    // doesn't read it (GoldBrassageAmount); kept for the unit tests of the curve.
    return BrassageBpsAt(HouseAttestedRatioBps(house), HOUSE_RESERVE_FLOOR_PCT * 100);
}

CAmount BrassageAmountAt(uint64_t nUnits, uint32_t nRatio, uint32_t nRho)
{
    // ONE ceiling division over the exact curve. Flooring the bps (BrassageBpsAt) and then the amount would let a
    // redemption under 25 mg, or one just under the floor, owe nothing, so splitting a redemption would avoid the
    // spread. Here any redemption below the floor owes at least 1 mg.
    if (nUnits == 0 || nRatio >= nRho)
        return 0;
    const uint32_t nTheta = nRho / 4;
    unsigned __int128 nNum, nDen;
    if (nRatio <= nTheta) {
        nNum = (unsigned __int128)nUnits * HOUSE_BRASSAGE_MAX_BPS;
        nDen = 10000;
    } else {
        const unsigned __int128 p = nRho - nRatio, q = nRho - nTheta;   // proximity and span, as BrassageBpsAt
        nNum = (unsigned __int128)nUnits * HOUSE_BRASSAGE_MAX_BPS * p * p;   // < 2^51 * 2^14 * 2^28 * ... fits 128 bits
        nDen = (unsigned __int128)10000 * q * q;
    }
    const unsigned __int128 amt = (nNum + nDen - 1) / nDen;
    return amt > (unsigned __int128)MAX_MONEY ? (CAmount)MAX_MONEY : (CAmount)amt;
}

CAmount HouseBrassageAmount(uint64_t nUnits, uint32_t nBps)
{
    if (nUnits == 0 || nBps == 0)
        return 0;
    const unsigned __int128 amt = (unsigned __int128)nUnits * (unsigned __int128)nBps / 10000;
    return amt > (unsigned __int128)MAX_MONEY ? (CAmount)MAX_MONEY : (CAmount)amt;
}

bool HouseParEligible(const CHouse& house, int nHeight)
{
    if (HouseEffectiveStatus(house, nHeight) != HOUSE_STATUS_OPEN)
        return false;
    if (HouseAttestedRatioBps(house) < HOUSE_RESERVE_FLOOR_PCT * 100)
        return false;
    // Recency conjunct: a never-attested house (nLastAttestHeight == 0 with no
    // reserves) fails the ratio check above unless it has zero liabilities; the
    // recency test additionally bars any house coasting inside Open's
    // missed-cadence tolerance from par-clearing on stale numbers.
    if (nHeight < 0 || (uint32_t)nHeight < house.nLastAttestHeight)
        return false;
    if ((uint32_t)nHeight - house.nLastAttestHeight > HOUSE_ATTEST_CADENCE)
        return false;
    return true;
}

uint32_t HouseDepositWAM(const CHouse& house, int nHeight)
{
    if (house.nDepositUnits == 0)
        return 0;
    // Weighted-average maturity on the clock = Sigma(principal * clock maturity) / Sigma(principal), less the clock
    // now: the clock blocks left on average (the height on regtest, where the clock is the height).
    const unsigned __int128 wtHeight = house.DepositWtMaturity() / (unsigned __int128)house.nDepositUnits;
    const unsigned __int128 h = (unsigned __int128)std::max<int64_t>(ClockAtHeight(nHeight), 0);
    if (wtHeight <= h)
        return 0;   // all deposits already matured on average
    const unsigned __int128 remaining = wtHeight - h;
    return remaining > (unsigned __int128)0xffffffffULL ? 0xffffffffU : (uint32_t)remaining;
}

// HouseLoanBookExcess, HouseLoanBookSlice and HouseMatchFundingOK live in issued_connect.cpp: they value the
// escrow in mg at the house's rate, which only the server can read.

unsigned __int128 HouseLoanBookDuration(const CHouse& house, int nHeight)
{
    if (house.nLoanBookFace == 0)
        return 0;   // zero-book guard (the sibling HouseDepositWAM's discipline)
    const unsigned __int128 wt = house.LoanWtMaturity();
    const uint64_t h = (uint64_t)std::max<int64_t>(ClockAtHeight(nHeight), 0);   // the clock the terms run on
    const unsigned __int128 hf = (unsigned __int128)h * (unsigned __int128)house.nLoanBookFace;
    // Matured-but-unexited bills carry a negative per-bill term; the SUM is
    // clamped rather than each term, which is a documented (lenient)
    // approximation - see PHASE3_9_DISCOUNT.md s3.1 approximation (ii).
    return wt > hf ? wt - hf : 0;
}

unsigned __int128 HouseDepositDuration(const CHouse& house, int nHeight)
{
    if (house.nDepositUnits == 0)
        return 0;
    const unsigned __int128 wt = house.DepositWtMaturity();
    const uint64_t h = (uint64_t)std::max<int64_t>(ClockAtHeight(nHeight), 0);   // the clock the terms run on
    const unsigned __int128 hp = (unsigned __int128)h * (unsigned __int128)house.nDepositUnits;
    return wt > hp ? wt - hp : 0;
}

uint32_t HouseAttestNewStressOrigin(const CHouse& house, const CAmount& amountReserves, int nHeight)
{
    // All quantities are far inside uint64: R*100 <= MAX_MONEY*100 and
    // pct*N <= 15 * MAX_MONEY (MINT and DISCOUNT keep nMintedUnits within
    // MAX_MONEY: HouseIssueFitsMoneyRange).
    const uint64_t nR100 = (uint64_t)amountReserves * 100;
    const uint64_t nFloorTarget = (uint64_t)HOUSE_RESERVE_FLOOR_PCT * house.nMintedUnits;
    const uint64_t nBufferTarget = (uint64_t)(HOUSE_RESERVE_FLOOR_PCT + HOUSE_RESTORE_BUFFER_PCT) * house.nMintedUnits;

    // Effective origin BEFORE this attestation moves the cadence clock: a
    // below-floor or in-band attestation must MATERIALIZE a lazy missed-
    // cadence origin (writing nLastAttestHeight would otherwise erase it).
    // ATTEST-FAMILY ONLY: the protest origin must never enter this
    // value - it is not ATTEST's to materialize (a later T4 would clear
    // it) nor ATTEST's to block (the caller's recovery test nNewStress==0
    // lifts a deferral, which must stay reachable under a live protest).
    const uint32_t nEffStress = AttestFamilyStressOrigin(house, nHeight);
    if (nR100 < nFloorTarget)
        return nEffStress ? nEffStress : (uint32_t)nHeight;    // T2: below floor
    if (nR100 >= nBufferTarget)
        return 0;                                              // T4: recovery (hysteresis)
    return nEffStress;                                         // in-band: preserve state
}

template <typename T>
bool DecodeHousePayload(const std::vector<unsigned char>& vch, T& payload)
{
    try {
        CDataStream ss(vch, SER_NETWORK, PROTOCOL_VERSION);
        ss >> payload;
        if (!ss.empty())
            return false;
    } catch (const std::exception&) {
        return false;
    }
    return true;
}

template bool DecodeHousePayload<HouseRegister>(const std::vector<unsigned char>&, HouseRegister&);
template bool DecodeHousePayload<HouseTopup>(const std::vector<unsigned char>&, HouseTopup&);
template bool DecodeHousePayload<HouseAdmit>(const std::vector<unsigned char>&, HouseAdmit&);
template bool DecodeHousePayload<HouseExit>(const std::vector<unsigned char>&, HouseExit&);
template bool DecodeHousePayload<HouseWinddown>(const std::vector<unsigned char>&, HouseWinddown&);
template bool DecodeHousePayload<HouseReclaim>(const std::vector<unsigned char>&, HouseReclaim&);
template bool DecodeHousePayload<HouseAttest>(const std::vector<unsigned char>&, HouseAttest&);
template bool DecodeHousePayload<HouseDefer>(const std::vector<unsigned char>&, HouseDefer&);
template bool DecodeHousePayload<HouseRenew>(const std::vector<unsigned char>&, HouseRenew&);
template bool DecodeHousePayload<HouseRelease>(const std::vector<unsigned char>&, HouseRelease&);
template bool DecodeHousePayload<HouseRegisterMO>(const std::vector<unsigned char>&, HouseRegisterMO&);
template bool DecodeHousePayload<HouseMemberOp>(const std::vector<unsigned char>&, HouseMemberOp&);
template bool DecodeHousePayload<HouseRate>(const std::vector<unsigned char>&, HouseRate&);
template bool DecodeHousePayload<HouseCharter>(const std::vector<unsigned char>&, HouseCharter&);
template bool DecodeHousePayload<HouseClose>(const std::vector<unsigned char>&, HouseClose&);   // used elsewhere
template bool DecodeHousePayload<HouseEscrowMerge>(const std::vector<unsigned char>&, HouseEscrowMerge&);

bool IsHouseEscrowOutput(const CTransaction& tx, uint32_t n, HouseTagCache* pCache)
{
    if (tx.nVersion != TRANSACTION_HOUSE_VERSION)
        return false;
    switch (GetOpRule(tx).coinTag) {
    case OpCoinTag::HOUSE_PLEDGES: {
        HouseTagCache local;
        HouseTagCache& cache = pCache ? *pCache : local;
        if (!cache.fTried) {
            HouseRegister reg;
            uint8_t nFlags = 0;
            cache.nPledges = DecodeHouseRegisterAny(tx, reg, nFlags) ? reg.vPartnerPubKey.size() : 0;
            cache.fTried = true;
        }
        return n < cache.nPledges;
    }
    case OpCoinTag::HOUSE_VOUT0:
        return n == 0;
    default:
        return false;
    }
}

/** The shape check's key test reads bytes only (Stage 0 rule A): a compressed key's length and prefix. That
 *  each is a real point (a parse with a square root, up to 65 of them in a REGISTER) is checked in CheckHouseOperation,
 *  after the mempool's fee floors, in the op's own arm (REGISTER, ADMIT, ATTEST, RATE SETKEY). */
static bool IsValidHousePubKey(const std::vector<unsigned char>& vch)
{
    return vch.size() == CPubKey::COMPRESSED_PUBLIC_KEY_SIZE && (vch[0] == 0x02 || vch[0] == 0x03);
}

/** Approver lists must be strictly ascending (no duplicates), sized exactly M,
 * with one signature per index. Index bounds against the CURRENT partner set
 * are contextual (CheckHouseOperation); this checks internal coherence only. */
static bool CheckApproverShape(const std::vector<uint32_t>& vIndex,
                               const std::vector<std::vector<unsigned char>>& vSig)
{
    if (vIndex.size() != vSig.size())
        return false;
    if (vIndex.size() > MAX_HOUSE_PARTNERS)
        return false;

    for (size_t i = 0; i < vIndex.size(); i++) {
        if (i > 0 && vIndex[i] <= vIndex[i - 1])
            return false;
        if (vSig[i].empty() || vSig[i].size() > 80)
            return false;
    }
    return true;
}

/** The REGISTER declaration rules, for both register ops. The escrow script binds the house id, which for
 * a REGISTER_MO house covers its flags. */
static bool CheckHouseRegisterShape(const CTransaction& tx, const HouseRegister& reg, uint8_t nFlags, CValidationState& state)
{
    if (reg.nTier > MAX_HOUSE_TIER)
        return state.DoS(100, false, REJECT_INVALID, "bad-house-register-tier");
    if (!IsValidHouseClassID(reg.strClassID))
        return state.DoS(100, false, REJECT_INVALID, "bad-house-register-classid");
    if (reg.nDenomMgGold == 0)
        return state.DoS(100, false, REJECT_INVALID, "bad-house-register-denom");
    if (!IsValidHousePubKey(reg.vchRedemptionDestPK))
        return state.DoS(100, false, REJECT_INVALID, "bad-house-register-redemptionpk");

    const size_t nPartners = reg.vPartnerPubKey.size();
    if (nPartners == 0 || nPartners > MAX_HOUSE_PARTNERS)
        return state.DoS(100, false, REJECT_INVALID, "bad-house-register-partner-count");
    if (reg.vPledgeAmount.size() != nPartners || reg.vPartnerSig.size() != nPartners)
        return state.DoS(100, false, REJECT_INVALID, "bad-house-register-parallel-arrays");

    // Tier / set-size / threshold coherence
    const bool fSolo = (reg.nTier == HOUSE_TIER_BONDED_SOLO || reg.nTier == HOUSE_TIER_ENCUMBERED_SOLO);
    if (fSolo && (nPartners != 1 || reg.nThresholdM != 1))
        return state.DoS(100, false, REJECT_INVALID, "bad-house-register-solo-shape");
    if (!fSolo && nPartners < 2)
        return state.DoS(100, false, REJECT_INVALID, "bad-house-register-multi-size");
    if (reg.nThresholdM < 1 || reg.nThresholdM > nPartners)
        return state.DoS(100, false, REJECT_INVALID, "bad-house-register-threshold");
    // Multi-partner tiers need a real quorum: M==1 is single-point control
    // (one partner could unilaterally admit/expel/wind down), which defeats
    // the co-liability the tier exists for.
    if (!fSolo && reg.nThresholdM < 2)
        return state.DoS(100, false, REJECT_INVALID, "bad-house-register-multi-threshold");
    // Switch-on: an approval set is up to ~78 bytes per approver, and a settle EXCHANGE carries BOTH houses' sets in
    // one MAX_SETTLE_PAYLOAD (4096): at 25 it no longer fits (4,133 bytes), so such a house could never settle
    // bilaterally, and above ~50 its escrow could never be claimed (HCLAIM, 4096).
    // REGISTER is the only op that sets the threshold; ADMIT adds partners, never approvers needed.
    if (reg.nThresholdM > MAX_HOUSE_THRESHOLD)
        return state.DoS(100, false, REJECT_INVALID, "bad-house-register-threshold-too-high");

    // Per-partner: valid distinct keys, pledge floor, pledge output at vout[i]
    if (tx.vout.size() < nPartners)
        return state.DoS(100, false, REJECT_INVALID, "bad-house-register-vout-size");

    const uint256 houseID = HouseIDFromDeclaration(reg, nFlags);
    const CScript escrowScript = HouseEscrowScript(houseID);
    for (size_t i = 0; i < nPartners; i++) {
        if (!IsValidHousePubKey(reg.vPartnerPubKey[i]))
            return state.DoS(100, false, REJECT_INVALID, "bad-house-register-pubkey");
        for (size_t j = 0; j < i; j++) {
            if (reg.vPartnerPubKey[j] == reg.vPartnerPubKey[i])
                return state.DoS(100, false, REJECT_INVALID, "bad-house-register-dup-key");
        }
        if (reg.vPledgeAmount[i] < HOUSE_MIN_PLEDGE || reg.vPledgeAmount[i] > MAX_MONEY)
            return state.DoS(100, false, REJECT_INVALID, "bad-house-register-pledge");
        if (tx.vout[i].nValue != reg.vPledgeAmount[i] ||
                tx.vout[i].scriptPubKey != escrowScript)
            return state.DoS(100, false, REJECT_INVALID, "bad-house-register-escrow");
    }
    return true;
}

bool CheckHouseTransactionShape(const CTransaction& tx, CValidationState& state)
{
    if (tx.IsCoinBase())
        return state.DoS(100, false, REJECT_INVALID, "bad-house-coinbase");

    if (tx.nHouseOp < HOUSE_OP_REGISTER || tx.nHouseOp > HOUSE_OP_MAX)
        return state.DoS(100, false, REJECT_INVALID, "bad-house-op");
    if (tx.nHouseOp == HOUSE_OP_RETIRED_TILL || tx.nHouseOp == HOUSE_OP_RETIRED_TILL_DECLARE)
        return state.DoS(100, false, REJECT_INVALID, "bad-house-op-retired");   // no gold vaults (D-2026-11-07-1)
    if (tx.nHouseOp == HOUSE_OP_RETIRED_EQUITY)
        return state.DoS(100, false, REJECT_INVALID, "bad-house-op-retired");   // D-2026-11-07-3: no closure on losses

    // Register: 64 partners x (33B key + 72B sig + amount) + declaration
    if (tx.vchHousePayload.size() > 16384)
        return state.DoS(100, false, REJECT_INVALID, "bad-house-payload-oversize");

    if (IsHouseRegisterOp(tx.nHouseOp)) {
        HouseRegister reg;
        uint8_t nFlags = 0;
        if (!DecodeHouseRegisterAny(tx, reg, nFlags))
            return state.DoS(100, false, REJECT_INVALID, "bad-house-register-payload");
        // A REGISTER_MO house is members-only, optionally redeem-only; no other bits
        if (tx.nHouseOp == HOUSE_OP_REGISTER_MO &&
                (!(nFlags & HOUSE_FLAG_MEMBERS_ONLY) || (nFlags & ~HOUSE_FLAGS_KNOWN)))
            return state.DoS(100, false, REJECT_INVALID, "bad-house-register-flags");
        if (!CheckHouseRegisterShape(tx, reg, nFlags, state))
            return false;
        // Partner ECDSA verifies run contextually (CheckHouseOperation, after
        // CheckTxInputs) - same DoS pricing rationale as Bills ISSUE.
    }
    else
    if (tx.nHouseOp == HOUSE_OP_TOPUP) {
        HouseTopup topup;
        if (!DecodeHousePayload(tx.vchHousePayload, topup))
            return state.DoS(100, false, REJECT_INVALID, "bad-house-topup-payload");

        // vout[0] must exist to carry the added pledge; the script is checked
        // contextually (needs the house record for houseID).
        // D-2026-11-29-1: the pledge minimum REGISTER and ADMIT have - each TOPUP can add an escrow tranche that every
        // capital check walks, and dust top-ups would make 64 x 64 of them nearly free.
        if (tx.vout.empty() || tx.vout[0].nValue < HOUSE_MIN_PLEDGE)
            return state.DoS(100, false, REJECT_INVALID, "bad-house-topup-vout");
        if (topup.amountMergePrior < 0 || topup.amountMergePrior > MAX_MONEY ||
                (topup.amountMergePrior == 0 && topup.nMergePriorStart != 0))
            return state.DoS(100, false, REJECT_INVALID, "bad-house-topup-merge-prior");
    }
    else
    if (tx.nHouseOp == HOUSE_OP_ADMIT) {
        HouseAdmit admit;
        if (!DecodeHousePayload(tx.vchHousePayload, admit))
            return state.DoS(100, false, REJECT_INVALID, "bad-house-admit-payload");

        if (!IsValidHousePubKey(admit.vchNewPubKey))
            return state.DoS(100, false, REJECT_INVALID, "bad-house-admit-pubkey");
        if (!CheckApproverShape(admit.vApproverIndex, admit.vApproverSig) || admit.vApproverIndex.empty())
            return state.DoS(100, false, REJECT_INVALID, "bad-house-admit-approvers");
        if (tx.vout.empty() || tx.vout[0].nValue < HOUSE_MIN_PLEDGE)
            return state.DoS(100, false, REJECT_INVALID, "bad-house-admit-vout");
    }
    else
    if (tx.nHouseOp == HOUSE_OP_EXIT) {
        HouseExit ex;
        if (!DecodeHousePayload(tx.vchHousePayload, ex))
            return state.DoS(100, false, REJECT_INVALID, "bad-house-exit-payload");

        // Either the partner's own signature (voluntary) or an approver set
        // (expulsion) must be present - exactly one (with both, junk approver entries beside a valid partner signature
        // would make a new txid with the same effects).
        if (ex.vchPartnerSig.empty() && ex.vApproverIndex.empty())
            return state.DoS(100, false, REJECT_INVALID, "bad-house-exit-noauth");
        if (!ex.vchPartnerSig.empty() && !(ex.vApproverIndex.empty() && ex.vApproverSig.empty()))
            return state.DoS(100, false, REJECT_INVALID, "bad-house-exit-twoauth");
        if (!CheckApproverShape(ex.vApproverIndex, ex.vApproverSig))
            return state.DoS(100, false, REJECT_INVALID, "bad-house-exit-approvers");
    }
    else
    if (tx.nHouseOp == HOUSE_OP_WINDDOWN) {
        HouseWinddown wd;
        if (!DecodeHousePayload(tx.vchHousePayload, wd))
            return state.DoS(100, false, REJECT_INVALID, "bad-house-winddown-payload");

        if (!CheckApproverShape(wd.vApproverIndex, wd.vApproverSig) || wd.vApproverIndex.empty())
            return state.DoS(100, false, REJECT_INVALID, "bad-house-winddown-approvers");
    }
    else
    if (tx.nHouseOp == HOUSE_OP_CLOSE) {
        HouseClose cl;
        if (!DecodeHousePayload(tx.vchHousePayload, cl) || cl.nHouseID == 0)
            return state.DoS(100, false, REJECT_INVALID, "bad-house-close-payload");
    }
    else
    if (tx.nHouseOp == HOUSE_OP_RATE) {
        HouseRate rate;
        if (!DecodeHousePayload(tx.vchHousePayload, rate) || rate.nHouseID == 0)
            return state.DoS(100, false, REJECT_INVALID, "bad-house-rate-payload");
        if (rate.nKind == HOUSE_RATE_POST) {
            if (rate.nBid == 0 || rate.nAsk < rate.nBid || !rate.vchRatePubKey.empty() ||
                    rate.vchRateSig.empty() || rate.vchRateSig.size() > 73 ||
                    !rate.vApproverIndex.empty() || !rate.vApproverSig.empty())
                return state.DoS(100, false, REJECT_INVALID, "bad-house-rate-post");
        } else if (rate.nKind == HOUSE_RATE_SETKEY) {
            if (rate.nBid != 0 || rate.nAsk != 0 || !rate.vchRateSig.empty() ||
                    !IsValidHousePubKey(rate.vchRatePubKey))   // on the curve: CheckHouseOperation
                return state.DoS(100, false, REJECT_INVALID, "bad-house-rate-setkey");
            if (!CheckApproverShape(rate.vApproverIndex, rate.vApproverSig) || rate.vApproverIndex.empty())
                return state.DoS(100, false, REJECT_INVALID, "bad-house-rate-approvers");
        } else {
            return state.DoS(100, false, REJECT_INVALID, "bad-house-rate-kind");
        }
        if (!tx.vIssuedOut.empty())
            return state.DoS(100, false, REJECT_INVALID, "bad-house-rate-units");
    }
    else
    if (tx.nHouseOp == HOUSE_OP_CHARTER) {
        HouseCharter ch;
        if (!DecodeHousePayload(tx.vchHousePayload, ch) || ch.nHouseID == 0)
            return state.DoS(100, false, REJECT_INVALID, "bad-house-charter-payload");
        if (ch.nKind == HOUSE_CHARTER_ADD) {
            const bool fZeroContract = std::all_of(ch.vchContract.begin(), ch.vchContract.end(),
                                                   [](unsigned char c) { return c == 0; });
            if (ch.nChainID == 0 || ch.vchContract.size() != 20 || fZeroContract || ch.nDecimals > 36 ||
                    ch.nGramsNum == 0 || ch.nGramsDen == 0 || ch.nIndex != 0 ||
                    ch.nRelated == HOUSE_RELATED_UNDECLARED || ch.nRelated > HOUSE_RELATED_YES)   // 0 is never declared
                return state.DoS(100, false, REJECT_INVALID, "bad-house-charter-add");
        } else if (ch.nKind == HOUSE_CHARTER_REMOVE || ch.nKind == HOUSE_CHARTER_RELATED) {
            // Switch-on: the op names the token it means (chain id + contract), checked against nIndex in
            // ApplyHouseCharter; the add-only fields stay zero.
            const bool fZeroContract = std::all_of(ch.vchContract.begin(), ch.vchContract.end(),
                                                   [](unsigned char c) { return c == 0; });
            if (ch.nChainID == 0 || ch.vchContract.size() != 20 || fZeroContract || ch.nDecimals != 0 ||
                    ch.nGramsNum != 0 || ch.nGramsDen != 0 || ch.nRelated > HOUSE_RELATED_YES ||
                    (ch.nKind == HOUSE_CHARTER_REMOVE && ch.nRelated != 0) ||
                    (ch.nKind == HOUSE_CHARTER_RELATED && ch.nRelated == HOUSE_RELATED_UNDECLARED))   // never 0
                return state.DoS(100, false, REJECT_INVALID, "bad-house-charter-index-op");
        } else {
            return state.DoS(100, false, REJECT_INVALID, "bad-house-charter-kind");
        }
        if (!CheckApproverShape(ch.vApproverIndex, ch.vApproverSig) || ch.vApproverIndex.empty())
            return state.DoS(100, false, REJECT_INVALID, "bad-house-charter-approvers");
        if (!tx.vIssuedOut.empty())
            return state.DoS(100, false, REJECT_INVALID, "bad-house-charter-units");
    }
    else
    if (tx.nHouseOp == HOUSE_OP_RECLAIM) {
        HouseReclaim rec;
        if (!DecodeHousePayload(tx.vchHousePayload, rec))
            return state.DoS(100, false, REJECT_INVALID, "bad-house-reclaim-payload");

        if (rec.vchSig.empty() || rec.vchSig.size() > 80)
            return state.DoS(100, false, REJECT_INVALID, "bad-house-reclaim-sig");
    }
    else
    if (tx.nHouseOp == HOUSE_OP_ATTEST) {
        HouseAttest att;
        if (!DecodeHousePayload(tx.vchHousePayload, att))
            return state.DoS(100, false, REJECT_INVALID, "bad-house-attest-payload");

        if (att.nSchemaVersion != 1)
            return state.DoS(100, false, REJECT_INVALID, "bad-house-attest-schema");
        if (att.amountReserves < 0 || att.amountReserves > MAX_MONEY ||
                att.amountPrevReserves < 0 || att.amountPrevReserves > MAX_MONEY)
            return state.DoS(100, false, REJECT_INVALID, "bad-house-attest-amount");
        if (att.vProofs.size() > MAX_ATTEST_PROOFS)
            return state.DoS(100, false, REJECT_INVALID, "bad-house-attest-proof-count");
        // A zero-reserve attestation carries no proofs; a positive claim needs
        // at least one (their value sum is checked contextually).
        if (att.vProofs.empty() != (att.amountReserves == 0))
            return state.DoS(100, false, REJECT_INVALID, "bad-house-attest-proof-count");

        // Outpoints must be non-null and UNIQUE - a duplicate proof would
        // double-count its coin toward the reserve sum.
        for (size_t i = 0; i < att.vProofs.size(); i++) {
            const AttestProof& p = att.vProofs[i];
            if (p.outpoint.IsNull())
                return state.DoS(100, false, REJECT_INVALID, "bad-house-attest-outpoint");
            if (!IsValidHousePubKey(p.vchPubKey))
                return state.DoS(100, false, REJECT_INVALID, "bad-house-attest-proof-pubkey");
            if (p.vchSig.empty() || p.vchSig.size() > 80)
                return state.DoS(100, false, REJECT_INVALID, "bad-house-attest-proof-sig");
            for (size_t j = 0; j < i; j++) {
                if (att.vProofs[j].outpoint == p.outpoint)
                    return state.DoS(100, false, REJECT_INVALID, "bad-house-attest-dup-outpoint");
            }
        }

        if (!CheckApproverShape(att.vApproverIndex, att.vApproverSig) || att.vApproverIndex.empty())
            return state.DoS(100, false, REJECT_INVALID, "bad-house-attest-approvers");
        // Proof + approver ECDSA runs contextually (CheckHouseOperation, after
        // CheckTxInputs) - Bills DoS pricing.
    }
    else
    if (tx.nHouseOp == HOUSE_OP_DEFER) {
        HouseDefer def;
        if (!DecodeHousePayload(tx.vchHousePayload, def))
            return state.DoS(100, false, REJECT_INVALID, "bad-house-defer-payload");

        if (!CheckApproverShape(def.vApproverIndex, def.vApproverSig) || def.vApproverIndex.empty())
            return state.DoS(100, false, REJECT_INVALID, "bad-house-defer-approvers");
        // vout[0] carries the till lock; its script/value are contextual (they
        // need the house record and its attested reserves).
        if (tx.vout.empty() || tx.vout[0].nValue <= 0)
            return state.DoS(100, false, REJECT_INVALID, "bad-house-defer-vout");
    }
    else
    if (tx.nHouseOp == HOUSE_OP_RENEW) {
        // RENEW is retired from block 0 - a suspension
        // has no end date, so there is nothing to extend. Rejected here,
        // context-free, so it never reaches the mempool or a block.
        return state.DoS(100, false, REJECT_INVALID, "bad-house-renew-retired");
    }
    else
    if (tx.nHouseOp == HOUSE_OP_ESCROW_MERGE) {
        // The house, the list, and vout[0] escrow-shaped (its exact script and value are contextual); any other
        // output plain (no stray escrow: it would enter the UTXO set untagged).
        HouseEscrowMerge m;
        if (!DecodeHousePayload(tx.vchHousePayload, m) || m.nHouseID == 0 ||
                (m.nList != HOUSE_ESCROW_LIST_CHANGE && m.nList != HOUSE_ESCROW_LIST_RESERVE))
            return state.DoS(100, false, REJECT_INVALID, "bad-house-merge-payload");
        if (tx.vout.empty() || !IsHouseEscrowScript(tx.vout[0].scriptPubKey))
            return state.DoS(100, false, REJECT_INVALID, "bad-house-merge-vout");
        if (!tx.vIssuedOut.empty())   // no annex - the merge moves escrow sECX only
            return state.DoS(100, false, REJECT_INVALID, "bad-house-merge-annex");
        for (size_t o = 1; o < tx.vout.size(); o++) {
            if (IsHouseEscrowScript(tx.vout[o].scriptPubKey))
                return state.DoS(100, false, REJECT_INVALID, "bad-house-merge-stray-escrow");
        }
    }
    else
    if (tx.nHouseOp == HOUSE_OP_RELEASE) {
        HouseRelease rel;
        if (!DecodeHousePayload(tx.vchHousePayload, rel))
            return state.DoS(100, false, REJECT_INVALID, "bad-house-release-payload");

        if (!CheckApproverShape(rel.vApproverIndex, rel.vApproverSig) || rel.vApproverIndex.empty())
            return state.DoS(100, false, REJECT_INVALID, "bad-house-release-approvers");
    }
    else
    if (IsHouseMemberOp(tx.nHouseOp)) {
        // Member-list ops (spec 4.4): 1..256 distinct keyids, one prior each, an approver set. The house's
        // flags, the priors and the approvals are contextual.
        HouseMemberOp op;
        if (!DecodeHousePayload(tx.vchHousePayload, op))
            return state.DoS(100, false, REJECT_INVALID, "bad-house-member-payload");
        if (op.nHouseID == 0)
            return state.DoS(100, false, REJECT_INVALID, "bad-house-member-house");
        if (op.vKeyID.empty() || op.vKeyID.size() > MAX_HOUSE_MEMBER_BATCH || op.vPrior.size() != op.vKeyID.size())
            return state.DoS(100, false, REJECT_INVALID, "bad-house-member-count");
        std::set<uint160> setKey;
        for (const uint160& k : op.vKeyID) {
            if (k.IsNull() || !setKey.insert(k).second)
                return state.DoS(100, false, REJECT_INVALID, "bad-house-member-dup-key");
        }
        for (const HouseMemberPrior& prior : op.vPrior) {
            if (prior.fPresent > 1)
                return state.DoS(100, false, REJECT_INVALID, "bad-house-member-prior");
        }
        if (!CheckApproverShape(op.vApproverIndex, op.vApproverSig) || op.vApproverIndex.empty())
            return state.DoS(100, false, REJECT_INVALID, "bad-house-member-approvers");
    }

    return true;
}

// The escrow lists (house.h). Each list is a set (every add is an output of the connecting tx).
bool CHouse::EscrowListed(uint8_t nList, const COutPoint& out) const
{
    const HouseEscrowList& l = escrowList[nList];
    if (l.setAdded.count(out))
        return true;
    if (l.setRemoved.count(out))
        return false;
    return pEscrowSource && pEscrowSource->IsEscrowListed(nHouseID, nList, out);
}

void CHouse::EscrowListAdd(uint8_t nList, const COutPoint& out)
{
    if (EscrowListed(nList, out))
        return;   // unreachable (an add is a new output); a set never counts one twice
    HouseEscrowList& l = escrowList[nList];
    if (!l.setRemoved.erase(out))
        l.setAdded.insert(out);
    l.nCount++;
}

bool CHouse::EscrowListRemove(uint8_t nList, const COutPoint& out)
{
    if (!EscrowListed(nList, out))
        return false;
    HouseEscrowList& l = escrowList[nList];
    if (!l.setAdded.erase(out))
        l.setRemoved.insert(out);
    l.nCount--;
    return true;
}

void CHouse::EscrowListRemoveSpent(uint8_t nList, const CTransaction& tx)
{
    for (const CTxIn& in : tx.vin)
        EscrowListRemove(nList, in.prevout);
}

std::vector<COutPoint> CHouse::EscrowListLoad(uint8_t nList) const
{
    const HouseEscrowList& l = escrowList[nList];
    std::vector<COutPoint> vOut;
    if (pEscrowSource) {
        for (const COutPoint& out : pEscrowSource->GetEscrowList(nHouseID, nList))
            if (!l.setRemoved.count(out))
                vOut.push_back(out);
    }
    vOut.insert(vOut.end(), l.setAdded.begin(), l.setAdded.end());
    std::sort(vOut.begin(), vOut.end());
    return vOut;
}

/** HR3-2: each partner's par amount in partner order, and whether any is non-zero. */
static bool HousePartnersPar(const CHouse& house, std::vector<CAmount>& vPar)
{
    vPar.clear();
    bool fAny = false;
    for (const HousePartner& p : house.vPartner) {
        vPar.push_back(p.amountInsolventPar);
        fAny |= p.amountInsolventPar != 0;
    }
    return fAny;
}

std::string SerializeHousePartners(const CHouse& house)
{
    CDataStream ss(SER_DISK, CLIENT_VERSION);
    std::vector<CAmount> vPar;
    if (HousePartnersPar(house, vPar))
        ss << HOUSE_PARTNERS_SER_VERSION << house.vPartner << house.vEscrowTranche << vPar;
    else
        ss << HOUSE_PARTNERS_SER_VERSION_NO_PAR << house.vPartner << house.vEscrowTranche;
    return std::string(ss.begin(), ss.end());
}

bool DeserializeHousePartners(const std::string& strBytes, CHouse& house)
{
    try {
        CDataStream ss(strBytes.data(), strBytes.data() + strBytes.size(), SER_DISK, CLIENT_VERSION);
        uint8_t nVersion = 0;
        ss >> nVersion;
        if (nVersion != HOUSE_PARTNERS_SER_VERSION && nVersion != HOUSE_PARTNERS_SER_VERSION_NO_PAR)
            return false;
        ss >> house.vPartner >> house.vEscrowTranche;
        if (nVersion == HOUSE_PARTNERS_SER_VERSION) {
            // HR3-2's trailer: one amount per partner, written only when one is non-zero (one encoding per state)
            std::vector<CAmount> vPar;
            ss >> vPar;
            if (vPar.size() != house.vPartner.size())
                return false;
            bool fAny = false;
            for (size_t i = 0; i < vPar.size(); i++) {
                if (!MoneyRange(vPar[i]))
                    return false;
                house.vPartner[i].amountInsolventPar = vPar[i];
                fAny |= vPar[i] != 0;
            }
            if (!fAny)
                return false;
        }
        return ss.empty();
    } catch (const std::exception&) {
        return false;
    }
}

bool CHouse::EscrowListForEach(uint8_t nList, const std::function<bool(const COutPoint&)>& fn) const
{
    const HouseEscrowList& l = escrowList[nList];
    for (const COutPoint& out : l.setAdded)
        if (!fn(out))
            return false;
    if (!pEscrowSource)
        return true;
    return pEscrowSource->ForEachEscrowListed(nHouseID, nList, [&](const COutPoint& out) {
        return l.setRemoved.count(out) ? true : fn(out);
    });
}

std::string SerializeHouseMasterV15(const CHouse& h)
{
    // CHouse::SerializationOp at v15, field by field (every version block present).
    CDataStream ss(SER_DISK, CLIENT_VERSION);
    const uint8_t nVersion = 15;
    ss << nVersion << h.nHouseID << h.houseID << h.nTier << h.nThresholdM << h.vPartner << h.strClassID << h.nDenomMgGold
       << h.vchRedemptionDestPK << h.status << h.nRegisteredHeight << h.txidRegister << h.nMintedUnits
       << h.nLastAttestHeight << h.amountLastAttestReserves << h.nStressSinceHeight << h.nInsolventHeight
       << h.nInsolventUnits << h.amountInsolventPot << h.EscrowListLoad(HOUSE_ESCROW_LIST_CHANGE)
       << h.nDeferInvokedHeight << h.nDeferRenewals << h.nDeferCumBlocks << h.nDeferActivations
       << h.nDeferLastActivation << h.EscrowListLoad(HOUSE_ESCROW_LIST_RESERVE)
       << h.nDepositUnits << h.nDepositWtMatHi << h.nDepositWtMatLo << h.nInsolventDepositPrincipal   // v5
       << h.nDeferEndedHeight                                                                       // v6
       << h.nLastSettleHeight                                                                       // v7
       << h.nLoanBookFace << h.nLoanWtMatHi << h.nLoanWtMatLo                                       // v8
       << h.nProtestOpen << h.nProtestHeight << h.nProtestDemandHeight                              // v9
       << h.nFlags                                                                                  // v10
       << h.nTokenUnits                                                                             // v11
       << h.nTokenClaimed << h.nTokenClaims << h.nTokenCollected << h.nTokenBase << h.nTokenBaseHeight
       << h.nTokenPaid << h.nTokenWriteOff << h.nTokenWriteOffHeight                                // v12
       << h.nInsolventSatsPerGram << h.nInsolventGoldMg << h.nEquityNegativeHeight                  // v13
       << h.nNoCureHeight << h.vEscrowTranche << h.nCureLeft                                        // v14
       << h.nEpisodeAnchor << h.nEpisodeDeferBlocks << h.fEpisodeFloorUsed << h.fDeferInEpisode
       << h.nEpisodeEndHeight;                                                                      // v15
    // HR3-2: the partners' par amounts, only when one is non-zero, so a house that never failed with late money hashes
    // as it did before the field.
    std::vector<CAmount> vPar;
    if (HousePartnersPar(h, vPar))
        ss << vPar;
    return std::string(ss.begin(), ss.end());
}

bool HouseBlockStage::Get(uint32_t nID, CHouse& house) const
{
    const auto it = mapHouse.find(nID);
    if (it == mapHouse.end())
        return false;
    house = it->second;
    return true;
}

bool HouseBlockStage::Stage(const CHouse& house, const uint256& txid, CValidationState& state)
{
    const auto it = mapHouse.find(house.nHouseID);
    const uint32_t nCurrent = it == mapHouse.end() ? 0 : it->second.nStageBase;
    if (house.nStageBase != nCurrent) {
        LogPrintf("BUG: house %u staged from a stale copy (base %u, staged %u), tx %s\n", house.nHouseID,
                  house.nStageBase, nCurrent, txid.IsNull() ? std::string("(the block's end)") : txid.ToString());
        return state.DoS(0, false, REJECT_INVALID, "bad-house-stale-base");
    }
    CHouse& staged = mapHouse[house.nHouseID];
    staged = house;
    staged.nStageBase = nCurrent + 1;
    return true;
}
