// Copyright (c) 2026 The FreeBank developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <houserate.h>

#include <chainparams.h>
#include <house.h>        // HouseCharter, MAX_CHARTER_TOKENS
#include <issued.h>       // UnitsCheckScope
#include <validation.h>   // punitsdb

#include <algorithm>

uint64_t g_nHouseRateTestOverride = 0;
bool g_fClockIsHeightForTests = false;

void AdvanceChainClock(CUnitsView& units, uint32_t nHeight, int64_t nBlockTime, const Consensus::GramParams& gp)
{
    CChainClock prev, next;
    next.nHeight = nHeight;
    if (!units.Get(ChainClockKey(), prev)) {
        next.nMonoTime = nBlockTime;
        next.nActiveTime = 0;
    } else {
        next.nMonoTime = std::max(prev.nMonoTime, nBlockTime);
        const int64_t nStep = next.nMonoTime - prev.nMonoTime;
        next.nActiveTime = prev.nActiveTime + std::min<int64_t>(nStep, (int64_t)gp.nActiveGapCapSecs);
    }
    units.Put(ChainClockKey(), next);
    CClockAt at;
    at.nActive = next.nActiveTime;
    at.nMono = next.nMonoTime;
    units.Put(ClockAtKey(nHeight), at);   // the windows' clock at this height (GOLD_B §6)
}

bool GetChainClock(const CUnitsView& units, CChainClock& clock)
{
    return units.Get(ChainClockKey(), clock);
}

bool HouseRateAt(const CUnitsView& units, uint32_t nHouseID, uint32_t nHeight, uint64_t& nBid, uint64_t& nAsk)
{
    CHouseRate r;
    if (!units.Get(HouseRateKey(nHouseID), r))
        return false;
    if (r.nPostHeight < nHeight) {
        nBid = r.nBid;
        nAsk = r.nAsk;
        return true;
    }
    if (r.nPrevBid == 0)
        return false;
    nBid = r.nPrevBid;
    nAsk = r.nPrevAsk;
    return true;
}

/** The day a posting takes effect: its own block's clock day. A post at h counts from h+1, whose checks read block h's
 *  clock, while nPostTime holds the clock at connect (the parent's), which is days earlier when block h catches up after
 *  a stall. The posting block's record (ClockAtKey) exists once it has connected; before that (reading in the posting
 *  block itself) the stored time is all there is. */
static uint32_t PostEffectiveDay(const CUnitsView& units, uint32_t nPostHeight, int64_t nPostTimeAtConnect)
{
    CClockAt at;
    if (units.Get(ClockAtKey(nPostHeight), at))
        return RateDayOf(at.nMono);
    return RateDayOf(nPostTimeAtConnect);
}

bool HouseRateWindowMax(const CUnitsView& units, uint32_t nHouseID, uint32_t nHeight, int64_t nNow, uint32_t nDays,
                        uint64_t& nMaxBid, uint64_t& nMaxAsk)
{
    CHouseRate r;
    if (!units.Get(HouseRateKey(nHouseID), r))
        return false;
    // D-2026-11-20-2 (switch-on): the rate in effect at nHeight counts, as HouseRateAt prices it - a post at
    // nHeight itself counts from the next block, so where a post sits in its block doesn't matter to the
    // block's other readers. Every day since it was posted it has been the rate; the day records cover the days
    // before, and a posting enters them only when the next one replaces it (ApplyHouseRatePost).
    nMaxBid = r.nPostHeight >= nHeight ? r.nPrevBid : r.nBid;
    nMaxAsk = r.nPostHeight >= nHeight ? r.nPrevAsk : r.nAsk;
    if (nDays == 0)
        return true;
    // Today plus the previous nDays whole days (nDays + 1 day records), so the window covers at least nDays days: a
    // high ask from 29 days and some hours ago stays in the 30-day ASK30.
    const uint32_t nToday = RateDayOf(nNow);
    const uint32_t nFirst = nToday >= nDays ? nToday - nDays : 0;
    for (uint32_t d = nFirst; d <= nToday; d++) {
        CRateDay day;
        if (units.Get(RateDayKey(nHouseID, d), day)) {
            nMaxBid = std::max(nMaxBid, day.nMaxBid);
            nMaxAsk = std::max(nMaxAsk, day.nMaxAsk);
        }
    }
    // The rate the current one replaced stayed in effect through the posting block, to that block's own day; its day
    // records run only to the day of the post's connect clock (the parent's), and the next post fills the rest
    // (ApplyHouseRatePost). Until then, a window that reaches a day in between counts it.
    if (r.nPostHeight < nHeight) {
        const uint32_t nPostDay = PostEffectiveDay(units, r.nPostHeight, r.nPostTime);
        if (nPostDay > RateDayOf(r.nPostTime) && nPostDay >= nFirst) {
            nMaxBid = std::max(nMaxBid, r.nPrevBid);
            nMaxAsk = std::max(nMaxAsk, r.nPrevAsk);
        }
    }
    return true;
}

bool HouseRateFresh(const CUnitsView& units, uint32_t nHouseID, uint32_t nHeight, int64_t nNow, int64_t nMaxAgeSecs)
{
    // D-2026-11-11-3: the posting in effect at nHeight, as HouseRateAt prices it - a POST at nHeight itself
    // counts from the next block. Rate ops share a block with the house's other ops, so otherwise a stale house
    // could POST and MINT in one block and issue at the stale price.
    CHouseRate r;
    if (!units.Get(HouseRateKey(nHouseID), r))
        return false;
    const int64_t nPostTime = r.nPostHeight < nHeight ? r.nPostTime : r.nPrevPostTime;
    return nPostTime != 0 && nNow - nPostTime <= nMaxAgeSecs;
}

bool HouseRateShapeOK(uint64_t nBid, uint64_t nAsk, uint32_t nSpreadBps)
{
    if (nBid == 0 || nAsk < nBid)
        return false;
    return (unsigned __int128)nAsk * 10000 <= (unsigned __int128)nBid * (10000 + nSpreadBps);
}

static void RaiseDay(CUnitsView& units, uint32_t nHouseID, uint32_t nDay, uint64_t nBid, uint64_t nAsk)
{
    CRateDay day;
    units.Get(RateDayKey(nHouseID, nDay), day);
    if (nBid <= day.nMaxBid && nAsk <= day.nMaxAsk)
        return;
    day.nMaxBid = std::max(day.nMaxBid, nBid);
    day.nMaxAsk = std::max(day.nMaxAsk, nAsk);
    units.Put(RateDayKey(nHouseID, nDay), day);
}

void ArmHouseRateRestore(CUnitsView& units, uint32_t nHouseID, uint32_t nHeight, int64_t nNow, const Consensus::GramParams& gp)
{
    CHouseRate r;
    if (!units.Get(HouseRateKey(nHouseID), r))
        return;
    uint64_t nMaxBid = 0, nMaxAsk = 0;
    if (!HouseRateWindowMax(units, nHouseID, nHeight, nNow, RATE_RESTORE_DAYS, nMaxBid, nMaxAsk))
        return;
    r.nRestoreMax = nMaxBid;
    r.nRestoreUntil = nNow + (int64_t)gp.nRateRiseWindowSecs;
    units.Put(HouseRateKey(nHouseID), r);
}

/** The active time a posting takes effect at - its own block's clock. A post at h counts from h+1, whose checks read
 * block h's clock, while nPostActive holds the clock at connect (the parent's). Dated from the parent's clock, the post
 * would drop the old bid from a swap's window for the posting block when the parent's active time was the window's
 * start. The posting block's record (ClockAtKey) exists once it has
 * connected; before that (reading in the posting block itself) the stored value is all there is. */
static int64_t PostEffectiveActive(const CUnitsView& units, uint32_t nPostHeight, int64_t nPostActiveAtConnect)
{
    CClockAt at;
    if (units.Get(ClockAtKey(nPostHeight), at))
        return at.nActive;
    return nPostActiveAtConnect;
}

bool ApplyHouseRatePost(CUnitsView& units, uint32_t nHouseID, uint64_t nBid, uint64_t nAsk, uint32_t nHeight,
                        int64_t nNow, const Consensus::GramParams& gp, std::string& strReject, int64_t nActiveNow)
{
    if (nActiveNow < 0)
        nActiveNow = nNow;
    if (!HouseRateShapeOK(nBid, nAsk, gp.nRateSpreadBps)) {
        strReject = "bad-house-rate-spread";
        return false;
    }
    CHouseRate r;
    const bool fFirst = !units.Get(HouseRateKey(nHouseID), r);
    if (!fFirst && r.nPostHeight >= nHeight) {
        strReject = "bad-house-rate-same-block";
        return false;
    }
    CHouseRate next;
    next.nBid = nBid;
    next.nAsk = nAsk;
    next.nPostHeight = nHeight;
    next.nPostTime = nNow;
    next.nPostActive = nActiveNow;
    bool fKeepRestore = false;   // whether a pending SETKEY restore survives this post
    if (fFirst) {
        next.nRiseCurStart = nNow;
        next.nRiseCurMin = nBid;
        next.nRisePrevMin = nBid;
    } else {
        // Switch-on: the bid may be at most (1 + nRateRiseBps) x the lowest bid in effect over the last
        // nRateRiseWindowSecs. The current and previous windows' minimums both count, and they always cover the last
        // W, so a house can't post +25% just before a window restart and +25% again just after (56% in two blocks),
        // and a stolen rate key can't post a huge bid and demand at it. A post after a cut is bounded by the cut; the
        // partners' SETKEY restore below is the way back up.
        const int64_t nW = (int64_t)gp.nRateRiseWindowSecs;
        next.nRiseCurStart = r.nRiseCurStart;
        next.nRiseCurMin = std::min(r.nRiseCurMin, r.nBid);
        next.nRisePrevMin = r.nRisePrevMin;
        if (nNow - r.nRiseCurStart >= nW) {
            // The closing window becomes the previous one: the lowest bid in effect in it. If the current bid has been
            // in effect for the whole last W, it was the only one, so the previous window carries just it.
            next.nRisePrevMin = nNow - r.nPostTime >= nW ? r.nBid : std::min(r.nRiseCurMin, r.nBid);
            next.nRiseCurStart = nNow;
            next.nRiseCurMin = r.nBid;   // in effect when the new window starts
        }
        const uint64_t nBase = std::min(next.nRisePrevMin, next.nRiseCurMin);
        const bool fRise = (unsigned __int128)nBid * 10000 > (unsigned __int128)nBase * (10000 + gp.nRateRiseBps);
        // A pending SETKEY restore lets this first post within W go back up to the recent high, never above it.
        // Only a post that NEEDS it is a restore (above the normal bound): a re-post of the current bid is not, so it
        // can't be used to reset the bound.
        const bool fRestore = fRise && r.nRestoreUntil != 0 && nNow <= r.nRestoreUntil && nBid <= r.nRestoreMax;
        if (fRise && !fRestore) {
            strReject = "bad-house-rate-rise";
            return false;
        }
        if (fRestore) {
            // The bound runs from the restored bid R, so the thief's cut doesn't count - but for a full W after the
            // restore nothing above R: the previous window's minimum becomes ceil(R / (1 + rise)), so the ceiling is R
            // (+ at most one unit of rounding). R can be re-posted; a rise above R waits until R has been in effect for
            // W, when a window restart carries R alone. Repeated SETKEY / restore cycles inside one W never pass the
            // 30-day high, since restoring never raises it.
            const uint64_t nFloorMin = (uint64_t)(((unsigned __int128)nBid * 10000 + (10000 + gp.nRateRiseBps) - 1) /
                                                  (10000 + gp.nRateRiseBps));
            // The cap rides in the previous window only; the current one holds R itself, so when this window
            // closes (W after the restore) the previous window carries R (or any lower bid posted since) and the
            // normal 25% runs from it.
            next.nRiseCurStart = nNow;
            next.nRisePrevMin = nFloorMin;
            next.nRiseCurMin = nBid;
        } else {
            next.nRiseCurMin = std::min(next.nRiseCurMin, nBid);
        }
        next.nPrev2Bid = r.nPrevBid;                 // the block-start record's previous posting, kept
        next.nPrev2PostActive = r.nPrevPostActive;   // (already converted to when it took effect)
        next.nPrevBid = r.nBid;
        next.nPrevAsk = r.nAsk;
        next.nPrevPostActive = PostEffectiveActive(units, r.nPostHeight, r.nPostActive);   // when it took effect
        next.nPrevPostTime = r.nPostTime;
        // The restore survives a re-post or an in-bound rise (the partners' routine ticker post right after their
        // SETKEY keeps it), and is cleared when it is used, when W has ended, or by a post that CUTS the bid. Kept
        // through a cut, it would let the rate key alone cut and snap back within W after any SETKEY - the cut / pay
        // short / recover lever - for one block's cost; cleared, that needs a second M-of-N SETKEY.
        fKeepRestore = r.nRestoreUntil != 0 && nNow <= r.nRestoreUntil && !fRestore && nBid >= r.nBid;
    }
    next.nRestoreMax = fKeepRestore ? r.nRestoreMax : 0;
    next.nRestoreUntil = fKeepRestore ? r.nRestoreUntil : 0;
    // Day records: the old rate stayed in effect on every day from the day it took effect (its posting block's own
    // clock day, PostEffectiveDay), that day included, to now (bounded: no rule reads further back than
    // RATE_DAY_FILL_MAX days). The rate before it stayed in effect through that posting block, so its records run to
    // that same day: filled here, since at its replacement only the parent's clock was known (HouseRateWindowMax
    // counts those days until now). D-2026-11-20-2: the new rate doesn't enter today's record at this post - nothing
    // at this height may read it - but when the next post replaces it; until then the window reads it as the rate in
    // effect, from the next block (HouseRateWindowMax).
    const uint32_t nToday = RateDayOf(nNow);
    if (!fFirst) {
        const uint32_t nFloor = nToday >= RATE_DAY_FILL_MAX ? nToday - RATE_DAY_FILL_MAX : 0u;
        const uint32_t nOldDay = PostEffectiveDay(units, r.nPostHeight, r.nPostTime);
        for (uint32_t d = std::max(RateDayOf(r.nPostTime) + 1, nFloor); d <= nOldDay; d++)
            RaiseDay(units, nHouseID, d, r.nPrevBid, r.nPrevAsk);   // nothing before a first post: no prior rate
        for (uint32_t d = std::max(nOldDay, nFloor); d <= nToday; d++)
            RaiseDay(units, nHouseID, d, r.nBid, r.nAsk);
    }
    units.Put(HouseRateKey(nHouseID), next);
    return true;
}

template <typename F>
static bool WithChecksView(F fn)
{
    if (const CUnitsView* pView = UnitsCheckScope::Current())
        return fn(*pView);
    CUnitsView view(punitsdb.get());
    return fn(view);
}

/** The units as of the block's start (UnitsCheckScope::BlockStart). Only the W and M reads use it (pending swaps and
 *  live shortfalls, HousePendingSwapUnits and HouseLiveShortfallMg), which another tx in the same block could write. */
template <typename F>
static bool WithBlockStartView(F fn)
{
    if (const CUnitsView* pView = UnitsCheckScope::BlockStart())
        return fn(*pView);
    CUnitsView view(punitsdb.get());
    return fn(view);
}

bool HouseRateForChecks(uint32_t nHouseID, int nHeight, uint64_t& nBid, uint64_t& nAsk)
{
    if (g_nHouseRateTestOverride) {
        nBid = nAsk = g_nHouseRateTestOverride;
        return true;
    }
    return WithChecksView([&](const CUnitsView& units) { return HouseRateAt(units, nHouseID, (uint32_t)nHeight, nBid, nAsk); });
}

bool HouseRateMaxForChecks(uint32_t nHouseID, int nHeight, uint32_t nDays, uint64_t& nMaxBid, uint64_t& nMaxAsk)
{
    if (g_nHouseRateTestOverride) {
        nMaxBid = nMaxAsk = g_nHouseRateTestOverride;
        return true;
    }
    return WithChecksView([&](const CUnitsView& units) {
        CChainClock clock;
        if (!GetChainClock(units, clock))
            return false;
        return HouseRateWindowMax(units, nHouseID, (uint32_t)nHeight, clock.nMonoTime, nDays, nMaxBid, nMaxAsk);
    });
}

bool ChainClockForChecks(CChainClock& clock)
{
    return WithChecksView([&](const CUnitsView& units) { return GetChainClock(units, clock); });
}

bool ClockActiveOfBlockForChecks(uint32_t nHeight, int64_t& nActive)
{
    nActive = 0;
    if (nHeight <= 1)
        return true;
    bool fFound = false;
    WithChecksView([&](const CUnitsView& units) {
        CClockAt at;
        if (units.Get(ClockAtKey(nHeight - 1), at)) {
            nActive = at.nActive;
            fFound = true;
        }
        return fFound;
    });
    if (!fFound)
        g_fClockRecordMissing = true;
    return fFound;
}

bool ApplyHouseCharter(CUnitsView& units, const HouseCharter& op, uint32_t nHeight, int64_t nNow,
                       const Consensus::GramParams& gp, std::string& strReject)
{
    CHouseCharter charter;
    units.Get(HouseCharterKey(op.nHouseID), charter);
    if (op.nKind == HOUSE_CHARTER_ADD) {
        // Prune entries whose removal has taken effect (a pending swap keeps its own copy of the token it named).
        std::vector<CCharterToken> vKeep;
        for (const CCharterToken& t : charter.vToken)
            if (t.LiveAt(nNow))
                vKeep.push_back(t);
        size_t nLive = 0;
        for (const CCharterToken& t : vKeep) {
            nLive++;
            if (t.nChainID == op.nChainID && t.vchContract == op.vchContract) {
                strReject = "bad-house-charter-duplicate";
                return false;
            }
        }
        if (nLive >= MAX_CHARTER_TOKENS) {
            strReject = "bad-house-charter-full";
            return false;
        }
        CCharterToken t;
        t.nChainID = op.nChainID;
        t.vchContract = op.vchContract;
        t.nDecimals = op.nDecimals;
        t.nGramsNum = op.nGramsNum;
        t.nGramsDen = op.nGramsDen;
        t.nRelated = op.nRelated;
        t.nAddedTime = nNow;
        t.nRelatedHeight = nHeight;
        vKeep.push_back(t);
        charter.vToken = vKeep;
    } else {
        if (op.nIndex >= charter.vToken.size() || !charter.vToken[op.nIndex].LiveAt(nNow)) {
            strReject = "bad-house-charter-index";
            return false;
        }
        CCharterToken& t = charter.vToken[op.nIndex];
        // Switch-on: the op names the token too (chain id + contract, in the signed payload), and it must be the
        // one at nIndex. An ADD renumbers from live entries, so by index alone a signed removal or relabel would
        // land on whatever token had moved into that index.
        if (t.nChainID != op.nChainID || t.vchContract != op.vchContract) {
            strReject = "bad-house-charter-mismatch";
            return false;
        }
        if (op.nKind == HOUSE_CHARTER_REMOVE) {
            if (t.nRemoveAt != 0) {
                strReject = "bad-house-charter-removing";
                return false;
            }
            size_t nStaying = 0;
            for (const CCharterToken& o : charter.vToken)
                if (o.nRemoveAt == 0)
                    nStaying++;
            if (nStaying <= 1) {
                strReject = "bad-house-charter-last";   // a gold-note house keeps at least one entry
                return false;
            }
            t.nRemoveAt = nNow + (int64_t)gp.nCharterRemovalSecs;
        } else {
            t.nRelated = op.nRelated;
            t.nRelatedHeight = nHeight;
        }
    }
    units.Put(HouseCharterKey(op.nHouseID), charter);
    return true;
}

bool HouseCharterTokenAt(const CUnitsView& units, uint32_t nHouseID, uint64_t nChainID,
                         const std::vector<unsigned char>& vchContract, int64_t nNow, CCharterToken& token)
{
    CHouseCharter charter;
    if (!units.Get(HouseCharterKey(nHouseID), charter))
        return false;
    for (const CCharterToken& t : charter.vToken) {
        if (t.nChainID == nChainID && t.vchContract == vchContract && t.LiveAt(nNow)) {
            token = t;
            return true;
        }
    }
    return false;
}

void SwapOpen(CUnitsView& units, const uint256& hashLock, const CSwapRecord& rec)
{
    units.Put(SwapKey(hashLock), rec);
    uint64_t n = 0;
    units.Get(SwapPendingKey(rec.nHouseID), n);
    units.Put(SwapPendingKey(rec.nHouseID), n + rec.nUnits);
}

void SwapSettle(CUnitsView& units, const uint256& hashLock, uint8_t nStatus, uint64_t nRate, int64_t nNow,
                int64_t nClockNow, int64_t nLapseClock)
{
    CSwapRecord r;
    if (!units.Get(SwapKey(hashLock), r))
        return;
    r.nStatus = nStatus;
    r.nSettleTime = nNow;
    r.nSettleClock = nClockNow;
    if (nStatus == SWAP_PAID)
        r.nShortfallMg = SwapShortfallMg(r, nRate);
    units.Put(SwapKey(hashLock), r);
    if (r.nShortfallMg > 0) {
        // The house's ledger of shortfalls that can still claim if it fails (pruned past the lapse; bounded by the
        // swaps it fails to deliver within one lapse).
        CShortfallLedger led;
        units.Get(ShortfallLedgerKey(r.nHouseID), led);
        std::vector<std::pair<int64_t, uint64_t>> vKeep;
        for (const auto& e : led.vEntry)
            if (e.first + nLapseClock >= nClockNow)
                vKeep.push_back(e);
        vKeep.emplace_back(nClockNow, r.nShortfallMg);
        led.vEntry = vKeep;
        units.Put(ShortfallLedgerKey(r.nHouseID), led);
    }
    uint64_t n = 0;
    units.Get(SwapPendingKey(r.nHouseID), n);
    n = n > r.nUnits ? n - r.nUnits : 0;
    if (n == 0)
        units.Erase(SwapPendingKey(r.nHouseID));
    else
        units.Put(SwapPendingKey(r.nHouseID), n);
}

void SwapMarkProtested(CUnitsView& units, const uint256& hashLock)
{
    CSwapRecord r;
    if (!units.Get(SwapKey(hashLock), r))
        return;
    r.nStatus = SWAP_PROTESTED;
    units.Put(SwapKey(hashLock), r);
}

uint64_t HousePendingSwapUnits(const CUnitsView& units, uint32_t nHouseID)
{
    uint64_t n = 0;
    units.Get(SwapPendingKey(nHouseID), n);
    return n;
}

bool HouseRateKeyForChecks(uint32_t nHouseID, std::vector<unsigned char>& vchPubKey)
{
    return WithChecksView([&](const CUnitsView& units) { return units.Get(RateKeyKey(nHouseID), vchPubKey); });
}

bool HouseRateKeyAtBlockStartForChecks(uint32_t nHouseID, std::vector<unsigned char>& vchPubKey)
{
    return WithBlockStartView([&](const CUnitsView& units) { return units.Get(RateKeyKey(nHouseID), vchPubKey); });
}

uint64_t HouseRateKeySeqForChecks(uint32_t nHouseID)
{
    uint64_t n = 0;
    WithChecksView([&](const CUnitsView& units) { units.Get(HouseRateKeySeqKey(nHouseID), n); return true; });
    return n;
}

uint64_t HouseRatePostSeqForChecks(uint32_t nHouseID)
{
    uint64_t n = 0;
    WithChecksView([&](const CUnitsView& units) { units.Get(HouseRatePostSeqKey(nHouseID), n); return true; });
    return n;
}

uint64_t HouseCharterSeqForChecks(uint32_t nHouseID)
{
    uint64_t n = 0;
    WithChecksView([&](const CUnitsView& units) { units.Get(HouseCharterSeqKey(nHouseID), n); return true; });
    return n;
}

bool HouseRateMaxAtForChecks(uint32_t nHouseID, int nAnchorHeight, uint32_t nDays, uint64_t& nMaxBid, uint64_t& nMaxAsk)
{
    if (g_nHouseRateTestOverride) {
        nMaxBid = nMaxAsk = g_nHouseRateTestOverride;
        return true;
    }
    return WithChecksView([&](const CUnitsView& units) {
        CClockAt at;
        int64_t nMono = 0;
        // As block nAnchorHeight saw it: its parent's clock (the chain clock advances after a block's transactions).
        if (nAnchorHeight > 1 && units.Get(ClockAtKey((uint32_t)(nAnchorHeight - 1)), at)) {
            nMono = at.nMono;
        } else {
            CChainClock clock;
            if (!GetChainClock(units, clock))
                return false;
            nMono = clock.nMonoTime;   // the anchor is the scope's next block: its window is today's
        }
        return HouseRateWindowMax(units, nHouseID, (uint32_t)nAnchorHeight, nMono, nDays, nMaxBid, nMaxAsk);
    });
}

uint64_t DemandBidForChecks(uint32_t nHouseID, uint32_t nDemandHeight)
{
    uint64_t n = 0;
    WithChecksView([&](const CUnitsView& units) { units.Get(DemandBidKey(nHouseID, nDemandHeight), n); return true; });
    return n;
}

uint64_t DischargePriceAt(uint32_t nHouseID, uint64_t nBid, uint32_t nDemandHeight)
{
    return std::max(nBid, nDemandHeight ? DemandBidForChecks(nHouseID, nDemandHeight) : 0);
}

void RecordDemandBid(CUnitsView& units, uint32_t nHouseID, uint32_t nHeight)
{
    uint64_t n = 0;
    if (units.Get(DemandBidKey(nHouseID, nHeight), n))
        return;
    uint64_t nBid = 0, nAsk = 0;
    if (HouseRateAt(units, nHouseID, nHeight, nBid, nAsk) && nBid > 0)
        units.Put(DemandBidKey(nHouseID, nHeight), nBid);
}

bool HouseRateFreshForChecks(uint32_t nHouseID, int nHeight, int64_t nMaxAgeSecs)
{
    if (g_nHouseRateTestOverride)
        return true;
    return WithChecksView([&](const CUnitsView& units) {
        CChainClock clock;
        return GetChainClock(units, clock) && HouseRateFresh(units, nHouseID, (uint32_t)nHeight, clock.nMonoTime, nMaxAgeSecs);
    });
}

bool HouseRateRecordForChecks(uint32_t nHouseID, CHouseRate& rate)
{
    return WithChecksView([&](const CUnitsView& units) { return units.Get(HouseRateKey(nHouseID), rate); });
}

bool HouseCharterForChecks(uint32_t nHouseID, CHouseCharter& charter)
{
    return WithChecksView([&](const CUnitsView& units) { return units.Get(HouseCharterKey(nHouseID), charter); });
}

bool SwapRecordForChecks(const uint256& hashLock, CSwapRecord& rec)
{
    return WithChecksView([&](const CUnitsView& units) { return units.Get(SwapKey(hashLock), rec); });
}

uint64_t HousePendingSwapUnitsForChecks(uint32_t nHouseID)
{
    uint64_t n = 0;
    WithBlockStartView([&](const CUnitsView& units) { n = HousePendingSwapUnits(units, nHouseID); return true; });   // block start
    return n;
}

bool HouseCharterTokenForChecks(uint32_t nHouseID, uint64_t nChainID, const std::vector<unsigned char>& vchContract,
                                int64_t nNow, CCharterToken& token)
{
    return WithChecksView([&](const CUnitsView& units) {
        return HouseCharterTokenAt(units, nHouseID, nChainID, vchContract, nNow, token);
    });
}

/** The highest bid in effect in [nActive - WINDOW, nActive] from two postings: C (bid, the active time it took effect)
 *  and the one before it, P (0 = none). When the day could hold a posting older than P, the fallback stands. */
static uint64_t BidAtActiveFrom(uint64_t nCurBid, int64_t nCurEffective, uint64_t nPrevBid, int64_t nPrevEffective,
                                int64_t nActive, int64_t nWindowSecs, uint64_t nFallback)
{
    const int64_t nStart = nActive - nWindowSecs;
    if (nCurEffective <= nActive) {
        // C is in effect at nActive; before C (if C came inside the day) P was.
        if (nCurEffective <= nStart || nPrevBid == 0)
            return nCurBid;
        if (nPrevEffective <= nStart)
            return std::max(nCurBid, nPrevBid);
        return nFallback;
    }
    // C came after nActive: P was in effect at nActive.
    if (nPrevBid == 0 || nPrevEffective > nActive)
        return nFallback;
    return nPrevEffective <= nStart ? nPrevBid : nFallback;
}

uint64_t HouseBidAtActive(const CUnitsView& units, uint32_t nHouseID, int64_t nActive, uint64_t nFallback,
                         int64_t nWindowSecs, uint32_t nHeight)
{
    // The HIGHEST bid in effect in the day before nActive (the bid at the instant T_f could be a dip
    // posted just before it and restored just after). The record keeps two postings; when the day could hold an older
    // one too, the fallback (the swap's bid at demand - the holder's side) stands.
    const int64_t WINDOW = nWindowSecs;   // GramParams::nSwapBidWindowSecs (a day on main)
    CHouseRate r;
    if (!units.Get(HouseRateKey(nHouseID), r))
        return nFallback;
    // D-2026-11-20-2 (switch-on): a post at nHeight counts from the next block for every check, so read at
    // nHeight the record is the one at the block's start: C was the previous posting, P the one before it. P is
    // kept (nPrev2*), so the answer is the same whether the POST sits before or after the reader in the block.
    if (r.nPostHeight >= nHeight) {
        if (r.nPrevBid == 0)
            return nFallback;   // no posting was in effect at the block's start
        return BidAtActiveFrom(r.nPrevBid, r.nPrevPostActive, r.nPrev2Bid, r.nPrev2PostActive, nActive, WINDOW,
                               nFallback);
    }
    // C counts from the active time it took effect at (its own block's clock); nPrevPostActive was converted
    // the same way when C was posted.
    const int64_t nCurEffective = PostEffectiveActive(units, r.nPostHeight, r.nPostActive);
    return BidAtActiveFrom(r.nBid, nCurEffective, r.nPrevBid, r.nPrevPostActive, nActive, WINDOW, nFallback);
}

void SwapFixBidT(CUnitsView& units, const uint256& hashLock, uint32_t nHeight)
{
    CSwapRecord r;
    if (!units.Get(SwapKey(hashLock), r) || r.nBidT != 0)
        return;
    r.nBidT = g_nHouseRateTestOverride ? g_nHouseRateTestOverride
                                       : HouseBidAtActive(units, r.nHouseID, r.nDeadlineActive, r.nBid0,
                                        Params().GetConsensus().GramAt(r.nDemandHeight).nSwapBidWindowSecs, nHeight);
    units.Put(SwapKey(hashLock), r);
}

uint64_t SwapBidAtDeadlineForChecks(const CSwapRecord& r, uint32_t nHeight)
{
    if (r.nBidT != 0)
        return r.nBidT;
    if (g_nHouseRateTestOverride)
        return g_nHouseRateTestOverride;
    uint64_t n = r.nBid0;
    WithChecksView([&](const CUnitsView& units) { n = HouseBidAtActive(units, r.nHouseID, r.nDeadlineActive, r.nBid0,
                                        Params().GetConsensus().GramAt(r.nDemandHeight).nSwapBidWindowSecs, nHeight); return true; });
    return n;
}

// ---- Clocks in time (GOLD_B.md §6) ----

static const int64_t CLOCK_BLOCK_SECS = 600;

int64_t ClockBlocksForChecks(int nHeight)
{
    if (nHeight <= 0)
        return 0;
    if (g_fClockIsHeightForTests || Params().GetConsensus().fClockIsHeight)
        return nHeight;
    // Block h is judged on its PARENT's clock: the record of h - 1, which the mempool, the template
    // check and connect all have. The chain clock advances after a block's transactions.
    const int nAt = nHeight - 1;
    if (nAt <= 0)
        return 0;
    int64_t nActive = -1;
    WithChecksView([&](const CUnitsView& units) {
        CClockAt at;
        if (units.Get(ClockAtKey((uint32_t)nAt), at)) {
            nActive = at.nActive;
            return true;
        }
        CChainClock clock;
        if (!GetChainClock(units, clock))
            return false;
        // A PAST height (at or below the clock's tip) without its record means a damaged units
        // DB; a window judged on a made-up clock could come out either way, so fail closed (-1 and the flag the mempool
        // and connect act on). A height past the tip (the mempool's next block, a wallet's payment margin) counts one
        // clock block per block from the tip's clock: a wallet pricing interest at tip + N keeps N clock blocks of margin,
        // and a window judged early in the mempool is judged again at connect.
        if ((int64_t)nAt <= (int64_t)clock.nHeight) {
            g_fClockRecordMissing = true;
            nActive = -2;
            return false;
        }
        nActive = clock.nActiveTime + ((int64_t)nAt - (int64_t)clock.nHeight) * CLOCK_BLOCK_SECS;
        if (nActive < 0)
            nActive = 0;
        return true;
    });
    if (nActive == -2)
        return -1;   // a missing past record
    return nActive < 0 ? 0 : nActive / CLOCK_BLOCK_SECS;
}

namespace {
struct ClockHookInit {
    ClockHookInit() { g_fnClockAt = &ClockBlocksForChecks; }
} g_clockHookInit;
} // namespace

// ---- The waterfall (GOLD_B.md §6): pending swaps and shortfalls claim at the noteholders' rank ----

void SwapClaim(CUnitsView& units, const uint256& hashLock)
{
    CSwapRecord r;
    if (!units.Get(SwapKey(hashLock), r))
        return;
    if (r.Open()) {
        uint64_t n = 0;
        units.Get(SwapPendingKey(r.nHouseID), n);
        n = n > r.nUnits ? n - r.nUnits : 0;
        if (n == 0)
            units.Erase(SwapPendingKey(r.nHouseID));
        else
            units.Put(SwapPendingKey(r.nHouseID), n);
    }
    else if (r.nStatus == SWAP_PAID && r.nShortfallMg > 0) {
        // A claimed shortfall leaves the house's ledger (the partners' settle waits for the ledger to empty).
        CShortfallLedger led;
        if (units.Get(ShortfallLedgerKey(r.nHouseID), led)) {
            for (size_t i = 0; i < led.vEntry.size(); i++) {
                if (led.vEntry[i].first == r.nSettleClock && led.vEntry[i].second == r.nShortfallMg) {
                    led.vEntry.erase(led.vEntry.begin() + i);
                    break;
                }
            }
            if (led.vEntry.empty())
                units.Erase(ShortfallLedgerKey(r.nHouseID));
            else
                units.Put(ShortfallLedgerKey(r.nHouseID), led);
        }
    }
    r.nStatus = SWAP_CLAIMED;
    units.Put(SwapKey(hashLock), r);
}

uint64_t HouseLiveShortfallMg(const CUnitsView& units, uint32_t nHouseID, int64_t nClockAt, int64_t nLapseClock)
{
    CShortfallLedger led;
    if (!units.Get(ShortfallLedgerKey(nHouseID), led))
        return 0;
    unsigned __int128 n = 0;
    for (const auto& e : led.vEntry)
        if (e.first <= nClockAt && e.first + nLapseClock >= nClockAt)
            n += e.second;
    return (uint64_t)std::min<unsigned __int128>(n, (unsigned __int128)MAX_MONEY);
}

uint64_t HouseLiveShortfallMgForChecks(uint32_t nHouseID, int64_t nClockAt, int64_t nLapseClock)
{
    uint64_t n = 0;
    WithBlockStartView([&](const CUnitsView& units) { n = HouseLiveShortfallMg(units, nHouseID, nClockAt, nLapseClock); return true; });   // block start
    return n;
}
