// Copyright (c) 2026 The FreeBank developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <houserate.h>

#include <chainparams.h>
#include <consensus_ops.h>   // OpRead (RULE-A's stage gate)
#include <damage.h>
#include <house.h>        // HouseCharter, MAX_CHARTER_TOKENS
#include <issued.h>       // CIssuedToken (native charter entries)
#include <validation.h>   // punitsdb, NativeTokensOn

#include <algorithm>
#include <atomic>
#include <limits>
#include <map>
#include <set>
#include <utility>

uint64_t g_nHouseRateTestOverride = 0;
bool g_fClockIsHeightForTests = false;

namespace {
/** GetChainClock's values for one OpMemoScope (the life of ClockBlocksForChecks' memo: an outermost OpStages scope,
 *  ConnectBlock's tx loop, one mempool sweep), keyed on the units view read and not also on a height, as that memo is:
 *  GetChainClock takes no height, since the chain clock is one record, not one a height. No write of it falls inside
 *  such a life: its only writer, AdvanceChainClock, runs after ConnectBlock closes its tx loop's scope (and drops its
 *  view's value all the same). Only intact values are kept: a missing or unreadable record, or one read while the scope
 *  holds damage, is not, so each such read reads, and records, again. Under -checkstages each value served is checked
 *  against a fresh read. Per thread, like the scope. */
struct ChainClockMemo {
    uint64_t nGen = 0;
    std::map<const CUnitsView*, CChainClock> mapValue;
};
thread_local ChainClockMemo g_chainClockMemo;
std::atomic<uint64_t> g_nChainClockReads{0};
std::atomic<bool> g_fChainClockMemoOn{true};
} // namespace

void AdvanceChainClock(CUnitsView& units, uint32_t nHeight, int64_t nBlockTime, const Consensus::GramParams& gp)
{
    CChainClock prev, next;
    next.nHeight = nHeight;
    if (!units.Get(ChainClockKey(), prev)) {
        // Only the first block starts the clock: once the units DB has connected a block, 'c' is there (block 1 writes
        // it with the marker). The block path's check before its side-DB commit stops on this.
        if (units.DBHasConnected())
            DamageScope::Record("the chain clock record is missing from the units database");
        next.nMonoTime = nBlockTime;
        next.nActiveTime = 0;
    } else {
        next.nMonoTime = std::max(prev.nMonoTime, nBlockTime);
        const int64_t nStep = next.nMonoTime - prev.nMonoTime;
        next.nActiveTime = prev.nActiveTime + std::min<int64_t>(nStep, (int64_t)gp.nActiveGapCapSecs);
    }
    units.Put(ChainClockKey(), next);
    g_chainClockMemo.mapValue.erase(&units);   // never inside a memo scope; dropped all the same
    CClockAt at;
    at.nActive = next.nActiveTime;
    at.nMono = next.nMonoTime;
    units.Put(ClockAtKey(nHeight), at);   // the windows' clock at this height (GOLD_B §6)
}

uint64_t ChainClockReadsForTest() { return g_nChainClockReads; }
void SetChainClockMemoForTest(bool fOn) { g_fChainClockMemoOn = fOn; }

bool GetChainClock(const CUnitsView& units, CChainClock& clock)
{
    const uint64_t nGen = g_fChainClockMemoOn ? OpMemoGeneration() : 0;
    if (g_chainClockMemo.nGen != nGen) {
        g_chainClockMemo.mapValue.clear();
        g_chainClockMemo.nGen = nGen;
    }
    if (nGen != 0) {
        const auto it = g_chainClockMemo.mapValue.find(&units);
        if (it != g_chainClockMemo.mapValue.end()) {
            AssertLockHeld(cs_main);   // every memo scope runs under it
            clock = it->second;
            if (g_fCheckStages) {
                CChainClock fresh;
                if (!units.Get(ChainClockKey(), fresh) || fresh.nHeight != clock.nHeight ||
                        fresh.nMonoTime != clock.nMonoTime || fresh.nActiveTime != clock.nActiveTime)
                    assert(!"the chain clock's memo differs from the record (-checkstages)");
            }
            return true;
        }
    }
    g_nChainClockReads++;
    if (!units.Get(ChainClockKey(), clock))
        return false;
    if (nGen != 0 && !DamageScope::PeekDamaged())
        g_chainClockMemo.mapValue.emplace(&units, clock);
    return true;
}

Readout<CChainClock> ChainClockAt(const CUnitsView& units)
{
    CChainClock clock;
    if (GetChainClock(units, clock))
        return Readout<CChainClock>::Known(clock);
    if (units.DBHasConnected()) {
        DamageScope::Record("the chain clock record is missing from the units database");
        return Readout<CChainClock>::Unknown();
    }
    return Readout<CChainClock>::Known(CChainClock());   // before the first block: the zero clock
}

bool GetChainClockForRefusal(const CUnitsView& units, CChainClock& clock)
{
    if (GetChainClock(units, clock))
        return true;
    if (units.DBHasConnected())
        DamageScope::Record("the chain clock record is missing from the units database");
    return false;
}

ClockRecordRead ClockRecordAt(const CUnitsView& units, uint32_t nHeight)
{
    ClockRecordRead r;
    if (nHeight == 0) {
        r.state = ClockState::Known;
        return r;
    }
    if (units.Get(ClockAtKey(nHeight), r.at)) {
        r.state = ClockState::Known;
        return r;
    }
    if (GetChainClock(units, r.clock)) {
        r.fHaveChainClock = true;
        if (nHeight <= r.clock.nHeight) {
            DamageScope::Record("a past clock record is missing from the units database");
            r.state = ClockState::Unknown;
        }
        return r;
    }
    if (units.DBHasConnected()) {
        DamageScope::Record("the chain clock record is missing from the units database");
        r.state = ClockState::Unknown;
    }
    return r;
}

bool HouseRateAt(const CUnitsView& units, uint32_t nHouseID, uint32_t nHeight, uint64_t& nBid, uint64_t& nAsk,
                 uint8_t nSeries)
{
    CHouseRate r;
    if (!units.Get(HouseRateKey(nHouseID, nSeries), r))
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

bool HouseBidWindowHigh(const CUnitsView& units, uint32_t nHouseID, uint32_t nHeight, uint64_t& nHigh, uint8_t nSeries)
{
    nHigh = 0;
    CHouseRate r;
    if (!units.Get(HouseRateKey(nHouseID, nSeries), r))
        return false;
    // D-2026-12-23-9: a posting at p is in effect from p + 1 (HouseRateAt), so the bids in effect over [nStart, nHeight]
    // are the one in effect at nStart - the latest posting before nStart - and every posting with
    // nStart <= p < nHeight. Each posting leaves the window on its own as nHeight moves on; no single guard is kept.
    const uint32_t W = DEMAND_PRICE_WINDOW_BLOCKS;
    const uint32_t nStart = nHeight >= W - 1 ? nHeight - (W - 1) : 0;
    uint64_t nAtStart = 0;
    const auto fnPosting = [&](uint32_t nPostHeight, uint64_t nBid) {
        if (nPostHeight >= nHeight)
            return;                              // in effect only after nHeight
        if (nPostHeight < nStart)
            nAtStart = nBid;                     // oldest first: the last one before nStart is in effect at it
        else
            nHigh = std::max(nHigh, nBid);       // takes effect inside the window
    };
    for (const auto& e : r.vEarlierPost)
        fnPosting(e.first, e.second);
    fnPosting(r.nPostHeight, r.nBid);
    nHigh = std::max(nHigh, nAtStart);
    return nHigh > 0;
}

/** The monotone time a posting takes effect at: its own block's clock. A post at h counts from h+1, whose checks read
 *  block h's clock, while nPostTime holds the clock at connect (the parent's), which is days earlier when block h catches
 *  up after a stall. The posting block's record (ClockAtKey) exists once it has connected; before that (NotYet: reading
 *  in the posting block itself) the stored time is all there is. A missing record of a connected block is damage,
 *  recorded by the read (the stored time is returned; the scope's owner discards the verdict). */
static int64_t PostEffectiveMono(const CUnitsView& units, uint32_t nPostHeight, int64_t nPostTimeAtConnect)
{
    const ClockRecordRead r = ClockRecordAt(units, nPostHeight);
    return r.state == ClockState::Known && nPostHeight != 0 ? r.at.nMono : nPostTimeAtConnect;
}

/** The day a posting takes effect: its own block's clock day (PostEffectiveMono). */
static uint32_t PostEffectiveDay(const CUnitsView& units, uint32_t nPostHeight, int64_t nPostTimeAtConnect)
{
    return RateDayOf(PostEffectiveMono(units, nPostHeight, nPostTimeAtConnect));
}

bool HouseRateWindowMax(const CUnitsView& units, uint32_t nHouseID, uint32_t nHeight, int64_t nNow, uint32_t nDays,
                        uint64_t& nMaxBid, uint64_t& nMaxAsk, uint8_t nSeries)
{
    CHouseRate r;
    if (!units.Get(HouseRateKey(nHouseID, nSeries), r))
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
        if (units.Get(RateDayKey(nHouseID, d, nSeries), day)) {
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
    // Under the family switch a posting ages from its own block's clock (PostEffectiveMono), as it takes effect, not
    // from its parent's: a POST in the first block after a stall is fresh from that block. A posting read at its own
    // height is read only inside the block that wrote it, under the same rule, so nPrevPostTime is the one stored
    // below (ApplyHouseRatePost) under that rule. Below the switch, the old rule: the parent's clock.
    int64_t nPostTime;
    if (!FamilyRulesOn((int)nHeight))
        nPostTime = r.nPostHeight < nHeight ? r.nPostTime : r.nPrevPostTime;
    else if (r.nPostHeight < nHeight)
        nPostTime = PostEffectiveMono(units, r.nPostHeight, r.nPostTime);   // its block has connected: its record
    else
        nPostTime = r.nPrevPostTime;                                         // stored converted (ApplyHouseRatePost)
    return nPostTime != 0 && nNow - nPostTime <= nMaxAgeSecs;
}

bool HouseRateShapeOK(uint64_t nBid, uint64_t nAsk, uint32_t nSpreadBps)
{
    if (nBid == 0 || nAsk < nBid)
        return false;
    return (unsigned __int128)nAsk * 10000 <= (unsigned __int128)nBid * (10000 + nSpreadBps);
}

static void RaiseDay(CUnitsView& units, uint32_t nHouseID, uint32_t nDay, uint64_t nBid, uint64_t nAsk, uint8_t nSeries)
{
    CRateDay day;
    units.Get(RateDayKey(nHouseID, nDay, nSeries), day);
    if (nBid <= day.nMaxBid && nAsk <= day.nMaxAsk)
        return;
    day.nMaxBid = std::max(day.nMaxBid, nBid);
    day.nMaxAsk = std::max(day.nMaxAsk, nAsk);
    units.Put(RateDayKey(nHouseID, nDay, nSeries), day);
}

void ArmHouseRateRestore(CUnitsView& units, uint32_t nHouseID, uint32_t nHeight, int64_t nNow, const Consensus::GramParams& gp,
                         uint8_t nSeries)
{
    CHouseRate r;
    if (!units.Get(HouseRateKey(nHouseID, nSeries), r))
        return;
    uint64_t nMaxBid = 0, nMaxAsk = 0;
    if (!HouseRateWindowMax(units, nHouseID, nHeight, nNow, RATE_RESTORE_DAYS, nMaxBid, nMaxAsk, nSeries))
        return;
    r.nRestoreMax = nMaxBid;
    r.nRestoreUntil = nNow + (int64_t)gp.nRateRiseWindowSecs;
    units.Put(HouseRateKey(nHouseID, nSeries), r);
}

/** The active time a posting takes effect at - its own block's clock. A post at h counts from h+1, whose checks read
 * block h's clock, while nPostActive holds the clock at connect (the parent's). Dated from the parent's clock, the post
 * would drop the old bid from a swap's window for the posting block when the parent's active time was the window's
 * start. The posting block's record (ClockAtKey) exists once it has
 * connected; before that (reading in the posting block itself) the stored value is all there is. */
static int64_t PostEffectiveActive(const CUnitsView& units, uint32_t nPostHeight, int64_t nPostActiveAtConnect)
{
    const ClockRecordRead r = ClockRecordAt(units, nPostHeight);   // as PostEffectiveMono: Unknown is recorded
    return r.state == ClockState::Known && nPostHeight != 0 ? r.at.nActive : nPostActiveAtConnect;
}

bool ApplyHouseRatePost(CUnitsView& units, uint32_t nHouseID, uint64_t nBid, uint64_t nAsk, uint32_t nHeight,
                        int64_t nNow, const Consensus::GramParams& gp, std::string& strReject, int64_t nActiveNow,
                        uint8_t nSeries, bool fWrite)
{
    if (nActiveNow < 0)
        nActiveNow = nNow;
    if (!HouseRateShapeOK(nBid, nAsk, gp.nRateSpreadBps)) {
        strReject = "bad-house-rate-spread";
        return false;
    }
    CHouseRate r;
    const bool fFirst = !units.Get(HouseRateKey(nHouseID, nSeries), r);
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
            // Under the family switch the current bid's time in effect counts from its own block's clock
            // (PostEffectiveMono), when it took effect: after a stall, from the parent's clock it would count days it
            // wasn't yet in effect, and a second post could rise over a bid that held for less than W. Its block has
            // connected (one post per block, above), so its record is there. Below the switch, the parent's clock.
            const int64_t nCurEffective = FamilyRulesOn((int)nHeight)
                ? PostEffectiveMono(units, r.nPostHeight, r.nPostTime) : r.nPostTime;
            next.nRisePrevMin = nNow - nCurEffective >= nW ? r.nBid : std::min(r.nRiseCurMin, r.nBid);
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
        // The freshness of a block's other readers at this height reads it (HouseRateFresh): under the family switch,
        // when the replaced posting took effect (its own block's clock), as they age a posting from below it.
        next.nPrevPostTime = FamilyRulesOn((int)nHeight) ? PostEffectiveMono(units, r.nPostHeight, r.nPostTime)
                                                         : r.nPostTime;
        // The restore survives a re-post or an in-bound rise (the partners' routine ticker post right after their
        // SETKEY keeps it), and is cleared when it is used, when W has ended, or by a post that CUTS the bid. Kept
        // through a cut, it would let the rate key alone cut and snap back within W after any SETKEY - the cut / pay
        // short / recover lever - for one block's cost; cleared, that needs a second M-of-N SETKEY.
        fKeepRestore = r.nRestoreUntil != 0 && nNow <= r.nRestoreUntil && !fRestore && nBid >= r.nBid;
    }
    next.nRestoreMax = fKeepRestore ? r.nRestoreMax : 0;
    next.nRestoreUntil = fKeepRestore ? r.nRestoreUntil : 0;
    if (!fWrite)   // every check above has passed; nothing below can fail
        return true;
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
            RaiseDay(units, nHouseID, d, r.nPrevBid, r.nPrevAsk, nSeries);   // nothing before a first post: no prior rate
        for (uint32_t d = std::max(nOldDay, nFloor); d <= nToday; d++)
            RaiseDay(units, nHouseID, d, r.nBid, r.nAsk, nSeries);
        // D-2026-12-23-9: the replaced posting joins the earlier ones; keep what a demand's window ending at this
        // height or later can reach (HouseBidWindowHigh): every posting after nHeight - W, and the latest at or before it,
        // in effect when such a window starts. One posting per block (the same-block refusal above), so at most W
        // earlier postings stay. Kept before the switch too, so the window is complete when it turns on.
        std::vector<std::pair<uint32_t, uint64_t>> v = r.vEarlierPost;
        v.emplace_back(r.nPostHeight, r.nBid);
        size_t nKeepFrom = 0;
        for (size_t i = 0; i < v.size(); i++)
            if ((uint64_t)v[i].first + DEMAND_PRICE_WINDOW_BLOCKS <= nHeight)
                nKeepFrom = i;
        next.vEarlierPost.assign(v.begin() + nKeepFrom, v.end());
    }
    units.Put(HouseRateKey(nHouseID, nSeries), next);
    return true;
}

bool HouseRateForChecks(ReadView v, uint32_t nHouseID, int nHeight, uint64_t& nBid, uint64_t& nAsk, uint8_t nSeries)
{
    OpRead(OpReadKind::INDEX, "HouseRateForChecks");
    if (g_nHouseRateTestOverride && nSeries == RATE_SERIES_ECX) {   // the override is the ECX rate's
        nBid = nAsk = g_nHouseRateTestOverride;
        return true;
    }
    return WithUnits(v, [&](const CUnitsView& units) {
        return HouseRateAt(units, nHouseID, (uint32_t)nHeight, nBid, nAsk, nSeries);
    });
}

bool HouseRateMaxForChecks(ReadView v, uint32_t nHouseID, int nHeight, uint32_t nDays, uint64_t& nMaxBid,
                           uint64_t& nMaxAsk, uint8_t nSeries)
{
    OpRead(OpReadKind::INDEX, "HouseRateMaxForChecks");
    if (g_nHouseRateTestOverride && nSeries == RATE_SERIES_ECX) {
        nMaxBid = nMaxAsk = g_nHouseRateTestOverride;
        return true;
    }
    return WithUnits(v, [&](const CUnitsView& units) {
        CChainClock clock;
        if (!GetChainClock(units, clock))
            return false;
        return HouseRateWindowMax(units, nHouseID, (uint32_t)nHeight, clock.nMonoTime, nDays, nMaxBid, nMaxAsk, nSeries);
    });
}

bool ChainClockForChecks(ReadView v, CChainClock& clock)
{
    OpRead(OpReadKind::INDEX, "ChainClockForChecks");
    return WithUnits(v, [&](const CUnitsView& units) { return GetChainClock(units, clock); });
}

bool ChainClockForRefusal(ReadView v, CChainClock& clock)
{
    OpRead(OpReadKind::INDEX, "ChainClockForRefusal");
    return WithUnits(v, [&](const CUnitsView& units) { return GetChainClockForRefusal(units, clock); });
}

Readout<int64_t> ClockActiveOfBlockForChecks(ReadView v, uint32_t nHeight)
{
    OpRead(OpReadKind::INDEX, "ClockActiveOfBlockForChecks");
    if (nHeight <= 1)
        return Readout<int64_t>::Known(0);
    int64_t nActive = 0;
    const bool fKnown = WithUnits(v, [&](const CUnitsView& units) {
        const ClockRecordRead r = ClockRecordAt(units, nHeight - 1);
        if (r.state == ClockState::Known) {
            nActive = r.at.nActive;
            return true;
        }
        // Past the chain clock too: the height comes from a connected house record, so no intact DB asks for it.
        if (r.state == ClockState::NotYet)
            DamageScope::Record("a past clock record is missing from the units database");
        return false;
    });
    return fKnown ? Readout<int64_t>::Known(nActive) : Readout<int64_t>::Unknown();
}

bool ApplyHouseCharter(CUnitsView& units, const HouseCharter& op, uint32_t nHeight, const CChainClock& clock,
                       const Consensus::GramParams& gp, std::string& strReject)
{
    const int64_t nNow = clock.nMonoTime;
    CHouseCharter charter;
    units.Get(HouseCharterKey(op.nHouseID), charter);
    if (op.nKind == HOUSE_CHARTER_ADD) {
        // Prune entries whose removal has taken effect (a pending swap keeps its own copy of the token it named); an
        // entry's active deadline goes with it.
        std::vector<CCharterToken> vKeep;
        std::vector<int64_t> vKeepActive;
        for (size_t i = 0; i < charter.vToken.size(); i++) {
            if (!charter.Live(i, clock))
                continue;
            vKeep.push_back(charter.vToken[i]);
            vKeepActive.push_back(i < charter.vRemoveActive.size() ? charter.vRemoveActive[i] : 0);
        }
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
        if (op.nChainID == CHARTER_CHAIN_NATIVE) {
            // D-2026-12-23-3: a FreeBank gold or USD token (a general token counts nowhere; LP shares are no asset).
            if (!NativeTokensOn((int)nHeight)) {
                strReject = "bad-house-charter-not-yet";
                return false;
            }
            // As of the block's start (draft 4 J): where the token's CREATE_V2 sits in the block can't change this.
            CIssuedToken token;
            if (!WithUnits(ReadView::BlockStart, units, [&](const CUnitsView& unitsStart) {
                    return unitsStart.Get(IssuedTokenKey(uint256(op.vchContract)), token);
                })) {
                strReject = "bad-house-charter-native-token";
                return false;
            }
            if (token.nKind != ISSUED_KIND_GOLD_MG && token.nKind != ISSUED_KIND_USD_CENTS) {
                strReject = "bad-house-charter-native-kind";
                return false;
            }
            // Design 12-23: a burn minimum above the native-demand minimum (fixed at CREATE_V2, so this stays true).
            if (token.nBurnMinUnits > (token.nKind == ISSUED_KIND_GOLD_MG ? ISSUED_CHARTER_BURN_MIN_CAP_GOLD_MG
                                                                          : ISSUED_CHARTER_BURN_MIN_CAP_USD_CENTS)) {
                strReject = "bad-house-charter-native-burnmin";
                return false;
            }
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
        vKeepActive.push_back(0);
        charter.vToken = vKeep;
        charter.vRemoveActive = vKeepActive;
    } else {
        if (op.nIndex >= charter.vToken.size() || !charter.Live(op.nIndex, clock)) {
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
            // A gold-note house keeps at least one gold entry (GOLD_B §2; design 12-23): Ethereum entries and native gold
            // tokens count, a USD entry doesn't. A native entry's kind is read at the block's start (it never changes,
            // so every view agrees). With Ethereum entries only (all there is before the switch) this is the old rule.
            const auto fnGold = [&](const CCharterToken& e) {
                if (e.nChainID != CHARTER_CHAIN_NATIVE)
                    return true;
                CIssuedToken tok;
                return WithUnits(ReadView::BlockStart, units, [&](const CUnitsView& unitsStart) {
                    return unitsStart.Get(IssuedTokenKey(uint256(e.vchContract)), tok);
                }) && tok.nKind == ISSUED_KIND_GOLD_MG;
            };
            if (fnGold(t)) {
                size_t nGoldStaying = 0;
                for (const CCharterToken& o : charter.vToken)
                    if (&o != &t && o.nRemoveAt == 0 && fnGold(o))
                        nGoldStaying++;
                if (nGoldStaying == 0) {
                    strReject = "bad-house-charter-last";
                    return false;
                }
            }
            t.nRemoveAt = nNow + (int64_t)gp.nCharterRemovalSecs;   // still written: it marks "being removed"
            // Under the family switch the notice counts chain active time, as the swap deadline does, so a stall can't
            // shorten it; the entry is live until then (CHouseCharter::Live).
            if (FamilyRulesOn((int)nHeight))
                charter.SetRemoveActive(op.nIndex, clock.nActiveTime + (int64_t)gp.nCharterRemovalSecs);
        } else {
            t.nRelated = op.nRelated;
            t.nRelatedHeight = nHeight;
        }
    }
    units.Put(HouseCharterKey(op.nHouseID), charter);
    return true;
}

bool HouseCharterTokenAt(const CUnitsView& units, uint32_t nHouseID, uint64_t nChainID,
                         const std::vector<unsigned char>& vchContract, const CChainClock& now, CCharterToken& token)
{
    CHouseCharter charter;
    return units.Get(HouseCharterKey(nHouseID), charter) && charter.LiveEntry(nChainID, vchContract, now, token);
}

bool ApplyHouseVault(CUnitsView& units, const HouseVault& op, uint32_t nHeight, uint64_t nSeq, char chStatus,
                     std::string& strReject)
{
    // D-2026-12-23-3: facts only, so the rules are about the list itself. The op takes the house's slot, so this
    // house's records here can't change between the block's start and this op: no block-start view is needed.
    if (!NativeTokensOn((int)nHeight)) {
        strReject = "bad-house-vault-not-yet";
        return false;
    }
    CHouseVault vault;
    units.Get(HouseVaultKey(op.nHouseID), vault);
    if (op.nKind == HOUSE_VAULT_ADD) {
        // One entry per chain id and address: the app reads one balance per pair, so a second would show it twice.
        // The same address on another chain is another holding; in another house it is allowed (the app shows it on
        // both: without the signature check a "first house wins" rule would let a house squat a rival's address).
        for (const CHouseVaultEntry& e : vault.vEntry) {
            if (e.nChainID == op.nChainID && e.vchAddress == op.vchAddress) {
                strReject = "bad-house-vault-duplicate";
                return false;
            }
        }
        if (vault.vEntry.size() >= MAX_HOUSE_VAULT_ENTRIES) {
            strReject = "bad-house-vault-full";
            return false;
        }
        CHouseVaultEntry e;
        e.nChainID = op.nChainID;
        e.vchAddress = op.vchAddress;
        e.vchAddressSig = op.vchAddressSig;
        e.nAddedHeight = nHeight;
        vault.vEntry.push_back(e);
    } else {
        if (op.nIndex >= vault.vEntry.size()) {
            strReject = "bad-house-vault-index";
            return false;
        }
        // The op names the entry too, as a charter REMOVE does, so what the partners signed is what goes.
        const CHouseVaultEntry& e = vault.vEntry[op.nIndex];
        if (e.nChainID != op.nChainID || e.vchAddress != op.vchAddress) {
            strReject = "bad-house-vault-mismatch";
            return false;
        }
        // Kept, so a removal can't hide where gold sat (design 12-23): the entry, the block, the house's status then.
        CHouseVaultRemoved removed;
        removed.entry = e;
        removed.nRemovedHeight = nHeight;
        removed.chStatus = chStatus;
        units.Put(HouseVaultRemovedKey(op.nHouseID, nSeq), removed);
        vault.vEntry.erase(vault.vEntry.begin() + op.nIndex);
    }
    if (vault.vEntry.empty())
        units.Erase(HouseVaultKey(op.nHouseID));
    else
        units.Put(HouseVaultKey(op.nHouseID), vault);
    return true;
}

void SwapOpen(CUnitsView& units, const uint256& hashLock, const CSwapRecord& rec)
{
    units.Put(SwapKey(hashLock), rec);
    uint64_t n = 0;
    units.Get(SwapPendingKey(rec.nHouseID), n);
    units.Put(SwapPendingKey(rec.nHouseID), n + rec.nUnits);
}

void SwapSettle(CUnitsView& units, const uint256& hashLock, uint8_t nStatus, uint64_t nRate, int64_t nNow,
                int64_t nClockNow, int64_t nLapseClock, bool fMergeClock)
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
        // From the family switch, the shortfalls paid at one clock value share its entry, so the ledger holds at most
        // one entry a clock value of the lapse window. Every reader sums entries under a clock predicate, so each sum
        // is unchanged. An entry that can't take the sum gets a second one at its clock (SwapClaim takes from both).
        // No entry reaches that: the merge takes only the block's clock, whose entry is live, and a house's live
        // shortfalls, with its minted notes, deposits and pending swaps, stay within MAX_MONEY mg
        // (HouseIssueFitsMoneyRange, validation_credit.cpp, at MINT, DISCOUNT and ORIGINATE: the slot ops that grow
        // them), about 8,784 times below 2^64. The branch stays as the record's own rule.
        bool fMerged = false;
        if (fMergeClock) {
            for (auto it = vKeep.rbegin(); it != vKeep.rend() && !fMerged; ++it) {
                if (it->first == nClockNow && it->second <= std::numeric_limits<uint64_t>::max() - r.nShortfallMg) {
                    it->second += r.nShortfallMg;
                    fMerged = true;
                }
            }
        }
        if (!fMerged)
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

bool HouseRateKeyForChecks(ReadView v, uint32_t nHouseID, std::vector<unsigned char>& vchPubKey)
{
    OpRead(OpReadKind::KEY, "HouseRateKeyForChecks");
    return WithUnits(v, [&](const CUnitsView& units) { return units.Get(RateKeyKey(nHouseID), vchPubKey); });
}

uint64_t HouseRateKeySeqForChecks(ReadView v, uint32_t nHouseID)
{
    OpRead(OpReadKind::INDEX, "HouseRateKeySeqForChecks");
    uint64_t n = 0;
    WithUnits(v, [&](const CUnitsView& units) { units.Get(HouseRateKeySeqKey(nHouseID), n); return true; });
    return n;
}

uint64_t HouseRatePostSeqForChecks(ReadView v, uint32_t nHouseID)
{
    OpRead(OpReadKind::INDEX, "HouseRatePostSeqForChecks");
    uint64_t n = 0;
    WithUnits(v, [&](const CUnitsView& units) { units.Get(HouseRatePostSeqKey(nHouseID), n); return true; });
    return n;
}

uint64_t HouseCharterSeqForChecks(ReadView v, uint32_t nHouseID)
{
    OpRead(OpReadKind::INDEX, "HouseCharterSeqForChecks");
    uint64_t n = 0;
    WithUnits(v, [&](const CUnitsView& units) { units.Get(HouseCharterSeqKey(nHouseID), n); return true; });
    return n;
}

uint64_t HouseVaultSeqForChecks(ReadView v, uint32_t nHouseID)
{
    OpRead(OpReadKind::INDEX, "HouseVaultSeqForChecks");
    uint64_t n = 0;
    WithUnits(v, [&](const CUnitsView& units) { units.Get(HouseVaultSeqKey(nHouseID), n); return true; });
    return n;
}

Readout<bool> HouseRateMaxAtForChecks(ReadView v, uint32_t nHouseID, int nAnchorHeight, uint32_t nDays,
                                      uint64_t& nMaxBid, uint64_t& nMaxAsk)
{
    OpRead(OpReadKind::INDEX, "HouseRateMaxAtForChecks");
    if (g_nHouseRateTestOverride) {
        nMaxBid = nMaxAsk = g_nHouseRateTestOverride;
        return Readout<bool>::Known(true);
    }
    bool fUnknown = false;
    const bool fHave = WithUnits(v, [&](const CUnitsView& units) {
        int64_t nMono = 0;
        // As block nAnchorHeight saw it: its parent's clock (the chain clock advances after a block's transactions).
        // A missing record of a connected block is damage (recorded by the read): no window on another clock.
        const ClockRecordRead r = nAnchorHeight > 1 ? ClockRecordAt(units, (uint32_t)(nAnchorHeight - 1))
                                                    : ClockRecordRead();
        if (r.state == ClockState::Unknown) {
            fUnknown = true;
            return false;
        }
        if (r.state == ClockState::Known) {
            nMono = r.at.nMono;
        } else {
            CChainClock clock;
            if (!GetChainClock(units, clock))
                return false;
            nMono = clock.nMonoTime;   // the anchor is the scope's next block: its window is today's
        }
        return HouseRateWindowMax(units, nHouseID, (uint32_t)nAnchorHeight, nMono, nDays, nMaxBid, nMaxAsk);
    });
    return fUnknown ? Readout<bool>::Unknown() : Readout<bool>::Known(fHave);
}

uint64_t DemandBidForChecks(ReadView v, uint32_t nHouseID, uint32_t nDemandHeight)
{
    OpRead(OpReadKind::INDEX, "DemandBidForChecks");
    uint64_t n = 0;
    WithUnits(v, [&](const CUnitsView& units) { units.Get(DemandBidKey(nHouseID, nDemandHeight), n); return true; });
    return n;
}

uint64_t DischargePriceAt(uint32_t nHouseID, uint64_t nBid, uint32_t nDemandHeight)
{
    return std::max(nBid, nDemandHeight ? DemandBidForChecks(ReadView::SoFar, nHouseID, nDemandHeight) : 0);
}

/** The bid a demand at nHeight is priced at, in one series: before the gold and USD switch, the bid in effect at nHeight;
 *  from it, the highest bid in effect over the demand's window (D-2026-12-23-9: a house can't cut its bid in the block
 *  before an in-flight demand confirms and pay it at the cut). False: none to record. */
static bool DemandPricedBid(const CUnitsView& units, uint32_t nHouseID, uint32_t nHeight, uint8_t nSeries, uint64_t& nBid)
{
    nBid = 0;
    if (NativeTokensOn((int)nHeight))
        return HouseBidWindowHigh(units, nHouseID, nHeight, nBid, nSeries) && nBid > 0;
    uint64_t nAsk = 0;
    return HouseRateAt(units, nHouseID, nHeight, nBid, nAsk, nSeries) && nBid > 0;
}

void RecordDemandBid(CUnitsView& units, uint32_t nHouseID, uint32_t nHeight)
{
    uint64_t n = 0;
    if (units.Get(DemandBidKey(nHouseID, nHeight), n))
        return;
    uint64_t nBid = 0;
    if (DemandPricedBid(units, nHouseID, nHeight, RATE_SERIES_ECX, nBid))
        units.Put(DemandBidKey(nHouseID, nHeight), nBid);
}

uint64_t DemandUsdBidForChecks(ReadView v, uint32_t nHouseID, uint32_t nDemandHeight)
{
    OpRead(OpReadKind::INDEX, "DemandUsdBidForChecks");
    // The block so far: only a demand writes the record, and a discharge spends its demand's coins, so it follows it.
    uint64_t n = 0;
    WithUnits(v, [&](const CUnitsView& units) { units.Get(DemandUsdBidKey(nHouseID, nDemandHeight), n); return true; });
    return n;
}

void RecordDemandUsdBid(CUnitsView& units, uint32_t nHouseID, uint32_t nHeight)
{
    uint64_t n = 0;
    if (units.Get(DemandUsdBidKey(nHouseID, nHeight), n))
        return;
    uint64_t nBid = 0;
    if (DemandPricedBid(units, nHouseID, nHeight, RATE_SERIES_USD, nBid))
        units.Put(DemandUsdBidKey(nHouseID, nHeight), nBid);
}

bool DemandChoiceAllowedForChecks(ReadView v, uint32_t nHouseID, const DemandTokenChoice& choice, int nHeight,
                                  std::string& strReject)
{
    OpRead(OpReadKind::INDEX, "DemandChoiceAllowedForChecks");
    strReject.clear();
    return WithUnits(v, [&](const CUnitsView& units) {
        CChainClock clock;
        CHouseCharter charter;
        if (!GetChainClock(units, clock) || !units.Get(HouseCharterKey(nHouseID), charter)) {
            strReject = "token";
            return false;
        }
        const int64_t nNow = clock.nMonoTime;
        for (const uint256& id : choice.vTokenID) {
            const std::vector<unsigned char> vchContract(id.begin(), id.end());   // a native entry's contract: the id
            bool fEntry = false, fOld = false;
            for (size_t i = 0; i < charter.vToken.size(); i++) {
                const CCharterToken& t = charter.vToken[i];
                if (t.nChainID != CHARTER_CHAIN_NATIVE || t.vchContract != vchContract || !charter.Live(i, clock))
                    continue;
                fEntry = true;
                fOld = nNow - t.nAddedTime >= DEMAND_CHOICE_CHARTER_AGE_SECS;
            }
            CIssuedToken token;
            if (!fEntry || !units.Get(IssuedTokenKey(id), token) || token.nKind != choice.nKind) {
                strReject = "token";
                return false;
            }
            if (!fOld) {
                strReject = "young";
                return false;
            }
        }
        if (choice.nKind == ISSUED_KIND_USD_CENTS) {
            uint64_t nBid = 0, nAsk = 0;
            if (!HouseRateAt(units, nHouseID, (uint32_t)nHeight, nBid, nAsk, RATE_SERIES_USD) || nBid == 0) {
                strReject = "no-usd-rate";
                return false;
            }
        }
        return true;
    });
}

bool IssuedTokenForChecks(ReadView v, const uint256& tokenID, CIssuedToken& token)
{
    OpRead(OpReadKind::KEY, "IssuedTokenForChecks");
    return WithUnits(v, [&](const CUnitsView& units) { return units.Get(IssuedTokenKey(tokenID), token); });
}

bool IssuedFrozenForChecks(ReadView v, const uint256& txid, uint32_t n, uint64_t& nFrozen)
{
    OpRead(OpReadKind::INDEX, "IssuedFrozenForChecks");
    return WithUnits(v, [&](const CUnitsView& units) { return units.Get(IssuedFrozenKey(txid, n), nFrozen); });
}

bool DischargeTokenValueForChecks(const CTransaction& tx, uint32_t nOut, uint32_t nHouseID, const DemandTokenChoice& choice,
                                  uint32_t nDemandHeight, int nHeight, uint64_t& nTokenMg, std::string& strReject,
                                  DischargeTokenCache* pCache)
{
    OpRead(OpReadKind::INDEX, "DischargeTokenValueForChecks");
    nTokenMg = 0;
    strReject.clear();
    const CIssuedOut* p = FindIssuedOut(tx, nOut);
    if (!p)
        return true;
    // The holder's choice binds the token (draft 4 A): one it named, whose record is of the kind it named.
    auto fnToken = [&](DischargeTokenSeen& seen) {
        if (pCache) {
            const auto it = pCache->find(p->tokenID);
            if (it != pCache->end()) {
                seen = it->second;
                return seen.fFound;
            }
        }
        CIssuedToken token;
        seen.fFound = IssuedTokenForChecks(ReadView::BlockStart, p->tokenID, token);
        seen.nKind = token.nKind;
        seen.nIssuerHouseID = token.nIssuerHouseID;
        if (pCache)
            (*pCache)[p->tokenID] = seen;
        return seen.fFound;
    };
    DischargeTokenSeen token;
    if (!choice.IsSet() || !choice.Contains(p->tokenID) || !fnToken(token) || token.nKind != choice.nKind) {
        strReject = "token-not-chosen";
        return false;
    }
    // Never the house's own token. Never true today: CREATE refuses an issuer house (bad-issued-create-house), so every
    // token's nIssuerHouseID is 0; the rule stands for when houses issue.
    if (token.nIssuerHouseID != 0 && token.nIssuerHouseID == nHouseID) {
        strReject = "token-own";
        return false;
    }
    // Tokens pay only in the first hour (draft 4 B); after it the house pays sECX at the demand's recorded bid. A
    // missing past clock record (Unknown, refused as late) is recorded as damage by the read, and the scope's owner
    // discards the caller's verdict.
    if (!DemandTokenInTime(nDemandHeight, nHeight).ValueOr(false)) {
        strReject = "token-late";
        return false;
    }
    // Draft 4 A and H: a native entry's grams come from its kind, never a declared ratio. The annex's units are all
    // unfrozen (CheckIssuedShape) and at most MAX_MONEY.
    if (choice.nKind == ISSUED_KIND_GOLD_MG) {
        nTokenMg = p->nUnits;
    } else {
        const uint64_t nUsdBid = DemandUsdBidForChecks(ReadView::SoFar, nHouseID, nDemandHeight);   // cents per gram
        if (nUsdBid > 0)
            nTokenMg = (uint64_t)((unsigned __int128)p->nUnits * 1000 / nUsdBid);
    }
    return true;
}

bool DischargeTokenInputsUnfrozenForChecks(const CTransaction& tx,
                                           const std::function<bool(const COutPoint&, Coin&)>& fnGetCoin)
{
    OpRead(OpReadKind::INDEX, "DischargeTokenInputsUnfrozenForChecks");
    for (const CTxIn& in : tx.vin) {
        Coin coin;
        if (!fnGetCoin(in.prevout, coin) || !coin.fIssued)
            continue;
        uint64_t nFrozen = coin.nIssuedFrozen;
        IssuedFrozenForChecks(ReadView::BlockStart, in.prevout.hash, in.prevout.n, nFrozen);   // a record wins
        if (nFrozen != 0)
            return false;
    }
    return true;
}

bool HouseRateFreshForChecks(ReadView v, uint32_t nHouseID, int nHeight, int64_t nMaxAgeSecs)
{
    OpRead(OpReadKind::INDEX, "HouseRateFreshForChecks");
    if (g_nHouseRateTestOverride)
        return true;
    return WithUnits(v, [&](const CUnitsView& units) {
        CChainClock clock;
        return GetChainClock(units, clock) && HouseRateFresh(units, nHouseID, (uint32_t)nHeight, clock.nMonoTime, nMaxAgeSecs);
    });
}

bool HouseRateRecordForChecks(ReadView v, uint32_t nHouseID, CHouseRate& rate, uint8_t nSeries)
{
    OpRead(OpReadKind::INDEX, "HouseRateRecordForChecks");
    return WithUnits(v, [&](const CUnitsView& units) { return units.Get(HouseRateKey(nHouseID, nSeries), rate); });
}

bool HouseCharterForChecks(ReadView v, uint32_t nHouseID, CHouseCharter& charter)
{
    OpRead(OpReadKind::INDEX, "HouseCharterForChecks");
    return WithUnits(v, [&](const CUnitsView& units) { return units.Get(HouseCharterKey(nHouseID), charter); });
}

bool HouseVaultForChecks(ReadView v, uint32_t nHouseID, CHouseVault& vault)
{
    OpRead(OpReadKind::INDEX, "HouseVaultForChecks");
    return WithUnits(v, [&](const CUnitsView& units) { return units.Get(HouseVaultKey(nHouseID), vault); });
}

std::vector<CHouseVaultRemoved> HouseVaultRemovedForChecks(ReadView v, uint32_t nHouseID)
{
    OpRead(OpReadKind::SCAN, "HouseVaultRemovedForChecks");
    std::vector<CHouseVaultRemoved> vOut;
    WithUnits(v, [&](const CUnitsView& units) {
        const UnitsKey prefix = HouseVaultRemovedPrefix(nHouseID);
        for (const std::pair<UnitsKey, UnitsValue>& p : units.Scan(prefix, prefix, SIZE_MAX)) {
            CHouseVaultRemoved r;
            if (!DecodeUnitsValue(p.first, p.second, r))
                continue;   // recorded as damage: the caller's scope turns the read into Unknown
            vOut.push_back(r);   // keys end in the big-endian sequence, so the scan is oldest removal first
        }
        return true;
    });
    return vOut;
}

bool SwapRecordForChecks(ReadView v, const uint256& hashLock, CSwapRecord& rec)
{
    OpRead(OpReadKind::INDEX, "SwapRecordForChecks");
    return WithUnits(v, [&](const CUnitsView& units) { return units.Get(SwapKey(hashLock), rec); });
}

uint64_t HousePendingSwapUnitsForChecks(ReadView v, uint32_t nHouseID)
{
    OpRead(OpReadKind::INDEX, "HousePendingSwapUnitsForChecks");
    uint64_t n = 0;
    WithUnits(v, [&](const CUnitsView& units) { n = HousePendingSwapUnits(units, nHouseID); return true; });   // block start
    return n;
}

bool HouseCharterTokenForChecks(ReadView v, uint32_t nHouseID, uint64_t nChainID,
                                const std::vector<unsigned char>& vchContract, const CChainClock& now,
                                CCharterToken& token)
{
    OpRead(OpReadKind::INDEX, "HouseCharterTokenForChecks");
    return WithUnits(v, [&](const CUnitsView& units) {
        return HouseCharterTokenAt(units, nHouseID, nChainID, vchContract, now, token);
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

uint64_t SwapBidAtDeadlineForChecks(ReadView v, const CSwapRecord& r, uint32_t nHeight)
{
    OpRead(OpReadKind::INDEX, "SwapBidAtDeadlineForChecks");
    if (r.nBidT != 0)
        return r.nBidT;
    if (g_nHouseRateTestOverride)
        return g_nHouseRateTestOverride;
    uint64_t n = r.nBid0;
    WithUnits(v, [&](const CUnitsView& units) { n = HouseBidAtActive(units, r.nHouseID, r.nDeadlineActive, r.nBid0,
                                        Params().GetConsensus().GramAt(r.nDemandHeight).nSwapBidWindowSecs, nHeight); return true; });
    return n;
}

// ---- Clocks in time (GOLD_B.md §6) ----

static const int64_t CLOCK_BLOCK_SECS = 600;

namespace {
/** ClockBlocksForChecks' values for one OpMemoScope (consensus_ops.h: an outermost OpStages scope, ConnectBlock's tx loop,
 *  one mempool sweep), keyed on the units view the read goes through (ReadViewScope::Units(v); none: the DB at the tip)
 *  and the height. No clock record changes in that life: the chain clock's only writer, AdvanceChainClock, runs after
 *  the block's tx loop. Only intact values are kept: an Unknown (a missing past record, which records damage) is not,
 *  nor anything read while the scope holds damage, so every scope that reads a damaged record records it. Per thread,
 *  like the scope. */
struct ClockMemo {
    uint64_t nGen = 0;
    std::map<std::pair<const CUnitsView*, int>, int64_t> mapValue;
};
thread_local ClockMemo g_clockMemo;
std::atomic<uint64_t> g_nClockRecordReads{0};
} // namespace

uint64_t ClockRecordReadsForTest() { return g_nClockRecordReads; }

Readout<int64_t> ClockBlocksForChecks(ReadView v, int nHeight)
{
    OpRead(OpReadKind::INDEX, "ClockBlocksForChecks");
    if (nHeight <= 0)
        return Readout<int64_t>::Known(0);
    if (g_fClockIsHeightForTests || Params().GetConsensus().fClockIsHeight)
        return Readout<int64_t>::Known(nHeight);
    // Block h is judged on its PARENT's clock: the record of h - 1, which the mempool, the template
    // check and connect all have. The chain clock advances after a block's transactions.
    const int nAt = nHeight - 1;
    if (nAt <= 0)
        return Readout<int64_t>::Known(0);
    const uint64_t nGen = OpMemoGeneration();
    if (g_clockMemo.nGen != nGen) {
        g_clockMemo.mapValue.clear();
        g_clockMemo.nGen = nGen;
    }
    const std::pair<const CUnitsView*, int> key(ReadViewScope::Units(v), nHeight);
    if (nGen != 0) {
        const auto it = g_clockMemo.mapValue.find(key);
        if (it != g_clockMemo.mapValue.end()) {
            AssertLockHeld(cs_main);   // every memo scope runs under it
            return Readout<int64_t>::Known(it->second);
        }
    }
    g_nClockRecordReads++;
    int64_t nActive = -1;
    WithUnits(v, [&](const CUnitsView& units) {
        const ClockRecordRead r = ClockRecordAt(units, (uint32_t)nAt);
        if (r.state == ClockState::Known) {
            nActive = r.at.nActive;
            return true;
        }
        // A PAST height (at or below the clock's tip) without its record, or no chain clock once a block past genesis
        // has connected, means a damaged units DB; a window judged on a made-up clock could come out either way, so
        // fail closed (Unknown, with the damage the read recorded, which the scope's owner acts on). A height past the
        // tip (the mempool's next block, a wallet's payment margin) counts one clock block per block from the tip's
        // clock: a wallet pricing interest at tip + N keeps N clock blocks of margin, and a window judged early in the
        // mempool is judged again at connect.
        if (r.state == ClockState::Unknown) {
            nActive = -2;
            return false;
        }
        if (!r.fHaveChainClock)
            return false;
        const CChainClock& clock = r.clock;
        nActive = clock.nActiveTime + ((int64_t)nAt - (int64_t)clock.nHeight) * CLOCK_BLOCK_SECS;
        if (nActive < 0)
            nActive = 0;
        return true;
    });
    if (nActive == -2)
        return Readout<int64_t>::Unknown();   // a missing past record: never kept
    const int64_t nClock = nActive < 0 ? 0 : nActive / CLOCK_BLOCK_SECS;
    if (nGen != 0 && !DamageScope::PeekDamaged())
        g_clockMemo.mapValue.emplace(key, nClock);
    return Readout<int64_t>::Known(nClock);
}

namespace {
/** house.h's clock hook: the records are written only at a block's end, so SoFar is the block's start too. */
Readout<int64_t> ClockBlocksHook(int nHeight) { return ClockBlocksForChecks(ReadView::SoFar, nHeight); }
struct ClockHookInit {
    ClockHookInit() { g_fnClockAt = &ClockBlocksHook; }
} g_clockHookInit;
} // namespace

// ---- The waterfall (GOLD_B.md §6): pending swaps and shortfalls claim at the noteholders' rank ----

void SwapClaim(CUnitsView& units, const uint256& hashLock, bool fMergeClock)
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
            if (fMergeClock) {
                // From the family switch: its mg leaves the entries at its clock, in order and never below zero (one
                // entry holds every shortfall paid at that clock; a ledger written before the switch may hold several
                // there), so the entries at that clock drop by exactly its mg, the sum every reader takes with them.
                uint64_t nLeft = r.nShortfallMg;
                std::vector<std::pair<int64_t, uint64_t>> vKeep;
                vKeep.reserve(led.vEntry.size());
                for (const auto& e : led.vEntry) {
                    if (nLeft > 0 && e.first == r.nSettleClock) {
                        const uint64_t nTake = std::min(e.second, nLeft);
                        nLeft -= nTake;
                        if (e.second > nTake)
                            vKeep.emplace_back(e.first, e.second - nTake);
                        continue;
                    }
                    vKeep.push_back(e);
                }
                led.vEntry.swap(vKeep);
            } else {
                for (size_t i = 0; i < led.vEntry.size(); i++) {
                    if (led.vEntry[i].first == r.nSettleClock && led.vEntry[i].second == r.nShortfallMg) {
                        led.vEntry.erase(led.vEntry.begin() + i);
                        break;
                    }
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

namespace {
uint64_t LedgerLiveMg(const CShortfallLedger& led, int64_t nClockAt, int64_t nLapseClock)
{
    unsigned __int128 n = 0;
    for (const auto& e : led.vEntry)
        if (e.first <= nClockAt && e.first + nLapseClock >= nClockAt)
            n += e.second;
    return (uint64_t)std::min<unsigned __int128>(n, (unsigned __int128)MAX_MONEY);
}
ShortfallLedgerBlockScope* g_pShortfallLedgerBlock = nullptr;   // under cs_main, as the units views
} // namespace

uint64_t ShortfallLedgerEntries(const CUnitsView& units, uint32_t nHouseID)
{
    UnitsValue value;
    if (units.GetRawRecord(ShortfallLedgerKey(nHouseID), value) != ReadResult::Found)
        return 0;
    return value.size() / SHORTFALL_LEDGER_ENTRY_BYTES;
}

ShortfallLedgerSums::ShortfallLedgerSums(const CShortfallLedger& led)
{
    std::vector<std::pair<int64_t, uint64_t>> v(led.vEntry);
    std::stable_sort(v.begin(), v.end(), [](const std::pair<int64_t, uint64_t>& a,
                                            const std::pair<int64_t, uint64_t>& b) { return a.first < b.first; });
    vClock.reserve(v.size());
    vPrefix.reserve(v.size() + 1);
    vPrefix.push_back(0);
    for (const auto& e : v) {
        vClock.push_back(e.first);
        vPrefix.push_back(vPrefix.back() + e.second);
    }
}

uint64_t ShortfallLedgerSums::LiveMg(int64_t nClockAt, int64_t nLapseClock) const
{
    unsigned __int128 n = 0;
    if (vClock.empty())
        return 0;
    if (nLapseClock < 0 || nClockAt < std::numeric_limits<int64_t>::min() + nLapseClock ||
            vClock.back() > std::numeric_limits<int64_t>::max() - nLapseClock) {
        // Outside what the searches hold exactly: the walk, entry by entry (LedgerLiveMg's test)
        for (size_t i = 0; i < vClock.size(); i++)
            if (vClock[i] <= nClockAt && vClock[i] + nLapseClock >= nClockAt)
                n += vPrefix[i + 1] - vPrefix[i];
    } else {
        // e.first + nLapseClock >= nClockAt is e.first >= nClockAt - nLapseClock here (no term overflows)
        const size_t lo = std::lower_bound(vClock.begin(), vClock.end(), nClockAt - nLapseClock) - vClock.begin();
        const size_t hi = std::upper_bound(vClock.begin(), vClock.end(), nClockAt) - vClock.begin();
        if (hi > lo)
            n = vPrefix[hi] - vPrefix[lo];
    }
    return (uint64_t)std::min<unsigned __int128>(n, (unsigned __int128)MAX_MONEY);
}

ShortfallLedgerBlockScope::ShortfallLedgerBlockScope() : pPrev(g_pShortfallLedgerBlock)
{
    g_pShortfallLedgerBlock = this;
}
ShortfallLedgerBlockScope::~ShortfallLedgerBlockScope()
{
    g_pShortfallLedgerBlock = pPrev;
}
namespace {
std::atomic<uint64_t> g_nShortfallLedgerChargeMisses{0};
std::set<uint32_t> g_setShortfallLedgerMissLogged;   // under cs_main

void ShortfallLedgerChargeMiss(uint32_t nHouseID)
{
    g_nShortfallLedgerChargeMisses++;
    const std::string strMsg = strprintf("block cost: a block-start shortfall-ledger read of house %u, which the "
                                         "block's walk units didn't charge", nHouseID);
    if (g_fCheckStages) {
        LogPrintf("%s\n", strMsg);
        fprintf(stderr, "%s\n", strMsg.c_str());
        assert(!"a block-start shortfall-ledger read outside the block's charged houses (-checkstages)");
    }
    if (g_setShortfallLedgerMissLogged.size() < 4096 && g_setShortfallLedgerMissLogged.insert(nHouseID).second)
        LogPrintf("%s (logged once a house)\n", strMsg);
}
} // namespace

ShortfallLedgerChargedScope::ShortfallLedgerChargedScope(const std::set<uint32_t>* pCharged)
{
    if (g_pShortfallLedgerBlock) {
        pPrevCharged = g_pShortfallLedgerBlock->pCharged;
        g_pShortfallLedgerBlock->pCharged = pCharged;
    }
}
ShortfallLedgerChargedScope::~ShortfallLedgerChargedScope()
{
    if (g_pShortfallLedgerBlock)
        g_pShortfallLedgerBlock->pCharged = pPrevCharged;
}
uint64_t ShortfallLedgerChargeMisses()
{
    return g_nShortfallLedgerChargeMisses;
}

const ShortfallLedgerSums* ShortfallLedgerBlockScope::BlockStart(uint32_t nHouseID)
{
    ShortfallLedgerBlockScope* const p = g_pShortfallLedgerBlock;
    if (!p)
        return nullptr;
    AssertLockHeld(cs_main);
    if (p->pCharged && !p->pCharged->count(nHouseID))
        ShortfallLedgerChargeMiss(nHouseID);
    const CUnitsView* const pView = ReadViewScope::Units(ReadView::BlockStart);
    if (!pView)
        return nullptr;   // no block-start view open: nothing to key on
    if (!p->pView)
        p->pView = pView;
    else if (p->pView != pView)
        return nullptr;   // another view than the one its sums were read from
    auto it = p->mapSums.find(nHouseID);
    if (it == p->mapSums.end()) {
        if (DamageScope::PeekDamaged())
            return nullptr;   // the scope holds damage already: read, and record, uncached
        CShortfallLedger led;   // none stored: empty
        if (pView->GetRecord(ShortfallLedgerKey(nHouseID), led) == ReadResult::Unreadable)
            return nullptr;   // never kept: the caller reads it again, and records the damage again
        it = p->mapSums.emplace(nHouseID, ShortfallLedgerSums(led)).first;
    }
    return &it->second;
}
std::vector<uint32_t> ShortfallLedgerBlockScope::HousesRead()
{
    std::vector<uint32_t> v;
    if (g_pShortfallLedgerBlock)
        for (const auto& kv : g_pShortfallLedgerBlock->mapSums)
            v.push_back(kv.first);
    return v;
}

uint64_t HouseLiveShortfallMg(const CUnitsView& units, uint32_t nHouseID, int64_t nClockAt, int64_t nLapseClock)
{
    CShortfallLedger led;
    if (!units.Get(ShortfallLedgerKey(nHouseID), led))
        return 0;
    return LedgerLiveMg(led, nClockAt, nLapseClock);
}

uint64_t HouseLiveShortfallMgForChecks(ReadView v, uint32_t nHouseID, int64_t nClockAt, int64_t nLapseClock)
{
    OpRead(OpReadKind::SCAN, "HouseLiveShortfallMgForChecks");
    if (v == ReadView::BlockStart) {
        if (const ShortfallLedgerSums* pSums = ShortfallLedgerBlockScope::BlockStart(nHouseID))
            return pSums->LiveMg(nClockAt, nLapseClock);   // ConnectBlock: read once a house a block, summed by clock
    }
    uint64_t n = 0;
    WithUnits(v, [&](const CUnitsView& units) { n = HouseLiveShortfallMg(units, nHouseID, nClockAt, nLapseClock); return true; });   // block start
    return n;
}
