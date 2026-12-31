// Copyright (c) 2026 The FreeBank developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// FR-1 package 1, HOUSE-LIFECYCLE step L1a (gateway docs/freebank/fr1/lifecycle.md §5): the move of the house's
// failure dates to house_clock.h/.cpp is verbatim (refactor_checks.py moved). This is its backstop. house_clock_frozen.h
// holds every moved function exactly as it was before the move (refactor_checks.py frozenl1a regenerates it from that
// commit and fails on any difference), and each is run against the moved one:
//  - on random houses, at random heights and at the dates' edges, under the height clock and under a time clock that
//    is not the identity (note.cpp's clock mapping and S1X-41's region), comparing every result, every house a
//    transition leaves, and the clock records read (since step L1b as a set: the wrappers now go through one HouseClock,
//    which reads each record once and keeps it, so the repeats and the order inside min(silence, cap) are gone);
//  - with chosen clock records missing, so the damage path is compared too: the hook answers Unknown for them and
//    records the damage, as the server's clock reads do, and the comparison takes the read sequence, every value (the
//    Unknown reads folded by the moved code's ValueOr) and, after each, whether the open scope has seen damage;
//  - on built houses that reach the 14 lines testing's coverage check found the replay corpus doesn't run (note
//    2026-12-24-from-testing-fr1-package1-range-reply, numbered at master 187bf34f: house.cpp 415, 552, 568-570, 594,
//    633-636, 654 and note.cpp 317, 319-320). Here they are numbered as before the move, at the move's parent (after
//    DAMAGED, READ-VIEW and A2b): house.cpp 416, 561, 577-580, 604, 644-647, 665 and note.cpp 343 and 345-347 (A2b split
//    the two-part return: today's floor per window is 345-347, and its one-division branch, 348-349, runs through
//    NoteDemandInterestOwed, which every comparison also takes). Each case asserts the value only that line gives.

#include <test/house_clock_frozen.h>

#include <chainparams.h>
#include <consensus_ops.h>
#include <damage.h>
#include <deposit.h>
#include <house.h>
#include <issued.h>
#include <note.h>
#include <random.h>
#include <streams.h>
#include <test/test_bitcoin.h>
#include <utilstrencodings.h>
#include <validation.h>   // CLOCK_SEARCH_MAX_READS
#include <version.h>

#include <functional>
#include <map>
#include <set>
#include <string>
#include <vector>

#include <boost/test/unit_test.hpp>

namespace {

// The clock hook: records every height asked for, answers Unknown for the missing ones (recording the damage in the
// open scope first, as ClockBlocksForChecks does), and is either the height or a strictly increasing time clock
// (sparse then dense, with a jump), so every order between heights holds.
struct ClockProbe {
    bool fTime = false;
    std::set<int> setMissing;
    std::vector<int> vReads;
};
ClockProbe g_probe;

Readout<int64_t> ProbeClock(int nHeight)
{
    g_probe.vReads.push_back(nHeight);
    if (g_probe.setMissing.count(nHeight)) {
        DamageScope::Record("a test clock record");
        return Readout<int64_t>::Unknown();
    }
    if (!g_probe.fTime)
        return Readout<int64_t>::Known(nHeight);
    return Readout<int64_t>::Known((int64_t)nHeight + 3 * (nHeight / 7) + (nHeight > 60000 ? 2000 : 0));
}

struct ProbeScope {
    const ClockAtFn fnPrev;
    explicit ProbeScope(bool fTime) : fnPrev(g_fnClockAt)
    {
        g_probe = ClockProbe();
        g_probe.fTime = fTime;
        g_fnClockAt = &ProbeClock;
    }
    ~ProbeScope() { g_fnClockAt = fnPrev; }
};

// Every moved function, by pointer: the moved ones and their frozen copies.
struct ClockFns {
    uint32_t (*StressOrigin)(const CHouse&, int);
    uint32_t (*FailingEpisodeStart)(const CHouse&, int);
    uint64_t (*LateMoneyLookback)(uint32_t);
    bool (*PledgeCoinIsLate)(uint32_t, uint32_t, uint64_t);
    char (*EffectiveStatus)(const CHouse&, int);
    uint64_t (*CureWindow)(const CHouse&, uint32_t);
    uint32_t (*DeferSilence)(const CHouse&, int);
    uint32_t (*DeferCap)(const CHouse&, int);
    uint32_t (*DeferInsolvent)(const CHouse&, int);
    bool (*CollectionDone)(const CHouse&, int);
    uint32_t (*ClaimWindowCloses)(const CHouse&, int);
    bool (*Closed)(const CHouse&);
    uint32_t (*InsolventSince)(const CHouse&, int);
    void (*ProtestEpisodeStart)(CHouse&, uint32_t);
    bool (*LastEpisodeCureRuns)(const CHouse&, uint32_t);
    void (*RecordProtest)(CHouse&, uint32_t, uint32_t, uint32_t, bool);
    bool (*EpisodeCountersCurrent)(const CHouse&);
    void (*DischargeMaybeEndsEpisode)(CHouse&, uint32_t);
    bool (*ClaimOwedInLastEpisode)(const CHouse&, uint32_t);
    void (*AccrualWindow)(const CHouse&, uint32_t, uint32_t, uint32_t, uint32_t&, uint32_t&);
    CAmount (*DemandInterest)(const CHouse&, uint32_t, uint64_t, uint32_t, const Consensus::Params&);
    CAmount (*DemandInterestOwed)(const CHouse&, uint32_t, uint64_t, uint32_t, const Consensus::Params&, bool);
};

// The live readers take a house's header (CHouseHeader); the table calls them on whole houses.
static uint32_t L_StressOrigin(const CHouse& h, int n) { return HouseStressOrigin(h, n); }
static uint32_t L_FailingEpisodeStart(const CHouse& h, int n) { return HouseFailingEpisodeStart(h, n); }
static char L_EffectiveStatus(const CHouse& h, int n) { return HouseEffectiveStatus(h, n); }
static uint64_t L_CureWindow(const CHouse& h, uint32_t n) { return HouseCureWindow(h, n); }
static uint32_t L_DeferSilence(const CHouse& h, int n) { return HouseDeferSilenceInsolventHeight(h, n); }
static uint32_t L_DeferCap(const CHouse& h, int n) { return HouseDeferCapInsolventHeight(h, n); }
static uint32_t L_DeferInsolvent(const CHouse& h, int n) { return HouseDeferInsolventHeight(h, n); }
static bool L_CollectionDone(const CHouse& h, int n) { return HouseCollectionDone(h, n); }
static uint32_t L_ClaimWindowCloses(const CHouse& h, int n) { return HouseClaimWindowCloses(h, n); }
static uint32_t L_InsolventSince(const CHouse& h, int n) { return HouseInsolventSince(h, n); }
static bool L_LastEpisodeCureRuns(const CHouse& h, uint32_t n) { return HouseLastEpisodeCureRuns(h, n); }
static bool L_EpisodeCountersCurrent(const CHouse& h) { return HouseEpisodeCountersCurrent(h); }
static bool L_ClaimOwedInLastEpisode(const CHouse& h, uint32_t n) { return HouseClaimOwedInLastEpisode(h, n); }
static void L_AccrualWindow(const CHouse& h, uint32_t a, uint32_t b, uint32_t c, uint32_t& s, uint32_t& e)
{
    NoteDemandAccrualWindow(h, a, b, c, s, e);
}
static CAmount L_DemandInterest(const CHouse& h, uint32_t a, uint64_t b, uint32_t c, const Consensus::Params& p)
{
    return NoteDemandInterest(h, a, b, c, p);
}
static CAmount L_DemandInterestOwed(const CHouse& h, uint32_t a, uint64_t b, uint32_t c, const Consensus::Params& p,
                                    bool f)
{
    return NoteDemandInterestOwed(h, a, b, c, p, f);
}

// The table's form: the record's lapse is the protest's own height (the table compares below the family rules' switch,
// where it isn't written).
static void L_RecordProtest(CHouse& h, uint32_t nHeight, uint32_t nMarks, uint32_t nDemand, bool fOwed)
{
    HouseRecordProtest(h, nHeight, nMarks, nDemand, nHeight, fOwed);
}

const ClockFns LIVE = {
    &L_StressOrigin, &L_FailingEpisodeStart, &HouseLateMoneyLookback, &HousePledgeCoinIsLate,
    &L_EffectiveStatus, &L_CureWindow, &L_DeferSilence, &L_DeferCap,
    &L_DeferInsolvent, &L_CollectionDone, &L_ClaimWindowCloses, &HouseClosed, &L_InsolventSince,
    &HouseProtestEpisodeStart, &L_LastEpisodeCureRuns, &L_RecordProtest, &L_EpisodeCountersCurrent,
    &HouseDischargeMaybeEndsEpisode, &L_ClaimOwedInLastEpisode, &L_AccrualWindow, &L_DemandInterest,
    &L_DemandInterestOwed};
const ClockFns FROZEN = {
    &F_HouseStressOrigin, &F_HouseFailingEpisodeStart, &F_HouseLateMoneyLookback, &F_HousePledgeCoinIsLate,
    &F_HouseEffectiveStatus, &F_HouseCureWindow, &F_HouseDeferSilenceInsolventHeight, &F_HouseDeferCapInsolventHeight,
    &F_HouseDeferInsolventHeight, &F_HouseCollectionDone, &F_HouseClaimWindowCloses, &F_HouseClosed,
    &F_HouseInsolventSince, &F_HouseProtestEpisodeStart, &F_HouseLastEpisodeCureRuns, &F_HouseRecordProtest,
    &F_HouseEpisodeCountersCurrent, &F_HouseDischargeMaybeEndsEpisode, &F_HouseClaimOwedInLastEpisode,
    &F_NoteDemandAccrualWindow, &F_NoteDemandInterest, &F_NoteDemandInterestOwed};

// The other inputs one comparison takes besides the house and the height.
struct Extra {
    uint32_t nCoin = 0, nLapse = 0, nMarks = 1, nDemand = 0, nDemandTag = 0, nPay = 0;
    bool fOwed = false;
    uint64_t nUnits = 0;
};

std::string Bytes(const CHouse& house)
{
    CDataStream ss(SER_DISK, CLIENT_VERSION);
    ss << house;
    return std::string(ss.begin(), ss.end());
}

struct Outputs {
    std::vector<int64_t> vValue;
    std::vector<bool> vDamaged;   // after each value: has the run's scope seen a damaged record yet?
    std::vector<std::string> vHouse;
    std::vector<int> vReads;
    bool fDamaged = false;        // the scope's verdict at the end, as its owner would consult it
    bool operator==(const Outputs& o) const
    {
        return vValue == o.vValue && vDamaged == o.vDamaged && vHouse == o.vHouse &&
               std::set<int>(vReads.begin(), vReads.end()) == std::set<int>(o.vReads.begin(), o.vReads.end()) &&
               fDamaged == o.fDamaged;
    }
};

Outputs Run(const ClockFns& f, const CHouse& house, int h, const Extra& x, const Consensus::Params& consensus)
{
    g_probe.vReads.clear();
    Outputs out;
    // Each run is one owner's scope, as a check path opens one: a missing record's damage lands here, never in the
    // other side's run.
    DamageScope scope(DamagePath::Display);
    auto put = [&out](int64_t v) {
        out.vValue.push_back(v);
        out.vDamaged.push_back(DamageScope::PeekDamaged());
    };
    const uint32_t uh = h < 0 ? 0 : (uint32_t)h;
    put(f.StressOrigin(house, h));
    const uint32_t nS = f.FailingEpisodeStart(house, h);
    put(nS);
    const uint64_t nL = f.LateMoneyLookback(nS);
    put((int64_t)nL);
    put(f.PledgeCoinIsLate(x.nCoin, nS, nL));
    put(f.EffectiveStatus(house, h));
    put((int64_t)f.CureWindow(house, f.StressOrigin(house, h)));
    put(f.DeferSilence(house, h));
    put(f.DeferSilence(house, -1));
    put(f.DeferCap(house, h));
    put(f.DeferCap(house, -1));
    put(f.DeferInsolvent(house, h));
    put(f.DeferInsolvent(house, -1));
    put(f.CollectionDone(house, h));
    put(f.ClaimWindowCloses(house, h));
    put(f.Closed(house));
    put(f.InsolventSince(house, h));
    put(f.LastEpisodeCureRuns(house, uh));
    put(f.EpisodeCountersCurrent(house));
    put(f.ClaimOwedInLastEpisode(house, x.nLapse));
    CHouse a = house, b = house, c = house;
    f.ProtestEpisodeStart(a, uh);
    f.RecordProtest(b, uh, x.nMarks, x.nDemand, x.fOwed);
    f.DischargeMaybeEndsEpisode(c, uh);
    out.vHouse = {Bytes(a), Bytes(b), Bytes(c)};
    uint32_t nStart = 0, nEnd = 0;
    f.AccrualWindow(house, x.nDemandTag, x.nPay, consensus.nDemandWindow, nStart, nEnd);
    put(nStart);
    put(nEnd);
    put(f.DemandInterest(house, x.nDemandTag, x.nUnits, x.nPay, consensus));
    put(f.DemandInterestOwed(house, x.nDemandTag, x.nUnits, x.nPay, consensus, false));
    put(f.DemandInterestOwed(house, x.nDemandTag, x.nUnits, x.nPay, consensus, true));
    out.vReads = g_probe.vReads;
    out.fDamaged = scope.Damaged();
    return out;
}

// The moved functions against the frozen ones on (house, h, x), under the probe as it stands. *pfDamaged: whether the
// frozen side's scope saw a damaged record.
bool Same(const CHouse& house, int h, const Extra& x, const Consensus::Params& consensus, const std::string& strWhat,
          bool* pfDamaged = nullptr)
{
    const Outputs live = Run(LIVE, house, h, x, consensus);
    const Outputs frozen = Run(FROZEN, house, h, x, consensus);
    const bool f = live == frozen;
    BOOST_CHECK_MESSAGE(f, strWhat << " at h=" << h << (g_probe.fTime ? " (time clock)" : " (height clock)")
                                   << ": the moved functions differ from the frozen copies");
    if (pfDamaged)
        *pfDamaged = frozen.fDamaged;
    return f;
}

// Under each clock: the comparison clean, and again with up to two of the clock records it read missing.
void SameUnderBothClocks(const CHouse& house, const std::vector<int>& vHeights, const Extra& x,
                         const Consensus::Params& consensus, const std::string& strWhat, FastRandomContext* pRng)
{
    for (bool fTime : {false, true}) {
        ProbeScope scope(fTime);
        for (int h : vHeights) {
            g_probe.setMissing.clear();
            Same(house, h, x, consensus, strWhat);
            if (!pRng)
                continue;
            std::vector<int> vRead;
            for (int r : g_probe.vReads)
                if (r > 0)
                    vRead.push_back(r);
            if (vRead.empty())
                continue;
            for (int k = 0; k < 2; k++)
                g_probe.setMissing.insert(vRead[pRng->randrange(vRead.size())]);
            // The missing heights were read on the clean run, and the run is the same up to the first of them, so the
            // damage path is always reached here: Unknown read, damage recorded.
            bool fDamaged = false;
            Same(house, h, x, consensus, strWhat + " (records missing)", &fDamaged);
            BOOST_CHECK_MESSAGE(fDamaged, strWhat << " at h=" << h << ": a missing clock record was read without the damage recorded");
        }
    }
}

uint32_t Maybe(FastRandomContext& r, uint32_t nBase, uint32_t nSpan, int nPercent)
{
    if ((int)r.randrange(100) >= nPercent)
        return 0;
    return nBase + (uint32_t)r.randrange(nSpan);
}

CHouse RandomHouse(FastRandomContext& r, uint32_t B)
{
    const uint32_t W = HOUSE_STRESSED_WINDOW;
    CHouse h;
    h.nHouseID = 1;
    const int nStatus = (int)r.randrange(10);
    h.status = nStatus < 7 ? HOUSE_STATUS_OPEN : nStatus < 9 ? HOUSE_STATUS_INSOLVENT : HOUSE_STATUS_WOUNDDOWN;
    h.nLastAttestHeight = B + (uint32_t)r.randrange(2 * W);
    h.nStressSinceHeight = Maybe(r, B, 2 * W, 30);
    h.nNoCureHeight = Maybe(r, B, 2 * W, 15);
    h.nDeferInvokedHeight = Maybe(r, B, 2 * W, 35);
    h.nDeferEndedHeight = Maybe(r, B, 3 * W, 40);
    h.nProtestOpen = r.randbool() ? 0 : 1 + (uint32_t)r.randrange(3);
    h.nProtestHeight = Maybe(r, B, 2 * W, 70);
    h.nProtestDemandHeight = h.nProtestHeight ? h.nProtestHeight - (uint32_t)r.randrange(std::min<uint32_t>(h.nProtestHeight, 50)) : 0;
    h.nCureLeft = Maybe(r, 1, W, 30);
    h.nEpisodeEndHeight = Maybe(r, B, 3 * W, 40);
    h.nEpisodeAnchor = r.randbool() ? h.nProtestHeight : Maybe(r, B, 2 * W, 50);
    h.nEpisodeDeferBlocks = (uint32_t)r.randrange(Params().GetConsensus().nSuspensionCap + 100);
    h.fDeferInEpisode = r.randbool();
    h.fEpisodeFloorUsed = r.randbool();
    h.nInsolventHeight = Maybe(r, B, 2 * W, 50);
    h.nLoanBookFace = r.randbool() ? 0 : 1 + r.randrange(100000);
    const int nPartners = (int)r.randrange(4);
    for (int p = 0; p < nPartners; p++) {
        HousePartner partner;
        const int s = (int)r.randrange(3);
        partner.status = s == 0 ? HOUSE_PARTNER_ACTIVE : s == 1 ? HOUSE_PARTNER_TAIL : HOUSE_PARTNER_SETTLED;
        h.vPartner.Add(partner);
    }
    return h;
}

Extra RandomExtra(FastRandomContext& r, uint32_t B)
{
    const uint32_t W = HOUSE_STRESSED_WINDOW;
    Extra x;
    x.nCoin = B + (uint32_t)r.randrange(3 * W);
    x.nLapse = B + (uint32_t)r.randrange(3 * W);
    x.nMarks = 1 + (uint32_t)r.randrange(3);
    x.nDemand = B + (uint32_t)r.randrange(2 * W);
    x.fOwed = r.randbool();
    static const uint32_t TAGS[] = {0, NOTE_DEMAND_PREAUTH_BIT, NOTE_DEMAND_PREAUTH_BIT | NOTE_DEMAND_QUEUE_BIT,
                                    NOTE_DEMAND_PROTESTED_BIT, NOTE_DEMAND_PREAUTH_BIT | NOTE_DEMAND_PROTESTED_BIT};
    const uint32_t nDemandHeight = r.randrange(8) == 0 ? 0 : B + (uint32_t)r.randrange(2 * W);
    x.nDemandTag = TAGS[r.randrange(5)] | nDemandHeight;
    x.nPay = B + (uint32_t)r.randrange(4 * W);
    x.nUnits = 1 + r.randrange(1000000000);
    return x;
}

// The dates a house has, read from the frozen copies at a far height: the comparison runs at each, one below and one
// above, besides random heights.
std::vector<int> EdgeHeights(const CHouse& house, FastRandomContext& r, uint32_t B)
{
    const int nFar = (int)B + 20 * (int)HOUSE_STRESSED_WINDOW + 200000;
    std::vector<int> v = {-1, 0, (int)B + (int)r.randrange(4 * HOUSE_STRESSED_WINDOW)};
    std::vector<uint32_t> vDate = {F_HouseInsolventSince(house, nFar), F_HouseDeferInsolventHeight(house, nFar),
                                   F_HouseClaimWindowCloses(house, nFar), house.nNoCureHeight};
    for (uint32_t d : vDate)
        if (d != 0 && d < (uint32_t)nFar)
            for (int k : {-1, 0, 1})
                v.push_back((int)d + k);
    return v;
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(house_clock_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(l1a_moved_functions_match_their_frozen_copies)
{
    FastRandomContext r(uint256S("11a"));
    const Consensus::Params& consensus = Params().GetConsensus();
    for (int i = 0; i < 1500; i++) {
        const uint32_t B = 1000 + (uint32_t)r.randrange(50000);
        const CHouse house = RandomHouse(r, B);
        const Extra x = RandomExtra(r, B);
        std::vector<int> vHeights;
        {
            ProbeScope scope(false);
            vHeights = EdgeHeights(house, r, B);
        }
        SameUnderBothClocks(house, vHeights, x, consensus, "random house " + std::to_string(i), &r);
    }
}

// The 14 lines, as numbered before the move. Each built house is compared under both clocks, and the value only that
// line gives is asserted under each.
BOOST_AUTO_TEST_CASE(l1a_reaches_the_lines_the_replay_does_not)
{
    const Consensus::Params& consensus = Params().GetConsensus();
    const uint32_t W = HOUSE_STRESSED_WINDOW;
    const Extra x0 = Extra();
    for (bool fTime : {false, true}) {
        const std::string strClock = fTime ? " (time clock)" : " (height clock)";
        auto deadline = [&](uint32_t nStart, uint64_t nSpan) {
            ProbeScope scope(fTime);
            return ClockDeadlineHeight(nStart, nSpan, 1000000).Value();
        };
        auto same = [&](const CHouse& house, const std::vector<int>& vHeights, const Extra& x, const std::string& s) {
            ProbeScope scope(fTime);
            for (int h : vHeights)
                Same(house, h, x, consensus, s + strClock);
        };

        // house.cpp:416, HouseCureWindow's re-arm (return house.nCureLeft): a protest live, a recovery after it, k
        // left. Read through HouseEffectiveStatus and HouseInsolventSince at the re-armed cure's end -1, 0, +1, and
        // with nCureLeft 0 (the full window's arm).
        {
            CHouse house;
            house.nProtestOpen = 1;
            house.nProtestHeight = 5000;
            house.nDeferEndedHeight = 6000;
            house.nCureLeft = 300;
            const uint32_t d = deadline(6000, 300);
            {
                ProbeScope scope(fTime);
                BOOST_CHECK_EQUAL(HouseStressOrigin(house, 6100), 6000U);
                BOOST_CHECK_EQUAL(HouseCureWindow(house, 6000), 300U);   // :416
                BOOST_CHECK_EQUAL(HouseEffectiveStatus(house, (int)d - 1), HOUSE_STATUS_STRESSED);
                BOOST_CHECK_EQUAL(HouseEffectiveStatus(house, (int)d), HOUSE_STATUS_INSOLVENT);
                BOOST_CHECK_EQUAL(HouseInsolventSince(house, (int)d + 1), d);
            }
            if (!fTime)
                BOOST_CHECK_EQUAL(d, 6300U);
            same(house, {(int)d - 1, (int)d, (int)d + 1}, x0, ":416 re-armed cure");
            CHouse full = house;
            full.nCureLeft = 0;
            const uint32_t dFull = deadline(6000, W);
            {
                ProbeScope scope(fTime);
                BOOST_CHECK_EQUAL(HouseCureWindow(full, 6000), (uint64_t)W);
                BOOST_CHECK_EQUAL(HouseInsolventSince(full, (int)dFull), dFull);
            }
            same(full, {(int)dFull - 1, (int)dFull, (int)dFull + 1}, x0, ":416 full window");
        }

        // house.cpp:561, HouseWindowE's fallback (return house.nInsolventHeight): stored 'i' with no origin left, so
        // HouseInsolventSince returns 0. Read through HouseCollectionDone and HouseClaimWindowCloses.
        {
            CHouse house;
            house.status = HOUSE_STATUS_INSOLVENT;
            house.nInsolventHeight = 7000;
            const uint32_t dClose = deadline(7000, consensus.nInsolventClaimWindow);
            {
                ProbeScope scope(fTime);
                BOOST_CHECK_EQUAL(HouseInsolventSince(house, 8000), 0U);
                BOOST_CHECK_EQUAL(HouseClaimWindowCloses(house, 8000), ClockDeadlineHeight(7000, consensus.nInsolventClaimWindow, 8000).Value());
                BOOST_CHECK_EQUAL(HouseClaimWindowCloses(house, (int)dClose + 5), dClose);   // :561
                BOOST_CHECK(HouseCollectionDone(house, 8000));   // an empty book: at once
            }
            if (!fTime)
                BOOST_CHECK_EQUAL(dClose, 7000 + consensus.nInsolventClaimWindow);
            same(house, {7999, 8000, (int)dClose, (int)dClose + 5}, x0, ":561 stored 'i'");
        }

        // house.cpp:577-580, HouseCollectionDone with a bill still in the book: an insolvent house by each route, at
        // E + nCollectWindow + nCollectBackstop -1, 0 and +1; and at nHeight < 0 (the stored-'i' route).
        {
            const uint64_t nSpan = (uint64_t)consensus.nCollectWindow + consensus.nCollectBackstop;
            CHouse noCure;
            noCure.nNoCureHeight = 4000;
            CHouse defer;
            defer.nDeferInvokedHeight = 4000;
            defer.nLastAttestHeight = 4000;
            CHouse cure;
            cure.nProtestOpen = 1;
            cure.nProtestHeight = 4000;
            CHouse stored;
            stored.status = HOUSE_STATUS_INSOLVENT;
            stored.nInsolventHeight = 4000;
            int nRoute = 0;
            for (CHouse house : {noCure, defer, cure, stored}) {
                house.nLoanBookFace = 5000;
                uint32_t E;
                {
                    ProbeScope scope(fTime);
                    E = house.status == HOUSE_STATUS_INSOLVENT ? house.nInsolventHeight : HouseInsolventSince(house, 1000000);
                }
                BOOST_REQUIRE(E != 0);
                const uint32_t d = deadline(E, nSpan);
                const std::string s = ":577-580 route " + std::to_string(nRoute++);
                {
                    ProbeScope scope(fTime);
                    BOOST_CHECK_MESSAGE(!HouseCollectionDone(house, (int)d - 1), s + strClock);
                    BOOST_CHECK_MESSAGE(HouseCollectionDone(house, (int)d), s + strClock);
                    BOOST_CHECK_MESSAGE(HouseCollectionDone(house, (int)d + 1), s + strClock);
                    BOOST_CHECK_MESSAGE(!HouseCollectionDone(house, -1), s + strClock);
                }
                same(house, {-1, (int)d - 1, (int)d, (int)d + 1}, x0, s);
            }
        }

        // house.cpp:604, HouseInsolventSince's return 0: a wound-down house, and an Open, a Stressed and a Deferred one.
        {
            CHouse wound;
            wound.status = HOUSE_STATUS_WOUNDDOWN;
            wound.nNoCureHeight = 100;   // insolvent by its fields, but wound down
            CHouse open;
            CHouse stressed;
            stressed.nProtestOpen = 1;
            stressed.nProtestHeight = 4000;
            CHouse deferred;
            deferred.nDeferInvokedHeight = 4000;
            deferred.nLastAttestHeight = 4000;
            const int h = 4010;
            {
                ProbeScope scope(fTime);
                BOOST_CHECK_EQUAL(HouseEffectiveStatus(open, h), HOUSE_STATUS_OPEN);
                BOOST_CHECK_EQUAL(HouseEffectiveStatus(stressed, h), HOUSE_STATUS_STRESSED);
                BOOST_CHECK_EQUAL(HouseEffectiveStatus(deferred, h), HOUSE_STATUS_DEFERRED);
                for (const CHouse& house : {wound, open, stressed, deferred})
                    BOOST_CHECK_EQUAL(HouseInsolventSince(house, h), 0U);   // :604
            }
            for (const CHouse& house : {wound, open, stressed, deferred})
                same(house, {h}, x0, ":604");
        }

        // house.cpp:644-647, HouseLastEpisodeCureRuns past its early return: an ended episode at h inside its cure, at
        // its end and after; discharge-ended without and with an in-episode re-arm, and recovery-ended.
        {
            CHouse plain;
            plain.nProtestHeight = 5000;
            plain.nEpisodeEndHeight = 5100;
            CHouse rearmed = plain;
            rearmed.nDeferEndedHeight = 5050;
            rearmed.nCureLeft = 200;
            CHouse recovered = plain;
            recovered.nDeferEndedHeight = 5100;   // the recovery ended the episode
            int nCase = 0;
            for (const CHouse& house : {plain, rearmed, recovered}) {
                uint32_t nOrigin, d;
                {
                    ProbeScope scope(fTime);
                    CHouse cont = house;
                    cont.nProtestOpen = 1;
                    nOrigin = HouseStressOrigin(cont, 5200);
                    d = ClockDeadlineHeight(nOrigin, HouseCureWindow(cont, nOrigin), 1000000).Value();
                }
                const std::string s = ":644-647 case " + std::to_string(nCase++);
                {
                    ProbeScope scope(fTime);
                    BOOST_CHECK_MESSAGE(HouseLastEpisodeCureRuns(house, nOrigin + 1), s + strClock);
                    BOOST_CHECK_MESSAGE(HouseLastEpisodeCureRuns(house, d - 1), s + strClock);
                    BOOST_CHECK_MESSAGE(!HouseLastEpisodeCureRuns(house, d), s + strClock);
                    BOOST_CHECK_MESSAGE(!HouseLastEpisodeCureRuns(house, d + 1), s + strClock);
                }
                same(house, {(int)nOrigin + 1, (int)d - 1, (int)d, (int)d + 1}, x0, s);
            }
        }

        // house.cpp:665 (house.nProtestHeight = nHeight): a fresh protest, and a live episode with the new protest
        // below its height (a built house: heights only rise on chain) and above it.
        {
            ProbeScope scope(fTime);
            CHouse fresh;
            HouseRecordProtest(fresh, 6000, 1, 5990, 6000, false);
            BOOST_CHECK_EQUAL(fresh.nProtestHeight, 6000U);   // :665, fresh
            CHouse live;
            live.nProtestOpen = 1;
            live.nProtestHeight = 6000;
            live.nProtestDemandHeight = 5990;
            CHouse below = live;
            HouseRecordProtest(below, 5500, 1, 5480, 5500, false);
            BOOST_CHECK_EQUAL(below.nProtestHeight, 5500U);   // :665, sticky-earliest
            BOOST_CHECK_EQUAL(below.nProtestOpen, 2U);
            CHouse above = live;
            HouseRecordProtest(above, 6500, 1, 6490, 6500, false);
            BOOST_CHECK_EQUAL(above.nProtestHeight, 6000U);
            Extra x;
            x.nDemand = 5480;
            for (int h : {5500, 6000, 6500}) {
                Same(CHouse(), h, x, consensus, ":665 fresh" + strClock);
                Same(live, h, x, consensus, ":665 live" + strClock);
            }
        }

        // note.cpp:343 (the re-suspension condition) and :345-347 (its two-part return): a queue demand accruing from
        // the demand D, a reopen E >= D, an open gap longer than W, a re-suspension I > E + W and payment after I, with
        // nStart < E + W: all seven terms true. Then each term false once with the rest true. The last (nStart < E + W)
        // can only be false with the rest true when W is 0 and D = E, so that case runs with nDemandWindow 0.
        {
            const uint32_t nW = consensus.nDemandWindow;
            const uint64_t nUnits = 1000000000;
            struct Case { const char* what; uint32_t D, E, I, nPay, nTagBits, nW; bool fSplit; };
            const uint32_t D = 1000, E = 2000, I = E + nW + 500, P = I + 300;
            const std::vector<Case> vCase = {
                {"all seven true", D, E, I, P, 0, nW, true},
                {"I = 0", D, E, 0, P, 0, nW, false},
                {"E = 0", D, 0, I, P, 0, nW, false},
                {"E < D", D, D - 1, I, P, 0, nW, false},
                {"a formal demand (from the lapse)", D, E, I, P, NOTE_DEMAND_PREAUTH_BIT, nW, false},
                {"I <= E + W", D, E, E + 1, P, 0, nW, false},
                {"I >= payment", D, E, I, I, 0, nW, false},
                {"nStart >= E + W (W 0, D = E)", E, E, E + 500, E + 800, 0, 0, false},
            };
            ProbeScope scope(fTime);
            for (const Case& c : vCase) {
                Consensus::Params params = consensus;
                params.nDemandWindow = c.nW;
                CHouse house;
                house.nDeferEndedHeight = c.E;
                house.nDeferInvokedHeight = c.I;
                const uint32_t nTag = c.nTagBits | c.D;
                const CAmount n = NoteDemandInterest(house, nTag, nUnits, c.nPay, params);
                // The two-part sum, in clock blocks as NoteDemandInterest reads them.
                auto clk = [](uint32_t h) { const int64_t v = ClockAtHeight((int)h).Value(); return v <= 0 ? 0U : (uint32_t)v; };
                const uint32_t nCap = clk(c.E) + c.nW;
                const CAmount nSplit = NoteDeferralInterest(nUnits, clk(c.D), nCap, params.vDeferInterestSchedule) +
                                       NoteDeferralInterest(nUnits, clk(c.I), clk(c.nPay), params.vDeferInterestSchedule);
                BOOST_CHECK_MESSAGE((n == nSplit) == c.fSplit,
                                    std::string("note.cpp:343-347 ") + c.what + strClock + ": " + std::to_string(n) +
                                    " against the split sum " + std::to_string(nSplit));
                Extra x;
                x.nDemandTag = nTag;
                x.nPay = c.nPay;
                x.nUnits = nUnits;
                Same(house, (int)c.nPay, x, params, std::string("note.cpp:343-347 ") + c.what + strClock);
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// Step L1b (lifecycle.md §5): one HouseClock per op. Today's call sites, copied below from 332399a4 with only their
// units-DB reads made parameters (T_...), against the same sites as they now read (N_..., the code in
// validation_*.cpp), op path by op path: with no damaged record, the same verdict, the same values passed on and the
// same set of clock records read; with records missing, damage recorded on both sides or neither. A status-only
// refusal at a stored-'i' house with E's records missing therefore records nothing, as before.
// ---------------------------------------------------------------------------------------------------------------------
namespace {

const Consensus::Params& Cons() { return Params().GetConsensus(); }

/** ClockActiveOfBlockForChecks through the probe: the active time the block at nHeight was judged on, the clock record
 *  below it in 600-second clock blocks. A missing record answers Unknown with the damage recorded. */
Readout<int64_t> ProbeActiveOf(uint32_t nHeight)
{
    if (nHeight <= 1)
        return Readout<int64_t>::Known(0);
    const Readout<int64_t> r = ClockAtHeight((int)nHeight - 1);
    return r.IsKnown() ? Readout<int64_t>::Known(r.Value() * 600) : Readout<int64_t>::Unknown();
}

std::string S(int64_t n) { return std::to_string(n); }

// validation_credit.cpp:553-565 at 332399a4 (InsolvencySwapsSettled), the pending units a parameter.
bool T_InsolvencySwapsSettled(const CHouse& house, int nHeight, uint64_t nPending)
{
    if (nPending == 0)
        return true;
    const uint32_t nE = F_HouseInsolventSince(house, nHeight);
    if (nE == 0)
        return true;
    const Consensus::GramParams& gp = Params().GetConsensus().GramAt((int)nE);
    const int64_t nDeadlineClock = ((int64_t)gp.nSwapDeadlineSecs + 599) / 600;
    return ClockSince(nE, nHeight).ValueOr(CLOCK_IF_UNKNOWN) > nDeadlineClock;
}

// MaterializeInsolvencyUncached's clock reads at 332399a4 (validation_credit.cpp:694-715): E, S, the anchor and its clock.
std::string T_Materialize(const CHouse& house, int nHeight)
{
    const uint32_t nE = F_HouseInsolventSince(house, nHeight);
    const uint32_t nEpisodeStart = F_HouseFailingEpisodeStart(house, nHeight);
    const int nAnchor = nE ? (int)nE : nHeight;
    return " materialize a=" + S(nAnchor) + " c=" + S(ClockAtHeight(nAnchor).ValueOr(CLOCK_IF_UNKNOWN)) +
           " s=" + S(nEpisodeStart);
}
std::string N_Materialize(const CHouse& house, const HouseClock& hclock, int nHeight)
{
    const int nAnchor = HouseFailureAnchor(hclock).ValueOr(ANCHOR_IF_UNKNOWN);
    const uint32_t nEpisodeStart = HouseFailingEpisodeStart(house, nHeight);
    return " materialize a=" + S(nAnchor) + " c=" + S(ClockAtHeight(nAnchor).ValueOr(CLOCK_IF_UNKNOWN)) +
           " s=" + S(nEpisodeStart);
}

// The waterfall ops' clock reads at 332399a4, each in its order: 0 note CLAIM (validation_note.cpp:1151-1176) and
// deposit CLAIM (validation_deposit.cpp:631-667, the same reads), 1 token COLLECT (validation_token.cpp:322-342),
// 2 SWAP_CLAIM (validation_note.cpp:238-270, a paid swap's shortfall), 3 CLOSE (validation_house.cpp:511-531), 4 the
// partners' settle (validation_house.cpp:602-654, the shortfall ledger empty).
std::string T_Waterfall(int nOp, const CHouse& house, int nHeight, uint64_t nPending)
{
    std::string out;
    if (nOp == 1) {
        const uint32_t nE = F_HouseInsolventSince(house, nHeight);
        if (nE == 0)
            return "not-insolvent";
        if ((uint32_t)nHeight < ClockDeadlineHeight(nE, Cons().nTokenClaimWindow, nHeight).ValueOr(DEADLINE_IF_UNKNOWN))
            return "window-open";
    } else {
        if (F_HouseEffectiveStatus(house, nHeight) != HOUSE_STATUS_INSOLVENT)
            return "not-insolvent";
        if (nOp == 4) {
            const uint32_t nEs = F_HouseInsolventSince(house, nHeight);
            if (nPending != 0)
                return "swaps-outstanding";
            out += " lapse-clock=" + S(ClockAtHeight(nEs ? (int)nEs : nHeight).ValueOr(CLOCK_IF_UNKNOWN));
        }
    }
    if (F_HouseClosed(house) && nOp != 4)
        return "closed";
    if (nOp == 3) {
        const uint32_t nCloses = F_HouseClaimWindowCloses(house, nHeight);
        if (nCloses == 0 || nHeight < 0 || (uint32_t)nHeight < nCloses)
            return "window-open";
    }
    if (!F_HouseCollectionDone(house, nHeight))
        return "collecting" + out;
    if (nOp == 2) {
        const uint32_t nE = F_HouseInsolventSince(house, nHeight);
        out += " shortfall-clock=" + S(ClockAtHeight(nE ? (int)nE : nHeight).ValueOr(CLOCK_IF_UNKNOWN));
    }
    if ((nOp == 3 || nOp == 4) && house.nLoanBookFace != 0)
        return "book-open" + out;
    if (house.status != HOUSE_STATUS_INSOLVENT) {
        if (!T_InsolvencySwapsSettled(house, nHeight, nPending))
            return "swaps-pending" + out;
        out += T_Materialize(house, nHeight);
    }
    return "ok" + out;
}
std::string N_Waterfall(int nOp, const CHouse& house, int nHeight, uint64_t nPending)
{
    std::string out;
    const HouseClock hclock = DeriveHouseClock(house, nHeight);
    if (nOp == 1) {
        const uint32_t nE = hclock.E().ValueOr(DEADLINE_IF_UNKNOWN);
        if (nE == 0)
            return "not-insolvent";
        if (HouseTokenClaimOpen(hclock).ValueOr(true))
            return "window-open";
    } else {
        if (HouseEffectiveStatus(hclock) != HOUSE_STATUS_INSOLVENT)
            return "not-insolvent";
        if (nOp == 4) {
            const int nAnchor = HouseFailureAnchor(hclock).ValueOr(ANCHOR_IF_UNKNOWN);
            if (nPending != 0)
                return "swaps-outstanding";
            out += " lapse-clock=" + S(ClockAtHeight(nAnchor).ValueOr(CLOCK_IF_UNKNOWN));
        }
    }
    if (HouseClosed(house) && nOp != 4)
        return "closed";
    if (nOp == 3) {
        const uint32_t nCloses = HouseClaimWindowCloses(hclock).ValueOr(DEADLINE_IF_UNKNOWN);
        if (nCloses == 0 || nHeight < 0 || (uint32_t)nHeight < nCloses)
            return "window-open";
    }
    if (!HouseCollectionDone(hclock, house).ValueOr(false))
        return "collecting" + out;
    if (nOp == 2)
        out += " shortfall-clock=" + S(ClockAtHeight(HouseFailureAnchor(hclock).ValueOr(ANCHOR_IF_UNKNOWN))
                                        .ValueOr(CLOCK_IF_UNKNOWN));
    if ((nOp == 3 || nOp == 4) && house.nLoanBookFace != 0)
        return "book-open" + out;
    if (house.status != HOUSE_STATUS_INSOLVENT) {
        if (!HouseSwapsSettledGiven(hclock, nPending, &ProbeActiveOf).ValueOr(false))
            return "swaps-pending" + out;
        out += N_Materialize(house, hclock, nHeight);
    }
    return "ok" + out;
}

// The token claim window at 332399a4: TOKEN_CLAIM (validation_token.cpp:221-226) and ATMP's pre-check
// (validation.cpp:2983-2988), the same reads.
std::string T_TokenClaim(const CHouse& house, int nHeight)
{
    const uint32_t nE = F_HouseInsolventSince(house, nHeight);
    if (nE == 0)
        return "not-insolvent";
    if ((uint32_t)nHeight >= ClockDeadlineHeight(nE, Cons().nTokenClaimWindow, nHeight).ValueOr(DEADLINE_IF_UNKNOWN))
        return "window-closed";
    return "ok e=" + S(nE);
}
std::string N_TokenClaim(const CHouse& house, int nHeight)
{
    const HouseClock hclock = DeriveHouseClock(house, nHeight);
    const uint32_t nE = hclock.E().ValueOr(DEADLINE_IF_UNKNOWN);
    if (nE == 0)
        return "not-insolvent";
    if (!HouseTokenClaimOpen(hclock).ValueOr(true))
        return "window-closed";
    return "ok e=" + S(nE);
}

// RefHouseAnchor at 332399a4 (validation_bill.cpp:91-100), the house already read.
std::string T_RefAnchor(const CHouse& ref, int nHeight)
{
    if (F_HouseEffectiveStatus(ref, nHeight) != HOUSE_STATUS_INSOLVENT)
        return "0";
    return S((int)F_HouseInsolventSince(ref, nHeight));
}
std::string N_RefAnchor(const CHouse& ref, int nHeight)
{
    const HouseClock clock = DeriveHouseClock(ref, nHeight);
    if (HouseEffectiveStatus(clock) != HOUSE_STATUS_INSOLVENT)
        return "0";
    return S((int)clock.E().ValueOr(DEADLINE_IF_UNKNOWN));
}

// SWAP_PROTEST at 332399a4 (validation_note.cpp:334-370), the record and the priors left out.
std::string T_SwapProtest(CHouse house, int nHeight, int64_t nDeadlineActive, int64_t nActiveNow, uint32_t nDemand)
{
    const Consensus::GramParams& gpSwap = Cons().GramAt(nDemand);   // the swap demand's gram entry, as today
    int64_t nPayFrom = nDeadlineActive;
    if (house.nDeferEndedHeight != 0) {
        const Readout<int64_t> rReopenActive = ProbeActiveOf(house.nDeferEndedHeight);
        if (!rReopenActive.IsKnown())
            return "clock";
        nPayFrom = std::max(nPayFrom, rReopenActive.Value());
    }
    const int64_t nLapseActive = nPayFrom + (int64_t)gpSwap.nSwapPayWindowSecs;
    if (nActiveNow < nLapseActive)
        return "early";
    const char chEff = F_HouseEffectiveStatus(house, nHeight);
    if (chEff != HOUSE_STATUS_OPEN && chEff != HOUSE_STATUS_STRESSED)
        return "status";
    bool fOwed = false;
    if (F_HouseLastEpisodeCureRuns(house, (uint32_t)nHeight)) {
        const Readout<int64_t> rEndActive = ProbeActiveOf(house.nEpisodeEndHeight);
        if (!rEndActive.IsKnown())
            return "clock";
        fOwed = nLapseActive <= rEndActive.Value();
    }
    F_HouseRecordProtest(house, (uint32_t)nHeight, 1, nDemand, fOwed);
    return "ok " + HexStr(Bytes(house));
}
std::string N_SwapProtest(CHouse house, int nHeight, int64_t nDeadlineActive, int64_t nActiveNow, uint32_t nDemand)
{
    const Consensus::GramParams& gpSwap = Cons().GramAt(nDemand);   // the swap demand's gram entry, as today
    const Readout<int64_t> rLapseActive = HouseSwapPayLapse(house, nDeadlineActive, gpSwap, &ProbeActiveOf);
    if (!rLapseActive.IsKnown())
        return "clock";
    const int64_t nLapseActive = rLapseActive.Value();
    if (nActiveNow < nLapseActive)
        return "early";
    const char chEff = HouseEffectiveStatus(house, nHeight);
    if (chEff != HOUSE_STATUS_OPEN && chEff != HOUSE_STATUS_STRESSED)
        return "status";
    const Readout<bool> rOwed = HouseSwapOwedInLastEpisode(house, nHeight, nLapseActive, &ProbeActiveOf);
    if (!rOwed.IsKnown())
        return "clock";
    uint32_t nLapseHeight = 0;   // the checker's search, from the family rules' switch
    if (Cons().FamilyRulesOn(nHeight)) {
        const Readout<uint32_t> rLapseHeight = HouseSwapLapseHeight(nLapseActive, nDemand, (uint32_t)nHeight, &ProbeActiveOf);
        if (!rLapseHeight.IsKnown())
            return "clock";
        nLapseHeight = rLapseHeight.Value();
    }
    HouseRecordProtest(house, (uint32_t)nHeight, 1, nDemand, nLapseHeight, rOwed.Value());
    return "ok " + HexStr(Bytes(house));
}

// The note PROTEST's week (validation_note.cpp:1048-1124 at 332399a4; nQueueCoin: the latest queue coin's height, 0
// without one) and the deposit PROTEST's (validation_deposit.cpp:383-440, no queue coins), the signatures and custody
// left out.
std::string T_DemandProtest(CHouse house, int nHeight, uint32_t nDemandH, uint32_t nQueueCoin)
{
    const char chEff = F_HouseEffectiveStatus(house, nHeight);
    if (chEff != HOUSE_STATUS_OPEN && chEff != HOUSE_STATUS_STRESSED)
        return "status";
    uint32_t nWindowStart = std::max(nDemandH, house.nDeferEndedHeight);
    if (nQueueCoin > nWindowStart)
        nWindowStart = nQueueCoin;
    const uint32_t nLapse = ClockDeadlineHeight(nWindowStart, Params().GetConsensus().nDemandWindow, nHeight)
            .ValueOr(DEADLINE_IF_UNKNOWN);
    if ((uint32_t)nHeight < nLapse)
        return "early";
    F_HouseRecordProtest(house, (uint32_t)nHeight, 1, nDemandH, F_HouseClaimOwedInLastEpisode(house, nLapse));
    return "ok " + HexStr(Bytes(house));
}
std::string N_DemandProtest(CHouse house, int nHeight, uint32_t nDemandH, uint32_t nQueueCoin)
{
    const char chEff = HouseEffectiveStatus(house, nHeight);
    if (chEff != HOUSE_STATUS_OPEN && chEff != HOUSE_STATUS_STRESSED)
        return "status";
    uint32_t nWindowStart = HouseDemandWindowStart(house, nDemandH);
    if (nQueueCoin > nWindowStart)
        nWindowStart = nQueueCoin;
    const uint32_t nLapse = HouseDemandLapse(nWindowStart, nHeight).ValueOr(DEADLINE_IF_UNKNOWN);
    if ((uint32_t)nHeight < nLapse)
        return "early";
    HouseRecordProtest(house, (uint32_t)nHeight, 1, nDemandH, nLapse, HouseClaimOwedInLastEpisode(house, nLapse));
    return "ok " + HexStr(Bytes(house));
}

// ATTEST at 332399a4: its status read (validation_house.cpp:832) and its recovery (:909-949), the till and proofs left
// out (fRecovers: the till reached the floor).
std::string T_Attest(CHouse house, int nHeight, bool fRecovers)
{
    const char chEffStatus = F_HouseEffectiveStatus(house, nHeight);
    if (chEffStatus != HOUSE_STATUS_OPEN && chEffStatus != HOUSE_STATUS_STRESSED && chEffStatus != HOUSE_STATUS_DEFERRED)
        return "closed";
    if (house.nDeferInvokedHeight != 0 && fRecovers) {
        const bool fEpisode = house.fDeferInEpisode && F_HouseEpisodeCountersCurrent(house);
        if (house.ProtestLive()) {
            const bool fWasRearm = house.nDeferEndedHeight != 0 && house.nDeferEndedHeight > house.nProtestHeight;
            const uint32_t nCureStart = fWasRearm ? house.nDeferEndedHeight : house.nProtestHeight;
            const uint64_t nWindow = (fWasRearm && house.nCureLeft != 0) ? house.nCureLeft : HOUSE_STRESSED_WINDOW;
            const int64_t nElapsed = ClockSince(nCureStart, (int)house.nDeferInvokedHeight)
                    .ValueOr(CLOCK_IF_UNKNOWN);
            const uint64_t nLeft = (int64_t)nWindow > nElapsed ? nWindow - (uint64_t)nElapsed : 0;
            const bool fFloorLeft = !(fEpisode && house.fEpisodeFloorUsed);
            const uint64_t nFloor = fFloorLeft ? std::min<uint64_t>(144, HOUSE_STRESSED_WINDOW) : 0;
            if (nLeft < nFloor && fEpisode)
                house.fEpisodeFloorUsed = 1;
            house.nCureLeft = (uint32_t)std::max<uint64_t>(std::max(nLeft, nFloor), 1);
        }
        if (fEpisode) {
            const int64_t nSuspended = ClockSince(house.nDeferInvokedHeight, nHeight).ValueOr(CLOCK_IF_UNKNOWN);
            const uint64_t nSum = (uint64_t)house.nEpisodeDeferBlocks + (uint64_t)std::max<int64_t>(nSuspended, 0);
            house.nEpisodeDeferBlocks = (uint32_t)std::min<uint64_t>(nSum, std::numeric_limits<uint32_t>::max());
        }
        if (house.fDeferInEpisode && house.nProtestOpen == 0)
            house.nEpisodeEndHeight = (uint32_t)nHeight;
        house.fDeferInEpisode = 0;
        house.nDeferCumBlocks += (uint32_t)nHeight > house.nDeferInvokedHeight
                               ? (uint32_t)nHeight - house.nDeferInvokedHeight : 0;
        house.nDeferInvokedHeight = 0;
        house.nDeferRenewals = 0;
        house.nDeferEndedHeight = (uint32_t)nHeight;
    }
    return "ok " + HexStr(Bytes(house));
}
std::string N_Attest(CHouse house, int nHeight, bool fRecovers)
{
    const HouseClock clockBefore = DeriveHouseClock(house, nHeight);
    const char chEffStatus = HouseEffectiveStatus(clockBefore);
    if (chEffStatus != HOUSE_STATUS_OPEN && chEffStatus != HOUSE_STATUS_STRESSED && chEffStatus != HOUSE_STATUS_DEFERRED)
        return "closed";
    if (house.nDeferInvokedHeight != 0 && fRecovers)
        HouseDeferRecovery(house, clockBefore);
    return "ok " + HexStr(Bytes(house));
}

// DEFER at 332399a4 (validation_house.cpp:992-1051): its status read, the episode cap's refusal and its writes.
std::string T_Defer(CHouse house, int nHeight)
{
    if (F_HouseEffectiveStatus(house, nHeight) != HOUSE_STATUS_STRESSED)
        return "not-stressed";
    const bool fInEpisode = house.ProtestLive();
    const bool fCountersCurrent = F_HouseEpisodeCountersCurrent(house);
    if (fInEpisode && fCountersCurrent &&
            (uint64_t)house.nEpisodeDeferBlocks >= (uint64_t)Params().GetConsensus().nSuspensionCap)
        return "episode-cap";
    house.nDeferInvokedHeight = (uint32_t)nHeight;
    house.nDeferRenewals = 0;
    house.nDeferActivations++;
    house.nDeferLastActivation = (uint32_t)nHeight;
    if (fInEpisode && !fCountersCurrent) {
        house.nEpisodeAnchor = house.nProtestHeight;
        house.nEpisodeDeferBlocks = 0;
        house.fEpisodeFloorUsed = 0;
    }
    house.fDeferInEpisode = fInEpisode ? 1 : 0;
    return "ok " + HexStr(Bytes(house));
}
std::string N_Defer(CHouse house, int nHeight)
{
    if (HouseEffectiveStatus(house, nHeight) != HOUSE_STATUS_STRESSED)
        return "not-stressed";
    const bool fInEpisode = house.ProtestLive();
    const bool fCountersCurrent = HouseEpisodeCountersCurrent(house);
    if (fInEpisode && fCountersCurrent && HouseEpisodeCapLeft(house, fInEpisode) == 0)
        return "episode-cap";
    HouseDeferStart(house, (uint32_t)nHeight, fInEpisode);
    return "ok " + HexStr(Bytes(house));
}

// The three protest decrements at 332399a4: 0 SWAP_PAY (validation_note.cpp:220-223), 1 note REDEEM (:824-828),
// 2 deposit DISCHARGE (validation_deposit.cpp:612-615).
std::string T_Paid(int nForm, CHouse house, uint32_t nPaid, uint32_t nHeight)
{
    if (nForm == 0) {
        if (house.nProtestOpen == 0)
            return "refused";
        house.nProtestOpen--;
        F_HouseDischargeMaybeEndsEpisode(house, nHeight);
    } else if (nForm == 1) {
        if (nPaid > 0) {
            house.nProtestOpen = house.nProtestOpen > nPaid ? house.nProtestOpen - nPaid : 0;
            F_HouseDischargeMaybeEndsEpisode(house, nHeight);
        }
    } else if (nPaid > 0 && house.nProtestOpen > 0) {
        house.nProtestOpen = house.nProtestOpen > nPaid ? house.nProtestOpen - nPaid : 0;
        F_HouseDischargeMaybeEndsEpisode(house, nHeight);
    }
    return HexStr(Bytes(house));
}
std::string N_Paid(int nForm, CHouse house, uint32_t nPaid, uint32_t nHeight)
{
    if (nForm == 0) {
        if (house.nProtestOpen == 0)
            return "refused";
        HouseProtestPaid(house, 1, nHeight);
    } else if (nForm == 1) {
        if (nPaid > 0)
            HouseProtestPaid(house, nPaid, nHeight);
    } else if (nPaid > 0 && house.nProtestOpen > 0) {
        HouseProtestPaid(house, nPaid, nHeight);
    }
    return HexStr(Bytes(house));
}

// The token's first hour at 332399a4 (houserate.cpp:889-895) and the capital ramp's clean start (issued_connect.cpp:1002,
// :1201).
std::string T_TokenInTime(uint32_t nDemand, int nHeight)
{
    const int64_t nClock = ClockSince(nDemand, nHeight).ValueOr(CLOCK_IF_UNKNOWN);
    return (nClock < 0 || nClock > DEMAND_CHOICE_TOKEN_CLOCK_BLOCKS) ? "token-late" : "in-time";
}
std::string N_TokenInTime(uint32_t nDemand, int nHeight)
{
    return !DemandTokenInTime(nDemand, nHeight).ValueOr(false) ? "token-late" : "in-time";
}

// Every date on the clock against the frozen functions it replaces. Unknown prints as "?": only reached on a damaged
// run, whose values aren't compared.
template <typename T>
std::string R(const Readout<T>& r) { return r.IsKnown() ? S((int64_t)r.Value()) : "?"; }
std::string T_ClockDates(const CHouse& house, int nHeight)
{
    const uint32_t nE = F_HouseInsolventSince(house, nHeight);
    const uint32_t nStress = F_HouseStressOrigin(house, nHeight);
    return "st=" + S(F_HouseEffectiveStatus(house, nHeight)) + " e=" + S(nE) + " we=" + S(F_HouseWindowE(house, nHeight)) +
           " coll=" + S(F_HouseCollectionDone(house, nHeight)) + " closes=" + S(F_HouseClaimWindowCloses(house, nHeight)) +
           " tok=" + S(nE != 0 && !((uint32_t)nHeight >= ClockDeadlineHeight(nE, Cons().nTokenClaimWindow, nHeight)
                                                            .ValueOr(DEADLINE_IF_UNKNOWN))) +
           " anchor=" + S(nE ? (int)nE : nHeight) + " so=" + S(nStress) + " cw=" + S(F_HouseCureWindow(house, nStress)) +
           " defer=" + S(F_HouseDeferInsolventHeight(house, nHeight));
}
std::string N_ClockDates(const CHouse& house, int nHeight)
{
    const HouseClock c = DeriveHouseClock(house, nHeight);
    return "st=" + R(c.Status()) + " e=" + R(c.E()) + " we=" + R(c.WindowE()) +
           " coll=" + R(HouseCollectionDone(c, house)) + " closes=" + R(HouseClaimWindowCloses(c)) +
           " tok=" + R(HouseTokenClaimOpen(c)) + " anchor=" + R(HouseFailureAnchor(c)) + " so=" + S(c.StressOrigin()) +
           " cw=" + S(c.CureWindow()) + " defer=" + R(c.DeferEnds());
}

struct OpRun {
    std::string strOut;
    std::set<int> setReads;
    bool fDamaged = false;
};
OpRun RunOp(const std::function<std::string()>& fn)
{
    g_probe.vReads.clear();
    OpRun run;
    DamageScope scope(DamagePath::Display);
    run.strOut = fn();
    for (int r : g_probe.vReads)
        run.setReads.insert(r);
    run.fDamaged = scope.Damaged();
    return run;
}

/** One op path, today's against now's, under the probe as it stands: clean, then (pRng) with up to two of the records
 *  the clean run read missing. */
void SameOp(const std::string& strWhat, const std::function<std::string()>& fnToday,
            const std::function<std::string()>& fnNow, FastRandomContext* pRng)
{
    const std::string strClock = g_probe.fTime ? " (time clock)" : " (height clock)";
    g_probe.setMissing.clear();
    const OpRun a = RunOp(fnToday), b = RunOp(fnNow);
    BOOST_CHECK_MESSAGE(!a.fDamaged && !b.fDamaged, strWhat << strClock << ": damage on an intact clock");
    BOOST_CHECK_MESSAGE(a.strOut == b.strOut, strWhat << strClock << ": today " << a.strOut << ", now " << b.strOut);
    BOOST_CHECK_MESSAGE(a.setReads == b.setReads, strWhat << strClock << ": a different set of clock records read");
    if (!pRng)
        return;
    std::vector<int> vRead;
    for (int r : a.setReads)
        if (r > 0)
            vRead.push_back(r);
    if (vRead.empty())
        return;
    for (int k = 0; k < 2; k++)
        g_probe.setMissing.insert(vRead[pRng->randrange(vRead.size())]);
    const OpRun ad = RunOp(fnToday), bd = RunOp(fnNow);
    BOOST_CHECK_MESSAGE(ad.fDamaged, strWhat << strClock << ": today's path read a missing record without damage");
    BOOST_CHECK_MESSAGE(ad.fDamaged == bd.fDamaged, strWhat << strClock << ": damage recorded on one side only");
    g_probe.setMissing.clear();
}

/** Every op path above on (house, h). */
void SameOpPaths(const CHouse& house, int h, FastRandomContext& r, uint32_t B, const std::string& strWhat,
                 FastRandomContext* pRng)
{
    const uint64_t nPending = r.randbool() ? 0 : 1 + r.randrange(1000);
    for (int nOp = 0; nOp < 5; nOp++)
        SameOp(strWhat + " waterfall op " + S(nOp), [&] { return T_Waterfall(nOp, house, h, nPending); },
               [&] { return N_Waterfall(nOp, house, h, nPending); }, pRng);
    SameOp(strWhat + " token claim", [&] { return T_TokenClaim(house, h); }, [&] { return N_TokenClaim(house, h); }, pRng);
    SameOp(strWhat + " ref anchor", [&] { return T_RefAnchor(house, h); }, [&] { return N_RefAnchor(house, h); }, pRng);
    SameOp(strWhat + " clock dates", [&] { return T_ClockDates(house, h); }, [&] { return N_ClockDates(house, h); }, pRng);
    const int64_t nDeadline = (int64_t)(B + r.randrange(2 * HOUSE_STRESSED_WINDOW)) * 600;
    const int64_t nNow = nDeadline + (int64_t)r.randrange(3 * 86400);
    const uint32_t nDemand = B + (uint32_t)r.randrange(2 * HOUSE_STRESSED_WINDOW);
    SameOp(strWhat + " swap protest", [&] { return T_SwapProtest(house, h, nDeadline, nNow, nDemand); },
           [&] { return N_SwapProtest(house, h, nDeadline, nNow, nDemand); }, pRng);
    const uint32_t nQueue = r.randbool() ? 0 : nDemand + (uint32_t)r.randrange(200);
    SameOp(strWhat + " demand protest", [&] { return T_DemandProtest(house, h, nDemand, nQueue); },
           [&] { return N_DemandProtest(house, h, nDemand, nQueue); }, pRng);
    SameOp(strWhat + " defer", [&] { return T_Defer(house, h); }, [&] { return N_Defer(house, h); }, pRng);
    SameOp(strWhat + " token in time", [&] { return T_TokenInTime(nDemand, h); },
           [&] { return N_TokenInTime(nDemand, h); }, pRng);
    for (int nForm = 0; nForm < 3; nForm++) {
        const uint32_t nPaid = (uint32_t)r.randrange(5);
        BOOST_CHECK_MESSAGE(T_Paid(nForm, house, nPaid, (uint32_t)std::max(h, 0)) ==
                            N_Paid(nForm, house, nPaid, (uint32_t)std::max(h, 0)),
                            strWhat << ": protest decrement form " << nForm << " differs");
    }
    BOOST_CHECK_EQUAL(HouseCleanSince(house), std::max({0U, house.nProtestHeight, house.nDeferEndedHeight}));
}

/** A suspended house that keeps the two invariants HouseDeferRecovery rests on (lifecycle.md 3.5): (i1) the stored
 *  ATTEST origin is 0 or after the suspension's start; (i2) a protest live while suspended has both heights before the
 *  start, never equal. */
CHouse SuspendedHouse(FastRandomContext& r, uint32_t B)
{
    const uint32_t W = HOUSE_STRESSED_WINDOW;
    CHouse h = RandomHouse(r, B);
    h.status = HOUSE_STATUS_OPEN;
    h.nNoCureHeight = 0;
    const uint32_t I = B + 2 * W + (uint32_t)r.randrange(W);
    h.nDeferInvokedHeight = I;
    h.nLastAttestHeight = I + (uint32_t)r.randrange(W);
    h.nStressSinceHeight = r.randbool() ? 0 : I + 1 + (uint32_t)r.randrange(W);
    h.nProtestOpen = r.randbool() ? 0 : 1 + (uint32_t)r.randrange(3);
    h.nProtestHeight = B + (uint32_t)r.randrange(2 * W);
    h.nDeferEndedHeight = r.randbool() ? 0 : B + (uint32_t)r.randrange(2 * W);
    if (h.nDeferEndedHeight == h.nProtestHeight)
        h.nDeferEndedHeight = h.nDeferEndedHeight > B ? h.nDeferEndedHeight - 1 : h.nDeferEndedHeight + 1;
    h.nCureLeft = r.randbool() ? 0 : 1 + (uint32_t)r.randrange(W);
    if (r.randbool())
        h.nEpisodeAnchor = h.nProtestHeight;   // counters current half the time
    return h;
}

} // namespace

// Every op path the step switches, on random houses at their dates' edges, under both clocks, clean and damaged.
BOOST_AUTO_TEST_CASE(l1b_op_paths_match_today)
{
    FastRandomContext r(uint256S("11b"));
    for (int i = 0; i < 600; i++) {
        const uint32_t B = 1000 + (uint32_t)r.randrange(50000);
        const CHouse house = RandomHouse(r, B);
        std::vector<int> vHeights;
        {
            ProbeScope scope(false);
            vHeights = EdgeHeights(house, r, B);
        }
        for (bool fTime : {false, true}) {
            ProbeScope scope(fTime);
            for (int h : vHeights)
                SameOpPaths(house, h, r, B, "random house " + S(i) + " at " + S(h), &r);
        }
    }
}

// ATTEST's recovery: the cure's start and window from the clock made before its writes equal ATTEST's own derivation
// on every house that keeps (i1) and (i2), clean and damaged; and differ where an invariant is broken, so the two
// invariants are load-bearing (testing's model test asserts them: lifecycle.md 3.7 item 14).
BOOST_AUTO_TEST_CASE(l1b_attest_recovery_matches_its_hand_derivation)
{
    FastRandomContext r(uint256S("11b2"));
    const uint32_t W = HOUSE_STRESSED_WINDOW;
    for (int i = 0; i < 1500; i++) {
        const uint32_t B = 1000 + (uint32_t)r.randrange(50000);
        const CHouse house = SuspendedHouse(r, B);
        const int h = (int)house.nDeferInvokedHeight + 1 + (int)r.randrange(2 * W);
        for (bool fTime : {false, true}) {
            ProbeScope scope(fTime);
            for (bool fRecovers : {true, false})
                SameOp("suspended house " + S(i) + (fRecovers ? " recovering" : " not recovering"),
                       [&] { return T_Attest(house, h, fRecovers); }, [&] { return N_Attest(house, h, fRecovers); }, &r);
        }
    }
    // (i1) broken: an ATTEST origin before the suspension (only records from before 8ce6a886 could hold one, LC-10).
    // (i2) broken: the protest and the recovery at one height.
    CHouse broken1;
    broken1.nDeferInvokedHeight = 5000;
    broken1.nLastAttestHeight = 5000;
    broken1.nProtestOpen = 1;
    broken1.nProtestHeight = 4500;
    broken1.nStressSinceHeight = 4000;
    CHouse broken2;
    broken2.nDeferInvokedHeight = 5000;
    broken2.nLastAttestHeight = 5000;
    broken2.nProtestOpen = 1;
    broken2.nProtestHeight = 4500;
    broken2.nDeferEndedHeight = 4500;
    broken2.nCureLeft = 300;
    ProbeScope scope(false);
    for (const CHouse& house : {broken1, broken2})
        BOOST_CHECK_MESSAGE(T_Attest(house, 5100, true) != N_Attest(house, 5100, true),
                            "a house breaking (i1) or (i2) recovers the same both ways: the invariant test is blind");
}

// The episode cap at its two sites (lifecycle.md LC-6): DEFER passes ProtestLive(), read before it writes
// fDeferInEpisode; the status path the stored fDeferInEpisode. With fDeferInEpisode 0 (the last recovery cleared it), a
// live protest and the counters current, DEFER refuses at the cap while the status path counts the full cap.
BOOST_AUTO_TEST_CASE(l1b_episode_cap_left_takes_the_callers_predicate)
{
    const uint32_t nCap = Params().GetConsensus().nSuspensionCap;
    CHouse house;
    house.nProtestOpen = 1;
    house.nProtestHeight = 5000;
    house.nEpisodeAnchor = 5000;
    house.fDeferInEpisode = 0;
    for (uint32_t nUsed : {0U, nCap - 1, nCap, nCap + 5}) {
        house.nEpisodeDeferBlocks = nUsed;
        BOOST_CHECK_EQUAL(HouseEpisodeCapLeft(house, house.ProtestLive()), nUsed >= nCap ? 0 : nCap - nUsed);
        BOOST_CHECK_EQUAL(HouseEpisodeCapLeft(house, house.fDeferInEpisode != 0), (uint64_t)nCap);
        ProbeScope scope(false);
        // DEFER's verdict as before, at a Stressed house (h inside the cure).
        BOOST_CHECK_EQUAL(N_Defer(house, 5100), T_Defer(house, 5100));
        BOOST_CHECK_EQUAL(N_Defer(house, 5100) == "episode-cap", nUsed >= nCap);
        // The status path's cap, as before: a suspension started at 6000 runs the full cap.
        CHouse susp = house;
        susp.nDeferInvokedHeight = 6000;
        susp.nLastAttestHeight = 6000;
        BOOST_CHECK_EQUAL(HouseDeferCapInsolventHeight(susp, 6100), F_HouseDeferCapInsolventHeight(susp, 6100));
        BOOST_CHECK_EQUAL(HouseDeferCapInsolventHeight(susp, 6100), 6000 + nCap);
    }
}

// DemandTokenInTime (lifecycle.md LC-7): a missing clock record is Unknown, recorded as damage, and the discharge's
// check reads it as late, as the folded -1 did.
BOOST_AUTO_TEST_CASE(l1b_demand_token_in_time_unknown_is_late)
{
    ProbeScope scope(true);
    for (int h : {1000, 1003, 1006, 1007, 1050}) {
        DamageScope clean(DamagePath::Display);
        const Readout<bool> r = DemandTokenInTime(1000, h);
        BOOST_REQUIRE(r.IsKnown());
        BOOST_CHECK_EQUAL(N_TokenInTime(1000, h), T_TokenInTime(1000, h));
        BOOST_CHECK(!clean.Damaged());
    }
    g_probe.setMissing = {1000};
    DamageScope damaged(DamagePath::Display);
    BOOST_CHECK(!DemandTokenInTime(1000, 1002).IsKnown());
    BOOST_CHECK_EQUAL(N_TokenInTime(1000, 1002), "token-late");
    BOOST_CHECK_EQUAL(T_TokenInTime(1000, 1002), "token-late");
    BOOST_CHECK(damaged.Damaged());
    // The extraction keeps the edge: six clock blocks pay, seven don't (height clock).
    ProbeScope height(false);
    BOOST_CHECK(DemandTokenInTime(1000, 1006).Value());
    BOOST_CHECK(!DemandTokenInTime(1000, 1007).Value());
}

// A status-only refusal at a stored-'i' house reads no clock record, so E's records missing record nothing (LC-4).
BOOST_AUTO_TEST_CASE(l1b_status_only_refusal_reads_no_record)
{
    CHouse house;
    house.status = HOUSE_STATUS_INSOLVENT;
    house.nDeferInvokedHeight = 5000;   // E would be the suspension's end
    house.nLastAttestHeight = 5000;
    HousePartner p;
    p.status = HOUSE_PARTNER_SETTLED;
    house.vPartner.Add(p);   // closed
    ProbeScope scope(true);
    std::vector<int> vERead;
    {
        DamageScope s(DamagePath::Display);
        g_probe.vReads.clear();
        (void)F_HouseInsolventSince(house, 9000);
        vERead = g_probe.vReads;
        BOOST_CHECK(!s.Damaged());
    }
    BOOST_REQUIRE(!vERead.empty());
    g_probe.setMissing.insert(vERead.begin(), vERead.end());
    for (int nOp : {0, 2, 3}) {
        const OpRun a = RunOp([&] { return T_Waterfall(nOp, house, 9000, 0); });
        const OpRun b = RunOp([&] { return N_Waterfall(nOp, house, 9000, 0); });
        BOOST_CHECK_EQUAL(a.strOut, "closed");
        BOOST_CHECK_EQUAL(b.strOut, "closed");
        BOOST_CHECK(!a.fDamaged && !b.fDamaged && b.setReads.empty());
    }
    // E read: the damage is recorded.
    DamageScope s(DamagePath::Display);
    const HouseClock clock = DeriveHouseClock(house, 9000);
    BOOST_CHECK(!s.PeekDamaged());
    BOOST_CHECK(!clock.E().IsKnown());
    BOOST_CHECK(s.Damaged());
}

// The slot-free ops that may change a house record (lifecycle.md 3.3): ESCROW_MERGE, TOKEN_CLAIM and the failed-house
// claim registrations (note op 19, deposit op 8), and no other. None writes a clock input (mg1_1_merge_evict_tests,
// token_tests and failed_claim_register_tests check each against its op); a new such op must add its own case.
BOOST_AUTO_TEST_CASE(l1b_slot_free_house_set_ops_are_known)
{
    std::set<std::pair<int, int>> setFound;
    for (const OpFamilyRule& fam : GetOpFamilies())
        for (unsigned i = 0; i < fam.nRows; i++) {
            const OpRule& row = fam.pRows[i];
            if (row.status == OpStatus::LIVE && row.slot == OpSlot::NONE && (row.apply & APPLY_HOUSE_SET))
                setFound.insert(std::make_pair(fam.nVersion, (int)row.nOp));
        }
    const std::set<std::pair<int, int>> setKnown = {std::make_pair(TRANSACTION_HOUSE_VERSION, (int)HOUSE_OP_ESCROW_MERGE),
                                                    std::make_pair(TRANSACTION_NOTE_VERSION, (int)NOTE_OP_TOKEN_CLAIM),
                                                    std::make_pair(TRANSACTION_NOTE_VERSION, (int)NOTE_OP_CLAIM_REGISTER),
                                                    std::make_pair(TRANSACTION_DEPOSIT_VERSION, (int)DEPOSIT_OP_CLAIM_REGISTER)};
    BOOST_CHECK_MESSAGE(setFound == setKnown, "a slot-free op that sets a house record was added or removed: give it "
                        "a case showing it keeps the clock's inputs and every partner's split (lifecycle.md 3.3)");
}

// ---------------------------------------------------------------------------------------------------------------------
// Step L2 (lifecycle.md 3.6, 3.9): the rules behind the family switch, at the clock's functions.
// ---------------------------------------------------------------------------------------------------------------------
namespace {

/** The family rules' switch for one block of a test: on from nHeight, restored after. */
struct FamilyScope {
    const int nBefore;
    explicit FamilyScope(int nHeight) : nBefore(Params().GetConsensus().nFamilyRuleHeight) { UpdateFamilyRuleHeight(nHeight); }
    ~FamilyScope() { UpdateFamilyRuleHeight(nBefore); }
};

// A chain's active time (seconds) at each height, and the clock it gives: ClockAt(h) = floor(ActiveOf(h) / 600), as
// houserate.cpp maps it.
std::vector<int64_t> g_vActive;
Readout<int64_t> TestActiveOf(uint32_t nHeight)
{
    return nHeight < g_vActive.size() ? Readout<int64_t>::Known(g_vActive[nHeight]) : Readout<int64_t>::Unknown();
}
Readout<int64_t> TestClockFromActive(int nHeight)
{
    return nHeight >= 0 && (size_t)nHeight < g_vActive.size() ? Readout<int64_t>::Known(g_vActive[nHeight] / 600)
                                                             : Readout<int64_t>::Unknown();
}
struct ActiveClockScope {
    const ClockAtFn fnPrev;
    ActiveClockScope() : fnPrev(g_fnClockAt) { g_fnClockAt = &TestClockFromActive; }
    ~ActiveClockScope() { g_fnClockAt = fnPrev; g_vActive.clear(); }
};

/** A house insolvent from nE by a no-cure protest: E = nE with no clock read. */
CHouse InsolventAt(uint32_t nE)
{
    CHouse h;
    h.nNoCureHeight = nE;
    h.nProtestOpen = 1;
    h.nProtestHeight = nE - 1;
    return h;
}

} // namespace

// HR2-10: with a swap pending at E, the first waterfall op waits for the swap deadline in active seconds too. On a height
// clock whose blocks come fast (regtest, a unit test) that is later than the clock-block rule; with the switch off the
// rule is today's.
BOOST_AUTO_TEST_CASE(l2_swaps_settled_waits_the_deadline_in_seconds)
{
    ActiveClockScope clock;
    const uint32_t nE = 5000;
    const int64_t D = Params().GetConsensus().GramAt((int)nE).nSwapDeadlineSecs;
    const int64_t k = (D + 599) / 600;
    // A height clock (clock block = height) with one second of active time a block.
    for (int h = 0; h < 7000 + 2 * D; h++)
        g_vActive.push_back((int64_t)h);
    g_fnClockAt = [](int nHeight) -> Readout<int64_t> { return Readout<int64_t>::Known(nHeight); };
    const CHouse house = InsolventAt(nE);
    const int hOld = (int)nE + (int)k + 1;   // the first height the clock-block rule lets the snapshot through
    {
        FamilyScope family(Consensus::FAMILY_RULE_HEIGHT_NEVER);
        BOOST_CHECK(!HouseSwapsSettledGiven(DeriveHouseClock(house, hOld - 1), 7, &TestActiveOf).Value());
        BOOST_CHECK(HouseSwapsSettledGiven(DeriveHouseClock(house, hOld), 7, &TestActiveOf).Value());
    }
    {
        FamilyScope family(0);
        BOOST_CHECK(!HouseSwapsSettledGiven(DeriveHouseClock(house, hOld), 7, &TestActiveOf).Value());
        BOOST_CHECK(!HouseSwapsSettledGiven(DeriveHouseClock(house, (int)nE + (int)D - 1), 7, &TestActiveOf).Value());
        BOOST_CHECK(HouseSwapsSettledGiven(DeriveHouseClock(house, (int)nE + (int)D), 7, &TestActiveOf).Value());
        // No swap pending, or no failure: as before.
        BOOST_CHECK(HouseSwapsSettledGiven(DeriveHouseClock(house, hOld), 0, &TestActiveOf).Value());
        BOOST_CHECK(HouseSwapsSettledGiven(DeriveHouseClock(CHouse(), hOld), 7, &TestActiveOf).Value());
        // The switch is read at the op's height: on from hOld + 1, the op at hOld takes today's rule.
        UpdateFamilyRuleHeight(hOld + 1);
        BOOST_CHECK(HouseSwapsSettledGiven(DeriveHouseClock(house, hOld), 7, &TestActiveOf).Value());
        BOOST_CHECK(!HouseSwapsSettledGiven(DeriveHouseClock(house, hOld + 1), 7, &TestActiveOf).Value());
    }
}

// HR2-10 on a clock made from active time (main, beta, easynet): the clock-block rule already implies the seconds rule,
// so the switch changes no answer, whatever the block times; and a missing active-time record is Unknown, with damage.
BOOST_AUTO_TEST_CASE(l2_swaps_settled_no_change_on_a_time_clock)
{
    ActiveClockScope clock;
    FastRandomContext r(uint256S("12"));
    for (int nChain = 0; nChain < 20; nChain++) {
        g_vActive.clear();
        int64_t a = 1000000;
        for (int h = 0; h < 3000; h++) {
            g_vActive.push_back(a);
            a += r.randbool() ? 600 : (int64_t)r.randrange(1800);   // steady, bursty, or stalled
        }
        for (int i = 0; i < 200; i++) {
            const uint32_t nE = 1 + (uint32_t)r.randrange(1500);
            const int h = (int)nE + (int)r.randrange(1499);
            const CHouse house = InsolventAt(nE);
            bool fOff, fOn;
            {
                FamilyScope family(Consensus::FAMILY_RULE_HEIGHT_NEVER);
                fOff = HouseSwapsSettledGiven(DeriveHouseClock(house, h), 3, &TestActiveOf).Value();
            }
            {
                FamilyScope family(0);
                fOn = HouseSwapsSettledGiven(DeriveHouseClock(house, h), 3, &TestActiveOf).Value();
            }
            BOOST_CHECK_MESSAGE(fOff == fOn, strprintf("chain %d, E %u, h %d: the switch changed the answer", nChain, nE, h));
        }
    }
    // Past the clock-block line, a missing active-time record is Unknown, and the damage is recorded.
    g_vActive.resize(1200);
    const CHouse house = InsolventAt(100);
    FamilyScope family(0);
    DamageScope scope(DamagePath::Display);
    const Readout<bool> rr = HouseSwapsSettledGiven(DeriveHouseClock(house, 1199), 3,
                                                    [](uint32_t n) -> Readout<int64_t> {
                                                        if (n == 1199) { DamageScope::Record("a test active record"); return Readout<int64_t>::Unknown(); }
                                                        return TestActiveOf(n);
                                                    });
    BOOST_CHECK(!rr.IsKnown());
    BOOST_CHECK(scope.Damaged());
}

// I5-LAPSE: HouseFirstLapse, the lapse the episode's oldest protest enforced, and S taking it with the switch on.
BOOST_AUTO_TEST_CASE(l2_first_lapse_and_the_episode_start)
{
    const uint32_t W = Params().GetConsensus().nDemandWindow;
    ProbeScope scope(false);
    CHouse h;
    h.nProtestOpen = 1;
    h.nProtestDemandHeight = 1000;
    h.nProtestHeight = 1000 + W + 50;
    h.nProtestLapseHeight = 1000 + W + 20;   // e.g. a QUEUE upgrade 20 blocks after the demand started the week again
    const int nNow = (int)h.nProtestHeight + 10;
    // T is the record's, whatever the demand's height or a reopen would say.
    BOOST_CHECK_EQUAL(HouseFirstLapse(h), 1000 + W + 20);
    for (uint32_t R : {999U, 1000U, 1001U, 1500U, h.nProtestHeight, h.nProtestHeight + 1}) {
        CHouse hr = h;
        hr.nDeferEndedHeight = R;
        BOOST_CHECK_EQUAL(HouseFirstLapse(hr), 1000 + W + 20);
    }
    CHouse h0;
    BOOST_CHECK_EQUAL(HouseFirstLapse(h0), 0U);
    // S: with the switch off, the protest's height; with it on, T (the earlier).
    {
        FamilyScope family(Consensus::FAMILY_RULE_HEIGHT_NEVER);
        BOOST_CHECK_EQUAL(HouseFailingEpisodeStart(h, nNow), h.nProtestHeight);
    }
    FamilyScope family(0);
    BOOST_CHECK_EQUAL(HouseFailingEpisodeStart(h, nNow), 1000 + W + 20);
    // None recorded (the episode's protests came before the switch): the protest's height.
    CHouse hNone = h;
    hNone.nProtestLapseHeight = 0;
    BOOST_CHECK_EQUAL(HouseFailingEpisodeStart(hNone, nNow), h.nProtestHeight);
    // A paid episode's heights stay inert: no protest live and no suspension inside it, so neither is taken.
    CHouse hPaid = h;
    hPaid.nProtestOpen = 0;
    BOOST_CHECK_EQUAL(HouseFailingEpisodeStart(hPaid, nNow), F_HouseFailingEpisodeStart(hPaid, nNow));
    // A suspension inside the episode keeps both.
    CHouse hDef = hPaid;
    hDef.fDeferInEpisode = 1;
    hDef.nDeferInvokedHeight = h.nProtestHeight + 5;
    hDef.nLastAttestHeight = hDef.nDeferInvokedHeight;
    BOOST_CHECK_EQUAL(HouseFailingEpisodeStart(hDef, nNow), 1000 + W + 20);
    // The record: a live episode keeps the earliest lapse, whatever the later protest's demand; an earlier one lowers it.
    CHouse hc = h;
    HouseRecordProtest(hc, h.nProtestHeight + 3, 1, 1200, 1200 + W, false);
    BOOST_CHECK_EQUAL(hc.nProtestDemandHeight, 1000U);
    BOOST_CHECK_EQUAL(hc.nProtestLapseHeight, 1000 + W + 20);
    BOOST_CHECK_EQUAL(HouseFailingEpisodeStart(hc, nNow), 1000 + W + 20);
    HouseRecordProtest(hc, h.nProtestHeight + 4, 1, 1100, 1000 + W + 5, false);
    BOOST_CHECK_EQUAL(hc.nProtestLapseHeight, 1000 + W + 5);
    // A live episode whose protests came before the switch takes the first one after it.
    CHouse hz = hNone;
    HouseRecordProtest(hz, h.nProtestHeight + 3, 1, 1200, 1200 + W, false);
    BOOST_CHECK_EQUAL(hz.nProtestLapseHeight, 1200 + W);
    // A fresh episode overwrites a paid one's leftover.
    CHouse hf;
    hf.nProtestLapseHeight = 7;
    HouseRecordProtest(hf, 5000, 1, 4000, 4990, false);
    BOOST_CHECK_EQUAL(hf.nProtestLapseHeight, 4990U);
    // Below the switch the record is left as it was.
    {
        FamilyScope off(Consensus::FAMILY_RULE_HEIGHT_NEVER);
        CHouse hb;
        HouseRecordProtest(hb, 5000, 1, 4000, 4990, false);
        BOOST_CHECK_EQUAL(hb.nProtestLapseHeight, 0U);
        CHouse hbl = h;
        HouseRecordProtest(hbl, h.nProtestHeight + 4, 1, 1100, 1000 + W + 5, false);
        BOOST_CHECK_EQUAL(hbl.nProtestLapseHeight, 1000 + W + 20);
    }
}

namespace {
std::map<uint32_t, int64_t> g_swapActive;   // a height's block clock (active time); a height left out is missing
int g_nSwapReads = 0;
Readout<int64_t> SwapActiveOf(uint32_t nHeight)
{
    ++g_nSwapReads;
    const auto it = g_swapActive.find(nHeight);
    if (it == g_swapActive.end()) {
        DamageScope::Record("test: a clock record left out");
        return Readout<int64_t>::Unknown();
    }
    return Readout<int64_t>::Known(it->second);
}
} // namespace

// A swap's lapse as a height: the first height whose block clock reached it, against a walk, from every start; at the
// start, at the end (never read), on a plateau; a missing record and one that goes back refuse, recording the damage.
BOOST_AUTO_TEST_CASE(swap_lapse_height_by_halves)
{
    // Heights 100..1100, 600 s a block, but no time at all from 200 to 204 (the gap cap's other end: equal stamps).
    g_swapActive.clear();
    int64_t v = 0;
    for (uint32_t n = 100; n <= 1100; n++) {
        g_swapActive[n] = v;
        if (n < 200 || n >= 204)
            v += 600;
    }
    const auto walk = [](int64_t nLapse, uint32_t nFrom, uint32_t nTo) {
        for (uint32_t n = nFrom; n < nTo; n++)
            if (g_swapActive.at(n) >= nLapse)
                return n;
        return nTo;
    };
    const auto bits = [](uint32_t n) { int k = 0; while ((1ULL << k) < (uint64_t)n + 1) k++; return k; };
    for (const uint32_t nFrom : {100U, 150U, 199U, 200U, 202U, 204U, 600U}) {
        for (const uint32_t nTo : {nFrom, nFrom + 1, 205U, 700U, 1100U}) {
            if (nTo < nFrom)
                continue;
            const int64_t nTop = g_swapActive.at(nTo);
            for (const int64_t nLapse : {g_swapActive.at(nFrom) - 1, g_swapActive.at(nFrom), g_swapActive.at(nFrom) + 1,
                                         g_swapActive.at(200), g_swapActive.at(200) + 1, nTop - 1, nTop}) {
                if (nLapse > nTop)
                    continue;   // the caller's block clock reached it
                g_nSwapReads = 0;
                const Readout<uint32_t> r = HouseSwapLapseHeight(nLapse, nFrom, nTo, &SwapActiveOf);
                BOOST_REQUIRE(r.IsKnown());
                BOOST_CHECK_EQUAL(r.Value(), walk(nLapse, nFrom, nTo));
                BOOST_CHECK(g_nSwapReads <= bits(nTo - nFrom) && (uint64_t)g_nSwapReads <= CLOCK_SEARCH_MAX_READS);
            }
        }
    }
    // At the start, at the end, on the plateau.
    BOOST_CHECK_EQUAL(HouseSwapLapseHeight(g_swapActive.at(150), 150, 1100, &SwapActiveOf).Value(), 150U);
    BOOST_CHECK_EQUAL(HouseSwapLapseHeight(g_swapActive.at(200), 100, 1100, &SwapActiveOf).Value(), 200U);
    {
        std::map<uint32_t, int64_t> saved = g_swapActive;
        const int64_t nEnd = g_swapActive.at(1100);
        g_swapActive.erase(1100);   // the end is never read
        BOOST_CHECK_EQUAL(HouseSwapLapseHeight(nEnd, 100, 1100, &SwapActiveOf).Value(), 1100U);
        g_swapActive = saved;
    }
    // The widest range halves in at most 32 reads.
    {
        std::map<uint32_t, int64_t> saved = g_swapActive;
        g_swapActive.clear();
        g_nSwapReads = 0;
        // Every read below the lapse: an empty map would refuse, so answer by height.
        struct Far {
            static Readout<int64_t> Of(uint32_t n) { ++g_nSwapReads; return Readout<int64_t>::Known((int64_t)n); }
        };
        const Readout<uint32_t> r = HouseSwapLapseHeight(0xfffffff0LL, 0, 0xffffffffU, &Far::Of);
        BOOST_CHECK_EQUAL(r.Value(), 0xfffffff0U);
        BOOST_CHECK((uint64_t)g_nSwapReads <= CLOCK_SEARCH_MAX_READS);
        g_swapActive = saved;
    }
    // A record the search reads is missing: Unknown, the damage recorded.
    {
        std::map<uint32_t, int64_t> saved = g_swapActive;
        g_swapActive.erase(600);   // the first read of [100, 1100]
        DamageScope damage(DamagePath::Display);
        BOOST_CHECK(!HouseSwapLapseHeight(g_swapActive.at(500), 100, 1100, &SwapActiveOf).IsKnown());
        BOOST_CHECK(damage.Damaged());
        g_swapActive = saved;
    }
    // A record that goes back against another read: [100, 1100] reads 600 (past the lapse), then 350 (short of it);
    // 350 above 600 is damage.
    {
        std::map<uint32_t, int64_t> saved = g_swapActive;
        g_swapActive[350] = g_swapActive.at(600) + 1;
        DamageScope damage(DamagePath::Display);
        BOOST_CHECK(!HouseSwapLapseHeight(g_swapActive.at(500), 100, 1100, &SwapActiveOf).IsKnown());
        BOOST_CHECK(damage.Damaged());
        g_swapActive = saved;
    }
}

// HFM-I3-1's recovery-ended episode (lifecycle.md 3.9): a protest live at the DEFER, paid while suspended, and the
// recovery ends the episode. With the family rules on at the recovery, it re-arms as if the protest were still live, so
// a later protest that continues the episode gets the cure's time left at the suspension (floored once per episode),
// not a stale nCureLeft or a fresh full window; one block past that cure the protest takes the fresh rule (no cure inside
// the spacing). With the switch off, today's window (the full cure from the recovery) and no continuation.
BOOST_AUTO_TEST_CASE(l2_recovery_ended_episode_reuses_the_cure_left_at_the_suspension)
{
    ProbeScope scope(false);
    const uint32_t P = 10000, W = HOUSE_STRESSED_WINDOW;
    for (const uint32_t nAfter : {300U, W - 8}) {           // time left at I: 708 (above the floor), 8 (below it)
        for (const bool fFamily : {false, true}) {
            FamilyScope family(fFamily ? 0 : Consensus::FAMILY_RULE_HEIGHT_NEVER);
            CHouse h;
            h.nProtestOpen = 1;
            h.nProtestHeight = P;
            h.nProtestDemandHeight = P - 20;
            const uint32_t I = P + nAfter, R = I + 500;
            h.nLastAttestHeight = I;
            HouseDeferStart(h, I, h.ProtestLive());
            BOOST_REQUIRE(h.fDeferInEpisode);
            HouseProtestPaid(h, 1, I + 10);                     // every protest paid while suspended
            BOOST_REQUIRE_EQUAL(h.nProtestOpen, 0U);
            HouseDeferRecovery(h, DeriveHouseClock(h, (int)R));
            BOOST_REQUIRE_EQUAL(h.nEpisodeEndHeight, R);
            BOOST_REQUIRE_EQUAL(h.nDeferEndedHeight, R);
            const uint32_t nLeft = W - nAfter, nFloor = std::min<uint32_t>(144, W);
            const uint32_t nCure = fFamily ? std::max(nLeft, nFloor) : W;   // switch off: nCureLeft stays 0, the full window
            BOOST_CHECK_EQUAL(h.nCureLeft, fFamily ? nCure : 0U);
            BOOST_CHECK_EQUAL(h.fEpisodeFloorUsed != 0, fFamily && nLeft < nFloor);
            BOOST_CHECK(HouseLastEpisodeCureRuns(h, R + nCure - 1));
            BOOST_CHECK(!HouseLastEpisodeCureRuns(h, R + nCure));
            // A protest (a swap's day to pay ran out after R: not owed in the episode) one block before that cure's end,
            // and at it.
            CHouse hIn = h, hOut = h;
            HouseRecordProtest(hIn, R + nCure - 1, 1, R + 1, R + nCure - 1, false);
            HouseRecordProtest(hOut, R + nCure, 1, R + 1, R + nCure, false);
            if (fFamily) {
                BOOST_CHECK_EQUAL(hIn.nNoCureHeight, 0U);          // continued: Stressed to the cure's end
                BOOST_CHECK_EQUAL(HouseEffectiveStatus(hIn, (int)(R + nCure - 1)), HOUSE_STATUS_STRESSED);
                BOOST_CHECK_EQUAL(HouseEffectiveStatus(hIn, (int)(R + nCure)), HOUSE_STATUS_INSOLVENT);
            } else {
                BOOST_CHECK_EQUAL(hIn.nNoCureHeight, R + nCure);   // today: fresh, inside the spacing: no cure
            }
            BOOST_CHECK_EQUAL(hOut.nNoCureHeight, R + nCure + 1);  // past the cure: the fresh rule on both sides
        }
    }
}

BOOST_AUTO_TEST_SUITE_END()
