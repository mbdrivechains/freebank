// Copyright (c) 2026 The FreeBank developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// The house's failure clock (house_clock.h; refactor pkg 1, HOUSE-LIFECYCLE: moved from house.cpp and note.cpp in
// step L1a, and made one clock per op in step L1b, gateway docs/freebank/fr1/lifecycle.md 3.1).
//
// Rules of this file: no side-DB write, no cache across calls (a HouseClock's memos live one op), no global but the
// clock reads the primitives route through. A date above the height asked about is an estimate; consensus asks only
// "nHeight >= date" and never stores a future date (the stored dates are nNoCureHeight = h + 1 and nInsolventHeight).

#include <house.h>   // house_clock.h, which house.h includes once CHouse is complete
#include <issued.h>  // DEMAND_CHOICE_TOKEN_CLOCK_BLOCKS
#include <note.h>    // the demand tag helpers and NoteDeferralInterest

#include <algorithm>
#include <chainparams.h>
#include <consensus/arith.h>   // DivUp, ClampMoney (the interest owed from the family rules' switch)
#include <damage.h>
#include <limits>

bool HouseClockInputs::operator==(const HouseClockInputs& o) const
{
    return status == o.status && nLastAttestHeight == o.nLastAttestHeight &&
           nStressSinceHeight == o.nStressSinceHeight && nInsolventHeight == o.nInsolventHeight &&
           nDeferInvokedHeight == o.nDeferInvokedHeight && nDeferEndedHeight == o.nDeferEndedHeight &&
           nProtestOpen == o.nProtestOpen && nProtestHeight == o.nProtestHeight &&
           nProtestDemandHeight == o.nProtestDemandHeight && nProtestLapseHeight == o.nProtestLapseHeight &&
           nNoCureHeight == o.nNoCureHeight &&
           nCureLeft == o.nCureLeft && nEpisodeAnchor == o.nEpisodeAnchor &&
           nEpisodeDeferBlocks == o.nEpisodeDeferBlocks && nEpisodeEndHeight == o.nEpisodeEndHeight &&
           fEpisodeFloorUsed == o.fEpisodeFloorUsed && fDeferInEpisode == o.fDeferInEpisode;
}

HouseClockInputs HouseClockInputsOf(const CHouseHeader& house)
{
    HouseClockInputs in;
    in.status = house.status;
    in.nLastAttestHeight = house.nLastAttestHeight;
    in.nStressSinceHeight = house.nStressSinceHeight;
    in.nInsolventHeight = house.nInsolventHeight;
    in.nDeferInvokedHeight = house.nDeferInvokedHeight;
    in.nDeferEndedHeight = house.nDeferEndedHeight;
    in.nProtestOpen = house.nProtestOpen;
    in.nProtestHeight = house.nProtestHeight;
    in.nProtestDemandHeight = house.nProtestDemandHeight;
    in.nProtestLapseHeight = house.nProtestLapseHeight;
    in.nNoCureHeight = house.nNoCureHeight;
    in.nCureLeft = house.nCureLeft;
    in.nEpisodeAnchor = house.nEpisodeAnchor;
    in.nEpisodeDeferBlocks = house.nEpisodeDeferBlocks;
    in.nEpisodeEndHeight = house.nEpisodeEndHeight;
    in.fEpisodeFloorUsed = house.fEpisodeFloorUsed;
    in.fDeferInEpisode = house.fDeferInEpisode;
    return in;
}

namespace {
// The clock's arithmetic on its inputs. Each reads exactly the clock records the house-taking function of the same
// name read before step L1b.

bool ProtestLive(const HouseClockInputs& in) { return in.nProtestOpen > 0; }

uint32_t StressOriginOf(const HouseClockInputs& in)
{
    uint32_t nStress = in.nStressSinceHeight;   // the ATTEST-family origin (AttestFamilyStressOrigin)
    if (ProtestLive(in)) {
        uint32_t nProtest = in.nProtestHeight;
        if (in.nDeferEndedHeight > nProtest)
            nProtest = in.nDeferEndedHeight;
        if (nProtest != 0 && (nStress == 0 || nProtest < nStress))
            nStress = nProtest;
    }
    return nStress;
}

uint64_t CureWindowOf(const HouseClockInputs& in, uint32_t nStress)
{
    if (in.nCureLeft != 0 && ProtestLive(in) && in.nDeferEndedHeight != 0 && nStress == in.nDeferEndedHeight)
        return in.nCureLeft;
    return HOUSE_STRESSED_WINDOW;
}

uint64_t EpisodeCapLeftOf(uint32_t nEpisodeAnchor, uint32_t nProtestHeight, uint32_t nEpisodeDeferBlocks,
                          bool fInEpisode)
{
    uint64_t nCap = Params().GetConsensus().nSuspensionCap;
    if (fInEpisode && nEpisodeAnchor != 0 && nEpisodeAnchor == nProtestHeight)   // HouseEpisodeCountersCurrent
        nCap = nCap > nEpisodeDeferBlocks ? nCap - nEpisodeDeferBlocks : 0;
    return nCap;
}

Readout<uint32_t> SilenceEndsOf(const HouseClockInputs& in, int nNow)
{
    if (in.nDeferInvokedHeight == 0)
        return Readout<uint32_t>::Known(0);
    const uint64_t nSpan = (uint64_t)HOUSE_ATTEST_MISS_N * HOUSE_ATTEST_CADENCE + 1 +
                           (uint64_t)Params().GetConsensus().nDeferSilenceWindow;
    return ClockDeadlineHeight(in.nLastAttestHeight, nSpan, nNow);
}

Readout<uint32_t> CapEndsOf(const HouseClockInputs& in, int nNow)
{
    if (in.nDeferInvokedHeight == 0)
        return Readout<uint32_t>::Known(0);
    const uint64_t nCap = EpisodeCapLeftOf(in.nEpisodeAnchor, in.nProtestHeight, in.nEpisodeDeferBlocks,
                                           in.fDeferInEpisode != 0);
    return ClockDeadlineHeight(in.nDeferInvokedHeight, nCap, nNow);
}
} // namespace

HouseClock::HouseClock(const HouseClockInputs& in, int nHeight)
    : m_in(in), m_nHeight(nHeight), m_nStress(StressOriginOf(in)), m_nCureWindow(CureWindowOf(in, m_nStress)),
      m_chStatus(0), m_fStatusKnown(true)
{
}

Readout<char> HouseClock::Status() const
{
    return m_fStatusKnown ? Readout<char>::Known(m_chStatus) : Readout<char>::Unknown();
}

Readout<uint32_t> HouseClock::SilenceEnds() const
{
    if (!m_silence)
        m_silence = SilenceEndsOf(m_in, m_nHeight);
    return *m_silence;
}

Readout<uint32_t> HouseClock::CapEnds() const
{
    if (!m_cap)
        m_cap = CapEndsOf(m_in, m_nHeight);
    return *m_cap;
}

Readout<uint32_t> HouseClock::CureEnds() const
{
    if (!m_cure)
        m_cure = m_nStress == 0 ? Readout<uint32_t>::Known(0) : ClockDeadlineHeight(m_nStress, m_nCureWindow, m_nHeight);
    return *m_cure;
}

Readout<uint32_t> HouseClock::DeferEnds() const
{
    if (m_in.nDeferInvokedHeight == 0)
        return Readout<uint32_t>::Known(0);
    const Readout<uint32_t> rSilence = SilenceEnds();
    const Readout<uint32_t> rCap = CapEnds();
    if (!rSilence.IsKnown() || !rCap.IsKnown())
        return Readout<uint32_t>::Unknown();   // the read recorded the damage
    return Readout<uint32_t>::Known(std::min(rSilence.Value(), rCap.Value()));
}

// min(silence, cap), each Unknown read as DEADLINE_IF_UNKNOWN: HouseDeferInsolventHeight's fold.
uint32_t HouseClock::DeferEndsFolded() const
{
    if (m_in.nDeferInvokedHeight == 0)
        return 0;
    const uint32_t nSilence = SilenceEnds().ValueOr(DEADLINE_IF_UNKNOWN);
    return std::min(nSilence, CapEnds().ValueOr(DEADLINE_IF_UNKNOWN));
}

HouseClock DeriveHouseClock(const CHouseHeader& house, int nHeight)
{
    // HouseEffectiveStatus's order (lifecycle.md 3.1): stored W, stored I, the no-cure height, suspended, the stress
    // path. Each date is read only where that function reads it.
    HouseClock clock(HouseClockInputsOf(house), nHeight);
    const HouseClockInputs& in = clock.m_in;
    if (in.status == HOUSE_STATUS_WOUNDDOWN || in.status == HOUSE_STATUS_INSOLVENT) {
        clock.m_chStatus = in.status;   // materialized
        return clock;
    }
    // D-2026-11-07-2/-3: an unpaid demand protested within 180 days of the last episode's end finds no cure - insolvent
    // from the next block, nNoCureHeight (HouseProtestEpisodeStart).
    if (in.nNoCureHeight != 0 && nHeight >= 0 && (uint32_t)nHeight >= in.nNoCureHeight) {
        clock.m_chStatus = HOUSE_STATUS_INSOLVENT;
        return clock;
    }
    // Suspended: Deferred until the earlier of silence and the cap (HouseEffectiveStatus's comment, house_clock.h).
    if (in.nDeferInvokedHeight != 0) {
        clock.m_chStatus = HOUSE_STATUS_DEFERRED;
        if (nHeight >= 0) {
            if ((uint32_t)nHeight >= clock.DeferEndsFolded())
                clock.m_chStatus = HOUSE_STATUS_INSOLVENT;   // went silent, or ran out its 12 months, while suspended
            clock.m_fStatusKnown = clock.SilenceEnds().IsKnown() && clock.CapEnds().IsKnown();
        }
        return clock;
    }
    if (clock.m_nStress == 0) {
        clock.m_chStatus = HOUSE_STATUS_OPEN;
        return clock;
    }
    clock.m_chStatus = HOUSE_STATUS_STRESSED;
    if (nHeight >= 0) {
        const Readout<uint32_t> rCureEnds = clock.CureEnds();
        if ((uint32_t)nHeight >= rCureEnds.ValueOr(DEADLINE_IF_UNKNOWN))
            clock.m_chStatus = HOUSE_STATUS_INSOLVENT;   // window expiry (clock time, GOLD_B §6)
        clock.m_fStatusKnown = rCureEnds.IsKnown();
    }
    return clock;
}

char HouseEffectiveStatus(const HouseClock& clock)
{
    return clock.m_chStatus;
}

// HouseInsolventSince's order. Insolvency is absorbing - once insolvent, every op that could move these inputs is
// refused - so E never moves.
Readout<uint32_t> HouseClock::ComputeE() const
{
    if (m_in.status == HOUSE_STATUS_WOUNDDOWN)
        return Readout<uint32_t>::Known(0);
    if (!m_fStatusKnown)
        return Readout<uint32_t>::Unknown();   // a read the status needed recorded the damage
    if (m_chStatus != HOUSE_STATUS_INSOLVENT)
        return Readout<uint32_t>::Known(0);
    // Every protest is refused once a house is insolvent by any route, so a no-cure protest's height is the first.
    if (m_in.nNoCureHeight != 0)
        return Readout<uint32_t>::Known(m_in.nNoCureHeight);
    if (m_in.nDeferInvokedHeight != 0)
        return DeferEnds();
    // The ordinary stress path: insolvent once the window has run from the stress origin, in clock time.
    if (m_nStress == 0)
        return Readout<uint32_t>::Known(0);   // unreachable for an insolvent house
    return CureEnds();
}

Readout<uint32_t> HouseClock::E() const
{
    if (!m_e)
        m_e = ComputeE();
    return *m_e;
}

Readout<uint32_t> HouseClock::WindowE() const
{
    // A materialized house whose inputs no longer yield an origin: the height it was materialized (never EARLIER than
    // the true E, so no window closes early).
    const Readout<uint32_t> rE = E();
    if (rE.IsKnown() && rE.Value() == 0 && m_in.status == HOUSE_STATUS_INSOLVENT)
        return Readout<uint32_t>::Known(m_in.nInsolventHeight);
    return rE;
}

// E as HouseInsolventSince returned it before step L1b: each Unknown read folded as DEADLINE_IF_UNKNOWN.
uint32_t HouseClock::EFolded() const
{
    if (m_in.status == HOUSE_STATUS_WOUNDDOWN || m_chStatus != HOUSE_STATUS_INSOLVENT)
        return 0;
    if (m_in.nNoCureHeight != 0)
        return m_in.nNoCureHeight;
    if (m_in.nDeferInvokedHeight != 0)
        return DeferEndsFolded();
    if (m_nStress == 0)
        return 0;
    return CureEnds().ValueOr(DEADLINE_IF_UNKNOWN);
}

uint32_t HouseClock::WindowEFolded() const
{
    const uint32_t nE = EFolded();
    if (nE == 0 && m_in.status == HOUSE_STATUS_INSOLVENT)
        return m_in.nInsolventHeight;
    return nE;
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
uint32_t AttestFamilyStressOrigin(const CHouseHeader& house, int nHeight)
{
    // Stress starts only on unpaid demand - the protest origin (HouseStressOrigin). A missed attestation doesn't
    // start it, and ATTEST writes no origin for an open house (a till below the floor only stops issuing).
    // nStressSinceHeight is written only while a house is deferred, as its recovery test's "not yet"
    // (validation_house.cpp, ATTEST).
    (void)nHeight;
    return house.nStressSinceHeight;
}

uint32_t HouseStressOrigin(const CHouseHeader& house, int nHeight)
{
    // The ATTEST-family origin (AttestFamilyStressOrigin) and the protest, merged earliest-wins (StressOriginOf).
    // The protest is the SECOND origin, with its OWN clear - only a discharge that takes nProtestOpen to zero removes
    // it (the heights stay: CHouse, KEPT AT ZERO). Reserves are not redemption.
    // Option-clause overlap: a protest that rode through a LAWFUL suspension re-arms at the recovery stamp instead of
    // surfacing pre-burnt, with the cure time it had left (HouseCureWindow). An episode that ended before the protest
    // existed extends nothing (max). A suspended house may discharge and may suspend again; the re-arm still holds -
    // each re-suspension costs the house a till lock, the lapsed demand keeps accruing interest throughout, and the
    // episode's suspended time is capped (nSuspensionCap).
    (void)nHeight;
    return StressOriginOf(HouseClockInputsOf(house));
}

uint32_t HouseFailingEpisodeStart(const CHouseHeader& house, int nHeight)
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
    if (house.ProtestLive() || (house.fDeferInEpisode && house.nDeferInvokedHeight != 0)) {
        take(house.nProtestHeight);      // sticky-earliest within the episode; before any re-arm
        // With the family rules on: the lapse the oldest protest enforced, the first unmet obligation the record keeps,
        // so a protest that waits can't let money pledged after the lapse count as weight (house_clock.h). At most
        // nProtestHeight; 0 (none recorded) is never taken.
        if (Params().GetConsensus().FamilyRulesOn(nHeight))
            take(HouseFirstLapse(house));
    }
    return nStart;
}

uint32_t HouseFirstLapse(const CHouseHeader& house)
{
    return house.nProtestLapseHeight;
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
    return ClockSince(nCoinHeight, (int)nEpisodeStart).ValueOr(CLOCK_IF_UNKNOWN) < (int64_t)nLookback;
}

char HouseEffectiveStatus(const CHouseHeader& house, int nHeight)
{
    // D-2026-11-07-2/-3: an unpaid demand protested within 180 days of the last episode's end finds no cure - insolvent
    // from the next block, nNoCureHeight (HouseProtestEpisodeStart). A protest with a cure available is a stress origin
    // instead.
    // Option clause: an invoked deferral REPLACES the ordinary stress clock - the whole point is to stop the par drain
    // and buy time for reflux and recovery capital. The suspension has no fixed end date; the house turns Insolvent by
    // SILENCE - missing MISS_N attestation cadences starts nDeferSilenceWindow (~4 weeks), and when that runs out it is
    // Insolvent. Attesting before then keeps it Deferred (the deadline is derived from nLastAttestHeight). And no
    // suspension outlasts nSuspensionCap (FAILED_HOUSE_DESIGN.md C) - HouseDeferInsolventHeight is the earlier of the
    // two. Still fully lazy. DeriveHouseClock holds the derivation.
    return HouseEffectiveStatus(DeriveHouseClock(house, nHeight));
}

uint64_t HouseCureWindow(const CHouseHeader& house, uint32_t nStress)
{
    // A protest re-armed by a recovery continues its cure with the time it had left.
    return CureWindowOf(HouseClockInputsOf(house), nStress);
}

uint32_t HouseDeferSilenceInsolventHeight(const CHouseHeader& house, int nNow)
{
    // The span after the last attestation, in clock blocks (GOLD_B §6); 64-bit, saturated in ClockDeadlineHeight.
    return SilenceEndsOf(HouseClockInputsOf(house), nNow).ValueOr(DEADLINE_IF_UNKNOWN);
}

uint32_t HouseDeferCapInsolventHeight(const CHouseHeader& house, int nNow)
{
    // Switch-on: a suspension inside a protest episode gets what is left of the episode's 12 months, however
    // many times the house has deferred and recovered in it (the unpaid demand's bound: 7 d cure + 12 months + 1 d).
    return CapEndsOf(HouseClockInputsOf(house), nNow).ValueOr(DEADLINE_IF_UNKNOWN);
}

uint64_t HouseEpisodeCapLeft(const CHouseHeader& house, bool fInEpisode)
{
    return EpisodeCapLeftOf(house.nEpisodeAnchor, house.nProtestHeight, house.nEpisodeDeferBlocks, fInEpisode);
}

uint32_t HouseDeferInsolventHeight(const CHouseHeader& house, int nNow)
{
    if (house.nDeferInvokedHeight == 0)
        return 0;
    return std::min(HouseDeferSilenceInsolventHeight(house, nNow), HouseDeferCapInsolventHeight(house, nNow));
}

bool HouseCollectionDone(const CHouseHeader& house, int nHeight)
{
    const uint32_t nE = DeriveHouseClock(house, nHeight).WindowEFolded();   // E for the failed-house windows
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
           (uint32_t)nHeight >= ClockDeadlineHeight(nE, (uint64_t)c.nCollectWindow + c.nCollectBackstop, nHeight)
                                    .ValueOr(DEADLINE_IF_UNKNOWN);
}

uint32_t HouseClaimWindowCloses(const CHouseHeader& house, int nHeight)
{
    const uint32_t nE = DeriveHouseClock(house, nHeight).WindowEFolded();
    if (nE == 0)
        return 0;
    return ClockDeadlineHeight(nE, Params().GetConsensus().nInsolventClaimWindow, nHeight).ValueOr(DEADLINE_IF_UNKNOWN);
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

uint32_t HouseInsolventSince(const CHouseHeader& house, int nHeight)
{
    // Every protest is refused once a house is insolvent by any route, so a no-cure protest's height is the first. (A
    // protest with a cure is a stress origin: insolvent at the window's end.) The ordinary stress path: insolvent once
    // the window has run from the stress origin, in clock time (GOLD_B §6). The origin reads stored fields only, so it
    // is the same at every height. HouseClock::E holds the derivation.
    return DeriveHouseClock(house, nHeight).EFolded();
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
    if (nRef != 0 && nHeight >= nRef &&
            ClockSince(nRef, (int)nHeight).ValueOr(CLOCK_IF_UNKNOWN) < (int64_t)HOUSE_CURE_SPACING_BLOCKS)
        house.nNoCureHeight = nHeight + 1;
}

bool HouseLastEpisodeCureRuns(const CHouseHeader& house, uint32_t nHeight)
{
    if (house.nProtestOpen != 0 || house.nProtestHeight == 0 || house.nEpisodeEndHeight == 0)
        return false;
    // The house as a continuation would leave it: the protest live again, its origin the episode's start (or the
    // recovery that re-armed it). Every protest form is refused unless the house is Open or Stressed, so no deferral
    // applies here and Stressed is exactly "not Insolvent at this block".
    CHouseHeader houseCont = house;
    houseCont.nProtestOpen = 1;
    return HouseEffectiveStatus(houseCont, (int)nHeight) == HOUSE_STATUS_STRESSED;
}

void HouseRecordProtest(CHouse& house, uint32_t nHeight, uint32_t nMarks, uint32_t nDemandHeight, uint32_t nLapseHeight,
                        bool fOwedInLastEpisode)
{
    const bool fNoneOpen = house.nProtestOpen == 0;
    // A continued episode keeps its start (nProtestHeight, never cleared by a discharge) and its counters; only a
    // claim owed in an episode that existed continues one, and only while that episode's cure still runs at this block
    // (HouseLastEpisodeCureRuns), so the insolvency it may lead to dates from a later block. Once the cure has run out
    // a continuation would date the insolvency back to the cure's end, before this block (D-2026-11-27-2 (3)), so the
    // protest takes the fresh-episode rule: no cure inside the spacing (insolvent from the next block), a cure past it.
    // With the family rules on, any protest continues while that cure runs (house_clock.h): a holder's own payment can't
    // end the episode early and take the house's cure.
    const bool fOwedRule = Params().GetConsensus().FamilyRulesOn((int)nHeight) || fOwedInLastEpisode;
    const bool fContinues = fNoneOpen && fOwedRule && HouseLastEpisodeCureRuns(house, nHeight);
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
    // From the family rules' switch, the lapse this protest's check enforced, the same way (HouseFirstLapse). Below it
    // the record's bytes stay as they were.
    if (Params().GetConsensus().FamilyRulesOn((int)nHeight) &&
            (fFreshEpisode || house.nProtestLapseHeight == 0 || nLapseHeight < house.nProtestLapseHeight))
        house.nProtestLapseHeight = nLapseHeight;
}

void NoteDemandAccrualWindow(const CHouseHeader& house, uint32_t nDemandTag, uint32_t nPayHeight,
                             uint32_t nDemandWindow, uint32_t& nStartOut, uint32_t& nEndOut)
{
    // THE TAG IS READ MASKED: the raw field carries the marker bits (bit 31
    // pre-auth, bit 30 protested, bit 29 queue); read raw, the height would be
    // ~2^31 and the floor would vanish on exactly the coins the markers protect.
    const uint32_t nDemandHeight = NoteDemandHeightOf(nDemandTag);
    // A formal demand (pre-auth, filed at Open/Stressed) starts at window LAPSE
    // ("pay in a week and it costs you par"). The suspension queue - every plain
    // demand, and a pre-auth demand carrying the queue marker - accrues from the
    // demand itself.
    uint32_t nStart = nDemandHeight;
    if (!NoteDemandAccruesFromDemand(nDemandTag))
        nStart += nDemandWindow;
    // Accrue until PAID, except after a reopen E with the house open at
    // payment:
    //  - paid within W of E (INCLUSIVE: paying at E + W is in time): stop at E;
    //  - later, a QUEUE demand (plain, or pre-auth with the queue marker) stops
    //    at E + W (no perpetual bond). For a plain demand the
    //    house cannot pay alone, so the holder's week to cash in at par ends the
    //    clock. For a pre-auth queue demand the holder's remedy after that week
    //    is PROTEST (its window also starts at E), not more interest - which
    //    also closes the side door of upgrading a plain demand long after the
    //    reopen to restart its clock;
    //  - later, a formal demand (filed at Open) keeps accruing to payment: the
    //    house can discharge it alone at any time.
    // A demand in the same block as the reopen (D == E) has a zero window. A
    // payment while the house is suspended again accrues to payment: a reopen
    // followed by re-suspension can never freeze a clock. (A queue demand from
    // an older episode paid during a later suspension may thereby also accrue
    // across the open gap between them; the house record keeps only the latest
    // episode, and the error is in the holder's favour.)
    uint32_t nEnd = nPayHeight;
    const uint32_t E = house.nDeferEndedHeight;
    if (house.nDeferInvokedHeight == 0 && E != 0 && E >= nDemandHeight && E < nPayHeight) {
        const uint64_t nCap = (uint64_t)E + nDemandWindow;
        if ((uint64_t)nPayHeight <= nCap)
            nEnd = E;
        else if (NoteDemandAccruesFromDemand(nDemandTag))
            nEnd = (uint32_t)nCap;
    }
    nStartOut = nStart;
    nEndOut = nEnd;
}

namespace {
// How NoteDemandInterestOn rounds: today's floor per window, or the family rules' one division, down or up.
enum class DemandInterestRounding { PER_WINDOW_FLOOR, ONCE_DOWN, ONCE_UP };

// units x bps-blocks / (10000 x blocks per year): ONE division, rounded as asked, held to MAX_MONEY. The windows lie in
// the clock range (heights under 2^29, a window's start at most W past one) and never overlap, so their bps x blocks
// is under 2^32 x 2^30 and the product with units under 2^126.
CAmount DeferralInterestOnce(uint64_t nUnits, unsigned __int128 bpsBlocks, DemandInterestRounding rounding)
{
    const unsigned __int128 num = (unsigned __int128)nUnits * bpsBlocks;
    const unsigned __int128 den = (unsigned __int128)10000 * (unsigned __int128)BLOCKS_PER_YEAR;
    return ClampMoney(rounding == DemandInterestRounding::ONCE_UP ? DivUp(num, den) : num / den);
}

CAmount NoteDemandInterestOn(const CHouseHeader& houseIn, uint32_t nDemandTagIn, uint64_t nUnits,
                             uint32_t nPayHeightIn, const Consensus::Params& consensus, DemandInterestRounding rounding)
{
    if (NoteDemandHeightOf(nDemandTagIn) == 0)
        return 0;
    // Clocks in time (GOLD_B.md §6): the heights below - the demand, the reopen E, the re-suspension I and the
    // payment - are read as clock blocks (600 s of chain active time each), so interest accrues by time, not by how many
    // blocks the chain happened to make. The window logic is the same; only its inputs are mapped (monotone, so every
    // order between them holds). Identity when the clock is the height (regtest, unit tests).
    auto fnClock = [](uint32_t h) -> uint32_t {
        const int64_t c = ClockAtHeight((int)h).ValueOr(CLOCK_IF_UNKNOWN);
        return c <= 0 ? 0 : c >= (int64_t)NOTE_DEMAND_QUEUE_BIT ? NOTE_DEMAND_QUEUE_BIT - 1 : (uint32_t)c;
    };
    CHouseHeader house = houseIn;
    if (house.nDeferEndedHeight != 0) house.nDeferEndedHeight = std::max<uint32_t>(fnClock(house.nDeferEndedHeight), 1);
    if (house.nDeferInvokedHeight != 0) house.nDeferInvokedHeight = std::max<uint32_t>(fnClock(house.nDeferInvokedHeight), 1);
    const uint32_t nDemandTag = (nDemandTagIn & NOTE_DEMAND_TAG_BITS) |
                                std::max<uint32_t>(fnClock(NoteDemandHeightOf(nDemandTagIn)), 1);
    const uint32_t nPayHeight = fnClock(nPayHeightIn);
    uint32_t nStart = 0, nEnd = 0;
    NoteDemandAccrualWindow(house, nDemandTag, nPayHeight, consensus.nDemandWindow, nStart, nEnd);
    // A QUEUE demand from an earlier episode, paid while the house is suspended
    // AGAIN after an open gap longer than the holder's week: it accrues to the
    // end of that week (E + W) and again from the new suspension (I) to payment,
    // but not across the open gap - the holder could have cashed in at par there,
    // and for a plain demand the house could not pay it alone. A re-suspension
    // INSIDE the week (I <= E + W) accrues continuously (the window above).
    // With the family rules on at the payment's block, the split also holds when the re-suspension and the payment fall
    // in one clock block (I == pay on a time clock): the open gap is not owed there either. Before the switch such a
    // payment owes the whole window, as it always has. The wallet prices at the next height, so it follows the switch.
    const uint32_t E = house.nDeferEndedHeight, I = house.nDeferInvokedHeight;
    const uint64_t nCap = (uint64_t)E + consensus.nDemandWindow;
    const auto& vSchedule = consensus.vDeferInterestSchedule;
    const bool fFamily = consensus.FamilyRulesOn((int)nPayHeightIn);
    if (I != 0 && E != 0 && E >= NoteDemandHeightOf(nDemandTag) && NoteDemandAccruesFromDemand(nDemandTag) &&
            (uint64_t)I > nCap && (fFamily ? I <= nPayHeight : I < nPayHeight) && nStart < nCap) {
        if (rounding == DemandInterestRounding::PER_WINDOW_FLOOR)
            return NoteDeferralInterest(nUnits, nStart, (uint32_t)nCap, vSchedule) +
                   NoteDeferralInterest(nUnits, I, nPayHeight, vSchedule);
        return DeferralInterestOnce(nUnits, NoteDeferralBpsBlocks(nStart, (uint32_t)nCap, vSchedule) +
                                            NoteDeferralBpsBlocks(I, nPayHeight, vSchedule), rounding);
    }
    if (rounding == DemandInterestRounding::PER_WINDOW_FLOOR)
        return NoteDeferralInterest(nUnits, nStart, nEnd, vSchedule);
    return DeferralInterestOnce(nUnits, NoteDeferralBpsBlocks(nStart, nEnd, vSchedule), rounding);
}
} // namespace

CAmount NoteDemandInterest(const CHouseHeader& house, uint32_t nDemandTag, uint64_t nUnits,
                           uint32_t nPayHeight, const Consensus::Params& consensus)
{
    return NoteDemandInterestOn(house, nDemandTag, nUnits, nPayHeight, consensus,
                                DemandInterestRounding::PER_WINDOW_FLOOR);
}

CAmount NoteDemandInterestOwed(const CHouseHeader& house, uint32_t nDemandTag, uint64_t nUnits, uint32_t nPayHeight,
                               const Consensus::Params& consensus, bool fUp)
{
    return NoteDemandInterestOn(house, nDemandTag, nUnits, nPayHeight, consensus,
                                fUp ? DemandInterestRounding::ONCE_UP : DemandInterestRounding::ONCE_DOWN);
}

Readout<bool> HouseCollectionDone(const HouseClock& clock, const CHouseHeader& house)
{
    const Readout<uint32_t> rE = clock.WindowE();
    if (!rE.IsKnown())
        return Readout<bool>::Unknown();
    if (rE.Value() == 0)
        return Readout<bool>::Known(false);
    if (house.nLoanBookFace == 0)
        return Readout<bool>::Known(true);
    // A bill still in the book holds every payout until the backstop (HouseCollectionDone(house, h) above).
    const int nHeight = clock.Height();
    if (nHeight < 0)
        return Readout<bool>::Known(false);
    const Consensus::Params& c = Params().GetConsensus();
    const Readout<uint32_t> rDone = ClockDeadlineHeight(rE.Value(), (uint64_t)c.nCollectWindow + c.nCollectBackstop,
                                                        nHeight);
    if (!rDone.IsKnown())
        return Readout<bool>::Unknown();
    return Readout<bool>::Known((uint32_t)nHeight >= rDone.Value());
}

Readout<uint32_t> HouseClaimWindowCloses(const HouseClock& clock)
{
    const Readout<uint32_t> rE = clock.WindowE();
    if (!rE.IsKnown() || rE.Value() == 0)
        return rE;
    return ClockDeadlineHeight(rE.Value(), Params().GetConsensus().nInsolventClaimWindow, clock.Height());
}

Readout<bool> HouseTokenClaimOpen(const HouseClock& clock)
{
    const Readout<uint32_t> rE = clock.E();
    if (!rE.IsKnown())
        return Readout<bool>::Unknown();
    if (rE.Value() == 0)
        return Readout<bool>::Known(false);
    const int nHeight = clock.Height();
    const Readout<uint32_t> rCloses = ClockDeadlineHeight(rE.Value(), Params().GetConsensus().nTokenClaimWindow, nHeight);
    if (!rCloses.IsKnown())
        return Readout<bool>::Unknown();
    return Readout<bool>::Known(!((uint32_t)nHeight >= rCloses.Value()));
}

Readout<int> HouseFailureAnchor(const HouseClock& clock)
{
    const Readout<uint32_t> rE = clock.E();
    if (!rE.IsKnown())
        return Readout<int>::Unknown();
    return Readout<int>::Known(rE.Value() != 0 ? (int)rE.Value() : clock.Height());
}

Readout<bool> HouseSwapsSettledGiven(const HouseClock& clock, uint64_t nPendingSwapUnits, ActiveOfBlockFn fnActiveOf)
{
    if (nPendingSwapUnits == 0)
        return Readout<bool>::Known(true);
    const Readout<uint32_t> rE = clock.E();
    if (!rE.IsKnown())
        return Readout<bool>::Unknown();
    const uint32_t nE = rE.Value();
    if (nE == 0)
        return Readout<bool>::Known(true);   // fails open: holding would freeze the pot for good
    // E's entry covers every swap pending at E only while no later entry shortened the deadline; the schedule
    // never does (a creditbind unit test pins it per network).
    const Consensus::GramParams& gp = Params().GetConsensus().GramAt((int)nE);
    const int64_t nDeadlineClock = ((int64_t)gp.nSwapDeadlineSecs + 599) / 600;
    const Readout<int64_t> rSince = ClockSince(nE, clock.Height());
    if (!rSince.IsKnown())
        return Readout<bool>::Unknown();
    if (rSince.Value() <= nDeadlineClock)
        return Readout<bool>::Known(false);
    if (!Params().GetConsensus().FamilyRulesOn(clock.Height()))
        return Readout<bool>::Known(true);
    // The deadline in active seconds, as SWAP_DONE judges it (clock.nActiveTime >= r.nDeadlineActive): a swap pending at
    // E opened at a block before E (SWAP refuses an insolvent house), so its deadline is at most ActiveOf(E) + D, and
    // past that line no pending swap can still settle. Same two blocks' records as ClockSince read.
    const Readout<int64_t> rActiveE = fnActiveOf(nE), rActiveNow = fnActiveOf((uint32_t)std::max(clock.Height(), 0));
    if (!rActiveE.IsKnown() || !rActiveNow.IsKnown())
        return Readout<bool>::Unknown();
    return Readout<bool>::Known(rActiveNow.Value() >= rActiveE.Value() + (int64_t)gp.nSwapDeadlineSecs);
}

uint32_t HouseCleanSince(const CHouseHeader& house)
{
    return std::max(house.nProtestHeight, house.nDeferEndedHeight);
}

uint32_t HouseDemandWindowStart(const CHouseHeader& house, uint32_t nDemandHeight)
{
    return std::max(nDemandHeight, house.nDeferEndedHeight);
}

Readout<uint32_t> HouseDemandLapse(uint32_t nWindowStart, int nHeight)
{
    return ClockDeadlineHeight(nWindowStart, Params().GetConsensus().nDemandWindow, nHeight);
}

Readout<bool> DemandTokenInTime(uint32_t nDemandHeight, int nHeight)
{
    const Readout<int64_t> rClock = ClockSince(nDemandHeight, nHeight);
    if (!rClock.IsKnown())
        return Readout<bool>::Unknown();
    return Readout<bool>::Known(rClock.Value() >= 0 && rClock.Value() <= DEMAND_CHOICE_TOKEN_CLOCK_BLOCKS);
}

Readout<int64_t> HouseSwapPayLapse(const CHouseHeader& house, int64_t nDeadlineActive, const Consensus::GramParams& gp,
                                   ActiveOfBlockFn fnActiveOf)
{
    // The reopen counts from the clock its block was judged on; a missing record never shortens the wait.
    int64_t nPayFrom = nDeadlineActive;
    if (house.nDeferEndedHeight != 0) {
        const Readout<int64_t> rReopenActive = fnActiveOf(house.nDeferEndedHeight);
        if (!rReopenActive.IsKnown())
            return Readout<int64_t>::Unknown();
        nPayFrom = std::max(nPayFrom, rReopenActive.Value());
    }
    return Readout<int64_t>::Known(nPayFrom + (int64_t)gp.nSwapPayWindowSecs);
}

Readout<uint32_t> HouseSwapLapseHeight(int64_t nLapseActive, uint32_t nFrom, uint32_t nTo, ActiveOfBlockFn fnActiveOf)
{
    // The heights whose block clock reached the lapse are one run up to nTo (CChainClock: each block adds a step of 0
    // or more), so halve [nFrom, nTo] down to its first; nTo is never read. Each read sits between the reads either side
    // of it, or the record is damaged.
    uint32_t lo = std::min(nFrom, nTo), hi = nTo;
    int64_t nBelow = std::numeric_limits<int64_t>::min();   // the read at lo - 1, short of the lapse
    int64_t nAbove = std::numeric_limits<int64_t>::max();   // the read at hi, at or past it
    while (lo < hi) {
        const uint32_t mid = lo + (hi - lo) / 2;
        const Readout<int64_t> rMid = fnActiveOf(mid);
        if (!rMid.IsKnown())
            return Readout<uint32_t>::Unknown();   // the read recorded the damage
        const int64_t nMid = rMid.Value();
        if (nMid < nBelow || nMid > nAbove) {
            DamageScope::Record("a clock record's active time goes back against another height's");
            return Readout<uint32_t>::Unknown();
        }
        if (nMid >= nLapseActive) {
            hi = mid;
            nAbove = nMid;
        } else {
            lo = mid + 1;
            nBelow = nMid;
        }
    }
    return Readout<uint32_t>::Known(lo);
}

Readout<uint32_t> HouseSwapProtestLapseHeight(int64_t nLapseActive, uint32_t nDemandHeight, int nHeight,
                                              ActiveOfBlockFn fnActiveOf)
{
    if (!Params().GetConsensus().FamilyRulesOn(nHeight))
        return Readout<uint32_t>::Known(0);
    return HouseSwapLapseHeight(nLapseActive, nDemandHeight, (uint32_t)nHeight, fnActiveOf);
}

Readout<bool> HouseSwapOwedInLastEpisode(const CHouseHeader& house, int nHeight, int64_t nLapseActive,
                                         ActiveOfBlockFn fnActiveOf)
{
    // A swap whose day to pay ran out by the last episode's end was owed in that episode: while that episode's cure
    // runs its protest continues it (HouseRecordProtest), so only then is the end's record read. The day is clock
    // time, so it is judged against the clock the end's block was judged on. From the family rules' switch any protest
    // continues a cure that still runs (HouseRecordProtest), so whether the swap was owed decides nothing and the end's
    // record isn't read.
    if (Params().GetConsensus().FamilyRulesOn(nHeight) || !HouseLastEpisodeCureRuns(house, (uint32_t)nHeight))
        return Readout<bool>::Known(false);
    const Readout<int64_t> rEndActive = fnActiveOf(house.nEpisodeEndHeight);
    if (!rEndActive.IsKnown())
        return Readout<bool>::Unknown();
    return Readout<bool>::Known(nLapseActive <= rEndActive.Value());
}

void HouseProtestPaid(CHouse& house, uint32_t nPaid, uint32_t nHeight)
{
    // The heights are NOT cleared at zero: the escrow ramp reads nProtestHeight ungated (a protest is its clean start),
    // and the episode counters name the episode by it. The status readers gate on ProtestLive(), and the next FRESH
    // episode overwrites the heights (HouseRecordProtest).
    house.nProtestOpen = house.nProtestOpen > nPaid ? house.nProtestOpen - nPaid : 0;
    HouseDischargeMaybeEndsEpisode(house, nHeight);   // the last protest paid ends the episode
}

void HouseDeferStart(CHouse& house, uint32_t nHeight, bool fInEpisode)
{
    const bool fCountersCurrent = HouseEpisodeCountersCurrent(house);
    house.nDeferInvokedHeight = nHeight;
    house.nDeferRenewals = 0;
    house.nDeferActivations++;
    house.nDeferLastActivation = nHeight;
    if (fInEpisode && !fCountersCurrent) {
        // The episode's first deferral: its counters start here (a stale anchor counted an older episode).
        house.nEpisodeAnchor = house.nProtestHeight;
        house.nEpisodeDeferBlocks = 0;
        house.fEpisodeFloorUsed = 0;
    }
    house.fDeferInEpisode = fInEpisode ? 1 : 0;
}

void HouseDeferRecovery(CHouse& house, const HouseClock& before)
{
    assert(before.Height() >= 0 && before.Inputs() == HouseClockInputsOf(house));
    const uint32_t nHeight = (uint32_t)before.Height();
    // A live protest re-arms here - the SAME demand, so the cure that ran when the suspension began continues with the
    // time it had left, floored at a day; never a fresh week, so defer / recover cycles can't buy time. The cure's start
    // was the protest or the previous re-arm: the stress origin, whose window is the cure window (HouseCureWindow). A
    // protest live while suspended has its heights below the suspension's start and never equal to each other, and the
    // stored ATTEST origin is 0 or above the suspension's start, so the origin is the later of the two heights.
    // Switch-on: the floor applies once per episode, and the suspended time counts against the episode's 12 months.
    const bool fEpisode = house.fDeferInEpisode && HouseEpisodeCountersCurrent(house);
    // With the family rules on at this block, a recovery that ends its episode (a protest was live at the DEFER, every
    // protest was paid while suspended) re-arms too, as if the protest were still live: a later protest that continues
    // the episode (HouseRecordProtest) then reuses the cure's time left at the suspension, floored once per episode, not
    // a stale nCureLeft from an older re-arm or a fresh full window. Its start and window come from the house read with
    // a protest open, as HouseLastEpisodeCureRuns reads it.
    const bool fEndsEpisode = house.fDeferInEpisode && house.nProtestOpen == 0;
    const bool fRearmEnded = fEndsEpisode && Params().GetConsensus().FamilyRulesOn((int)nHeight);
    if (house.ProtestLive() || fRearmEnded) {
        HouseClockInputs in = before.Inputs();
        in.nProtestOpen = 1;
        const uint32_t nCureStart = house.ProtestLive() ? before.StressOrigin() : StressOriginOf(in);
        const uint64_t nWindow = house.ProtestLive() ? before.CureWindow() : CureWindowOf(in, nCureStart);
        const int64_t nElapsed = ClockSince(nCureStart, (int)house.nDeferInvokedHeight).ValueOr(CLOCK_IF_UNKNOWN);
        const uint64_t nLeft = (int64_t)nWindow > nElapsed ? nWindow - (uint64_t)nElapsed : 0;
        const bool fFloorLeft = !(fEpisode && house.fEpisodeFloorUsed);
        const uint64_t nFloor = fFloorLeft ? std::min<uint64_t>(144, HOUSE_STRESSED_WINDOW) : 0;
        if (nLeft < nFloor && fEpisode)
            house.fEpisodeFloorUsed = 1;
        // At least 1: nCureLeft == 0 would read as a fresh cure's full window (HouseCureWindow), so a cure with no time
        // left and no floor left runs out at the next block.
        house.nCureLeft = (uint32_t)std::max<uint64_t>(std::max(nLeft, nFloor), 1);
    }
    if (fEpisode) {
        const int64_t nSuspended = ClockSince(house.nDeferInvokedHeight, (int)nHeight).ValueOr(CLOCK_IF_UNKNOWN);
        const uint64_t nSum = (uint64_t)house.nEpisodeDeferBlocks + (uint64_t)std::max<int64_t>(nSuspended, 0);
        house.nEpisodeDeferBlocks = (uint32_t)std::min<uint64_t>(nSum, std::numeric_limits<uint32_t>::max());
    }
    // A suspension inside an episode whose protests were all paid while suspended ends the episode here (the
    // discharges could not: the house was suspended). Undone by the block record.
    if (fEndsEpisode)
        house.nEpisodeEndHeight = nHeight;
    house.fDeferInEpisode = 0;
    house.nDeferCumBlocks += nHeight > house.nDeferInvokedHeight ? nHeight - house.nDeferInvokedHeight : 0;
    house.nDeferInvokedHeight = 0;
    house.nDeferRenewals = 0;
    // Stamp the episode end: a demanded note paid within nDemandWindow of THIS height stops accruing here; one paid
    // later accrues until paid (NoteDemandAccrualWindow).
    house.nDeferEndedHeight = nHeight;
}
