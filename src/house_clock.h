// Copyright (c) 2026 The FreeBank developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_HOUSE_CLOCK_H
#define BITCOIN_HOUSE_CLOCK_H

// The house's failure clock (refactor pkg 1, HOUSE-LIFECYCLE; gateway docs/freebank/fr1/lifecycle.md): every lifecycle
// date and the transitions that write its inputs, defined in house_clock.cpp. house.h includes this once CHouse is
// complete: include house.h, not this file.
#ifndef BITCOIN_HOUSE_H
#error include house.h, which includes house_clock.h once CHouse is complete
#endif

#include <boost/optional.hpp>

namespace Consensus { struct Params; struct GramParams; }

/** The scalars the failure clock reads (lifecycle.md 3.3): every CHouse field a date or the status reads. Only ops that
 *  hold the house's slot write them: the transitions below, ATTEST (nStressSinceHeight, nLastAttestHeight), REGISTER
 *  (nLastAttestHeight) and the stored-status writes (REGISTER, WINDDOWN, MaterializeInsolvency, CLOSE and the settle).
 *  So a slot op's clock is the block-start one. nProtestDemandHeight is read by no date; the episode start's lapse term
 *  reads nProtestLapseHeight under the switch. */
struct HouseClockInputs {
    char status = 0;
    uint32_t nLastAttestHeight = 0;
    uint32_t nStressSinceHeight = 0;
    uint32_t nInsolventHeight = 0;
    uint32_t nDeferInvokedHeight = 0;
    uint32_t nDeferEndedHeight = 0;
    uint32_t nProtestOpen = 0;
    uint32_t nProtestHeight = 0;
    uint32_t nProtestDemandHeight = 0;
    uint32_t nProtestLapseHeight = 0;
    uint32_t nNoCureHeight = 0;
    uint32_t nCureLeft = 0;
    uint32_t nEpisodeAnchor = 0;
    uint32_t nEpisodeDeferBlocks = 0;
    uint32_t nEpisodeEndHeight = 0;
    uint8_t fEpisodeFloorUsed = 0;
    uint8_t fDeferInEpisode = 0;

    bool operator==(const HouseClockInputs& o) const;
    bool operator!=(const HouseClockInputs& o) const { return !(*this == o); }
};
HouseClockInputs HouseClockInputsOf(const CHouseHeader& house);

/** The house's failure clock at nHeight (lifecycle.md 3.1). Pure: it writes nothing, and it copies the clock's inputs
 *  when made, so a transition's later writes to the CHouse can't change it. It reads the chain clock only through the
 *  clock primitives (house.h: ClockAtHeight, ClockSince, ClockDeadlineHeight), which record a missing record in the
 *  open DamageScope before they answer Unknown.
 *
 *  - Made by DeriveHouseClock with exactly the clock records today's status reads: none at a stored-W or stored-I
 *    house or once the no-cure height is reached, the suspension's two ends while suspended, the cure's end on the
 *    stress path, and none at nHeight < 0.
 *  - Every other date reads its records the first time it is asked for, and keeps the answer (an Unknown too) for the
 *    clock's life: one op. So E's records are first read where the op first reads E today, and once.
 *  - A date above nHeight is an estimate (ClockDeadlineHeight): consensus asks only "nHeight >= date" and stores none.
 *  - Every date that touches a clock record is a Readout: Unknown when a record it needed could not be read. */
class HouseClock
{
public:
    /** HouseEffectiveStatus at the clock's height; Unknown when a date it compared against could not be read. */
    FB_NODISCARD Readout<char> Status() const;
    /** HouseStressOrigin: stored fields only, no clock read (0 = none). */
    uint32_t StressOrigin() const { return m_nStress; }
    /** HouseCureWindow(StressOrigin()): stored fields only. */
    uint64_t CureWindow() const { return m_nCureWindow; }
    /** The stress path's deadline: ClockDeadlineHeight(StressOrigin(), CureWindow(), height); Known(0) with no origin. */
    FB_NODISCARD Readout<uint32_t> CureEnds() const;
    /** While suspended, the earlier of the silence end and the cap end; Known(0) when not suspended. */
    FB_NODISCARD Readout<uint32_t> DeferEnds() const;
    /** HouseInsolventSince: the height from which the house is insolvent, 0 if it isn't at the clock's height. */
    FB_NODISCARD Readout<uint32_t> E() const;
    /** E for the failed-house windows: E, or nInsolventHeight for a materialized house whose E is 0. */
    FB_NODISCARD Readout<uint32_t> WindowE() const;

    const HouseClockInputs& Inputs() const { return m_in; }
    int Height() const { return m_nHeight; }

private:
    HouseClock(const HouseClockInputs& in, int nHeight);
    friend HouseClock DeriveHouseClock(const CHouseHeader& house, int nHeight);
    // The kept wrappers: today's values, each Unknown read folded where today's code folds it.
    friend char HouseEffectiveStatus(const HouseClock& clock);
    friend uint32_t HouseInsolventSince(const CHouseHeader& house, int nHeight);
    friend bool HouseCollectionDone(const CHouseHeader& house, int nHeight);
    friend uint32_t HouseClaimWindowCloses(const CHouseHeader& house, int nHeight);

    Readout<uint32_t> SilenceEnds() const;
    Readout<uint32_t> CapEnds() const;
    Readout<uint32_t> ComputeE() const;
    uint32_t DeferEndsFolded() const;
    uint32_t EFolded() const;
    uint32_t WindowEFolded() const;

    HouseClockInputs m_in;
    int m_nHeight;
    uint32_t m_nStress;
    uint64_t m_nCureWindow;
    char m_chStatus;       // today's char, as folded
    bool m_fStatusKnown;   // no date the status compared against was Unknown
    mutable boost::optional<Readout<uint32_t>> m_silence, m_cap, m_cure, m_e;
};

/** The clock of house at nHeight (lifecycle.md 3.1). */
FB_NODISCARD HouseClock DeriveHouseClock(const CHouseHeader& house, int nHeight);

/** Today's HouseEffectiveStatus from a clock already made: each Unknown date folded as HouseEffectiveStatus folds it
 *  (the damage is already recorded, so the read's owner decides, as for every status caller). */
char HouseEffectiveStatus(const HouseClock& clock);

/** The ATTEST-family stress origin, the stored nStressSinceHeight: HouseStressOrigin's first origin, and the one
 *  HouseAttestNewStressOrigin (house.cpp) materializes. */
uint32_t AttestFamilyStressOrigin(const CHouseHeader& house, int nHeight);

/** HR3-2: the failing episode's start S at nHeight - the earliest of the current episode's starts, each read from
 *  stored fields only (the same at every height once the house is insolvent): the no-cure protest (nNoCureHeight - 1),
 *  HouseStressOrigin, the live suspension (nDeferInvokedHeight), and the raw protest height while the episode it starts
 *  is running (a protest live, or a suspension invoked inside it, fDeferInEpisode) - raw, before a re-arm's max with
 *  nDeferEndedHeight, so S doesn't move later inside one episode. Every candidate belongs to the current episode: an
 *  ended one's heights would set seasoned money aside. 0 if none (the house isn't in trouble). */
uint32_t HouseFailingEpisodeStart(const CHouseHeader& house, int nHeight);
/** With the family rules on at nHeight, HouseFailingEpisodeStart also takes T, the lapse of the episode's oldest
 *  protested demand (under the raw protest height's condition), so a TOPUP made after a demand went unmet counts as late
 *  money however long its protest waits. T = the lapse the episode's oldest protest enforced, as its own check found it
 *  (nProtestLapseHeight, which HouseRecordProtest writes from the switch): a note's or deposit's week from its window
 *  start (a QUEUE upgrade's coin height, a reopen before the protest), a swap's day to pay as a height. Each protest is
 *  refused before its lapse, so T is at most nProtestHeight. 0 when none is recorded (no protest from the switch). */
uint32_t HouseFirstLapse(const CHouseHeader& house);

/** HR3-2: the lookback L before S, clock blocks: the swap deadline at S's gram (rounded up) plus
 *  HOUSE_CURE_SPACING_BLOCKS - a failure by the no-cure route can come at any time within the spacing after an episode's
 *  end, and the mover's swaps settle within the deadline. */
uint64_t HouseLateMoneyLookback(uint32_t nEpisodeStart);

/** HR3-2: is a pledge coin created at nCoinHeight late money for an episode starting at nEpisodeStart (L =
 *  nLookback)? Par iff ClockSince(nCoinHeight, S) < L: a coin at or after S counts 0 (late), and a missing clock record
 *  (-1) fails closed to late (late money only ever stands aside). Nothing is late when nEpisodeStart is 0. */
bool HousePledgeCoinIsLate(uint32_t nCoinHeight, uint32_t nEpisodeStart, uint64_t nLookback);

/** The effective stress origin of a house at nHeight, EARLIEST-WINS across
 * two origins with separate clears:
 *   - the stored nStressSinceHeight (ATTEST-written, only while the house is
 *     suspended: an attestation short of the floor; a recovery clears it);
 *   - the protest origin while nProtestOpen > 0 (cleared ONLY by discharge
 *     to a zero counter - an attestation cannot touch it; reserves are not
 *     redemption). If a deferral episode overlapped the protest, this origin
 *     is max(nProtestHeight, nDeferEndedHeight): the fuse re-arms at the
 *     recovery stamp.
 * A missed attestation is not an origin. 0 if the house is not stressed. */
uint32_t HouseStressOrigin(const CHouseHeader& house, int nHeight);

/** The consensus status of a house AT nHeight, deriving the height-triggered
 * transitions lazily from stored fields (no sweeps, no automatic state
 * writes):
 *   - no cure:         a fresh protest within HOUSE_CURE_SPACING_BLOCKS of the
 *     last episode's end  ->  Insolvent from nNoCureHeight;
 *   - suspended (nDeferInvokedHeight != 0): Deferred until
 *     HouseDeferInsolventHeight, the earlier of SILENCE (missed MISS_N
 *     cadences, then Consensus::Params::nDeferSilenceWindow more clock blocks;
 *     attesting moves nLastAttestHeight) and the CAP nSuspensionCap clock
 *     blocks from nDeferInvokedHeight (12 months, less what the protest
 *     episode has already used);
 *   - window expiry:   stressed (HouseStressOrigin) for the cure window
 *     (HouseCureWindow, clock blocks)  ->  Insolvent.
 * Stored 'i' (materialized by the first waterfall claim) and 'w' short-
 * circuit. Effective 'i' is absorbing without writes because every op that
 * could change the derivation inputs is rejected at effective 'i'. */
char HouseEffectiveStatus(const CHouseHeader& house, int nHeight);

/** For a SUSPENDED house: the first height at which it is effectively
 * Insolvent unless it attests before then = nLastAttestHeight +
 * HOUSE_ATTEST_MISS_N * HOUSE_ATTEST_CADENCE + 1 + nDeferSilenceWindow
 * (the silence clock starts the block after the missed-cadence deadline, the
 * same origin an open house's stress clock uses). 0 if not suspended. */
uint32_t HouseDeferSilenceInsolventHeight(const CHouseHeader& house, int nNow = -1);

/** The cap: the height nSuspensionCap clock blocks after nDeferInvokedHeight (less what the protest episode has
 *  already used, when the suspension began inside one), saturated; 0 if not suspended. */
uint32_t HouseDeferCapInsolventHeight(const CHouseHeader& house, int nNow = -1);

/** Do the episode counters count the episode now running (nEpisodeAnchor == nProtestHeight != 0)? */
inline bool HouseEpisodeCountersCurrent(const CHouseHeader& house)
{
    return house.nEpisodeAnchor != 0 && house.nEpisodeAnchor == house.nProtestHeight;
}

/** A discharge that took nProtestOpen to 0 ends the episode here, unless the house is suspended - then the recovery
 *  ATTEST ends it (whichever comes last). Insolvency never ends one: it is
 *  absorbing, and no protest (the only reader of nEpisodeEndHeight) is accepted at an insolvent house. */
inline void HouseDischargeMaybeEndsEpisode(CHouse& house, uint32_t nHeight)
{
    if (house.nProtestOpen == 0 && house.nDeferInvokedHeight == 0)
        house.nEpisodeEndHeight = nHeight;
}

/** The height a suspended house turns Insolvent = min(silence, cap); 0 if not suspended. Each span is clock time
 *  (ClockDeadlineHeight), searched up to nNow (the height being judged; -1: estimate from the start). */
uint32_t HouseDeferInsolventHeight(const CHouseHeader& house, int nNow = -1);

/** E for the token holders' claim and the failed-house windows: the height from which the chain counts the house
 * insolvent, or 0 if it is not insolvent at nHeight. Insolvency is absorbing - once insolvent, every op that could
 * move these inputs (ATTEST, TOPUP, REDEEM, DEFER) is refused - so E never moves. A materialized house (status stored
 * INSOLVENT) is derived from the same fields: materializing changes none of them. A house wound down is never
 * insolvent. */
uint32_t HouseInsolventSince(const CHouseHeader& house, int nHeight);

/** D-2026-11-07-2/-3: a protest op starting a FRESH episode (nProtestOpen was 0) calls this before it writes the
 * protest heights. Within HOUSE_CURE_SPACING_BLOCKS of the last episode's END (nEpisodeEndHeight; 0 = none) there is no
 * cure: nNoCureHeight = nHeight + 1, insolvent from the NEXT block (D-2026-11-27-2 (3): a status change dated to its
 * own block takes effect from the next for every reader). Otherwise the episode is the house's cure (Stressed for
 * HouseCureWindow). */
void HouseProtestEpisodeStart(CHouse& house, uint32_t nHeight);

/** With no protest open, the last episode's cure would still run at nHeight were a protest to continue it
 *  (HouseRecordProtest): the house Stressed, not Insolvent, at nHeight with that episode's start as its origin. */
bool HouseLastEpisodeCureRuns(const CHouseHeader& house, uint32_t nHeight);

/** Every protest op's effect on the house (note PROTEST, SWAP_PROTEST, deposit PROTEST): nMarks more open protests,
 *  the heights sticky-earliest within an episode. With no protest open the protest starts a fresh episode
 *  (HouseProtestEpisodeStart), unless the last episode's cure still runs at nHeight (HouseLastEpisodeCureRuns) and the
 *  protest may continue it:
 *  - before the family rules (FamilyRulesOn(nHeight) false), only if fOwedInLastEpisode: the claim's window ran out at
 *    or before the last episode's end (nEpisodeEndHeight), so it was owed in that episode;
 *  - with them on, whenever that cure still runs, whatever the claim and whoever paid before: the outcome is as if the
 *    episode were still live, so no holder's own payment (a plain REDEEM, its own pre-auth discharge, a SWAP_PAY: none
 *    needs the house) can end the episode and turn a later protest into no-cure. fOwedInLastEpisode then decides
 *    nothing; the callers still compute it for the rule before the switch.
 *  The cure then runs on from that episode's start (nProtestHeight still holds it), as D-2026-11-07-3 gives it: 7 days
 *  from the first protest in all, never a second cure. Once the cure has run out the fresh-episode rule applies as
 *  before, so no insolvency is dated before the protest's own block.
 *  From the switch the record also keeps the lapse the protest's own check enforced (nLapseHeight): a fresh episode's
 *  overwrites it, a live or continued one keeps the earliest (HouseFirstLapse). Below it the field stays as it was. */
void HouseRecordProtest(CHouse& house, uint32_t nHeight, uint32_t nMarks, uint32_t nDemandHeight, uint32_t nLapseHeight,
                        bool fOwedInLastEpisode);

/** For a protest of a claim whose window ran out at nLapseHeight: was it owed in the last episode (its window ran out at
 *  or before nEpisodeEndHeight)? False when there was no earlier episode. */
inline bool HouseClaimOwedInLastEpisode(const CHouseHeader& house, uint32_t nLapseHeight)
{
    return house.nEpisodeEndHeight != 0 && nLapseHeight <= house.nEpisodeEndHeight;
}

/** The cure window from stress origin nStress: a re-armed protest's time left (CHouse::nCureLeft), else
 *  HOUSE_STRESSED_WINDOW. */
uint64_t HouseCureWindow(const CHouseHeader& house, uint32_t nStress);

/** FAILED_HOUSE_DESIGN.md B ("collect, then pay"): at an insolvent house, payouts (note/deposit CLAIM, token COLLECT,
 * the partners' settle, CLOSE) wait until the loan book is empty, or (D-2026-11-27-1) at most
 * nCollectWindow + nCollectBackstop clock blocks past E. Monotonic:
 * the book only falls once the house has left Open, and the height only rises. False if not insolvent at nHeight. */
bool HouseCollectionDone(const CHouseHeader& house, int nHeight);

/** The first height at which anyone may CLOSE the house (nInsolventClaimWindow clock blocks past E;
 *  FAILED_HOUSE_DESIGN.md E); 0 if not insolvent. */
uint32_t HouseClaimWindowCloses(const CHouseHeader& house, int nHeight);

/** CLOSEd (or wound up by the partners' settle): stored Insolvent with every partner SETTLED. Every claim
 * and settle refuses from then on. No new record field: the settled partners are the marker. */
bool HouseClosed(const CHouse& house);

/** The accrual window [nStartOut, nEndOut) a DEMANDED note owes interest over
 * when it is paid (redeemed) at nPayHeight.
 *
 *   start = D            for a queue demand (plain, or pre-auth with the queue
 *                        marker), D = demand height
 *         = D + W        for a formal pre-auth demand (from window lapse)
 *   end   = E            if ALL of: the house is NOT suspended at payment
 *                        (nDeferInvokedHeight == 0), its latest reopen E =
 *                        nDeferEndedHeight is set and E >= D (the reopen came
 *                        after the demand), and nPayHeight <= E + W (paid within
 *                        the demand window after that reopen);
 *         = E + W        for a queue demand when the first three hold but
 *                        nPayHeight > E + W;
 *         = nPayHeight   otherwise - the note accrues until it is PAID.
 *   W = nDemandWindow. Interest is owed on max(0, end - start) blocks.
 *
 * Why this is robust across repeated episodes although nDeferEndedHeight is
 * overwritten by every reopen: the cap uses only the LATEST reopen, and only
 * when the house is open and paying within W of it. A note demanded in
 * episode 1 and paid during episode 2 (house suspended) accrues to payment; a
 * formal demand paid more than W after the latest reopen accrues to payment, a
 * queue demand to E + W; a note paid within W of the latest reopen accrues to
 * that reopen. The accrual is
 * therefore continuous from start to the point the house last made payment
 * possible-and-timely: a reopen-then-resuspend can never freeze it. No new
 * state - derived from stored heights only. */
void NoteDemandAccrualWindow(const CHouseHeader& house, uint32_t nDemandTag, uint32_t nPayHeight,
                             uint32_t nDemandWindow, uint32_t& nStartOut, uint32_t& nEndOut);

/** Interest owed on nUnits of a demanded note (tag nDemandTag; 0 = not
 * demanded -> 0) paid at nPayHeight: NoteDemandAccrualWindow + the schedule. */
CAmount NoteDemandInterest(const CHouseHeader& house, uint32_t nDemandTag, uint64_t nUnits,
                           uint32_t nPayHeight, const Consensus::Params& consensus);

/** The interest owed from the family rules' switch on the same windows: their bps x blocks summed, ONE division,
 * rounded up when fUp (NoteDemandRoundsUp) and down otherwise, then held to MAX_MONEY once. NoteDemandInterest - a
 * floor per window, each held to MAX_MONEY, their sum not - stays the rule below the switch and the owed measurement's.
 * Never below NoteDemandInterest short of MAX_MONEY, so the wallets build to it at every height. */
CAmount NoteDemandInterestOwed(const CHouseHeader& house, uint32_t nDemandTag, uint64_t nUnits, uint32_t nPayHeight,
                               const Consensus::Params& consensus, bool fUp);

// The dates on a clock (lifecycle.md 3.1). Each takes the clock's height. Every one that touches a clock record is a
// Readout; a consensus caller folds it with ValueOr at the value today's code took there, so the read's owner decides.

/** HouseCollectionDone at the clock's height (WindowE(), house.nLoanBookFace). */
FB_NODISCARD Readout<bool> HouseCollectionDone(const HouseClock& clock, const CHouseHeader& house);
/** HouseClaimWindowCloses at the clock's height: ClockDeadlineHeight(WindowE(), nInsolventClaimWindow); 0 if not
 *  insolvent. */
FB_NODISCARD Readout<uint32_t> HouseClaimWindowCloses(const HouseClock& clock);
/** The token holders' claim window is open at the clock's height h: E() != 0 and h < ClockDeadlineHeight(E(),
 *  nTokenClaimWindow, h). */
FB_NODISCARD Readout<bool> HouseTokenClaimOpen(const HouseClock& clock);
/** The height a failed house's windows and lapses are read at: E(), or the clock's height while E() is 0. */
FB_NODISCARD Readout<int> HouseFailureAnchor(const HouseClock& clock);
/** What a caller folding an Unknown anchor takes: (int)DEADLINE_IF_UNKNOWN, the anchor that E's fold gave before step
 *  L1b (a clock read at it answers 0). */
static const int ANCHOR_IF_UNKNOWN = -1;
/** The active time (seconds) the block at a height was judged on: ClockActiveOfBlockForChecks (houserate.cpp), which
 *  lives in the server library, so callers pass it in. Unknown on a missing clock record (the damage recorded). */
typedef Readout<int64_t> (*ActiveOfBlockFn)(uint32_t nHeight);
/** May the first waterfall op take the snapshot yet (validation_credit.cpp's comment at HouseSwapsSettled)?
 *  nPendingSwapUnits: the house's pending swap units, read by the caller first. With the family rules on at the clock's
 *  height, the swap deadline must also have passed in active seconds (fnActiveOf), as SWAP_DONE judges it: on main's
 *  clock the clock-block rule already implies it, so only a clock with sub-600-second steps (regtest's height clock)
 *  sees a difference. */
FB_NODISCARD Readout<bool> HouseSwapsSettledGiven(const HouseClock& clock, uint64_t nPendingSwapUnits,
                                                  ActiveOfBlockFn fnActiveOf);

/** The capital ramp's clean start: max(nProtestHeight, nDeferEndedHeight) (a protest, or the end of a suspension). */
uint32_t HouseCleanSince(const CHouseHeader& house);
/** What a suspension in the protest episode may still use, in clock blocks: nSuspensionCap less nEpisodeDeferBlocks
 *  when fInEpisode and the episode counters are current, else nSuspensionCap. The caller passes its own predicate: DEFER
 *  passes ProtestLive() (before it writes fDeferInEpisode), the status path the stored fDeferInEpisode. */
uint64_t HouseEpisodeCapLeft(const CHouseHeader& house, bool fInEpisode);
/** A demand's week to pay starts at the demand or at the last recovery from suspension, whichever is later (a note's
 *  queue coins may start it later still: the caller adds them). */
uint32_t HouseDemandWindowStart(const CHouseHeader& house, uint32_t nDemandHeight);
/** The height a demand's week to pay runs out: ClockDeadlineHeight(nWindowStart, nDemandWindow, nHeight). */
FB_NODISCARD Readout<uint32_t> HouseDemandLapse(uint32_t nWindowStart, int nHeight);
/** Draft 4 B: a token pays a demand made at nDemandHeight only within DEMAND_CHOICE_TOKEN_CLOCK_BLOCKS clock blocks of
 *  it. Unknown when a clock record is missing (its caller refuses the token as late; the read recorded the damage). */
FB_NODISCARD Readout<bool> DemandTokenInTime(uint32_t nDemandHeight, int nHeight);

/** A swap's day to pay runs out at this active time: its deadline, or the last recovery from suspension if later (no
 *  protest is valid while the house is suspended), plus nSwapPayWindowSecs. Unknown if the recovery's block can't be
 *  read. */
FB_NODISCARD Readout<int64_t> HouseSwapPayLapse(const CHouseHeader& house, int64_t nDeadlineActive,
                                                const Consensus::GramParams& gp, ActiveOfBlockFn fnActiveOf);
/** Was a swap whose day to pay ran out at nLapseActive owed in the last episode? Only while that episode's cure still
 *  runs at nHeight (HouseLastEpisodeCureRuns) is the end's block read: then lapse <= the end's active time. Unknown if
 *  the end's block can't be read. From the family rules' switch at nHeight, false with nothing read: a protest then
 *  continues any cure that still runs, owed or not (HouseRecordProtest). */
FB_NODISCARD Readout<bool> HouseSwapOwedInLastEpisode(const CHouseHeader& house, int nHeight, int64_t nLapseActive,
                                                      ActiveOfBlockFn fnActiveOf);
/** A swap's lapse as a height, for the record (HouseRecordProtest): the first height in [nFrom, nTo] whose block clock
 *  (fnActiveOf) reached nLapseActive, given that nTo's did (its protest's check). By halves: at most CLOCK_SEARCH_MAX_READS
 *  reads (validation.h), nTo never read. Unknown on a missing record, or on one that goes back against another read
 *  (the clock's active time never does): both record the damage. */
FB_NODISCARD Readout<uint32_t> HouseSwapLapseHeight(int64_t nLapseActive, uint32_t nFrom, uint32_t nTo,
                                                    ActiveOfBlockFn fnActiveOf);
/** The lapse height a swap PROTEST at nHeight records: from the family rules' switch, HouseSwapLapseHeight from the
 *  swap's demand (nDemandHeight) to nHeight; below it 0 with nothing read (the record keeps no lapse there,
 *  HouseRecordProtest). */
FB_NODISCARD Readout<uint32_t> HouseSwapProtestLapseHeight(int64_t nLapseActive, uint32_t nDemandHeight, int nHeight,
                                                           ActiveOfBlockFn fnActiveOf);

// The transitions: with HouseRecordProtest above, ATTEST's and REGISTER's attest-height writes and the stored-status
// writes, the only writers of the clock's inputs.

/** nPaid protests paid (a SWAP_PAY, a note REDEEM, a deposit DISCHARGE): nProtestOpen falls by nPaid, clamped at 0
 *  (exact bookkeeping never reaches the clamp, and a refusal there would brick redemption), and the last one paid ends
 *  the episode unless the house is suspended (HouseDischargeMaybeEndsEpisode). Each caller keeps its own guard. */
void HouseProtestPaid(CHouse& house, uint32_t nPaid, uint32_t nHeight);
/** DEFER's writes at nHeight: the suspension starts; fInEpisode (a protest live, read before this) puts it in that
 *  protest's episode, whose counters start here unless they already count it. */
void HouseDeferStart(CHouse& house, uint32_t nHeight, bool fInEpisode);
/** A recovery ATTEST at before.Height() lifts the suspension. A live protest re-arms with the cure time it had left when
 *  the suspension began (from before.StressOrigin() and before.CureWindow(): before is the clock made from this house at
 *  the ATTEST's height before the op's writes), floored at a day once per episode and at least 1; the suspended time counts against
 *  the episode's 12 months; an episode whose protests were all paid while suspended ends here. */
void HouseDeferRecovery(CHouse& house, const HouseClock& before);

#endif // BITCOIN_HOUSE_CLOCK_H
