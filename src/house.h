// Copyright (c) 2016 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_HOUSE_H
#define BITCOIN_HOUSE_H

#include <amount.h>
#include <pubkey.h>
#include <primitives/transaction.h>
#include <script/script.h>
#include <serialize.h>
#include <uint256.h>

#include <map>
#include <string>
#include <vector>

class CHashWriter;
/** UR-ext-13: put the network (its genesis hash) into a payload signature hash, right after the domain string. Every
 *  payload sighash calls it (house.cpp). */
void HashNetworkTag(CHashWriter& ss);

class CValidationState;

//
// Discount houses (Phase 3.1).
//
// A house is the note-issuing institution of the credit layer: a tiered,
// escrow-bonded registration whose pre-funded pledge capital is the ONLY
// input to the note-issuance cap (CM-2: N + D <= lambda * E; escrow-only
// counting). Four liability tiers ship in v1 (D1): solo bonded/encumbered
// (tiers 0/1, one partner) and multi-partner restricted structures (tier 2 =
// fixed M-of-N set, tier 3 = M-of-N with admission gate). Any partner leaving
// a multi-partner house - exit, expulsion, or house wind-down - has their
// pledge TAIL-LOCKED (Scottish post-exit liability), excluded from cap math
// immediately but reclaimable only after the tail expires.
//
// All constants are PROVISIONAL (H-1 / H-2) - revisit before real value.
//

// House operations carried by TRANSACTION_HOUSE_VERSION transactions
static const uint8_t HOUSE_OP_REGISTER = 1;
static const uint8_t HOUSE_OP_TOPUP    = 2;
static const uint8_t HOUSE_OP_ADMIT    = 3;
static const uint8_t HOUSE_OP_EXIT     = 4;
static const uint8_t HOUSE_OP_WINDDOWN = 5;
static const uint8_t HOUSE_OP_RECLAIM  = 6;
static const uint8_t HOUSE_OP_ATTEST   = 7;  // Phase 3.4 reserve attestation
static const uint8_t HOUSE_OP_DEFER    = 8;  // Phase 3.5 option clause: invoke
static const uint8_t HOUSE_OP_RENEW    = 9;  // Phase 3.5 option clause: one renewal
static const uint8_t HOUSE_OP_RELEASE  = 10; // Phase 3.5: release the locked till after recovery
// v0.2.19 members-only houses (spec gateway docs/design/members/MEMBERS_ONLY_HOUSES.md, D-2026-10-03-5)
static const uint8_t HOUSE_OP_REGISTER_MO   = 11; // REGISTER + house-type flags (a new op: old REGISTERs still decode)
static const uint8_t HOUSE_OP_MEMBER_ADD    = 12; // add member keyids (M-of-N)
static const uint8_t HOUSE_OP_MEMBER_REMOVE = 13; // schedule removals, MEMBER_REMOVE_DELAY blocks out (M-of-N)
static const uint8_t HOUSE_OP_MEMBER_PURGE  = 14; // delete records whose removal is final (M-of-N)
// v0.2.28 (gateway/docs/freebank/FAILED_HOUSE_DESIGN.md E, signed off 2026-10-16): once the claim window has closed
// (2 years after insolvency), ANYONE closes a failed house: partners get exactly their residual, the rest of the
// escrow goes to the mutual fund output, and every claim refuses from then on. No signature: every output is pinned.
static const uint8_t HOUSE_OP_CLOSE         = 15;
// 16 was TILL (gold into or out of the till vault) and 18 TILL_DECLARE: both retired with the gold vaults (Gold B,
// D-2026-11-07-1); the shape check refuses them.
static const uint8_t HOUSE_OP_RETIRED_TILL         = 16;
static const uint8_t HOUSE_OP_RETIRED_TILL_DECLARE = 18;
// 17 was EQUITY (anyone proved a house's equity negative, later its overdue bills above its escrow): retired by
// D-2026-11-07-3 - the chain can't see a bad loan unless the house lets it show, so a house closes only when it doesn't
// pay a demand. The shape check refuses it.
static const uint8_t HOUSE_OP_RETIRED_EQUITY       = 17;
// Gold B (D-2026-11-07-1; GOLD_B.md §1; houserate.h): the house's own binding rate. POST sets the bid and ask, signed by
// the rate key; SETKEY registers that key, approved by the house's M-of-N. The house record doesn't change: the rate and
// the key live in the units DB.
static const uint8_t HOUSE_OP_RATE          = 19;
// Gold B (GOLD_B.md §2): the house's charter - the gold tokens (on Ethereum) it pays in kind, each with the partners'
// related-issuer declaration. ADD takes effect at once, REMOVE 30 days after it is posted, RELATED restates the
// declaration; all approved by the house's M-of-N. The chain checks nothing on Ethereum: the charter is a statement.
static const uint8_t HOUSE_OP_CHARTER       = 20;
// S1X-18 (security: Low; Michael 11-25 yes): permissionless and value-neutral - spends 2..MAX_HOUSE_ESCROW_MERGE_INPUTS
// coins of ONE of the house's escrow lists (the brassage/claim change, or the reserve lock) into one escrow output equal
// to their sum, which replaces them in that list. Each REDEEM's spread and each op 10/11 bill added a coin, only the
// claims removed any, and settle / CLOSE must spend every listed coin: ~2,430 entries broke the standard weight and
// ~24,400 the consensus size, locking the residual. It takes the house slot, and in the mempool a pooled MERGE yields
// to every other op on that house, so it can never keep a DEMAND, PROTEST, CLAIM or discharge out.
static const uint8_t HOUSE_OP_ESCROW_MERGE  = 21;
static const uint8_t HOUSE_OP_MAX           = HOUSE_OP_ESCROW_MERGE;
static const uint8_t HOUSE_ESCROW_LIST_CHANGE  = 0;   // vOutEscrowChange
static const uint8_t HOUSE_ESCROW_LIST_RESERVE = 1;   // vOutReserveLock
static const size_t MAX_HOUSE_ESCROW_MERGE_INPUTS = 500;
static const uint8_t HOUSE_CHARTER_ADD     = 0;
static const uint8_t HOUSE_CHARTER_REMOVE  = 1;
static const uint8_t HOUSE_CHARTER_RELATED = 2;
static const size_t MAX_CHARTER_TOKENS = 8;   // live entries (not yet removed) per house
static const uint8_t HOUSE_RATE_POST   = 0;
static const uint8_t HOUSE_RATE_SETKEY = 1;
/** A related-issuer declaration (legal 2026-11-05): "related" = the token's issuer, or whoever controls its backing
 *  address, is a partner or key-holder of the house; or controls, is controlled by or is under common control with
 *  one; or is a close family member of one; or acts for one. 0 is never declared: it means no declaration exists
 *  (tokens admitted before the field, on easynet). */
static const uint8_t HOUSE_RELATED_UNDECLARED = 0;
static const uint8_t HOUSE_RELATED_NO         = 1;
static const uint8_t HOUSE_RELATED_YES        = 2;
/** The most bills HouseOverdueBills lists (RPCs and the explorer only; no consensus rule reads the list). */
static const size_t MAX_OVERDUE_BILLS_LISTED = 1000;

// House-type flags, fixed at registration (spec 4.0). REDEEM_ONLY only together with MEMBERS_ONLY.
static const uint8_t HOUSE_FLAG_MEMBERS_ONLY = 1;
static const uint8_t HOUSE_FLAG_REDEEM_ONLY  = 2;
static const uint8_t HOUSE_FLAGS_KNOWN       = HOUSE_FLAG_MEMBERS_ONLY | HOUSE_FLAG_REDEEM_ONLY;
/** Member records per house, removed-but-unpurged included (spec 4.4, PROVISIONAL). */
static const uint32_t MAX_HOUSE_MEMBERS = 100000;
/** Keyids per member op (spec 4.4; a 256-key batch with priors fits the 16,384-byte payload cap). */
static const size_t MAX_HOUSE_MEMBER_BATCH = 256;
/** Blocks from a removal's confirmation to its effect (spec 5: wallet comfort, not safety). */
static const uint32_t MEMBER_REMOVE_DELAY = 3;

// On-chain house status. Open / WoundDown are STORED; Stressed, Deferred and
// (until a waterfall op materializes it) Insolvent are DERIVED from stored
// heights by HouseEffectiveStatus - the 3.4 lazy machine, which 3.5 extends
// with the option clause. Deferred is a substate of Stressed: the house is
// impaired AND has invoked the clause, so redemption is queued rather than
// paid at par (ARCH s7 Option (c)).
static const char HOUSE_STATUS_OPEN       = 'o';
static const char HOUSE_STATUS_STRESSED   = 's'; // derived (3.4)
static const char HOUSE_STATUS_DEFERRED   = 'd'; // derived (3.5, option clause)
static const char HOUSE_STATUS_INSOLVENT  = 'i'; // derived, then materialized (3.4 / ARCH s7)
static const char HOUSE_STATUS_WOUNDDOWN  = 'w';

// Partner pledge status
static const char HOUSE_PARTNER_ACTIVE  = 'a';
static const char HOUSE_PARTNER_TAIL    = 't';
static const char HOUSE_PARTNER_SETTLED = 'x'; // residual paid at insolvency settle (3.4)

// Liability tiers (ARCH s6A). Tier semantics v1:
//   0 - bonded solo        (N == 1, M == 1)
//   1 - encumbered solo    (N == 1, M == 1; encumbrance is trust-only, CM-2)
//   2 - restricted M-of-N  (N >= 2, fixed set - no ADMIT)
//   3 - multi-partner      (N >= 2, ADMIT gated by M-of-N co-sign)
static const uint8_t HOUSE_TIER_BONDED_SOLO     = 0;
static const uint8_t HOUSE_TIER_ENCUMBERED_SOLO = 1;
static const uint8_t HOUSE_TIER_RESTRICTED      = 2;
static const uint8_t HOUSE_TIER_MULTI_PARTNER   = 3;
static const uint8_t MAX_HOUSE_TIER             = 3;

// Issuance-cap multiplier per tier, x10 (D4, PROVISIONAL H-1): the 3.2 mint
// cap enforces  notes + deposits <= (lambda_x10 / 10) * escrow.  T3 = 3.0 is
// the sim champion; lower tiers tighten linearly. Declared here so 3.2 / 3.4
// read one table.
static const uint32_t HOUSE_LAMBDA_X10[4] = {10, 15, 20, 30};

// Reserve floor (rho), percent of nMintedUnits the attested liquid till must
// cover. PROVISIONAL (H-1); enforced by the 3.4 attestation. Under D=0 and no
// secondary reserves this is also the CM-7 demand-coverage floor (same check).
static const uint32_t HOUSE_RESERVE_FLOOR_PCT = 10;

// Minimum pledge per partner, sats. PROVISIONAL (H-1).
static const CAmount HOUSE_MIN_PLEDGE = 10000000;

// Partner-set bounds. PROVISIONAL (H-1). (Aberdeen Town & County had 446
// partners in 1820; v1 caps the set to keep register txs and threshold
// verification bounded.)
static const size_t MAX_HOUSE_PARTNERS = 64;
/** UR1-3 (switch-on): the most approvers a house may require; two houses' approval sets must fit one settle payload. */
static const uint32_t MAX_HOUSE_THRESHOLD = 24;

// Pledge outpoints per partner. PROVISIONAL (H-3). Bounds the RECLAIM input
// scan and the on-disk CHouse record size against a top-up flood; a partner
// wanting more backing coalesces into larger top-ups. Enforced at TOPUP.
static const size_t MAX_HOUSE_PLEDGE_OUTPOINTS = 64;

// Tail-liability lock: blocks a leaving partner's pledge stays locked
// (~3 years at 10-minute blocks). PROVISIONAL (H-2); GovernX-mutable later.
static const uint32_t HOUSE_TAIL_BLOCKS = 157680;

// Note-class id: 1..16 chars, [a-z0-9] (ARCH s5, embedded at registration, D3)
static const size_t MAX_HOUSE_CLASS_ID_BYTES = 16;

// Stressed-state recovery window (ARCH s3.4): blocks from the stress origin
// until a house becomes (lazily) Insolvent. PROVISIONAL (H-1). Consensus
// value 1008; mutable ONLY via the regtest-gated -stressedwindow override
// (integration gates cannot mine a week of blocks) - init.cpp rejects the
// arg on any other network.
extern uint32_t HOUSE_STRESSED_WINDOW;
// Gold B (D-2026-11-07-2/-3): one cure per 180 days (in blocks, as the stressed window: ~180 days at 10-minute blocks).
// A cure is a protest episode: a fresh one starting within this many blocks of the last one's start (CHouse::
// nProtestHeight, never cleared) finds no cure - the house is insolvent from that block (CHouse::nNoCureHeight).
static const uint32_t HOUSE_CURE_SPACING_BLOCKS = 25920;

//
// Reserve attestation (Phase 3.4). All PROVISIONAL (A-1); GovernX-mutable
// post-launch. The machine's SHAPE (states, transitions, proof crypto,
// pro-rata formula, note seniority) is consensus-forever; only these dials
// move.
//

// Attestation cadence, blocks (~daily at 10-min target). Consensus value 144;
// regtest-only -attestcadence override (see HOUSE_STRESSED_WINDOW note).
extern uint32_t HOUSE_ATTEST_CADENCE;

// Consecutive missed cadences before a house is (lazily) Stressed. Stress
// origin = nLastAttestHeight + HOUSE_ATTEST_MISS_N * HOUSE_ATTEST_CADENCE + 1.
static const uint32_t HOUSE_ATTEST_MISS_N = 2;

// Max age (blocks) of an attestation's nAsOfHeight at connect time - bounds
// how stale the per-proof block-hash challenge may be (~12 h).
static const uint32_t HOUSE_ATTEST_STALENESS = 72;

// Max reserve-proof outpoints per attestation (mirrors MAX_HOUSE_PLEDGE_OUTPOINTS).
static const size_t MAX_ATTEST_PROOFS = 64;

// Recovery hysteresis: Stressed -> Open requires the attested ratio to reach
// floor + buffer (15%), uniformly for every recovery (D9), so a house cannot
// flap across the 10% boundary. In-band attestations preserve current state.
static const uint32_t HOUSE_RESTORE_BUFFER_PCT = 5;

//
// Option clause (Phase 3.5, ARCH s7 Option (c)). All PROVISIONAL (R-1) and -
// CRITICALLY - none of these numbers is validated for base-native v1: Stage-2's
// calibration was fitted to a payoff geometry we do not have (its failed banks
// repaid ~100c of face; ours repay 1/lambda ~= 33c). The MECHANISM ships; the
// DIALS await a v1-shaped sim run.
//

// v0.2.18 (operator sign-off 2026-10-02, Q1-Q5): a suspension has NO END
// DATE. The 90-day window, the one renewal (RENEW is retired - the op is
// invalid) and the confidence-death guard are gone; repeat suspensions are
// allowed. A suspended house becomes insolvent only by SILENCE (see
// HouseEffectiveStatus and Consensus::Params::nDeferSilenceWindow). Queued
// notes earn the rate in Consensus::Params::vDeferInterestSchedule (10%/yr from
// block 0), which replaced the constant HOUSE_DEFER_INTEREST_BPS.
static const uint32_t BLOCKS_PER_YEAR = 52560;

//
// Dynamic brassage (Phase 3.5 D1/D8/D10) - a consensus redemption SPREAD that
// escalates as the attested reserve ratio falls toward theta.
//
// What it is for: the race-to-the-window. Redeeming at par on a fractional
// reserve ALWAYS lowers the reserve ratio (d(rr)/d(delta) = (R-N)/(N-delta)^2 < 0
// for R < N), so each holder who runs makes the next holder's run more urgent.
// The first out gets 100c; those left at insolvency get 1/lambda (33c at T3).
// The spread prices that exit, so the runner compensates the stayers instead of
// stranding them - the fee is a required escrow-tagged output, i.e. it goes
// straight into the pot the stayers will claim from.
//
// theta is a SCHEDULE CONSTANT - the far end of the ramp - NOT a trigger and
// NOT a state. The sim's automatic firing at theta is deliberately rejected: it
// would hand an attacker a kill switch, and it would need a per-height sweep the
// chassis forbids.
//
// !! THE NUMBERS ARE NOT VALIDATED FOR v1 !! Stage-2's calibration was fitted to
// a payoff geometry we do not have (its failed banks repaid ~100c of face; ours
// repay 1/lambda). In the sim's OWN base-native control brassage is a measured
// no-op - its only ignition source is a gold-basis shock that 1:1 removes. The
// MECHANISM ships. DIALS now VALIDATED by OQ-SIM-V1 (2026-07-26, gateway/sim/run_v1_full.py):
// theta=rho/4, defer-window 90d, defer-interest 5% confirmed insensitive under the CM-5b race;
// brassage-max raised 300->400. Noteholder loss = 0 across the whole sweep (failures are solvent
// social-deaths, recovery 1.0). See FREEBANK_OPEN_QUESTIONS.md OQ-SIM-V1 (RESOLVED).
static const uint32_t HOUSE_THETA_BPS = 250;          // rho/4
static const uint32_t HOUSE_BRASSAGE_MAX_BPS = 400;   // 4% at/below theta (OQ-SIM-V1 2026-07-26: 3% sat exactly at the run-survival threshold; 4% holds an 8%/day run — ~2x margin — at zero calm-market cost since the fee is prox-gated)
// beta_base = 0 (D8a): exact PAR while Open. Since an Open house always has
// rr >= rho (a below-floor attestation is precisely what makes it Stressed),
// the spread can only ever bite once the house is publicly impaired - which
// keeps 3.4-D6's "redemption at par" invariant intact in the Open state at
// zero measured cost.

// CHouse on-disk serialization version (D10). v4 = 3.5 layout (option-clause
// state). Any record with a different version byte is rejected at read - each
// layout change bumps this and adds a guarded migration.
// v7 (settlement Phase A): nLastSettleHeight - the per-house settle cadence
// stamp. Migration is CODE-ENFORCED read-by-stored-version: a v6 record reads
// at its old layout and the field defaults to 0 (never settled) - an
// un-upgraded record can never silently misread, and reindexed vs
// non-reindexed nodes hold identical bytes.
// v8 (Phase 3.9 / B1): the loan book - nLoanBookFace plus the 128-bit
// maturity-weight accumulator. A v7 record defaults to an empty book, which is
// exactly what every pre-B1 house has (no discount op existed).
// v10 (members-only houses, v0.2.19): the house-type flags. A v9 record reads as 0 = open, which every pre-v0.2.19
// house is (REGISTER_MO did not exist).
// v11 (Chaumian token record, v0.2.20): nTokenUnits. A v10 record reads as 0, which every pre-v0.2.20 house holds
// (NOTE_OP_LOCK was reserved inert).
// v12 (token holders' claim at a failed house, gateway docs/freebank/TOKEN_CLAIM_DESIGN.md draft 3): the claim
// totals. A v11 record reads as 0: no claim op existed.
/** S1X-16: an ADMIT approval names its last valid height, at most this far ahead (about 7 days of 10-minute blocks). */
static const uint32_t HOUSE_ADMIT_APPROVAL_MAX_BLOCKS = 1008;
static const uint8_t HOUSE_SER_VERSION = 15;   // 14 = Gold B: one cure per 180 days (nNoCureHeight, D-2026-11-07-3); 15 = UR-ext-12 episode counters

/** One partner's pledge. Solo houses (tiers 0/1) hold exactly one entry. */
struct HousePartner {
    std::vector<unsigned char> vchPubKey;  // 33-byte compressed
    CAmount amountPledge;                  // cumulative (register + topups)
    std::vector<COutPoint> vOutPledge;     // the locked escrow UTXO(s)
    char status;                           // active | tail | settled
    uint32_t nTailUnlockHeight;            // valid when status == tail
    // The partner's LIVE escrow at insolvency materialization - their weight
    // in the residual settle (3.4 review). amountPledge is deliberately never
    // decremented by RECLAIM (the 3.1 undo design), so weighting the residual
    // by it would pay a partner who already withdrew their capital, diluting
    // the partners whose escrow is actually in the pot. 0 until materialized.
    CAmount amountInsolventPledge;

    HousePartner() : amountPledge(0), status(HOUSE_PARTNER_ACTIVE), nTailUnlockHeight(0),
                     amountInsolventPledge(0) {}

    ADD_SERIALIZE_METHODS

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        READWRITE(vchPubKey);
        READWRITE(amountPledge);
        READWRITE(vOutPledge);
        READWRITE(status);
        READWRITE(nTailUnlockHeight);
        READWRITE(amountInsolventPledge);
    }
};

/** Gold B ramp (GOLD_B.md §5): a tranche of a partner's escrow - the pledge and the block it arrived. REGISTER, ADMIT
 *  and TOPUP add one; the issuing capacity counts each at a multiple that grows with its clean age. */
struct CEscrowTranche {
    uint32_t nPartner;
    CAmount amount;
    uint32_t nStartHeight;

    CEscrowTranche() : nPartner(0), amount(0), nStartHeight(0) {}
    CEscrowTranche(uint32_t nPartnerIn, CAmount amountIn, uint32_t nStartIn)
        : nPartner(nPartnerIn), amount(amountIn), nStartHeight(nStartIn) {}

    ADD_SERIALIZE_METHODS

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        READWRITE(nPartner);
        READWRITE(amount);
        READWRITE(nStartHeight);
    }
};

/** The consensus house record persisted in HouseDB. */
struct CHouse {
    uint32_t nHouseID;                       // dense id (bill nBillID pattern); coin tags carry this
    uint256 houseID;                         // sha256 of the founding declaration - canonical identity
    uint8_t nTier;
    uint32_t nThresholdM;                    // approvals needed for threshold ops (1 for solo)
    std::vector<HousePartner> vPartner;
    // Note-class declaration (ARCH s5; D3 - embedded at registration)
    std::string strClassID;                  // globally unique, [a-z0-9]{1,16}
    uint64_t nDenomMgGold;                   // smallest unit in mg of gold (CM-4); inert until 3.2
    std::vector<unsigned char> vchRedemptionDestPK;
    char status;
    uint32_t nRegisteredHeight;
    uint256 txidRegister;
    // Outstanding note units (Phase 3.2): the N in the CM-2 cap N + D <= lambda*E
    // and the house's on-chain liability (backs GetHouseLiabilities()). Grown by
    // NOTE_OP_MINT, shrunk by NOTE_OP_REDEEM; reorg-safe via net-delta staging.
    // Includes nTokenUnits (v0.2.20): locking notes as token backing leaves it unchanged.
    uint64_t nMintedUnits;
    // Reserve attestation state (Phase 3.4). Stressed/Insolvent are DERIVED
    // from these by HouseEffectiveStatus() - status stays 'o' on disk until
    // insolvency is materialized by the first waterfall claim (D3).
    uint32_t nLastAttestHeight;              // init = nRegisteredHeight (one full miss-window of grace)
    CAmount amountLastAttestReserves;        // informational snapshot of the last accepted attestation
    uint32_t nStressSinceHeight;             // 0 = none; ratio-breach stress origin (tx-written by ATTEST)
    // Insolvency snapshot, written once by the first NOTE_OP_CLAIM (stamp-match
    // undo). Fixed denominator for the pro-rata waterfall (D5).
    uint32_t nInsolventHeight;               // 0 = not materialized
    uint64_t nInsolventUnits;                // nMintedUnits at materialization
    CAmount amountInsolventPot;              // total pledged escrow (ACTIVE + TAIL) at materialization
    // Escrow-change outpoints created by waterfall claims (vout[1] of each
    // claim with change): the partner vOutPledge lists keep the ORIGINAL
    // (spent) outpoints, so without this the live pot would be un-enumerable
    // after the first claim. Appended at claim connect, pruned by claim undo.
    std::vector<COutPoint> vOutEscrowChange;
    // Option-clause state (Phase 3.5). Deferral is DERIVED from these, exactly
    // like Stressed/Insolvent - no automatic writes, nothing new to undo.
    uint32_t nDeferInvokedHeight;      // 0 = not deferring; height of the current invocation
    uint32_t nDeferRenewals;           // v0.2.18: always 0 (RENEW retired); kept for the layout + ATTEST priors
    uint32_t nDeferCumBlocks;          // cumulative suspended blocks over CLOSED episodes (published)
    uint32_t nDeferActivations;        // lifetime invocations (published)
    uint32_t nDeferLastActivation;     // height of the most recent invocation (DEFER anti-replay prior)
    // DR-2: the height the most recent deferral episode ENDED (recovery
    // attestation), 0 if none has ever closed. Overwritten by every reopen.
    // v0.2.18 (Q8): a demanded note paid within nDemandWindow of this height,
    // while the house is open, stops accruing here; otherwise it accrues until
    // paid (NoteDemandAccrualWindow in note.h has the exact rule).
    uint32_t nDeferEndedHeight;
    // The TILL locked into consensus custody at DEFER (3.5 D11). Suspending is
    // not free: a house that stops paying its holders must put its liquid
    // reserves where the holders can reach them. These coins are escrow-tagged,
    // count in the insolvency pot, and are releasable only once the clause has
    // been lifted (HOUSE_OP_RELEASE) - which is what turns 3.4-D12's
    // unenforceable "reserves frozen on first detection" into a real rule, and
    // collapses the run-payoff cliff from 1/lambda toward 1/lambda + rho.
    std::vector<COutPoint> vOutReserveLock;
    // Term-deposit accounting (Phase 3.8). nDepositUnits = the D in the CM-2 cap
    // N + D <= lambda*E: sum of outstanding deposit PRINCIPAL (a liability, grown
    // by ORIGINATE, shrunk by WITHDRAW/CLAIM). nDepositWtMat{Hi,Lo} = the 128-bit
    // Sigma(principal_i * maturity_height_i) accumulator (one term overflows u64:
    // principal <= MAX_MONEY times a height >= 2^76), for the match-funding WAM;
    // stored as two u64 words. nInsolventDepositPrincipal = the waterfall snapshot
    // (0 until the first waterfall op materializes insolvency).
    uint64_t nDepositUnits;
    uint64_t nDepositWtMatHi;
    uint64_t nDepositWtMatLo;
    uint64_t nInsolventDepositPrincipal;
    // Settlement Phase A (v7): height of this house's last SETTLE_OP_EXCHANGE
    // (0 = never). Cadence is an eligibility comparison against this stamp -
    // never a sweep. Mutated only by the settle connect/undo (payload-prior
    // bound, ATTEST pattern).
    uint32_t nLastSettleHeight;
    // The LOAN BOOK L (Phase 3.9 / B1): bills bought for the house's own
    // account. An ASSET, "reported not counted as backing" (ARCH:428) - it
    // enters NO cap, NO reserve and NO insolvency pot. It exists so the
    // match-funding rule can bind and so Tx-14/Tx-15 have a substrate.
    // nLoanBookFace = Sigma(bill.amount) over house-held bills, in mg since gram notes (S1X-9), valued
    // at FACE (B1 OD-2: face is what canon attests, what matures, and is already
    // in the immutable bill record). nLoanWtMat{Hi,Lo} = the 128-bit
    // Sigma(face_i * maturity_height_i) accumulator - one term overflows u64 -
    // stored as two u64 words, the nDepositWtMat{Hi,Lo} pattern.
    //
    // INVARIANT (T-d3 gate): bill.nOwnerHouseID != 0 <=> the bill is in exactly
    // one house's book <=> its status is 'a'. Both terminal house ops (HRETIRE,
    // HCLAIM) clear the owner and exit the book in the same step, so
    // Sigma{bill.amount : nOwnerHouseID == H} == H.nLoanBookFace always.
    uint64_t nLoanBookFace;
    uint64_t nLoanWtMatHi;
    uint64_t nLoanWtMatLo;
    // PROTEST state (Phase 3.5b / B3, D-v operator-decided 2026-08-04). A bearer
    // whose PRE-AUTHORISED demand goes undischarged for HOUSE_DEMAND_WINDOW may
    // protest, which stamps a THIRD stress origin (HouseStressOrigin) that an
    // ATTESTATION CANNOT CLEAR - only a discharge can. Reserves are not
    // redemption, and that asymmetry is the whole mechanism.
    //
    // nProtestOpen is a COUNTER, NOT A FLAG, and the distinction is the design.
    // With a flag, a stonewalling house pays ONE holder just before each window
    // expiry, clears the protest, and the next protest starts a FRESH insolvency
    // clock - the queue drains at one holder per WINDOW and expiry never
    // arrives. It looks compliant and is not. The counter keeps ONE continuous
    // clock: protest increments, a covering discharge decrements, and the origin
    // clears only at ZERO. This is forced by the rule the stress machine already
    // states (HouseStressOrigin: "the window clock never resets without a real
    // recovery" - T4); a flag would have broken an invariant the code had
    // already learned.
    //
    // GRANULARITY (T-b3 build refinement of the signed D-v, preserving its
    // invariant exactly): the unit counted is the LIVE MARKED COIN, not the
    // protest op. A protest increments by the number of coins it re-issues
    // with the PROTESTED marker; burning a marked coin (either redeem mode)
    // decrements by one. Per-op counting has no exact inverse - one op can
    // mark N coins whose burns arrive in separate transactions, and "which
    // burn was the last of ITS op" is unanswerable without a per-demand
    // registry. Per-coin, increment and decrement are exact mirrors, the
    // counter is zero exactly when no protested claim is outstanding, and the
    // state stays O(1).
    //
    // nProtestHeight is STICKY-EARLIEST: a later protest never moves it forward,
    // matching HouseStressOrigin's own earliest-wins merge.
    // nProtestDemandHeight is the demand height of the OLDEST protested demand,
    // so a discharge knows which coins clear it.
    //
    // INERT-AT-ZERO (T-b5): when the counter reaches zero the heights are NOT
    // cleared - they go inert (every consumer gates on ProtestLive()) and the
    // next FRESH episode overwrites them (the PROTEST arm branches on the
    // counter). This is what makes the reorg path exact and O(1): the REDEEM
    // undo recounts marked burns from the undo coins and re-adds, with no
    // height restore needed - a clear would strand the pre-clear values
    // (sticky from protests whose coins were burned in EARLIER txs) beyond
    // any undo data the clearing tx carries. The DERIVED origin still
    // vanishes exactly at zero; only the representation persists.
    uint32_t nProtestOpen;
    uint32_t nProtestHeight;
    uint32_t nProtestDemandHeight;
    // v10: HOUSE_FLAG_* from HOUSE_OP_REGISTER_MO, immutable (spec 4.0). 0 = an open house.
    uint8_t nFlags;
    // v11 (v0.2.20, D-2026-10-08-1): note units held as the backing of the house's Chaumian tokens - grown by
    // NOTE_OP_LOCK (the mint record), shrunk by NOTE_OP_UNLOCK (the burn record), which can never take it below 0.
    // Part of nMintedUnits, never in addition to it: the locked notes are still the house's liability, so every cap,
    // the health report, wind-down and the failure payout count tokens as notes.
    uint64_t nTokenUnits;
    // v12: the token holders' claim at a failed house (NOTE_OP_TOKEN_CLAIM / NOTE_OP_TOKEN_COLLECT). T and the claim
    // count grow during the window; collects (after it) pay each claim amount x min(1, B / T) from the escrow, where B
    // is nTokenBase: nTokenUnits as the first collect found it (nothing else moves nTokenUnits once insolvent).
    // Stamped heights make each first-time effect exact to undo.
    uint64_t nTokenClaimed;        // T: the sum of claimed token amounts
    uint32_t nTokenClaims;         // claims recorded
    uint32_t nTokenCollected;      // claims collected
    uint64_t nTokenBase;           // B, set by the first collect
    uint32_t nTokenBaseHeight;     // the first collect's height (0 = none yet)
    uint64_t nTokenPaid;           // units paid out by collects
    uint64_t nTokenWriteOff;       // units written off when the last claim was collected (or none was made)
    uint32_t nTokenWriteOffHeight; // 0 = not written off
    // v13 (gram-notes release, R2-int-10): the insolvency snapshot's price (sats per gram) and gold (the vaults' units,
    // mg), which rank the tranches in value: notes take gold first, then sECX at this price up to par; deposits the
    // rest up to par; partners what is left. Written with nInsolventHeight (a snapshot always has a price).
    uint64_t nInsolventSatsPerGram;
    uint64_t nInsolventGoldMg;
    // v13: the height the retired EQUITY op proved equity negative. Gold B: always 0 (the op is retired,
    // D-2026-11-07-3); the field stays in the record layout.
    uint32_t nEquityNegativeHeight;
    // v14 (Gold B, D-2026-11-07-2/-3): the height a fresh protest episode found no cure available - it started within
    // HOUSE_CURE_SPACING_BLOCKS of the last episode's end - plus one: the house is insolvent from the block after that
    // protest (R5-4; 0 = none).
    uint32_t nNoCureHeight;
    // v14 (Gold B ramp, GOLD_B.md §5): the escrow tranches (bounded by MAX_HOUSE_PLEDGE_OUTPOINTS per partner).
    std::vector<CEscrowTranche> vEscrowTranche;
    // v14 (Gold B; design 2026-11-08): a suspension's recovery that re-arms a live protest CONTINUES the cure that was
    // running when the suspension began, with the clock blocks it had left (floored at a day): the window from the
    // re-arm (nDeferEndedHeight). 0 = no re-arm recorded (a fresh cure's full HOUSE_STRESSED_WINDOW).
    uint32_t nCureLeft;
    // v15 (UR-ext-12, switch-on, Michael 2026-11-10): one trouble episode per unpaid protest. An episode starts with a
    // fresh protest (nProtestHeight is its start) and lasts while a protest is live or the house is suspended. Within
    // it the cure's 144-block floor applies once and suspended time is summed and capped at nSuspensionCap, however
    // many times the house defers and recovers. The counters belong to the episode whose start is nEpisodeAnchor; a
    // later fresh protest moves nProtestHeight, so a stale anchor reads as a fresh episode (no write at the protest).
    uint32_t nEpisodeAnchor;       // nProtestHeight of the episode the counters count (0 = none)
    uint32_t nEpisodeDeferBlocks;  // clock blocks suspended so far in that episode
    uint8_t fEpisodeFloorUsed;     // its cure re-arm has used the 144-block floor
    uint8_t fDeferInEpisode;       // the live suspension began inside an episode (a protest was live at DEFER)
    // UR-ext-12 precision 2 (design 2026-11-10): the height the last episode ENDED - its protests all paid AND the house
    // not suspended, whichever came last. The 180-day cure spacing counts from it; 0 = no earlier episode. Written by a
    // discharge that takes nProtestOpen to 0 while not suspended, or the recovery ATTEST that ends a suspension inside
    // an episode with no protest left. Undone from HouseDB's per-block record (option B), not from payload priors.
    uint32_t nEpisodeEndHeight;

    CHouse() : nHouseID(0), nTier(0), nThresholdM(1), nDenomMgGold(0),
               status(HOUSE_STATUS_OPEN), nRegisteredHeight(0), nMintedUnits(0),
               nLastAttestHeight(0), amountLastAttestReserves(0), nStressSinceHeight(0),
               nInsolventHeight(0), nInsolventUnits(0), amountInsolventPot(0),
               nDeferInvokedHeight(0), nDeferRenewals(0), nDeferCumBlocks(0),
               nDeferActivations(0), nDeferLastActivation(0), nDeferEndedHeight(0),
               nDepositUnits(0), nDepositWtMatHi(0), nDepositWtMatLo(0),
               nInsolventDepositPrincipal(0), nLastSettleHeight(0),
               nLoanBookFace(0), nLoanWtMatHi(0), nLoanWtMatLo(0),
               nProtestOpen(0), nProtestHeight(0), nProtestDemandHeight(0), nFlags(0), nTokenUnits(0),
               nTokenClaimed(0), nTokenClaims(0), nTokenCollected(0), nTokenBase(0), nTokenBaseHeight(0),
               nTokenPaid(0), nTokenWriteOff(0), nTokenWriteOffHeight(0), nInsolventSatsPerGram(0),
               nInsolventGoldMg(0), nEquityNegativeHeight(0), nNoCureHeight(0), nCureLeft(0),
               nEpisodeAnchor(0), nEpisodeDeferBlocks(0), fEpisodeFloorUsed(0), fDeferInEpisode(0),
               nEpisodeEndHeight(0) {}

    bool IsMembersOnly() const { return (nFlags & HOUSE_FLAG_MEMBERS_ONLY) != 0; }
    bool IsRedeemOnly() const { return (nFlags & HOUSE_FLAG_REDEEM_ONLY) != 0; }

    /** The 128-bit weighted-maturity accumulator Sigma(principal_i * maturity_i). */
    unsigned __int128 DepositWtMaturity() const
    {
        return ((unsigned __int128)nDepositWtMatHi << 64) | (unsigned __int128)nDepositWtMatLo;
    }
    void SetDepositWtMaturity(unsigned __int128 v)
    {
        nDepositWtMatHi = (uint64_t)(v >> 64);
        nDepositWtMatLo = (uint64_t)v;
    }

    /** The loan book's 128-bit accumulator Sigma(face_i * maturity_i). */
    unsigned __int128 LoanWtMaturity() const
    {
        return ((unsigned __int128)nLoanWtMatHi << 64) | (unsigned __int128)nLoanWtMatLo;
    }
    void SetLoanWtMaturity(unsigned __int128 v)
    {
        nLoanWtMatHi = (uint64_t)(v >> 64);
        nLoanWtMatLo = (uint64_t)v;
    }

    /** Cap escrow E (CM-2): the sum of ACTIVE pledges only. */
    CAmount ActiveEscrow() const
    {
        CAmount total = 0;
        for (const HousePartner& p : vPartner) {
            if (p.status == HOUSE_PARTNER_ACTIVE)
                total += p.amountPledge;
        }
        return total;
    }

    int ActivePartnerCount() const
    {
        int n = 0;
        for (const HousePartner& p : vPartner) {
            if (p.status == HOUSE_PARTNER_ACTIVE)
                n++;
        }
        return n;
    }

    ADD_SERIALIZE_METHODS

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        // Version prefix (D10): one byte buys guarded migrations for every
        // future layout change. Unknown versions are a hard read failure -
        // never silently defaulted (consensus state).
        uint8_t nSerVersion = HOUSE_SER_VERSION;
        READWRITE(nSerVersion);
        // Guarded migration: a FUTURE version is a hard read failure (never
        // silently defaulted - this is consensus state), but a PAST version is
        // read at its old layout and the fields added since default to their
        // constructor values (below). v4 (pre-3.8) records carry no deposit leg.
        if (ser_action.ForRead() && nSerVersion > HOUSE_SER_VERSION)
            throw std::ios_base::failure("CHouse: unknown serialization version");
        READWRITE(nHouseID);
        READWRITE(houseID);
        READWRITE(nTier);
        READWRITE(nThresholdM);
        READWRITE(vPartner);
        READWRITE(strClassID);
        READWRITE(nDenomMgGold);
        READWRITE(vchRedemptionDestPK);
        READWRITE(status);
        READWRITE(nRegisteredHeight);
        READWRITE(txidRegister);
        READWRITE(nMintedUnits);
        READWRITE(nLastAttestHeight);
        READWRITE(amountLastAttestReserves);
        READWRITE(nStressSinceHeight);
        READWRITE(nInsolventHeight);
        READWRITE(nInsolventUnits);
        READWRITE(amountInsolventPot);
        READWRITE(vOutEscrowChange);
        READWRITE(nDeferInvokedHeight);
        READWRITE(nDeferRenewals);
        READWRITE(nDeferCumBlocks);
        READWRITE(nDeferActivations);
        READWRITE(nDeferLastActivation);
        READWRITE(vOutReserveLock);
        // v5 (Phase 3.8): term-deposit accounting. A v4 record has none of these
        // - they stay 0 from the constructor (a house with no deposits).
        if (nSerVersion >= 5) {
            READWRITE(nDepositUnits);
            READWRITE(nDepositWtMatHi);
            READWRITE(nDepositWtMatLo);
            READWRITE(nInsolventDepositPrincipal);
        }
        // v6 (DR-2): episode-end height for the deferral-interest cap. A v5
        // record defaults to 0 = no episode has closed; a demanded note on such
        // a record keeps the (old) uncapped accrual until the next recovery.
        if (nSerVersion >= 6) {
            READWRITE(nDeferEndedHeight);
        }
        // v7 (settlement Phase A): the per-house settle cadence stamp. A v6
        // record defaults to 0 = never settled (immediately cadence-eligible).
        if (nSerVersion >= 7) {
            READWRITE(nLastSettleHeight);
        }
        // v8 (Phase 3.9 / B1): the loan book. A v7 record defaults to an empty
        // book - which is exactly right, since no discount op existed before
        // this version, so L was structurally 0 on every pre-B1 record.
        if (nSerVersion >= 8) {
            READWRITE(nLoanBookFace);
            READWRITE(nLoanWtMatHi);
            READWRITE(nLoanWtMatLo);
        }
        // v9 (Phase 3.5b / B3): protest state. A v8 record defaults to no live
        // protest - structurally correct, since no PROTEST op existed before
        // this version, so every pre-B3 record had zero of them by construction.
        if (nSerVersion >= 9) {
            READWRITE(nProtestOpen);
            READWRITE(nProtestHeight);
            READWRITE(nProtestDemandHeight);
        }
        // v10: house-type flags. A v9 record is an open house (see HOUSE_SER_VERSION).
        if (nSerVersion >= 10) {
            READWRITE(nFlags);
        }
        // v11: the token backing. A v10 record has none (LOCK was inert): 0.
        if (nSerVersion >= 11) {
            READWRITE(nTokenUnits);
        }
        // v12: the claim totals. A v11 record has none (no claim op existed): 0.
        if (nSerVersion >= 12) {
            READWRITE(nTokenClaimed);
            READWRITE(nTokenClaims);
            READWRITE(nTokenCollected);
            READWRITE(nTokenBase);
            READWRITE(nTokenBaseHeight);
            READWRITE(nTokenPaid);
            READWRITE(nTokenWriteOff);
            READWRITE(nTokenWriteOffHeight);
        }
        // v13: the snapshot's price and gold. A v12 record predates the gram-notes release: 0.
        if (nSerVersion >= 13) {
            READWRITE(nInsolventSatsPerGram);
            READWRITE(nInsolventGoldMg);
            READWRITE(nEquityNegativeHeight);
        }
        // v14: the no-cure height. A v13 record predates Gold B: 0.
        if (nSerVersion >= 14) {
            READWRITE(nNoCureHeight);
            READWRITE(vEscrowTranche);
            READWRITE(nCureLeft);
        }
        // v15: the episode counters (UR-ext-12). A v14 record predates them: 0 (main has no houses; easynet resets).
        if (nSerVersion >= 15) {
            READWRITE(nEpisodeAnchor);
            READWRITE(nEpisodeDeferBlocks);
            READWRITE(fEpisodeFloorUsed);
            READWRITE(fDeferInEpisode);
            READWRITE(nEpisodeEndHeight);
        }
    }

    /** Is a protest live? (counter semantics - see the field comments.) */
    bool ProtestLive() const { return nProtestOpen > 0; }

    /** Cumulative suspended blocks INCLUDING the episode running at nHeight
     * (published as defer_suspended_blocks so the market can price a house
     * that keeps reaching for the clause; no consensus rule reads it). */
    uint32_t DeferSuspendedBlocks(int nHeight) const
    {
        uint32_t n = nDeferCumBlocks;
        if (nDeferInvokedHeight != 0 && nHeight > 0 && (uint32_t)nHeight > nDeferInvokedHeight)
            n += (uint32_t)nHeight - nDeferInvokedHeight;
        return n;
    }
};

//
// v12 trailer payloads, one per HOUSE_OP_*
//

/** Founding declaration + one pledge output per partner (vout[i] for partner i).
 * Every founding partner signs HouseRegisterSigHash over the declaration digest
 * + their own index + pledge amount (binds the posted bond - Bills-ISSUE
 * anti-front-run pattern). */
struct HouseRegister {
    uint8_t nTier;
    uint32_t nThresholdM;
    std::string strClassID;
    uint64_t nDenomMgGold;
    std::vector<unsigned char> vchRedemptionDestPK;
    std::vector<std::vector<unsigned char>> vPartnerPubKey;
    std::vector<CAmount> vPledgeAmount;              // parallel to vPartnerPubKey
    std::vector<std::vector<unsigned char>> vPartnerSig;

    HouseRegister() : nTier(0), nThresholdM(1), nDenomMgGold(0) {}

    ADD_SERIALIZE_METHODS

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        READWRITE(nTier);
        READWRITE(nThresholdM);
        READWRITE(strClassID);
        READWRITE(nDenomMgGold);
        READWRITE(vchRedemptionDestPK);
        READWRITE(vPartnerPubKey);
        READWRITE(vPledgeAmount);
        READWRITE(vPartnerSig);
    }
};

/** Partner grows their own pledge; vout[0] = the added escrow output. */
struct HouseTopup {
    uint32_t nHouseID;
    uint32_t nPartnerIndex;
    // S1X-65 (D-2026-11-29-1): a merge into the partner's newest tranche (required while it is young, refused after: see
    // HouseTopupMergeRequired) names that tranche as it stands, its amount and start height, so the disconnect restores
    // it exactly; 0, 0 adds a new tranche.
    CAmount amountMergePrior;
    uint32_t nMergePriorStart;
    std::vector<unsigned char> vchSig;   // over HouseTopupSigHash (binds outputs and the merge priors)

    HouseTopup() : nHouseID(0), nPartnerIndex(0), amountMergePrior(0), nMergePriorStart(0) {}

    ADD_SERIALIZE_METHODS

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        READWRITE(nHouseID);
        READWRITE(nPartnerIndex);
        READWRITE(amountMergePrior);
        READWRITE(nMergePriorStart);
        READWRITE(vchSig);
    }
};

/** Tier-3 only: add a partner. vout[0] = the new partner's pledge output.
 * New partner signs (binds own key + pledge); M current ACTIVE partners
 * co-sign the same digest. */
struct HouseAdmit {
    uint32_t nHouseID;
    std::vector<unsigned char> vchNewPubKey;
    std::vector<unsigned char> vchNewSig;
    std::vector<uint32_t> vApproverIndex;            // strictly ascending
    std::vector<std::vector<unsigned char>> vApproverSig;
    // S1X-16 (security: Low; Michael 11-25 yes): the last height the approval is good for, signed by the candidate and
    // the approvers; at most HOUSE_ADMIT_APPROVAL_MAX_BLOCKS ahead. An approval the partners later abandoned could be
    // used whenever the house was next Open.
    uint32_t nExpiryHeight;

    HouseAdmit() : nHouseID(0), nExpiryHeight(0) {}

    ADD_SERIALIZE_METHODS

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        READWRITE(nHouseID);
        READWRITE(vchNewPubKey);
        READWRITE(vchNewSig);
        READWRITE(vApproverIndex);
        READWRITE(vApproverSig);
        READWRITE(nExpiryHeight);
    }
};

/** Partner leaves (voluntary: own sig; expulsion: M-of-N approver sigs; either
 * authorization suffices). Pledge -> tail. Rejected if the house would drop
 * below nThresholdM active partners (wind down instead). */
struct HouseExit {
    uint32_t nHouseID;
    uint32_t nPartnerIndex;
    std::vector<unsigned char> vchPartnerSig;        // may be empty (expulsion)
    std::vector<uint32_t> vApproverIndex;            // may be empty (voluntary)
    std::vector<std::vector<unsigned char>> vApproverSig;

    HouseExit() : nHouseID(0), nPartnerIndex(0) {}

    ADD_SERIALIZE_METHODS

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        READWRITE(nHouseID);
        READWRITE(nPartnerIndex);
        READWRITE(vchPartnerSig);
        READWRITE(vApproverIndex);
        READWRITE(vApproverSig);
    }
};

/** Voluntary close (M-of-N; solo = the one partner). Consensus requires house
 * liabilities == 0 (trivially true until notes/deposits exist). Multi-partner:
 * every ACTIVE pledge -> tail (height + HOUSE_TAIL_BLOCKS). Solo: pledge ->
 * tail with immediate unlock (no tail, ARCH s3.4). */
struct HouseWinddown {
    uint32_t nHouseID;
    std::vector<uint32_t> vApproverIndex;
    std::vector<std::vector<unsigned char>> vApproverSig;

    HouseWinddown() : nHouseID(0) {}

    ADD_SERIALIZE_METHODS

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        READWRITE(nHouseID);
        READWRITE(vApproverIndex);
        READWRITE(vApproverSig);
    }
};

/** One reserve-proof entry of an attestation: an outpoint the house claims as
 * liquid till, the single key that owns it (P2PKH / P2WPKH only in v1), and
 * that key's signature over HouseAttestChallenge(...) - a recent-block-hash
 * challenge proving the coin is spendable NOW (ARCH s6 check 2). */
struct AttestProof {
    COutPoint outpoint;
    std::vector<unsigned char> vchPubKey;  // 33-byte compressed
    std::vector<unsigned char> vchSig;

    AttestProof() {}

    ADD_SERIALIZE_METHODS

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        READWRITE(outpoint);
        READWRITE(vchPubKey);
        READWRITE(vchSig);
    }
};

/** Reserve attestation (ARCH s6): the house proves it controls amountReserves
 * sats of PLAIN (untagged) liquid base coin, verified per-outpoint against the
 * PARENT-chain UTXO state - order-independent within a block; a coin spent
 * earlier in the same block does not falsify the snapshot. Floor logic (T2/T4)
 * runs on acceptance: below rho -> Stressed; at/above rho + buffer -> recovery;
 * in-band -> state preserved. The nPrev* fields are undo priors: connect
 * requires them to equal the DB values, so DisconnectBlock restores exactly.
 * They are not signed: S1X-35 (testing: Medium; security 11-26; Michael
 * 2026-11-26 "Yes, build all 6") - a displaced, unmined ATTEST could be
 * re-funded with the post-DEFER priors and lift the deferral the partners had
 * just invoked. So the approvers sign the tx's prevouts, and the house's own
 * input signatures (credit binding) cover the payload with its priors. */
struct HouseAttest {
    uint32_t nHouseID;                     // leading - mempool-guard convention
    uint8_t nSchemaVersion;                // = 1 (D11); v2+ adds fields by bump
    uint32_t nAsOfHeight;                  // freshness anchor + challenge binding
    uint32_t nPrevLastAttestHeight;        // undo priors (must match DB at connect)
    uint32_t nPrevStressSince;
    CAmount amountPrevReserves;
    // Deferral priors (3.5): a RECOVERY attestation lifts an invoked option
    // clause, so the attest undo must restore that state too. DR-2 adds the
    // episode-end stamp (a recovery writes nDeferEndedHeight = connect height).
    uint32_t nPrevDeferInvokedHeight;
    uint32_t nPrevDeferRenewals;
    uint32_t nPrevDeferCumBlocks;
    uint32_t nPrevDeferEndedHeight;
    uint32_t nPrevCureLeft;                // Gold B: undo prior of CHouse::nCureLeft (a recovery sets it)
    uint32_t nPrevEpisodeDeferBlocks;      // UR-ext-12: undo priors of the episode counters a recovery moves
    uint8_t nPrevEpisodeFloorUsed;
    uint8_t nPrevDeferInEpisode;
    CAmount amountReserves;                // must equal the sum of proof coin values
    std::vector<AttestProof> vProofs;      // <= MAX_ATTEST_PROOFS, unique outpoints
    std::vector<uint32_t> vApproverIndex;  // strictly ascending, M-of-N
    std::vector<std::vector<unsigned char>> vApproverSig;

    HouseAttest() : nHouseID(0), nSchemaVersion(1), nAsOfHeight(0),
                    nPrevLastAttestHeight(0), nPrevStressSince(0),
                    amountPrevReserves(0), nPrevDeferInvokedHeight(0),
                    nPrevDeferRenewals(0), nPrevDeferCumBlocks(0),
                    nPrevDeferEndedHeight(0), nPrevCureLeft(0), nPrevEpisodeDeferBlocks(0),
                    nPrevEpisodeFloorUsed(0), nPrevDeferInEpisode(0), amountReserves(0) {}

    ADD_SERIALIZE_METHODS

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        READWRITE(nHouseID);
        READWRITE(nSchemaVersion);
        READWRITE(nAsOfHeight);
        READWRITE(nPrevLastAttestHeight);
        READWRITE(nPrevStressSince);
        READWRITE(amountPrevReserves);
        READWRITE(nPrevDeferInvokedHeight);
        READWRITE(nPrevDeferRenewals);
        READWRITE(nPrevDeferCumBlocks);
        READWRITE(nPrevDeferEndedHeight);
        READWRITE(nPrevCureLeft);
        READWRITE(nPrevEpisodeDeferBlocks);
        READWRITE(nPrevEpisodeFloorUsed);
        READWRITE(nPrevDeferInEpisode);
        READWRITE(amountReserves);
        READWRITE(vProofs);
        READWRITE(vApproverIndex);
        READWRITE(vApproverSig);
    }
};

/** DEFER (ARCH s7 Option (c)): the house invokes the option clause. Valid only
 * at effective Stressed - not at Open (nothing to defer), not at Insolvent
 * (sim-D1: "insolvency -> resolution, never suspension"). Invocation REPLACES
 * the remaining stress clock; redemption stops being paid at par and is QUEUED
 * instead (R-i3), accruing interest from the date of demand. Recovery (an
 * attestation at floor+buffer) lifts it. v0.2.18: no end date and repeat
 * suspensions allowed; while suspended the house may pay DEMANDED notes (at
 * least principal + interest); it becomes insolvent only by silence.
 *
 * This does not GRANT the house a suspension power - REDEEM is dual-signed, so
 * a house can already refuse to pay, silently, for free, forever. The clause
 * makes that power LEGIBLE (declared on-chain), COMPENSATED (interest on the
 * queue) and COSTLY (the till is locked until reopen). It disciplines a power
 * that already exists. */
struct HouseDefer {
    uint32_t nHouseID;                     // leading - mempool-guard convention
    uint32_t nPrevLastActivation;          // undo prior (must match DB at connect)
    uint32_t nPrevEpisodeAnchor;           // UR-ext-12: undo priors of the episode counters a DEFER sets
    uint32_t nPrevEpisodeDeferBlocks;
    uint8_t nPrevEpisodeFloorUsed;
    uint8_t nPrevDeferInEpisode;
    // vout[0] MUST lock the house's attested till into consensus custody:
    // an escrow-script output worth at least amountLastAttestReserves, on a
    // FRESH attestation (D11). A house that attested reserves it no longer
    // holds therefore cannot suspend at all - it must first re-attest, truthfully
    // and lower, and lock what it actually has. Suspension is not free.
    std::vector<uint32_t> vApproverIndex;
    std::vector<std::vector<unsigned char>> vApproverSig;

    HouseDefer() : nHouseID(0), nPrevLastActivation(0), nPrevEpisodeAnchor(0), nPrevEpisodeDeferBlocks(0),
                   nPrevEpisodeFloorUsed(0), nPrevDeferInEpisode(0) {}

    ADD_SERIALIZE_METHODS

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        READWRITE(nHouseID);
        READWRITE(nPrevLastActivation);
        READWRITE(nPrevEpisodeAnchor);
        READWRITE(nPrevEpisodeDeferBlocks);
        READWRITE(nPrevEpisodeFloorUsed);
        READWRITE(nPrevDeferInEpisode);
        READWRITE(vApproverIndex);
        READWRITE(vApproverSig);
    }
};

/** RENEW: RETIRED in v0.2.18 (a suspension has no end date, so there is
 * nothing to extend). The op number and payload stay defined so the op can be
 * decoded and named; consensus rejects it (bad-house-renew-retired). */
struct HouseRenew {
    uint32_t nHouseID;
    std::vector<uint32_t> vApproverIndex;
    std::vector<std::vector<unsigned char>> vApproverSig;

    HouseRenew() : nHouseID(0) {}

    ADD_SERIALIZE_METHODS

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        READWRITE(nHouseID);
        READWRITE(vApproverIndex);
        READWRITE(vApproverSig);
    }
};


/** RELEASE (Phase 3.5 D11): once the clause has been LIFTED (the house is
 * effectively Open again), the house takes its locked till back out of consensus
 * custody so it can pay the queued holders. Valid only at effective Open, spends
 * only reserve-lock coins, M-of-N approved with the destination bound. While the
 * house is Stressed, Deferred or Insolvent the till stays where the holders can
 * reach it. */
struct HouseRelease {
    uint32_t nHouseID;
    std::vector<uint32_t> vApproverIndex;
    std::vector<std::vector<unsigned char>> vApproverSig;

    HouseRelease() : nHouseID(0) {}

    ADD_SERIALIZE_METHODS

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        READWRITE(nHouseID);
        READWRITE(vApproverIndex);
        READWRITE(vApproverSig);
    }
};

/** Reclaim a tail-expired (or solo wound-down) pledge: spends the partner's
 * pledge UTXO(s). Signature binds hashOutputs (destination), Bills-RETIRE
 * pattern. Valid when partner status == tail AND height >= nTailUnlockHeight. */
/** CLOSE (v0.2.28): the house id is the whole payload - the outputs are fixed by the rules, and the undo reverts the
 * partner statuses (and a same-block materialization) exactly as the partners' settle's does. */

/** HOUSE_OP_ESCROW_MERGE payload (S1X-18): the house and which escrow list. No signature: the inputs are the house's
 *  own listed escrow coins, the output is pinned (one escrow coin equal to their sum), the fee comes from plain coins. */
struct HouseEscrowMerge {
    uint32_t nHouseID;
    uint8_t nList;   // HOUSE_ESCROW_LIST_CHANGE / _RESERVE

    HouseEscrowMerge() : nHouseID(0), nList(HOUSE_ESCROW_LIST_CHANGE) {}

    ADD_SERIALIZE_METHODS

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        READWRITE(nHouseID);
        READWRITE(nList);
    }
};
/** S1X-18: is mtx a pooled-yield ESCROW_MERGE? (A pure byte test, like IsHouseRatePostTx.) */
inline bool IsHouseEscrowMergeTx(const CTransaction& mtx)
{
    return mtx.nVersion == TRANSACTION_HOUSE_VERSION && mtx.nHouseOp == HOUSE_OP_ESCROW_MERGE;
}

/** HOUSE_OP_RATE payload (Gold B). POST: nBid, nAsk (sats per gram) and vchRateSig, the rate key's signature over
 *  HouseRateSigHash; no approvers, no key. SETKEY: vchRatePubKey (33 bytes, compressed) and the M-of-N approvers over
 *  the same hash; nBid = nAsk = 0, no rate signature. */
struct HouseRate {
    uint32_t nHouseID;
    uint8_t nKind;
    uint64_t nBid;
    uint64_t nAsk;
    std::vector<unsigned char> vchRatePubKey;
    std::vector<unsigned char> vchRateSig;
    std::vector<uint32_t> vApproverIndex;
    std::vector<std::vector<unsigned char>> vApproverSig;
    // S1X-26 (security: Low; Michael 11-25 yes): the house's declared id (CHouse::houseID), signed with the rest. The
    // dense nHouseID is assigned at connect, so a reorg that reorders two REGISTERs sharing a rate key could land a
    // signed op on the other house; CheckHouseOperation refuses one whose houseID isn't that house's. Last in the
    // payload, so the leading bytes the pool reads (IsHouseRatePostTx, HouseRateOpOf) don't move.
    uint256 houseID;
    // R5-6 (D-2026-11-27-2 (2)): the count this op follows, signed - a SETKEY the key count (HouseRateKeySeqKey), a POST
    // the post count (HouseRatePostSeqKey) - so one displaced from the pool by a newer one is stale once that connects
    // (an A->B->A key rotation included), and the rate key's POSTs can't make the partners' SETKEY stale.
    uint64_t nPrevSeq;

    HouseRate() : nHouseID(0), nKind(HOUSE_RATE_POST), nBid(0), nAsk(0), nPrevSeq(0) {}

    ADD_SERIALIZE_METHODS

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        READWRITE(nHouseID);
        READWRITE(nKind);
        READWRITE(nBid);
        READWRITE(nAsk);
        READWRITE(vchRatePubKey);
        READWRITE(vchRateSig);
        READWRITE(vApproverIndex);
        READWRITE(vApproverSig);
        READWRITE(houseID);
        READWRITE(nPrevSeq);
    }
};

/** HOUSE_OP_CHARTER payload (Gold B). ADD: the token (chain id, contract, decimals, grams per token as nGramsNum /
 *  nGramsDen) and nRelated. REMOVE: nIndex, the entry to remove. RELATED: nIndex and the new nRelated. The M-of-N
 *  approvers sign HouseCharterSigHash. */
struct HouseCharter {
    uint32_t nHouseID;
    uint8_t nKind;
    uint64_t nChainID;
    std::vector<unsigned char> vchContract;   // 20 bytes
    uint8_t nDecimals;
    uint64_t nGramsNum;
    uint64_t nGramsDen;
    uint8_t nRelated;                         // HOUSE_RELATED_UNDECLARED / _NO / _YES
    uint32_t nIndex;
    std::vector<uint32_t> vApproverIndex;
    std::vector<std::vector<unsigned char>> vApproverSig;
    uint256 houseID;   // S1X-26: the house's declared id, signed with the rest (HouseRate's note)
    uint64_t nPrevSeq;   // R5-6: the house's charter-op count this op follows (HouseCharterSeqKey), signed

    HouseCharter() : nHouseID(0), nKind(HOUSE_CHARTER_ADD), nChainID(0), nDecimals(0), nGramsNum(0), nGramsDen(0),
                     nRelated(0), nIndex(0), nPrevSeq(0) {}

    ADD_SERIALIZE_METHODS

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        READWRITE(nHouseID);
        READWRITE(nKind);
        READWRITE(nChainID);
        READWRITE(vchContract);
        READWRITE(nDecimals);
        READWRITE(nGramsNum);
        READWRITE(nGramsDen);
        READWRITE(nRelated);
        READWRITE(nIndex);
        READWRITE(vApproverIndex);
        READWRITE(vApproverSig);
        READWRITE(houseID);
        READWRITE(nPrevSeq);
    }
};

struct HouseClose {
    uint32_t nHouseID;

    HouseClose() : nHouseID(0) {}

    ADD_SERIALIZE_METHODS

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        READWRITE(nHouseID);
    }
};

struct HouseReclaim {
    uint32_t nHouseID;
    uint32_t nPartnerIndex;
    std::vector<unsigned char> vchSig;

    HouseReclaim() : nHouseID(0), nPartnerIndex(0) {}

    ADD_SERIALIZE_METHODS

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        READWRITE(nHouseID);
        READWRITE(nPartnerIndex);
        READWRITE(vchSig);
    }
};

/** v0.2.19 REGISTER_MO: a REGISTER plus the house-type flags (spec 4.2). A separate op, not a new field on
 * HouseRegister: DecodeHousePayload rejects any payload that does not decode exactly, so a field added there would
 * make every past REGISTER fail on reindex. */
struct HouseRegisterMO {
    HouseRegister reg;
    uint8_t nFlags;

    HouseRegisterMO() : nFlags(0) {}

    ADD_SERIALIZE_METHODS

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        READWRITE(reg);
        READWRITE(nFlags);
    }
};

/** One member record of a members-only house (HouseDB, spec 4.4), keyed (house, keyid). Active at height h iff
 * nAddHeight < h and (nRemoveHeight == 0 or h < nRemoveHeight). */
struct CHouseMember {
    uint32_t nAddHeight;
    uint32_t nRemoveHeight;   // 0 = no removal scheduled

    CHouseMember() : nAddHeight(0), nRemoveHeight(0) {}
    CHouseMember(uint32_t nAdd, uint32_t nRemove) : nAddHeight(nAdd), nRemoveHeight(nRemove) {}

    bool IsActiveAt(uint32_t nHeight) const
    {
        return nAddHeight < nHeight && (nRemoveHeight == 0 || nHeight < nRemoveHeight);
    }
    bool operator==(const CHouseMember& o) const { return nAddHeight == o.nAddHeight && nRemoveHeight == o.nRemoveHeight; }

    ADD_SERIALIZE_METHODS

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        READWRITE(nAddHeight);
        READWRITE(nRemoveHeight);
    }
};

/** A member record's state before an op: the undo prior (must equal the DB at connect). */
struct HouseMemberPrior {
    uint8_t fPresent;
    CHouseMember rec;

    HouseMemberPrior() : fPresent(0) {}

    bool operator==(const HouseMemberPrior& o) const { return fPresent == o.fPresent && (!fPresent || rec == o.rec); }

    ADD_SERIALIZE_METHODS

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        READWRITE(fPresent);
        READWRITE(rec);
    }
};

/** MEMBER_ADD / MEMBER_REMOVE / MEMBER_PURGE (the op code says which). Up to MAX_HOUSE_MEMBER_BATCH distinct keyids
 * with one prior each, and the house's member count before the op (records, removed-but-unpurged included). The
 * priors make the op exact to undo and impossible to replay; the M-of-N approvals also bind the inputs. */
struct HouseMemberOp {
    uint32_t nHouseID;                     // leading - mempool-guard convention
    std::vector<uint160> vKeyID;
    std::vector<HouseMemberPrior> vPrior;  // parallel to vKeyID
    uint32_t nPrevCount;
    std::vector<uint32_t> vApproverIndex;  // strictly ascending, M-of-N
    std::vector<std::vector<unsigned char>> vApproverSig;

    HouseMemberOp() : nHouseID(0), nPrevCount(0) {}

    ADD_SERIALIZE_METHODS

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        READWRITE(nHouseID);
        READWRITE(vKeyID);
        READWRITE(vPrior);
        READWRITE(nPrevCount);
        READWRITE(vApproverIndex);
        READWRITE(vApproverSig);
    }
};

/** v0.2.19: one block's member-record effects, written in the house batch (HouseDB::WriteBlockEffects). The final
 * state per (house, keyid): fPresent 0 erases the record. A count of 0 erases the count. */
struct HouseMemberEffects {
    std::map<std::pair<uint32_t, uint160>, HouseMemberPrior> mapRecord;
    std::map<uint32_t, uint32_t> mapCount;

    bool empty() const { return mapRecord.empty() && mapCount.empty(); }
};

//
// Pure helpers (house.cpp)
//

/** Canonical house identity: sha256 over the founding declaration (content-
 * derived like bill_id - the registration txid cannot appear in its own
 * outputs' escrow script). Uniqueness rides on strClassID uniqueness. */
uint256 HouseIDFromDeclaration(const HouseRegister& reg, uint8_t nFlags = 0);

/** Digest of the declaration fields every founding signature commits to. v0.2.19: a REGISTER_MO house (nFlags != 0)
 * hashes its flags too, under its own tag, so an open house's id is unchanged and no relay can flip a flag. */
uint256 HouseDeclarationDigest(const HouseRegister& reg, uint8_t nFlags = 0);

/** v0.2.19: REGISTER or REGISTER_MO. Every site that treats a registration specially asks this. */
inline bool IsHouseRegisterOp(uint8_t nHouseOp) { return nHouseOp == HOUSE_OP_REGISTER || nHouseOp == HOUSE_OP_REGISTER_MO; }
/** v0.2.19: a member-list op (MEMBER_ADD / REMOVE / PURGE). They take the member slot, not the house slot. */
inline bool IsHouseMemberOp(uint8_t nHouseOp) { return nHouseOp >= HOUSE_OP_MEMBER_ADD && nHouseOp <= HOUSE_OP_MEMBER_PURGE; }
/** D-2026-11-11-3 (R121-R2): a rate op (POST, SETKEY). It changes no house record, so it takes the rate slot (one per
 *  house per block), not the house slot. */
inline bool IsHouseRateOp(uint8_t nHouseOp) { return nHouseOp == HOUSE_OP_RATE; }
/** The ops that take a house's one-op-per-block slot: every house op but REGISTER, the member ops and the rate ops. */
inline bool IsHouseSlotOp(uint8_t nHouseOp) { return !IsHouseRegisterOp(nHouseOp) && !IsHouseMemberOp(nHouseOp) && !IsHouseRateOp(nHouseOp); }
/** v0.2.19: a member record after one member op (nHouseOp) at height nH, from its state before (cur). False, with the
 * reject reason, if the op cannot apply to that record. Shared by the contextual check and the undo's own check. The
 * house's own keys and the count are the caller's. */
bool HouseMemberNext(uint8_t nHouseOp, const HouseMemberPrior& cur, uint32_t nH, HouseMemberPrior& next, std::string& strReject);

/** v0.2.19: the declaration of either register op, with its flags (0 for a plain REGISTER). False if tx is not a
 * register op or its payload does not decode. */
bool DecodeHouseRegisterAny(const CTransaction& tx, HouseRegister& reg, uint8_t& nFlags);

/** What a member op's M-of-N approvers sign: the house, the op, its keyids and priors and count, and the tx's inputs
 * (spec 4.4: no replay). */
uint256 HouseMemberSigHash(const CTransaction& tx, const uint256& houseID);   // Stage 0 C1

/** The house's own keys, implicit members of a members-only house (spec 4.2): its redemption destination, the key it
 * mints to and presents notes from. Fixed at registration; never stored, so never removable. Partners' personal keys
 * are not implicit members (an exited partner's would stay one forever, review F1/F2): add them with MEMBER_ADD. */
std::vector<uint160> HouseOwnKeyIDs(const CHouse& house);

uint256 HouseRegisterSigHash(const uint256& declDigest, uint32_t nPartnerIndex, const CAmount& amountPledge);
uint256 HouseTopupSigHash(const CTransaction& tx, const uint256& houseID);   // Stage 0 C1
uint256 HouseAdmitSigHash(const uint256& houseID, const std::vector<unsigned char>& vchNewPubKey, const CAmount& amountPledge,
                          uint32_t nExpiryHeight);
uint256 HouseExitSigHash(const CTransaction& tx, const uint256& houseID);   // Stage 0 C1
uint256 HouseWinddownSigHash(const CTransaction& tx, const uint256& houseID);   // Stage 0 C1
uint256 HouseReclaimSigHash(const CTransaction& tx, const uint256& houseID);   // Stage 0 C1
uint256 HouseDeferSigHash(const CTransaction& tx, const uint256& houseID);   // Stage 0 C1
uint256 HouseReleaseSigHash(const CTransaction& tx, const uint256& houseID);   // Stage 0 C1
/** The till op's approvers sign the house, the prevouts, the outputs, the annex and the vault moves. */
/** HOUSE_OP_RATE (Gold B): what the rate key (POST) or the approvers (SETKEY) sign - the house, the kind, the rate, the key,
 *  and the transaction's prevouts and outputs (an approval can't be replayed into another transaction). By house number,
 *  which ConnectIssuedTx has without the house record. */
uint256 HouseRateSigHash(const CTransaction& tx);   // Stage 0 C1
/** HOUSE_OP_CHARTER (Gold B): what the approvers sign - the payload without its signatures, and the transaction's
 *  prevouts and outputs. */
uint256 HouseCharterSigHash(const CTransaction& tx);   // Stage 0 C1

/** The per-coin reserve-proof challenge: sha256d over a domain tag, the house
 * identity (cross-house replay bar), the as-of height AND that height's block
 * hash on the validating branch (recency: a reorg past nAsOfHeight invalidates
 * every proof), and the outpoint itself. Signed by the coin's own key. */
uint256 HouseAttestChallenge(const uint256& houseID, uint32_t nAsOfHeight,
                             const uint256& hashAsOfBlock, const COutPoint& outpoint);

/** Digest of the proof set (outpoint + owner key per entry; NOT the proof
 * signatures, which may be gathered in parallel after the set is fixed). */
uint256 HouseAttestProofSetHash(const std::vector<AttestProof>& vProofs);

/** What the M-of-N approvers sign: house identity, as-of height, the claimed
 * reserve total, the proof set, the carrier tx's inputs (S1X-35) and its exact output set. */
uint256 HouseAttestSigHash(const CTransaction& tx, const uint256& houseID);   // Stage 0 C1

/** Pledge escrow lock: <house_id> OP_DROP OP_TRUE (Bills-D1 family). */
CScript HouseEscrowScript(const uint256& houseID);
bool IsHouseEscrowScript(const CScript& script);

/** v0.2.28: the noteholders' mutual fund output (CM-3 Rung 3, FAILED_HOUSE_DESIGN.md E): <"FreeBank mutual fund v1">
 * OP_DROP OP_TRUE. Open at the script layer, LOCKED by consensus: every input spending it is refused until CM-3's
 * fund (Phase B) defines a spender. A 23-byte push, so it can never pass for a 32-byte escrow script. */
CScript MutualFundScript();
bool IsMutualFundScript(const CScript& script);

/** Every outpoint that could hold this house's escrow: the partner pledge lists, the waterfall's escrow change, and the
 * locked till (DEFER) plus, since v0.2.28, repayments into escrow (ops 10/11). */
std::vector<COutPoint> HouseEscrowOutpoints(const CHouse& house);

/** True if strClassID is [a-z0-9]{1,MAX_HOUSE_CLASS_ID_BYTES}. */
bool IsValidHouseClassID(const std::string& strClassID);

/** The effective stress origin of a house at nHeight, EARLIEST-WINS across
 * three origins with separate clears (B3 T-b4):
 *   - the stored ratio-breach height (nStressSinceHeight, ATTEST-written,
 *     cleared by a T4 recovery attestation);
 *   - the derived missed-cadence deadline + 1 (cleared by any attestation
 *     moving nLastAttestHeight);
 *   - the protest origin while nProtestOpen > 0 (cleared ONLY by discharge
 *     to a zero counter - an attestation cannot touch it; reserves are not
 *     redemption). If a deferral episode overlapped the protest, this origin
 *     is max(nProtestHeight, nDeferEndedHeight): the fuse re-arms at the
 *     recovery stamp. (Written when discharge was impossible while suspended;
 *     v0.2.18 allows it, but the re-arm is kept unchanged.)
 * 0 if the house is not stressed. */
uint32_t HouseStressOrigin(const CHouse& house, int nHeight);

/** The consensus status of a house AT nHeight, deriving the two height-
 * triggered transitions lazily from stored fields (D3 - no sweeps, no
 * automatic state writes, nothing new to undo):
 *   - missed cadence:  no accepted attestation for MISS_N * CADENCE blocks
 *     past nLastAttestHeight  ->  Stressed from that deadline + 1;
 *   - window expiry:   Stressed (either origin) for HOUSE_STRESSED_WINDOW
 *     blocks  ->  Insolvent;
 *   - suspended (nDeferInvokedHeight != 0): Deferred until
 *     HouseDeferInsolventHeight, the earlier of SILENCE (missed MISS_N
 *     cadences, then Consensus::Params::nDeferSilenceWindow more blocks;
 *     attesting moves nLastAttestHeight) and, since v0.2.28, the CAP
 *     nDeferInvokedHeight + nSuspensionCap (12 months; Michael 2026-10-16).
 * Stored 'i' (materialized by the first waterfall claim) and 'w' short-
 * circuit. Effective 'i' is absorbing without writes because every op that
 * could change the derivation inputs is rejected at effective 'i'. */
char HouseEffectiveStatus(const CHouse& house, int nHeight);

/** For a SUSPENDED house: the first height at which it is effectively
 * Insolvent unless it attests before then = nLastAttestHeight +
 * HOUSE_ATTEST_MISS_N * HOUSE_ATTEST_CADENCE + 1 + nDeferSilenceWindow
 * (the silence clock starts the block after the missed-cadence deadline, the
 * same origin an open house's stress clock uses). 0 if not suspended. */
uint32_t HouseDeferSilenceInsolventHeight(const CHouse& house, int nNow = -1);

/** v0.2.28: nDeferInvokedHeight + nSuspensionCap, saturated; 0 if not suspended. */
uint32_t HouseDeferCapInsolventHeight(const CHouse& house, int nNow = -1);

/** UR-ext-12: do the episode counters count the episode now running (nEpisodeAnchor == nProtestHeight != 0)? */
inline bool HouseEpisodeCountersCurrent(const CHouse& house)
{
    return house.nEpisodeAnchor != 0 && house.nEpisodeAnchor == house.nProtestHeight;
}

/** UR-ext-12 precision 2: a discharge that took nProtestOpen to 0 ends the episode here, unless the house is suspended -
 *  then the recovery ATTEST ends it (design 2026-11-10: whichever comes last). Insolvency never ends one: it is
 *  absorbing, and no protest (the only reader of nEpisodeEndHeight) is accepted at an insolvent house. */
inline void HouseDischargeMaybeEndsEpisode(CHouse& house, uint32_t nHeight)
{
    if (house.nProtestOpen == 0 && house.nDeferInvokedHeight == 0)
        house.nEpisodeEndHeight = nHeight;
}

/** v0.2.28: the height a suspended house turns Insolvent = min(silence, cap); 0 if not suspended. Gold B: each span is
 *  clock time (ClockDeadlineHeight), searched up to nNow (the height being judged; -1: estimate from the start). */
uint32_t HouseDeferInsolventHeight(const CHouse& house, int nNow = -1);

/** Gold B clocks in time (GOLD_B.md §6): the credit layer's windows count clock blocks - 600 s each of chain active time
 *  (houserate.h CChainClock) - so sparse blocks don't stretch them. The server installs g_fnClockAt
 *  (ClockBlocksForChecks); without it, and on regtest, the clock is the height. Stored starts stay real heights. */
typedef int64_t (*ClockAtFn)(int nHeight);
extern ClockAtFn g_fnClockAt;
int64_t ClockAtHeight(int nHeight);
/** Clock blocks from block nStart to block nNow (0 if nNow <= nStart). */
int64_t ClockSince(uint32_t nStart, int nNow);
/** S1X-65 (run 7 #2; security 11-29; D-2026-11-29-1): nNewestOut = the index of the partner's newest escrow tranche (its
 *  last in vEscrowTranche), or vEscrowTranche.size() if it has none. True when a TOPUP must merge into it: it started
 *  less than one ramp period ago (so it still counts at 1x). A partner gains at most one tranche per ramp period. */
bool HouseTopupMergeRequired(const CHouse& house, uint32_t nPartner, int nHeight, size_t& nNewestOut);
/** S1X-65 (security 11-29): the merged tranche's start - the amount-weighted mean of the two starts, rounded up (toward
 *  the newer, the conservative side). False unless 0 < amounts, nStartOld <= nStartNew and the sum is a money amount;
 *  then nStartOld <= nMergedOut <= nStartNew. Taking the newer height outright would keep anyone who tops up more often
 *  than once a period at 1x forever; the weighted start ages the merged lump, and since a merge needs the old part under
 *  one period old, the new money is at most one doubling ahead of its own age. */
bool HouseTopupMergedStart(CAmount amountOld, uint32_t nStartOld, CAmount amountNew, uint32_t nStartNew, uint32_t& nMergedOut);
/** The first height at which nSpan clock blocks have run since block nStart: searched in [nStart, nNow] when they have
 *  run by nNow; otherwise an estimate, nNow plus the clock blocks still to run (exact when the clock is the height).
 *  nNow < nStart estimates from nStart. Saturated at UINT32_MAX. "Reached at nHeight" == nHeight >= the result. */
uint32_t ClockDeadlineHeight(uint32_t nStart, uint64_t nSpan, int nNow);
/** A term from nStart (a bill's issue, a deposit's origination) to the target height nTarget its payload named, plus
 *  nAfter: the first height that much clock time has run, as ClockDeadlineHeight. The term counts nTarget - nStart
 *  clock blocks; nStart 0 or past nTarget counts from nTarget. Exact (nTarget + nAfter) when the clock is the height. */
uint32_t TermDeadlineHeight(uint32_t nStart, uint32_t nTarget, uint64_t nAfter, int nNow);

/** E for the token holders' claim (v0.2.21): the height from which the chain counts the house insolvent, or 0 if it is
 * not insolvent at nHeight. Insolvency is absorbing - once insolvent, every op that could move these inputs (ATTEST,
 * TOPUP, REDEEM, DEFER) is refused - so E never moves. A materialized house (status stored INSOLVENT) is derived from
 * the same fields: materializing changes none of them. A house wound down is never insolvent. */
uint32_t HouseInsolventSince(const CHouse& house, int nHeight);

/** Gold B (D-2026-11-07-2/-3): a protest op starting a FRESH episode (nProtestOpen was 0) calls this before it writes
 * the protest heights. Within HOUSE_CURE_SPACING_BLOCKS of the last episode's END (nEpisodeEndHeight, UR-ext-12
 * precision 2; 0 = none) there is no cure: nNoCureHeight = nHeight + 1, insolvent from the NEXT block (R5-4, rule B: a
 * status change dated to its own block takes effect from the next for every reader). Otherwise the episode is
 * the house's cure (Stressed for HOUSE_STRESSED_WINDOW). */
void HouseProtestEpisodeStart(CHouse& house, uint32_t nHeight);
/** The cure window from stress origin nStress: a re-armed protest's time left (CHouse::nCureLeft), else
 *  HOUSE_STRESSED_WINDOW. */
uint64_t HouseCureWindow(const CHouse& house, uint32_t nStress);

/** v0.2.28 (FAILED_HOUSE_DESIGN.md B, "collect, then pay"): at an insolvent house, payouts (note/deposit CLAIM, token
 * COLLECT, the partners' settle, CLOSE) wait until the loan book is empty, or (TG-2, D-2026-11-27-1) at most
 * nCollectWindow + nCollectBackstop blocks past E. Monotonic:
 * the book only falls once the house has left Open, and the height only rises. False if not insolvent at nHeight. */
bool HouseCollectionDone(const CHouse& house, int nHeight);

/** v0.2.28 (E): the first height at which anyone may CLOSE the house (E + nInsolventClaimWindow); 0 if not insolvent. */
uint32_t HouseClaimWindowCloses(const CHouse& house, int nHeight);

/** v0.2.28 (E): CLOSEd (or wound up by the partners' settle): stored Insolvent with every partner SETTLED. Every claim
 * and settle refuses from then on. No new record field: the settled partners are the marker. */
bool HouseClosed(const CHouse& house);

/** The nStressSinceHeight value an accepted attestation of amountReserves at
 * nHeight leaves behind (T2 below-floor / T4 recovery-with-hysteresis /
 * in-band preserve; D9). Pure - the write itself happens in the ATTEST
 * contextual branch. Operates on the ATTEST FAMILY only: a live protest
 * neither enters the returned value nor blocks the T4 zero (T-b4). */
uint32_t HouseAttestNewStressOrigin(const CHouse& house, const CAmount& amountReserves, int nHeight);

/** CAPITAL cap (CM-2): lambda_tier * active escrow. */
uint64_t HouseCapitalCapUnits(const CHouse& house);

/** RESERVE cap (Phase 3.5 D2, the rho-at-mint gate): the note units the
 * house's ATTESTED liquid till supports, N <= R / rho. Zero for a house that
 * has never attested - so a new house must attest before it can mint. */
uint64_t HouseReserveCapUnits(const CHouse& house);

/** The binding mint cap: min(capital, reserve). CM-2 always specified the
 * PAIR; 3.4 enforced rho only retroactively at attestation. */
uint64_t HouseMintCapUnits(const CHouse& house);

/** The house's ATTESTED reserve ratio in basis points (R / N). Returns 10000
 * (100%) when there are no liabilities. This is the last ATTESTED value, not a
 * live one - consensus cannot see the till between attestations, which is also
 * why a house that lets its attestation go stale keeps charging whatever spread
 * its last report implied: the incentive points at attesting. */
uint32_t HouseAttestedRatioBps(const CHouse& house);

/** The dynamic-brassage curve (D1/D8), basis points: zero at or above the floor nRho (PAR); ramps quadratically - the
 * sim's prox^2, so it opens gently rather than with a cliff at the floor - to HOUSE_BRASSAGE_MAX_BPS at or below
 * theta = nRho / 4. Ratios and nRho in basis points. */
uint32_t BrassageBpsAt(uint32_t nRatio, uint32_t nRho);

/** The PRE-GRAM spread: the curve on the attested ECX ratio against rho = 10%. Not read by consensus from v1.1.0; the
 * spread a redemption owes is GoldBrassageBps (issued.h): the counted gold till against the 2% till floor. */
uint32_t HouseBrassageBps(const CHouse& house);

/** The spread owed on redeeming nUnits at nBps. Floor division; 128-bit. */
CAmount HouseBrassageAmount(uint64_t nUnits, uint32_t nBps);
/** S1X-8: the spread nUnits owe at ratio nRatio against floor nRho, rounded UP once over the exact curve (0 at or above
 *  the floor; the full HOUSE_BRASSAGE_MAX_BPS at or below rho/4; the quadratic between). */
CAmount BrassageAmountAt(uint64_t nUnits, uint32_t nRatio, uint32_t nRho);

/** Par-eligibility for the settlement layer (Phase A) - pure derivation, no
 * state: effective-Open AND attested ratio at/above the floor AND the
 * attestation RECENT (within one cadence - stricter than Open's tolerance of
 * up to HOUSE_ATTEST_MISS_N windows; halves the attest-flash window and
 * aligns settle with MINT's recency demand, though deliberately WITHOUT
 * MINT's live reserve proofs - carrying proofs would re-enter the R-i7
 * non-input-coin template-brick class). The first two conjuncts are exactly
 * the condition under which HouseBrassageBps returns 0: par at settlement
 * coincides with par at the redemption window, on the same attested facts. */
bool HouseParEligible(const CHouse& house, int nHeight);

/** Weighted-average REMAINING term (blocks) of the house's outstanding term
 * deposits at height nHeight: (Sigma(principal*maturity) / Sigma(principal)) -
 * nHeight, clamped to >= 0. 0 if no deposits. 128-bit intermediate (Phase 3.8). */
uint32_t HouseDepositWAM(const CHouse& house, int nHeight);

//
// The loan book L and the match-funding rule (Phase 3.9 / B1).
//
// ARCH:377 compares deposit maturity against "the deposit-funded slice of the
// loan book (the book beyond what escrow capacity supports)" - TWO conjuncts,
// and the B1 bake-off proved that implementing either one alone is broken:
//   * capacity = lambda*E makes the slice mathematically UNREACHABLE, because
//     CM-2 already enforces N + D <= lambda*E, so any book funded by the house's
//     own liabilities satisfies L <= lambda*E identically. The rule ships inert.
//   * capacity = ActiveEscrow alone caps the bill book at 1:1 with equity and
//     deletes lambda leverage - the credit-creation thesis becomes unreachable
//     through the very op built to deliver it.
// So: excess = beyond permanent capital, slice = min(excess, D) = bounded by the
// term money that actually exists. D == 0 => slice == 0 structurally, so the
// flagship mint-funded flow is never touched however large the book grows.
//
// EVERY helper below is written in explicit unsigned form with explicit guards.
// That is not style: the obvious mathematical notation - max(0, nLoanBookFace -
// ActiveEscrow()) - is a uint64_t minus an int64_t, which WRAPS whenever L < E
// (the flagship case, and the state of every house at genesis), and the
// average-maturity helper it fed then divided by a zero book. The pair is a
// remote SIGFPE reachable by the first term deposit on a chain with no bills at
// all. Do not "simplify" these back.
//

/** Book face beyond permanent capital: max(0, L - E), unsigned, both in mg: E is the active escrow at the house's
 *  highest ask of the last 30 days at nHeight (HouseEscrowMgForChecks; 0 with no rate). S1X-9: E was sats. Defined in
 *  issued_connect.cpp (server): it reads the house's rate. */
uint64_t HouseLoanBookExcess(const CHouse& house, int nHeight);

/** The DEPOSIT-FUNDED slice of the loan book: min(excess, D), in mg. */
uint64_t HouseLoanBookSlice(const CHouse& house, int nHeight);

/** Dollar-duration of the loan book at nHeight: Sigma(face_i * remaining_i),
 * computed as WtMat - nHeight*L and clamped at 0.
 *
 * Duration, not average maturity (B1 rev 2). A face-weighted AVERAGE RISES when
 * below-average paper leaves the book, and shipped RETIRE has no maturity gate -
 * so under an average-based rule a drawee could push his own bank into violation
 * simply by paying his bill early, and "let the book run off" would be a cure
 * that makes things worse. Duration falls whenever any bill leaves.
 *
 * Magnitude: L <= MAX_MONEY < 2^51 and every remaining term <= MAX_BILL_TENOR_
 * BLOCKS < 2^20, so the result is < 2^71. */
unsigned __int128 HouseLoanBookDuration(const CHouse& house, int nHeight);

/** Dollar-duration of the term-deposit book, the mirror of the above.
 * D <= MAX_MONEY < 2^51 and every remaining term <= MAX_DEPOSIT_TERM_BLOCKS
 * < 2^22, so the result is < 2^73. */
unsigned __int128 HouseDepositDuration(const CHouse& house, int nHeight);

/** The consensus match-funding rule: term money must cover the duration of the
 * slice of the book it funds, so a house cannot fund long assets with short
 * money (the Ayr Bank failure mode, INHERITANCE:139).
 *
 * Vacuous when the slice is 0 (no deposits, or a book inside permanent capital).
 * Otherwise cross-multiplied to avoid division:
 *     L * DepositDuration >= slice * BookDuration
 * Both sides are < 2^124 under the ceilings above, so the u128 arithmetic cannot
 * overflow (max-magnitude vectors in house_tests).
 *
 * Enforced as a POST-STATE gate on exactly the two ops that move its operands -
 * BILL_OP_DISCOUNT (moves L) and DEPOSIT_OP_ORIGINATE (moves D). It is
 * deliberately NOT checked at attestation, minting, withdrawal, redemption or
 * partner exit: a violation is a derived, non-terminal, self-curing condition
 * with no clock and no status change, and a depositor's contractual exit is
 * never hostage to the house's book (B1 OD-4). */
bool HouseMatchFundingOK(const CHouse& house, int nHeight);

template <typename T>
bool DecodeHousePayload(const std::vector<unsigned char>& vch, T& payload);

/** Context-free shape rules for v12 house txs (no DB, no sig verification -
 * ECDSA runs contextually in CheckHouseOperation, Bills DoS-pricing pattern). */
bool CheckHouseTransactionShape(const CTransaction& tx, CValidationState& state);

#endif // BITCOIN_HOUSE_H
