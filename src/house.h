// Copyright (c) 2016 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_HOUSE_H
#define BITCOIN_HOUSE_H

#include <amount.h>
#include <credittrailer.h>   // SerU32Trailer (the approval expiry)
#include <pubkey.h>
#include <primitives/transaction.h>
#include <readout.h>
#include <script/script.h>
#include <serialize.h>
#include <uint256.h>

#include <atomic>
#include <cstddef>
#include <functional>
#include <iterator>
#include <limits>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <vector>

class Coin;

class CHashWriter;
/** Put the network (its genesis hash) into a payload signature hash, right after the domain string. Every payload
 *  sighash calls it (CreditTxSigHash included). */
void HashNetworkTag(CHashWriter& ss);

class CValidationState;

//
// Discount houses.
//
// A house is the note-issuing institution of the credit layer: a tiered,
// escrow-bonded registration whose pre-funded pledge capital is the only
// capital its issuing cap counts (CapitalCapUnits, validation_credit.h: the
// active partners' escrow tranches at their ramp multiple, in mg at the house's
// rate). Four liability tiers: solo bonded/encumbered
// (tiers 0/1, one partner) and multi-partner restricted structures (tier 2 =
// fixed M-of-N set, tier 3 = M-of-N with admission gate). Any partner leaving
// a multi-partner house - exit, expulsion, or house wind-down - has their
// pledge TAIL-LOCKED (Scottish post-exit liability), excluded from cap math
// immediately but reclaimable only after the tail expires.
//
// All constants are PROVISIONAL - revisit before real value.
//

// House operations carried by TRANSACTION_HOUSE_VERSION transactions
static const uint8_t HOUSE_OP_REGISTER = 1;
static const uint8_t HOUSE_OP_TOPUP    = 2;
static const uint8_t HOUSE_OP_ADMIT    = 3;
static const uint8_t HOUSE_OP_EXIT     = 4;
static const uint8_t HOUSE_OP_WINDDOWN = 5;
static const uint8_t HOUSE_OP_RECLAIM  = 6;
static const uint8_t HOUSE_OP_ATTEST   = 7;  // reserve attestation
static const uint8_t HOUSE_OP_DEFER    = 8;  // option clause: invoke
static const uint8_t HOUSE_OP_RENEW    = 9;  // retired: the shape check refuses it (HouseRenew)
static const uint8_t HOUSE_OP_RELEASE  = 10; // release the locked till after recovery
// Members-only houses (spec gateway docs/design/members/MEMBERS_ONLY_HOUSES.md, D-2026-10-03-5)
static const uint8_t HOUSE_OP_REGISTER_MO   = 11; // REGISTER + house-type flags (a new op: old REGISTERs still decode)
static const uint8_t HOUSE_OP_MEMBER_ADD    = 12; // add member keyids (M-of-N)
static const uint8_t HOUSE_OP_MEMBER_REMOVE = 13; // schedule removals, MEMBER_REMOVE_DELAY blocks out (M-of-N)
static const uint8_t HOUSE_OP_MEMBER_PURGE  = 14; // delete records whose removal is final (M-of-N)
// gateway/docs/freebank/FAILED_HOUSE_DESIGN.md E: once the claim window has closed (nInsolventClaimWindow, 2 years
// after insolvency), ANYONE closes a failed house: partners get exactly their residual, the rest of the escrow goes to
// the mutual fund output, and every claim refuses from then on. No signature: every output is pinned.
static const uint8_t HOUSE_OP_CLOSE         = 15;
// 16 was TILL (gold into or out of the till vault) and 18 TILL_DECLARE: both retired with the gold vaults
// (D-2026-11-07-1); the shape check refuses them.
static const uint8_t HOUSE_OP_RETIRED_TILL         = 16;
static const uint8_t HOUSE_OP_RETIRED_TILL_DECLARE = 18;
// 17 was EQUITY (anyone proved a house's equity negative, later its overdue bills above its escrow): retired by
// D-2026-11-07-3 - the chain can't see a bad loan unless the house lets it show, so a house closes only when it doesn't
// pay a demand. The shape check refuses it.
static const uint8_t HOUSE_OP_RETIRED_EQUITY       = 17;
// D-2026-11-07-1 (GOLD_B.md §1; houserate.h): the house's own binding rate. POST sets the bid and ask, signed by
// the rate key; SETKEY registers that key, approved by the house's M-of-N. The house record doesn't change: the rate and
// the key live in the units DB.
static const uint8_t HOUSE_OP_RATE          = 19;
// GOLD_B.md §2: the house's charter - the gold tokens (on Ethereum) it pays in kind, each with the partners'
// related-issuer declaration. ADD takes effect at once, REMOVE 30 days after it is posted, RELATED restates the
// declaration; all approved by the house's M-of-N. The chain checks nothing on Ethereum: the charter is a statement.
static const uint8_t HOUSE_OP_CHARTER       = 20;
// Permissionless and value-neutral - spends 2..MAX_HOUSE_ESCROW_MERGE_INPUTS coins of ONE of the house's escrow lists
// (the brassage/claim change, or the reserve lock) into one escrow output equal to their sum, which replaces them in
// that list. Each REDEEM's spread and each op 10/11 bill adds a coin, only the claims remove any, and settle / CLOSE
// must spend every listed coin: ~2,430 entries would break the standard weight and ~24,400 the consensus size, locking
// the residual. It takes no house slot (D-2026-12-02-1, IsHouseSlotOp). In the mempool an escrow spender whose only
// conflicts are pooled MERGEs replaces them for free, and an incoming MERGE may replace only other MERGEs, so it can
// never keep a DEMAND, PROTEST, CLAIM or discharge out.
static const uint8_t HOUSE_OP_ESCROW_MERGE  = 21;
// D-2026-12-23-3 (design draft 4; note 2026-12-23-from-design-vault-display): the house's vault display - up to
// MAX_HOUSE_VAULT_ENTRIES Ethereum addresses it names as holding its gold, each with that address's signature over
// HouseVaultTypedData (EIP-712), so the FreeBank app can show the gold tokens there. Facts only: no rule counts them, and the chain
// checks their format and size, never the signature (it has no keccak, and a contract wallet signs through EIP-1271,
// which only Ethereum's state can check). ADD and REMOVE take effect at once, approved by the house's M-of-N, at a live
// house, from the gold and USD switch. Its own op, not a charter kind: its own op count, so a vault op never makes a
// pooled charter op stale or the reverse.
static const uint8_t HOUSE_OP_VAULT         = 22;
static const uint8_t HOUSE_OP_MAX           = HOUSE_OP_VAULT;
static const uint8_t HOUSE_ESCROW_LIST_CHANGE  = 0;   // CHouse::escrowList[0], HouseDB 'O' keys
static const uint8_t HOUSE_ESCROW_LIST_RESERVE = 1;   // CHouse::escrowList[1]
/** The most coins one house's CHANGE or RESERVE list holds from the family rules' switch (ApplyEscrowLists): an add
 *  to a full list is refused, "bad-escrow-list-full", until an ESCROW_MERGE or a spend of listed coins shortens it. */
static const uint64_t HOUSE_ESCROW_LIST_MAX = 16384;
// An ESCROW_MERGE's list value 2, from the family rules' switch: one partner's pledge coins (HousePartner::vOutPledge),
// not a CHouse::escrowList. The merged coin keeps each pledge's money age (HousePartner::vMergedPart).
static const uint8_t HOUSE_ESCROW_LIST_PLEDGE  = 2;
static const size_t MAX_HOUSE_ESCROW_MERGE_INPUTS = 500;
static const uint8_t HOUSE_CHARTER_ADD     = 0;
static const uint8_t HOUSE_CHARTER_REMOVE  = 1;
static const uint8_t HOUSE_CHARTER_RELATED = 2;
static const size_t MAX_CHARTER_TOKENS = 8;   // live entries (not yet removed) per house
/** A charter entry's chain id for a FreeBank token (D-2026-12-23-3, from the gold and USD switch): vchContract holds the
 *  token id's 32 bytes (as the uint256 stores them), and the grams come from the token's kind, never from a declared
 *  ratio (decimals and grams stay 0). No Ethereum chain has id 0, and a swap never names it (bad-note-swap-payload). */
static const uint64_t CHARTER_CHAIN_NATIVE = 0;
static const uint8_t HOUSE_VAULT_ADD    = 0;
static const uint8_t HOUSE_VAULT_REMOVE = 1;
static const size_t MAX_HOUSE_VAULT_ENTRIES = 8;   // live entries per house
/** The address's signature blob, in bytes: 0-520 in practice (an ordinary key signs 65 bytes, a Safe 65 per owner, or
 *  nothing for a hash it approved on-chain); the bound leaves room beyond that. */
static const size_t MAX_HOUSE_VAULT_SIG = 1024;
static const uint8_t HOUSE_RATE_POST   = 0;
static const uint8_t HOUSE_RATE_SETKEY = 1;
/** D-2026-12-23-3 (design M), from the gold and USD switch: a POST that also posts the house's USD bid and ask, in cents
 *  per gram (nUsdBid, nUsdAsk, serialized for this kind only). Both rates meet the spread, the rise cap and the restore
 *  rule, each in its own series; both pass before either is written. */
static const uint8_t HOUSE_RATE_POST_USD = 2;
inline bool IsHouseRatePostKind(uint8_t nKind) { return nKind == HOUSE_RATE_POST || nKind == HOUSE_RATE_POST_USD; }
/** A related-issuer declaration: "related" = the token's issuer, or whoever controls its backing address, is a
 *  partner or key-holder of the house; or controls, is controlled by or is under common control with one; or is a
 *  close family member of one; or acts for one. 0 is never declared (the shape check refuses it): it means no
 *  declaration exists. */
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
// heights by HouseEffectiveStatus - a lazy machine, with the option clause.
// Deferred is a substate of Stressed: the house is impaired AND has invoked
// the clause, so redemption is queued rather than paid at par.
static const char HOUSE_STATUS_OPEN       = 'o';
static const char HOUSE_STATUS_STRESSED   = 's'; // derived
static const char HOUSE_STATUS_DEFERRED   = 'd'; // derived (option clause)
static const char HOUSE_STATUS_INSOLVENT  = 'i'; // derived, then materialized
static const char HOUSE_STATUS_WOUNDDOWN  = 'w';

// Partner pledge status
static const char HOUSE_PARTNER_ACTIVE  = 'a';
static const char HOUSE_PARTNER_TAIL    = 't';
static const char HOUSE_PARTNER_SETTLED = 'x'; // residual paid at insolvency settle

// Liability tiers:
//   0 - bonded solo        (N == 1, M == 1)
//   1 - encumbered solo    (N == 1, M == 1; encumbrance is trust-only)
//   2 - restricted M-of-N  (N >= 2, fixed set - no ADMIT)
//   3 - multi-partner      (N >= 2, ADMIT gated by M-of-N co-sign)
static const uint8_t HOUSE_TIER_BONDED_SOLO     = 0;
static const uint8_t HOUSE_TIER_ENCUMBERED_SOLO = 1;
static const uint8_t HOUSE_TIER_RESTRICTED      = 2;
static const uint8_t HOUSE_TIER_MULTI_PARTNER   = 3;
static const uint8_t MAX_HOUSE_TIER             = 3;

// Issuance multiplier per tier, x10 (PROVISIONAL): lambda = lambda_x10 / 10
// times escrow. T3 = 3.0 is the sim champion; lower tiers tighten linearly.
// Read only by HouseCapitalCapUnits, which no consensus rule calls: the issuing
// cap is CapitalCapUnits (validation_credit.h).
static const uint32_t HOUSE_LAMBDA_X10[4] = {10, 15, 20, 30};

// The pre-gram reserve floor (rho), percent of nMintedUnits the attested ECX
// till covered. PROVISIONAL. Read only by the pre-gram helpers below
// (HouseReserveCapUnits, HouseBrassageBps, HouseParEligible,
// HouseAttestNewStressOrigin), which no consensus rule calls; the till floor
// consensus enforces is GramParams::nTillMinBps.
static const uint32_t HOUSE_RESERVE_FLOOR_PCT = 10;

// Minimum pledge per partner, sats. PROVISIONAL.
static const CAmount HOUSE_MIN_PLEDGE = 10000000;

// Partner-set bounds. PROVISIONAL. (Aberdeen Town & County had 446
// partners in 1820; the cap keeps register txs and threshold
// verification bounded.)
static const size_t MAX_HOUSE_PARTNERS = 64;
/** Switch-on: the most approvers a house may require; two houses' approval sets must fit one settle payload. */
static const uint32_t MAX_HOUSE_THRESHOLD = 24;

// Pledge outpoints per partner. PROVISIONAL. Bounds the RECLAIM input
// scan and the on-disk CHouse record size against a top-up flood; a partner
// wanting more backing coalesces into larger top-ups. Enforced at TOPUP.
static const size_t MAX_HOUSE_PLEDGE_OUTPOINTS = 64;
// Parts per partner's merged pledge coin (HousePartner::vMergedPart): the heights its money came in at. A pledge MERGE
// that would carry more is refused (bad-house-merge-parts-full).
static const size_t MAX_HOUSE_PLEDGE_PARTS = 128;

// Tail-liability lock: blocks a leaving partner's pledge stays locked
// (~3 years at 10-minute blocks). PROVISIONAL; GovernX-mutable later.
static const uint32_t HOUSE_TAIL_BLOCKS = 157680;

// Note-class id: 1..16 chars, [a-z0-9] (embedded at registration)
static const size_t MAX_HOUSE_CLASS_ID_BYTES = 16;

// The cure window: clock blocks from the stress origin until a house becomes
// (lazily) Insolvent (HouseCureWindow). PROVISIONAL. Consensus
// value 1008; mutable ONLY via the regtest-gated -stressedwindow override
// (integration gates cannot mine a week of blocks) - init.cpp rejects the
// arg on any other network.
extern uint32_t HOUSE_STRESSED_WINDOW;
// D-2026-11-07-2/-3: one cure per 180 days (in clock blocks, as the stressed window: ~180 days at 10-minute blocks).
// A cure is a protest episode: a fresh one starting within this many clock blocks of the last one's END (CHouse::
// nEpisodeEndHeight) finds no cure - the house is insolvent from the next block (CHouse::nNoCureHeight).
static const uint32_t HOUSE_CURE_SPACING_BLOCKS = 25920;

//
// Reserve attestation. All PROVISIONAL; GovernX-mutable
// post-launch. The machine's SHAPE (states, transitions, proof crypto,
// pro-rata formula, note seniority) is consensus-forever; only these dials
// move.
//

// Attestation cadence, blocks (~daily at 10-min target). Consensus value 144;
// regtest-only -attestcadence override (see HOUSE_STRESSED_WINDOW note).
extern uint32_t HOUSE_ATTEST_CADENCE;

// Consecutive missed cadences after which a SUSPENDED house's silence clock
// starts (HouseDeferSilenceInsolventHeight: from nLastAttestHeight +
// HOUSE_ATTEST_MISS_N * HOUSE_ATTEST_CADENCE + 1). A missed attestation does
// not stress an open house.
static const uint32_t HOUSE_ATTEST_MISS_N = 2;

// Max age (blocks) of an attestation's nAsOfHeight at connect time - bounds
// how stale the per-proof block-hash challenge may be (~12 h).
static const uint32_t HOUSE_ATTEST_STALENESS = 72;

// Max reserve-proof outpoints per attestation (mirrors MAX_HOUSE_PLEDGE_OUTPOINTS).
static const size_t MAX_ATTEST_PROOFS = 64;

// The pre-gram recovery hysteresis (floor + buffer = 15%), read only by
// HouseAttestNewStressOrigin. ATTEST's recovery test has no buffer: the till
// back at the floor, nTillMinBps (validation_house.cpp).
static const uint32_t HOUSE_RESTORE_BUFFER_PCT = 5;

//
// Option clause. All PROVISIONAL.
//

// A suspension has no fixed end date: there is no renewal (RENEW is retired -
// the op is invalid), and repeat suspensions are allowed. A suspended house
// becomes insolvent by SILENCE (Consensus::Params::nDeferSilenceWindow) or at
// the cap (nSuspensionCap), whichever comes first (HouseDeferInsolventHeight).
// Queued notes earn the rate in Consensus::Params::vDeferInterestSchedule
// (10%/yr from block 0).
static const uint32_t BLOCKS_PER_YEAR = 52560;

//
// Dynamic brassage - a consensus redemption SPREAD that escalates as the
// house's till falls toward theta (GoldBrassageAmount, issued.h: the till
// against the till floor nTillMinBps).
//
// What it is for: the race-to-the-window. Redeeming at par on a fractional
// reserve ALWAYS lowers the reserve ratio (d(rr)/d(delta) = (R-N)/(N-delta)^2 < 0
// for R < N), so each holder who runs makes the next holder's run more urgent.
// The spread prices that exit, so the runner compensates the stayers instead of
// stranding them - the fee is a required escrow-tagged output, i.e. it goes
// straight into the pot the stayers will claim from.
//
// theta is a SCHEDULE CONSTANT - the far end of the ramp - NOT a trigger and
// NOT a state. The sim's automatic firing at theta is deliberately rejected: it
// would hand an attacker a kill switch, and it would need a per-height sweep the
// chassis forbids.
//
// The dials, from the sim (gateway/sim/run_v1_full.py; FREEBANK_OPEN_QUESTIONS.md
// OQ-SIM-V1): theta = rho/4 and a 4% maximum. Noteholder loss = 0 across the
// whole sweep (failures are solvent social-deaths, recovery 1.0). The sim ran on
// the pre-gram geometry; the dials haven't been re-run under the gram caps.
static const uint32_t HOUSE_THETA_BPS = 250;          // rho/4 at the pre-gram rho; unread (BrassageBpsAt: nRho / 4)
// 4% at/below theta (OQ-SIM-V1: 3% sat exactly at the run-survival threshold; 4% holds an 8%/day run, ~2x margin,
// at zero calm-market cost since the fee is prox-gated)
static const uint32_t HOUSE_BRASSAGE_MAX_BPS = 400;
// beta_base = 0: exact PAR while Open. GoldBrassageAmount is zero at an Open
// house whatever its till, so the spread bites only once the house is
// publicly impaired (Stressed or Deferred), and redemption at an Open house
// is always at par.

// CHouse on-disk serialization version. Each layout change bumps it, and the
// version blocks in CHouse::SerializationOp name the version each field
// arrived in. A record with a higher version is a hard read failure, and so is
// one below 16 (restart with -reindex), so every record a node reads has the
// whole current layout. The next bump (v20): its field goes in an
// `if (nSerVersion >= 20)` block, so a v16-v19 record still reads at its own
// layout with the new field at its default; or the floor goes up too (a
// reindex). It also gets a golden instance (format_golden_tests: one per
// version written and read), and a marked trailer in form 4
// (SerializeHouseMasterV15) or a place on the form-4 byte-flip test's
// exemption list; that test fails otherwise.
// v7: nLastSettleHeight - the per-house settle cadence stamp.
// v8: the loan book - nLoanBookFace plus the 128-bit maturity-weight accumulator.
// v10: the house-type flags (members-only houses).
// v11: nTokenUnits (the Chaumian token record).
// v12: the token holders' claim totals at a failed house (gateway docs/freebank/TOKEN_CLAIM_DESIGN.md).
/** An ADMIT approval names its last valid height, at most this far ahead (about 7 days of 10-minute blocks). */
static const uint32_t HOUSE_ADMIT_APPROVAL_MAX_BLOCKS = 1008;
/** From the family rules' switch, the approval a WINDDOWN, RELEASE, DEFER, an expelling EXIT or a bill ISSUE carries
 *  names its last valid height (nExpiryHeight), at most this far ahead: ADMIT's and DISCOUNT's bound. */
static const uint32_t CREDIT_APPROVAL_MAX_BLOCKS = 1008;
/** An approval expiry trailer (nExpiryHeight: the four house ops here, bill.h's ISSUE) at shape: while the family
 *  rules' switch is never, none is valid at any height, so a present one is today's refusal of trailing bytes (the
 *  op's "-payload", DoS 100). Once a height is configured the contextual check judges it against that height. */
bool ApprovalExpiryShapeOK(uint32_t nExpiryHeight);
// v16: the two escrow outpoint lists leave the record for one HouseDB key per outpoint ('O'), and vPartner and
// vEscrowTranche for the 'P' record; the record keeps each list's count where the list was. Disk format 6 carries it.
// v14: one cure per 180 days (nNoCureHeight, D-2026-11-07-3). v15: the episode counters.
// v17: vAttestTokens, the gold and USD token holdings the last ATTEST proved (D-2026-12-23-3, draft 4 F).
// v18 (D-2026-12-23-3, draft 4 B): the public counts of token-choice demands paid short.
// v19 (D-2026-12-24-4): the failed house's two-step claim counts.
// v20: the lapse the episode's oldest protest enforced (nProtestLapseHeight).
static const uint8_t HOUSE_SER_VERSION = 20;
/** A till's token holdings: (token id, unfrozen units), one entry per token, at most MAX_CHARTER_TOKENS (each must be a
 *  live native entry of the house's charter). */
typedef std::vector<std::pair<uint256, uint64_t>> HouseTillTokens;

/** Where a house's escrow lists live (HouseDB: 'O' + (nHouseID, nList, outpoint)). */
class HouseEscrowListSource
{
public:
    virtual ~HouseEscrowListSource() {}
    virtual bool IsEscrowListed(uint32_t nHouseID, uint8_t nList, const COutPoint& out) const = 0;
    /** The whole list, sorted. */
    virtual std::vector<COutPoint> GetEscrowList(uint32_t nHouseID, uint8_t nList) const = 0;
    /** Each listed outpoint in key order until fn returns false; false if fn stopped it (a lazy walk). */
    virtual bool ForEachEscrowListed(uint32_t nHouseID, uint8_t nList,
                                     const std::function<bool(const COutPoint&)>& fn) const = 0;
    /** Changes with every write of the source (a cache key). */
    virtual uint64_t WriteGeneration() const = 0;
};

/** One escrow list as a house record sees it: its count (in the record) and the outpoints added or removed since
 *  the record was read (staged, not serialized; a block writes them as keys). */
struct HouseEscrowList {
    uint64_t nCount = 0;
    std::set<COutPoint> setAdded;     // not in the source
    std::set<COutPoint> setRemoved;   // in the source
};

/** Money a partner's merged pledge coin holds that came in at one height (a TOPUP's or ADMIT's coin, or a part of an
 *  earlier merged coin): HR3-2's split tests it at that height, as it tested the coin it came from. */
struct CPledgePart {
    uint32_t nHeight;
    CAmount amount;

    CPledgePart() : nHeight(0), amount(0) {}
    CPledgePart(uint32_t nHeightIn, CAmount amountIn) : nHeight(nHeightIn), amount(amountIn) {}

    ADD_SERIALIZE_METHODS

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        READWRITE(nHeight);
        READWRITE(amount);
    }
};

/** One partner's pledge. Solo houses (tiers 0/1) hold exactly one entry. */
struct HousePartner {
    std::vector<unsigned char> vchPubKey;  // 33-byte compressed
    CAmount amountPledge;                  // cumulative (register + topups)
    std::vector<COutPoint> vOutPledge;     // the locked escrow UTXO(s)
    char status;                           // active | tail | settled
    uint32_t nTailUnlockHeight;            // valid when status == tail
    // The partner's LIVE escrow at insolvency materialization - their weight
    // in the residual settle. amountPledge is never decremented by RECLAIM,
    // so weighting the residual
    // by it would pay a partner who already withdrew their capital, diluting
    // the partners whose escrow is actually in the pot. 0 until materialized.
    // HR3-2: only the partner's OLDER money - live pledge coins created before the failing episode's lookback
    // (HousePledgeCoinIsLate); the late money is amountInsolventPar.
    CAmount amountInsolventPledge;
    // HR3-2: the partner's LATE money at materialization (live pledge coins created within the lookback before the
    // failing episode's start), paid back at par after the senior tiers and before the older money's split
    // (HouseResidualShares), so money put in just before a failure can't take the co-partners' surplus. Kept in the
    // 'P' record's version-2 trailer, not in this struct's serialization. 0 until materialized.
    CAmount amountInsolventPar;
    // The partner's merged pledge coin, which a pledge MERGE made (HOUSE_ESCROW_LIST_PLEDGE; null: none), and the money
    // in it: the founding money (the REGISTER's own pledges, never late), and the rest by the height each piece came in
    // at (sorted by height, heights distinct, each amount > 0, at most MAX_HOUSE_PLEDGE_PARTS). Founding plus parts is
    // the coin's value. Kept in the 'P' record's version-3 trailer, not in this struct's serialization, and read and
    // written only by SerializeHousePartners and DeserializeHousePartners.
    COutPoint outMerged;
    CAmount amountMergedFounding;
    std::vector<CPledgePart> vMergedPart;

    HousePartner() : amountPledge(0), status(HOUSE_PARTNER_ACTIVE), nTailUnlockHeight(0),
                     amountInsolventPledge(0), amountInsolventPar(0), amountMergedFounding(0) {}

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

/** The ramp (GOLD_B.md §5): a tranche of a partner's escrow - the pledge and the block it arrived. REGISTER and ADMIT
 *  add one; TOPUP adds one or, while the partner's newest is young, merges into it (HouseTopupMergeRequired). The
 *  issuing capacity counts each at a multiple that grows with its clean age. */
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

/** A house record's partners, each behind its own pointer to a const record, so the copies of one house (HouseDB's
 *  cache, the block's stage, each op's copy) share every partner none of them has changed. Reads are const. The one
 *  way to change a partner is Edit(i): it first gives this copy a record of its own for partner i alone when another
 *  copy still holds it, so a change never reaches another copy and costs one partner's record. A copy made of the list
 *  after an Edit(i) gets its own record for each partner handed out (the editor may still hold a reference to it).
 *  Add(), Truncate(), Clear() and Adopt() change the list itself. A const reference taken before Edit(i) of the same
 *  partner can still read the record as it was. */
class HousePartnerList
{
    struct Entry {
        std::shared_ptr<const HousePartner> p;
        bool fEdited;   // Edit() handed out a reference to *p: a copy of the list can't share it
    };
    std::vector<Entry> m_v;
    bool m_fChanged = false;   // changed since MarkDecoded(): set by every change to the list or a partner, kept by copies

    // Made non-const here, so Edit()'s const_cast writes a non-const object
    static std::shared_ptr<const HousePartner> Make(const HousePartner& partner)
    {
        return std::make_shared<HousePartner>(partner);
    }
    static std::shared_ptr<const HousePartner> Make(HousePartner&& partner)
    {
        return std::make_shared<HousePartner>(std::move(partner));
    }
    void CopyFrom(const HousePartnerList& o)
    {
        std::vector<Entry> v;
        v.reserve(o.m_v.size());
        for (const Entry& e : o.m_v)
            v.push_back(Entry{e.fEdited ? Make(*e.p) : e.p, false});
        m_v.swap(v);
    }

public:
    class const_iterator
    {
        std::vector<Entry>::const_iterator m_it;

    public:
        typedef std::forward_iterator_tag iterator_category;
        typedef HousePartner value_type;
        typedef std::ptrdiff_t difference_type;
        typedef const HousePartner* pointer;
        typedef const HousePartner& reference;

        explicit const_iterator(std::vector<Entry>::const_iterator it) : m_it(it) {}
        reference operator*() const { return *m_it->p; }
        pointer operator->() const { return m_it->p.get(); }
        const_iterator& operator++()
        {
            ++m_it;
            return *this;
        }
        const_iterator operator++(int)
        {
            const_iterator it = *this;
            ++m_it;
            return it;
        }
        bool operator==(const const_iterator& o) const { return m_it == o.m_it; }
        bool operator!=(const const_iterator& o) const { return m_it != o.m_it; }
    };

    HousePartnerList() {}
    HousePartnerList(const HousePartnerList& o) : m_fChanged(o.m_fChanged) { CopyFrom(o); }
    HousePartnerList(HousePartnerList&& o) noexcept : m_v(std::move(o.m_v)), m_fChanged(o.m_fChanged) { o.m_v.clear(); }
    HousePartnerList& operator=(const HousePartnerList& o)
    {
        if (this != &o) {
            CopyFrom(o);
            m_fChanged = o.m_fChanged;
        }
        return *this;
    }
    HousePartnerList& operator=(HousePartnerList&& o) noexcept
    {
        if (this != &o) {
            m_v = std::move(o.m_v);
            m_fChanged = o.m_fChanged;
            o.m_v.clear();
        }
        return *this;
    }

    size_t size() const { return m_v.size(); }
    bool empty() const { return m_v.empty(); }
    const HousePartner& operator[](size_t i) const { return *m_v[i].p; }
    const HousePartner& front() const { return *m_v.front().p; }
    const HousePartner& back() const { return *m_v.back().p; }
    const_iterator begin() const { return const_iterator(m_v.begin()); }
    const_iterator end() const { return const_iterator(m_v.end()); }

    /** Partner i to change, this copy's own record: a fresh one when another copy holds it. */
    HousePartner& Edit(size_t i)
    {
        Entry& e = m_v[i];
        e.fEdited = true;
        m_fChanged = true;
        if (e.p.use_count() > 1) {
            std::shared_ptr<HousePartner> pOwn = std::make_shared<HousePartner>(*e.p);
            e.p = pOwn;
            return *pOwn;
        }
        // No other copy holds it: their reads of it came before they let it go
        std::atomic_thread_fence(std::memory_order_acquire);
        return const_cast<HousePartner&>(*e.p);   // made non-const by Make() or above
    }
    /** A partner joins the list's end. */
    void Add(const HousePartner& partner)
    {
        m_v.push_back(Entry{Make(partner), false});
        m_fChanged = true;
    }
    /** The partners from n on leave the list. */
    void Truncate(size_t n)
    {
        if (n < m_v.size())
            m_v.erase(m_v.begin() + n, m_v.end());
        m_fChanged = true;
    }
    void Clear()
    {
        m_v.clear();
        m_fChanged = true;
    }
    /** Replace the whole list (a decoded or newly built record's). */
    void Adopt(std::vector<HousePartner>&& v)
    {
        std::vector<Entry> vNew;
        vNew.reserve(v.size());
        for (HousePartner& partner : v)
            vNew.push_back(Entry{Make(std::move(partner)), false});
        m_v.swap(vNew);
        v.clear();
        m_fChanged = true;
    }
    /** The list is the partner record HouseDB just read and kept the bytes of (HouseDB::ReadHousePartners alone). */
    void MarkDecoded() { m_fChanged = false; }
    /** May the list differ from the record it was decoded from (or was it never decoded)? False only when nothing has
     *  changed it or a partner since MarkDecoded(), in this copy or the copy it was made from. */
    bool Changed() const { return m_fChanged; }
    /** Do this copy and o hold the same record for partner i (tests)? */
    bool SharesWith(const HousePartnerList& o, size_t i) const
    {
        return i < m_v.size() && i < o.m_v.size() && m_v[i].p == o.m_v[i].p;
    }

    template <typename Stream>
    void Serialize(Stream& s) const   // as a std::vector<HousePartner>
    {
        WriteCompactSize(s, m_v.size());
        for (const Entry& e : m_v)
            ::Serialize(s, *e.p);
    }
};

/** A house record's tranche list, shared whole by the copies of one record (HouseDB's cache, the block's stage, each
 *  op's copy) until one of them changes it. Reads are const. The one way to change the list is Edit(): it first gives
 *  this copy a list of its own when another copy still holds the list, so a change never reaches another copy. A copy
 *  made of a list after its Edit() gets its own list too (the editor may still hold references into it), and Adopt()
 *  swaps in a whole new list. A tranche is a few bytes, so a pointer for each would cost about what it saves. */
template <typename T>
class HouseSharedList
{
    std::shared_ptr<const std::vector<T>> m_p;
    bool m_fEdited = false;   // Edit() handed out a reference into m_p: a copy can't share it
    bool m_fChanged = false;  // changed since MarkDecoded(): set by Edit() and Adopt(), kept by copies

    static const std::vector<T>& EmptyList()
    {
        static const std::vector<T> v;
        return v;
    }
    void CopyFrom(const HouseSharedList& o)
    {
        if (o.m_fEdited && o.m_p)
            m_p = std::make_shared<std::vector<T>>(*o.m_p);
        else
            m_p = o.m_p;
        m_fEdited = false;
        m_fChanged = o.m_fChanged;
    }

public:
    typedef typename std::vector<T>::const_iterator const_iterator;

    HouseSharedList() {}
    HouseSharedList(const HouseSharedList& o) { CopyFrom(o); }
    HouseSharedList(HouseSharedList&& o) noexcept : m_p(std::move(o.m_p)), m_fEdited(o.m_fEdited), m_fChanged(o.m_fChanged)
    {
        o.m_fEdited = false;
    }
    HouseSharedList& operator=(const HouseSharedList& o)
    {
        if (this != &o)
            CopyFrom(o);
        return *this;
    }
    HouseSharedList& operator=(HouseSharedList&& o) noexcept
    {
        if (this != &o) {
            m_p = std::move(o.m_p);
            m_fEdited = o.m_fEdited;
            m_fChanged = o.m_fChanged;
            o.m_fEdited = false;
        }
        return *this;
    }

    const std::vector<T>& Get() const { return m_p ? *m_p : EmptyList(); }
    size_t size() const { return Get().size(); }
    bool empty() const { return Get().empty(); }
    const T& operator[](size_t i) const { return Get()[i]; }
    const T& front() const { return Get().front(); }
    const T& back() const { return Get().back(); }
    const_iterator begin() const { return Get().begin(); }
    const_iterator end() const { return Get().end(); }

    /** The list to change, this copy's own: a fresh one when another copy holds it. A const reference taken from this
     *  copy before the call can still read the list as it was. */
    std::vector<T>& Edit()
    {
        m_fEdited = true;
        m_fChanged = true;
        if (!m_p || m_p.use_count() > 1) {
            std::shared_ptr<std::vector<T>> pOwn =
                m_p ? std::make_shared<std::vector<T>>(*m_p) : std::make_shared<std::vector<T>>();
            m_p = pOwn;
            return *pOwn;
        }
        // No other copy holds it: their reads of it came before they let it go
        std::atomic_thread_fence(std::memory_order_acquire);
        return const_cast<std::vector<T>&>(*m_p);   // made non-const by this class (make_shared above or in Adopt)
    }
    /** Replace the whole list (a decoded record's). */
    void Adopt(std::vector<T>&& v)
    {
        m_p = std::make_shared<std::vector<T>>(std::move(v));
        m_fEdited = false;
        m_fChanged = true;
    }
    /** The list is the partner record HouseDB just read and kept the bytes of (HouseDB::ReadHousePartners alone). */
    void MarkDecoded() { m_fChanged = false; }
    /** May the list differ from the record it was decoded from (or was it never decoded)? As HousePartnerList's. */
    bool Changed() const { return m_fChanged; }
    /** Do this copy and o hold the same list (tests)? */
    bool SharesWith(const HouseSharedList& o) const { return m_p && m_p == o.m_p; }

    template <typename Stream>
    void Serialize(Stream& s) const { s << Get(); }
};

/** A house record's header: its HouseDB 'D' record, every field but the partners and the escrow tranches (its 'P'
 *  record, CHouse's own part). HouseDB::GetHouseHeader reads it alone, and the status, clock and claim-count readers take
 *  it, so a check that reads only the header can't reach a partner field (it doesn't compile). Copies of a CHouse's
 *  header part (a slice) are headers of the same house. */
struct CHouseHeader {
    uint32_t nHouseID;                       // dense id (bill nBillID pattern); coin tags carry this
    uint256 houseID;                         // sha256 of the founding declaration - canonical identity
    uint8_t nTier;
    uint32_t nThresholdM;                    // approvals needed for threshold ops (1 for solo)
    // (vPartner is CHouse's: the 'P' record)
    // Note-class declaration (embedded at registration)
    std::string strClassID;                  // globally unique, [a-z0-9]{1,16}
    uint64_t nDenomMgGold;                   // smallest unit, mg of gold (declared, nonzero; unread)
    std::vector<unsigned char> vchRedemptionDestPK;
    char status;
    uint32_t nRegisteredHeight;
    uint256 txidRegister;
    // Outstanding note units (mg): the house's on-chain note liability (backs
    // GetHouseLiabilities()) and the notes its issuing caps count
    // (CapitalCapUnits, TillCapUnits). Grown as notes are issued (NOTE_OP_MINT,
    // bill DISCOUNT), shrunk as they leave circulation (REDEEM, SWAP, CLAIM, and
    // the bill, pool, token and settle ops that burn notes); the block record
    // undoes every change.
    // Includes nTokenUnits: locking notes as token backing leaves it unchanged.
    uint64_t nMintedUnits;
    // Reserve attestation state. Stressed/Insolvent are DERIVED from stored
    // heights (these, the protest and the deferral fields) by
    // HouseEffectiveStatus() - status stays 'o' on disk until insolvency is
    // materialized by the first waterfall claim.
    uint32_t nLastAttestHeight;              // init = nRegisteredHeight
    CAmount amountLastAttestReserves;        // the last accepted attestation's reserves (DEFER locks at least this)
    uint32_t nStressSinceHeight;             // 0 = none; written by ATTEST only while suspended (short of the floor)
    // Insolvency snapshot, written once by the first waterfall op that
    // materializes insolvency. Fixed denominator for the pro-rata waterfall.
    uint32_t nInsolventHeight;               // 0 = not materialized
    uint64_t nInsolventUnits;                // notes + pending swaps + live shortfalls at materialization
    CAmount amountInsolventPot;              // the live escrow pot (every unspent escrow coin) at materialization
    // The two escrow lists (one HouseDB key per outpoint; see EscrowList*). HOUSE_ESCROW_LIST_CHANGE: the
    // escrow-change outpoints created by waterfall claims and brassage (the partner vOutPledge lists keep the ORIGINAL,
    // spent, outpoints, so without this the live pot would be un-enumerable after the first claim); live change only:
    // an op that spends a listed change coin drops it. HOUSE_ESCROW_LIST_RESERVE: the till locked into consensus
    // custody at DEFER, and repayments into the reserve (bill ops), releasable only once the clause is lifted
    // (HOUSE_OP_RELEASE); these coins are escrow-tagged and count in the insolvency pot.
    HouseEscrowList escrowList[2];
    const HouseEscrowListSource* pEscrowSource = nullptr;   // the database this record was read from (none: a new house)
    // HR1-1's class guard (Michael 2026-12-03): which record of this house, in the block being connected, this copy was
    // built on. 0 = a record read from the database (the house as of the block's start); n = the n-th record staged for
    // it in this block (HouseBlockStage). In memory only: never serialized, hashed or compared, and every read resets it.
    uint32_t nStageBase = 0;
    // (pPartnersRead is CHouse's: the 'P' record's bytes as HouseDB decoded them)
    // Option-clause state. Deferral is DERIVED from these, exactly like
    // Stressed/Insolvent - no automatic writes.
    uint32_t nDeferInvokedHeight;      // 0 = not deferring; height of the current invocation
    uint32_t nDeferRenewals;           // always 0 (RENEW is retired); kept for the layout + ATTEST priors
    uint32_t nDeferCumBlocks;          // cumulative suspended blocks over CLOSED episodes (published)
    uint32_t nDeferActivations;        // lifetime invocations (published)
    uint32_t nDeferLastActivation;     // height of the most recent invocation (DEFER anti-replay prior)
    // The height the most recent deferral episode ENDED (recovery
    // attestation), 0 if none has ever closed. Overwritten by every reopen.
    // A demanded note paid within nDemandWindow of this height,
    // while the house is open, stops accruing here; otherwise it accrues until
    // paid (NoteDemandAccrualWindow in note.h has the exact rule).
    uint32_t nDeferEndedHeight;
    // (The reserve lock, the TILL locked at DEFER, is escrowList[HOUSE_ESCROW_LIST_RESERVE]: a house that stops paying
    // its holders must lock at least what its last fresh ATTEST proved where the holders can reach it - "reserves
    // frozen on first detection" as far as consensus can see them; coins held in plain keys it can't.)
    // Term-deposit accounting. nDepositUnits = the deposits the issuing cap
    // counts (notes + deposits <= CapitalCapUnits): sum of outstanding deposit PRINCIPAL (a liability, grown
    // by ORIGINATE, shrunk by WITHDRAW/CLAIM). nDepositWtMat{Hi,Lo} = the 128-bit
    // Sigma(principal_i * clock maturity_i) accumulator (TermClockMaturity of the
    // origination height and the maturity height; one term overflows u64), for the
    // match-funding duration; stored as two u64 words. nInsolventDepositPrincipal =
    // the waterfall snapshot (0 until the first waterfall op materializes insolvency).
    uint64_t nDepositUnits;
    uint64_t nDepositWtMatHi;
    uint64_t nDepositWtMatLo;
    uint64_t nInsolventDepositPrincipal;
    // v7: height of this house's last settle - an EXCHANGE, or a NET round that
    // names it (0 = never). Cadence is an eligibility comparison against this
    // stamp - never a sweep. Written only by the settle connects.
    uint32_t nLastSettleHeight;
    // The LOAN BOOK L: bills bought for the house's own account. An ASSET,
    // "reported not counted as backing" - it enters NO cap, NO reserve and NO
    // insolvency pot. It exists so the match-funding rule can bind.
    // nLoanBookFace = Sigma(bill.amount) over house-held bills, in mg, valued
    // at FACE (face is what canon attests, what matures, and is already
    // in the immutable bill record). nLoanWtMat{Hi,Lo} = the 128-bit
    // Sigma(face_i * clock maturity_i) accumulator (TermClockMaturity of the bill's
    // issue and maturity heights) - one term overflows u64 - stored as two u64
    // words, the nDepositWtMat{Hi,Lo} pattern.
    //
    // INVARIANT: bill.nOwnerHouseID != 0 <=> the bill is in exactly
    // one house's book <=> its status is 'a'. Every op that ends the house's
    // holding (bill ops 7-11) clears the owner and exits the book in the same step, so
    // Sigma{bill.amount : nOwnerHouseID == H} == H.nLoanBookFace always.
    uint64_t nLoanBookFace;
    uint64_t nLoanWtMatHi;
    uint64_t nLoanWtMatLo;
    // PROTEST state. A bearer whose PRE-AUTHORISED demand goes undischarged for HOUSE_DEMAND_WINDOW may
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
    // states (AttestFamilyStressOrigin: "the window clock never resets without
    // a real recovery"); a flag would break that invariant.
    //
    // GRANULARITY: the unit counted is the LIVE MARKED COIN, not the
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
    // KEPT AT ZERO: when the counter reaches zero the heights are NOT cleared,
    // because readers outside the status need them: the escrow ramp reads
    // nProtestHeight ungated (the last protest is its clean start, so every
    // tranche drops back to 1x), and nProtestHeight names the episode the
    // episode counters count (nEpisodeAnchor). The status readers gate on
    // ProtestLive(), and the next FRESH episode overwrites the heights (the
    // PROTEST arm branches on the counter). The DERIVED origin still vanishes
    // exactly at zero.
    uint32_t nProtestOpen;
    uint32_t nProtestHeight;
    uint32_t nProtestDemandHeight;
    // v10: HOUSE_FLAG_* from HOUSE_OP_REGISTER_MO, immutable (spec 4.0). 0 = an open house.
    uint8_t nFlags;
    // v11 (D-2026-10-08-1): note units held as the backing of the house's Chaumian tokens - grown by
    // NOTE_OP_LOCK (the mint record), shrunk by NOTE_OP_UNLOCK (the burn record), which can never take it below 0.
    // Part of nMintedUnits, never in addition to it: the locked notes are still the house's liability, so every cap,
    // the health report, wind-down and the failure payout count tokens as notes.
    uint64_t nTokenUnits;
    // v12: the token holders' claim at a failed house (NOTE_OP_TOKEN_CLAIM / NOTE_OP_TOKEN_COLLECT). T and the claim
    // count grow during the window; collects (after it) pay each claim amount x min(1, B / T) from the escrow, where B
    // is nTokenBase: nTokenUnits as the first collect found it (nothing else moves nTokenUnits once insolvent).
    // Stamped heights record when each first-time effect happened.
    uint64_t nTokenClaimed;        // T: the sum of claimed token amounts
    uint32_t nTokenClaims;         // claims recorded
    uint32_t nTokenCollected;      // claims collected
    uint64_t nTokenBase;           // B, set by the first collect
    uint32_t nTokenBaseHeight;     // the first collect's height (0 = none yet)
    uint64_t nTokenPaid;           // units paid out by collects
    uint64_t nTokenWriteOff;       // units written off when the last claim was collected (or none was made)
    uint32_t nTokenWriteOffHeight; // 0 = not written off
    // v13: the insolvency snapshot's price (sats per gram: the house's highest bid of the 90 days before it failed) and
    // gold (always 0: there are no gold vaults; the field stays in the record layout). The price ranks the tranches in
    // value: notes take sECX at it up to par; deposits the rest up to par; partners what is left. Written with
    // nInsolventHeight (a snapshot always has a price).
    uint64_t nInsolventSatsPerGram;
    uint64_t nInsolventGoldMg;
    // v13: the height the retired EQUITY op proved equity negative. Always 0 (the op is retired, D-2026-11-07-3); the
    // field stays in the record layout.
    uint32_t nEquityNegativeHeight;
    // v14 (D-2026-11-07-2/-3): the height a fresh protest episode found no cure available - it started within
    // HOUSE_CURE_SPACING_BLOCKS of the last episode's end - plus one: the house is insolvent from the block after that
    // protest (D-2026-11-27-2 (3); 0 = none).
    uint32_t nNoCureHeight;
    // v14 (the ramp, GOLD_B.md §5): the escrow tranches are CHouse's (the 'P' record).
    // v14: a suspension's recovery that re-arms a live protest CONTINUES the cure that was
    // running when the suspension began, with the clock blocks it had left (floored at a day): the window from the
    // re-arm (nDeferEndedHeight). 0 = no re-arm recorded (a fresh cure's full HOUSE_STRESSED_WINDOW).
    uint32_t nCureLeft;
    // v15 (switch-on): one trouble episode per unpaid protest. An episode starts with a
    // fresh protest (nProtestHeight is its start) and lasts while a protest is live or the house is suspended. Within
    // it the cure's 144-block floor applies once and suspended time is summed and capped at nSuspensionCap, however
    // many times the house defers and recovers. The counters belong to the episode whose start is nEpisodeAnchor; a
    // later fresh protest moves nProtestHeight, so a stale anchor reads as a fresh episode (no write at the protest).
    uint32_t nEpisodeAnchor;       // nProtestHeight of the episode the counters count (0 = none)
    uint32_t nEpisodeDeferBlocks;  // clock blocks suspended so far in that episode
    uint8_t fEpisodeFloorUsed;     // its cure re-arm has used the 144-block floor
    uint8_t fDeferInEpisode;       // the live suspension began inside an episode (a protest was live at DEFER)
    // The height the last episode ENDED - its protests all paid AND the house not suspended, whichever came last. The
    // 180-day cure spacing counts from it; 0 = no earlier episode. Written by a discharge that takes nProtestOpen to 0
    // while not suspended, or the recovery ATTEST that ends a suspension inside an episode with no protest left. Undone
    // by HouseDB's block record, not from payload priors.
    uint32_t nEpisodeEndHeight;
    // v17 (D-2026-12-23-3, draft 4 F): the gold and USD token holdings the last accepted ATTEST proved, beside its sECX
    // (amountLastAttestReserves). Stored as units, so a rate move or a charter removal applies when the till is read
    // (HouseTokenTillMg). Empty before the switch.
    HouseTillTokens vAttestTokens;
    // v18 (D-2026-12-23-3, draft 4 B): the public counts, per kind, of the house-alone discharges of gold-choice and
    // USD-choice demands paid without the full payable amount in the holder's named tokens (sECX after the hour, or
    // tokens worth less). One per demand discharged, saturating; a disconnect restores them from the record's
    // before-image. No consensus rule reads them (gethouse publishes them).
    uint32_t nGoldChoicePaidShort;
    uint32_t nUsdChoicePaidShort;
    // v19 (D-2026-12-24-4, switch-on): the failed house's two-step note and deposit claims (token.h, CFailedClaim).
    // nFailedClaimRegs counts the claims registered, added at the block's end as the token claim totals are;
    // nFailedClaimPaid counts those a COLLECT has paid. CLOSE and the whole-house settle wait until the two are equal,
    // and the token claims are all collected. A disconnect restores both from the record's before-image.
    uint32_t nFailedClaimRegs;
    uint32_t nFailedClaimPaid;
    // v20: the first height the episode's oldest protest could have been made at, the lapse its own check enforced: a
    // note's or deposit's week from its window start, a swap's day to pay as the first height whose block clock
    // reached it (HouseSwapLapseHeight). Every protest writes it from the family rules' switch (HouseRecordProtest): a
    // fresh episode's overwrites it, a live or continued one keeps the earliest. 0: none recorded. HouseFirstLapse
    // reads it. A disconnect restores it from the record's before-image.
    uint32_t nProtestLapseHeight;

    CHouseHeader() : nHouseID(0), nTier(0), nThresholdM(1), nDenomMgGold(0),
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
               nEpisodeEndHeight(0), nGoldChoicePaidShort(0), nUsdChoicePaidShort(0), nFailedClaimRegs(0),
               nFailedClaimPaid(0), nProtestLapseHeight(0) {}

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

    /** The escrow lists. Is out on list nList (HOUSE_ESCROW_LIST_*)? Staged changes first, then one read of the
     *  source. */
    bool EscrowListed(uint8_t nList, const COutPoint& out) const;
    /** Add out (an output of the connecting tx: never listed yet). */
    void EscrowListAdd(uint8_t nList, const COutPoint& out);
    /** Remove out if listed; false if it wasn't. */
    bool EscrowListRemove(uint8_t nList, const COutPoint& out);
    /** Remove every listed outpoint tx spends: O(inputs). */
    void EscrowListRemoveSpent(uint8_t nList, const CTransaction& tx);
    uint64_t EscrowListCount(uint8_t nList) const { return escrowList[nList].nCount; }
    /** The whole list, sorted (the only whole-set reader: the pot, the wallet, the RPC). */
    std::vector<COutPoint> EscrowListLoad(uint8_t nList) const;
    /** Each listed outpoint (the staged adds first, then the source's keys in key order) until fn returns false;
     *  false if fn stopped it. CLOSE and the settle walk this way, so a refusal costs only what it read. */
    bool EscrowListForEach(uint8_t nList, const std::function<bool(const COutPoint&)>& fn) const;

    ADD_SERIALIZE_METHODS

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        // Version prefix: one byte buys guarded migrations for every
        // future layout change. Unknown versions are a hard read failure -
        // never silently defaulted (consensus state).
        uint8_t nSerVersion = HOUSE_SER_VERSION;
        READWRITE(nSerVersion);
        // A FUTURE version is a hard read failure (never silently defaulted -
        // this is consensus state), and so is one below 16 (below): every
        // record read has the whole layout, and the version blocks that follow
        // name the version each field arrived in. A field added at v17 must sit
        // in an `if (nSerVersion >= 17)` block (a v16 record reads at its own
        // layout, the field at its default), unless the floor goes up with it.
        if (ser_action.ForRead() && nSerVersion > HOUSE_SER_VERSION)
            throw std::ios_base::failure("CHouse: unknown serialization version");
        // A record from before the escrow lists left it: restart with -reindex.
        if (ser_action.ForRead() && nSerVersion < 16)
            throw std::ios_base::failure("CHouse: a house record from before RF-6; restart with -reindex");
        if (ser_action.ForRead()) {
            nStageBase = 0;   // a record read from storage is the block-start record (HR1-1's class guard)
            // Staged list changes belong to the object read into, never to the stored record: a read starts with none
            for (HouseEscrowList& list : escrowList) {
                list.setAdded.clear();
                list.setRemoved.clear();
            }
        }
        READWRITE(nHouseID);
        READWRITE(houseID);
        READWRITE(nTier);
        READWRITE(nThresholdM);
        // vPartner is in the 'P' record (SerializeHousePartners).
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
        READWRITE(escrowList[HOUSE_ESCROW_LIST_CHANGE].nCount);   // the list is in 'O' keys
        READWRITE(nDeferInvokedHeight);
        READWRITE(nDeferRenewals);
        READWRITE(nDeferCumBlocks);
        READWRITE(nDeferActivations);
        READWRITE(nDeferLastActivation);
        READWRITE(escrowList[HOUSE_ESCROW_LIST_RESERVE].nCount);  // the list is in 'O' keys
        // v5: term-deposit accounting.
        if (nSerVersion >= 5) {
            READWRITE(nDepositUnits);
            READWRITE(nDepositWtMatHi);
            READWRITE(nDepositWtMatLo);
            READWRITE(nInsolventDepositPrincipal);
        }
        // v6: episode-end height for the deferral-interest cap.
        if (nSerVersion >= 6) {
            READWRITE(nDeferEndedHeight);
        }
        // v7: the per-house settle cadence stamp.
        if (nSerVersion >= 7) {
            READWRITE(nLastSettleHeight);
        }
        // v8: the loan book.
        if (nSerVersion >= 8) {
            READWRITE(nLoanBookFace);
            READWRITE(nLoanWtMatHi);
            READWRITE(nLoanWtMatLo);
        }
        // v9: protest state.
        if (nSerVersion >= 9) {
            READWRITE(nProtestOpen);
            READWRITE(nProtestHeight);
            READWRITE(nProtestDemandHeight);
        }
        // v10: house-type flags.
        if (nSerVersion >= 10) {
            READWRITE(nFlags);
        }
        // v11: the token backing.
        if (nSerVersion >= 11) {
            READWRITE(nTokenUnits);
        }
        // v12: the claim totals.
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
        // v13: the snapshot's price and gold, and the retired EQUITY height.
        if (nSerVersion >= 13) {
            READWRITE(nInsolventSatsPerGram);
            READWRITE(nInsolventGoldMg);
            READWRITE(nEquityNegativeHeight);
        }
        // v14: the no-cure height and the cure left.
        if (nSerVersion >= 14) {
            READWRITE(nNoCureHeight);
            // vEscrowTranche is in the 'P' record (SerializeHousePartners).
            READWRITE(nCureLeft);
        }
        // v15: the episode counters.
        if (nSerVersion >= 15) {
            READWRITE(nEpisodeAnchor);
            READWRITE(nEpisodeDeferBlocks);
            READWRITE(fEpisodeFloorUsed);
            READWRITE(fDeferInEpisode);
            READWRITE(nEpisodeEndHeight);
        }
        // v17: the attested token holdings.
        if (nSerVersion >= 17) {
            READWRITE(vAttestTokens);
        } else if (ser_action.ForRead()) {
            vAttestTokens.clear();
        }
        // v18: the token-choice counts (v17 is the till's token figures).
        if (nSerVersion >= 18) {
            READWRITE(nGoldChoicePaidShort);
            READWRITE(nUsdChoicePaidShort);
        } else if (ser_action.ForRead()) {
            nGoldChoicePaidShort = 0;
            nUsdChoicePaidShort = 0;
        }
        // v19: the failed house's claim counts.
        if (nSerVersion >= 19) {
            READWRITE(nFailedClaimRegs);
            READWRITE(nFailedClaimPaid);
        } else if (ser_action.ForRead()) {
            nFailedClaimRegs = 0;
            nFailedClaimPaid = 0;
        }
        // v20: the protest's lapse.
        if (nSerVersion >= 20) {
            READWRITE(nProtestLapseHeight);
        } else if (ser_action.ForRead()) {
            nProtestLapseHeight = 0;
        }
    }

    /** Count one token-choice demand paid short (draft 4 B): a USD choice, or a gold one. Saturating. */
    void CountChoicePaidShort(bool fUsd)
    {
        uint32_t& n = fUsd ? nUsdChoicePaidShort : nGoldChoicePaidShort;
        if (n < std::numeric_limits<uint32_t>::max())
            n++;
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

/** The consensus house record persisted in HouseDB: its header ('D') and its partner record ('P': the partners and the
 *  escrow tranches, SerializeHousePartners). Serializing a CHouse writes its header alone, as before the split. */
struct CHouse : CHouseHeader {
    HousePartnerList vPartner;   // a partner changes only through vPartner.Edit(i)
    // v14 (the ramp, GOLD_B.md §5): the escrow tranches (bounded by MAX_HOUSE_PLEDGE_OUTPOINTS per partner).
    HouseSharedList<CEscrowTranche> vEscrowTranche;   // changed only through vEscrowTranche.Edit()
    // vPartner and vEscrowTranche are stored apart from the record, in HouseDB 'P' +
    // nHouseID (SerializeHousePartners), and a block writes them only when their bytes changed. These are the bytes
    // as HouseDB decoded them; they come ONLY from HouseDB's decode (GetHouse, GetHouses, or GetHouse's cache after
    // the last write). A CHouse built any other way has none, so its 'P' is always written. Not serialized.
    std::shared_ptr<const std::string> pPartnersRead;

    /** Escrow E: the sum of ACTIVE pledges only (sats). */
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
};

/** A house's partner and tranche part, HouseDB 'P' + nHouseID: a version byte, vPartner (with the
 *  pledge lists), vEscrowTranche. The house record ('D') holds the rest. HR3-2: version 2 adds one trailer, each
 *  partner's amountInsolventPar in partner order; it is written only when one of them is non-zero (a house that never
 *  failed with late money keeps the version-1 bytes), and a version-2 record with every amount 0 doesn't read.
 *  Version 3, written only when some partner has a merged pledge coin (so a house that never merged its pledges keeps
 *  its version-1 or version-2 bytes): version 2's layout with the par amounts always present (zeros allowed), then per
 *  partner its outMerged and, for a non-null one, amountMergedFounding and vMergedPart. A version-3 record doesn't
 *  read if no partner has a merged coin, if a merged coin isn't one of its partner's vOutPledge entries, or if its
 *  parts are unsorted, repeat a height, hold an amount outside 1..MAX_MONEY, number more than MAX_HOUSE_PLEDGE_PARTS,
 *  or sum with the founding amount outside MoneyRange. */
static const uint8_t HOUSE_PARTNERS_SER_VERSION_NO_PAR = 1;
static const uint8_t HOUSE_PARTNERS_SER_VERSION = 2;
static const uint8_t HOUSE_PARTNERS_SER_VERSION_MERGED = 3;
std::string SerializeHousePartners(const CHouse& house);
/** Has some partner a merged pledge coin (HousePartner::outMerged)? */
bool HousePartnersMerged(const CHouse& house);
/** A partner's merged pledge coin as the 'P' record's version 3 must hold it (no coin: no money in one; a coin: one of
 *  the partner's vOutPledge entries, at most MAX_HOUSE_PLEDGE_PARTS parts sorted by distinct height, each amount in
 *  1..MAX_MONEY, the founding amount and the parts summing in MoneyRange). */
bool HousePledgePartsValid(const HousePartner& p);
/** Fills house.vPartner and house.vEscrowTranche from a 'P' record's bytes; false if they don't decode. */
bool DeserializeHousePartners(const std::string& strBytes, CHouse& house);
/** The whole house as CHouse v15 bytes, the layout that kept vPartner, the two escrow lists (sorted) and
 *  vEscrowTranche inline: getsidedbhashes 4 (HouseDB::HashRecordsByMeaning) hashes a house the same however it is
 *  stored; the partners' par amounts follow when one is non-zero, the v18 counts, marked, when either is non-zero,
 *  the merged pledge coins, marked, when some partner has one, the v19 claim counts, marked, when either is non-zero,
 *  and the v17 attested token holdings, marked, when there are any. Every field of the house record reaches it but
 *  the list counts (it hashes the lists themselves): format_golden_tests' byte-flip test. Regtest hashing only. */
std::string SerializeHouseMasterV15(const CHouse& house);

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
    // D-2026-11-29-1: a merge into the partner's newest tranche (required while it is young, refused after: see
    // HouseTopupMergeRequired) names that tranche as it stands, its amount and start height; they must equal the
    // record, so a replayed or displaced TOPUP fails. 0, 0 adds a new tranche.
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
    // The last height the approval is good for, signed by the candidate and the approvers; at most
    // HOUSE_ADMIT_APPROVAL_MAX_BLOCKS ahead. Without it, an approval the partners later abandoned could be used
    // whenever the house was next Open.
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
    /** The approval's last valid height, an optional trailer (credittrailer.h): required from the family rules' switch,
     *  refused below it, so a payload before the switch keeps its bytes, its binding form and its digests. Bound (not
     *  stripped), so the approvers' whole-tx signatures cover it. 0: none. An expulsion's only: a voluntary exit
     *  (vchPartnerSig set) carries none at any height. */
    uint32_t nExpiryHeight = 0;

    HouseExit() : nHouseID(0), nPartnerIndex(0) {}

    ADD_SERIALIZE_METHODS

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        READWRITE(nHouseID);
        READWRITE(nPartnerIndex);
        READWRITE(vchPartnerSig);
        READWRITE(vApproverIndex);
        READWRITE(vApproverSig);
        SerU32Trailer(s, nExpiryHeight, ser_action);
    }
};

/** Voluntary close (M-of-N; solo = the one partner). Consensus requires house
 * liabilities == 0. Multi-partner:
 * every ACTIVE pledge -> tail (height + HOUSE_TAIL_BLOCKS). Solo: pledge ->
 * tail with immediate unlock (no tail). */
struct HouseWinddown {
    uint32_t nHouseID;
    std::vector<uint32_t> vApproverIndex;
    std::vector<std::vector<unsigned char>> vApproverSig;
    /** The approval's last valid height, an optional trailer (credittrailer.h): required from the family rules' switch,
     *  refused below it, so a payload before the switch keeps its bytes, its binding form and its digests. Bound (not
     *  stripped), so the approvers' whole-tx signatures cover it. 0: none. */
    uint32_t nExpiryHeight = 0;

    HouseWinddown() : nHouseID(0) {}

    ADD_SERIALIZE_METHODS

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        READWRITE(nHouseID);
        READWRITE(vApproverIndex);
        READWRITE(vApproverSig);
        SerU32Trailer(s, nExpiryHeight, ser_action);
    }
};

/** One reserve-proof entry of an attestation: an outpoint the house claims as
 * liquid till, the single key that owns it (P2PKH / P2WPKH only), and
 * that key's signature over HouseAttestChallenge(...) - a recent-block-hash
 * challenge proving the coin is spendable NOW. */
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

/** Reserve attestation: the house proves it controls amountReserves
 * sats of PLAIN (untagged) liquid base coin, verified per-outpoint against the
 * PARENT-chain UTXO state - order-independent within a block; a coin spent
 * earlier in the same block does not falsify the snapshot. It never starts
 * stress (a till below the floor only stops issuing). At a suspended house it
 * is the recovery test: the till it proves, in mg at the house's 30-day
 * highest ask, back at the floor (nTillMinBps, no buffer) lifts the
 * suspension; short of it, it records the stress origin (the earliest stays). The nPrev* fields are
 * priors: connect requires them to equal the house record, so a replayed or
 * displaced ATTEST fails. The approvers sign them with the rest of the
 * transaction (HouseAttestSigHash), so a displaced, unmined ATTEST can't be
 * re-funded with the post-DEFER priors to lift the deferral the partners had
 * just invoked. */
struct HouseAttest {
    uint32_t nHouseID;                     // leading - mempool-guard convention
    uint8_t nSchemaVersion;                // = 1; a later schema adds fields by bump
    uint32_t nAsOfHeight;                  // freshness anchor + challenge binding
    uint32_t nPrevLastAttestHeight;        // priors (must match the house record at connect)
    uint32_t nPrevStressSince;
    CAmount amountPrevReserves;
    // Deferral priors: a RECOVERY attestation lifts an invoked option clause
    // and writes the episode-end stamp (nDeferEndedHeight = connect height), so
    // the priors cover that state too.
    uint32_t nPrevDeferInvokedHeight;
    uint32_t nPrevDeferRenewals;
    uint32_t nPrevDeferCumBlocks;
    uint32_t nPrevDeferEndedHeight;
    uint32_t nPrevCureLeft;                // prior of CHouse::nCureLeft (a recovery sets it)
    uint32_t nPrevEpisodeDeferBlocks;      // priors of the episode counters a recovery moves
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

/** DEFER: the house invokes the option clause. Valid only at effective
 * Stressed - not at Open (nothing to defer), not at Insolvent ("insolvency ->
 * resolution, never suspension"). Invocation REPLACES the remaining stress
 * clock; redemption stops being paid at par and is QUEUED instead, accruing
 * interest from the date of demand. Recovery (an attestation proving the till
 * back at the floor, nTillMinBps) lifts it. No fixed end date, and repeat
 * suspensions are allowed; while suspended the house may pay DEMANDED notes (at
 * least principal + interest); it becomes insolvent by silence or at the
 * suspension cap (HouseDeferInsolventHeight).
 *
 * This does not GRANT the house a suspension power - REDEEM is dual-signed, so
 * a house can already refuse to pay, silently, for free, forever. The clause
 * makes that power LEGIBLE (declared on-chain), COMPENSATED (interest on the
 * queue) and COSTLY (the till is locked until reopen). It disciplines a power
 * that already exists. */
struct HouseDefer {
    uint32_t nHouseID;                     // leading - mempool-guard convention
    uint32_t nPrevLastActivation;          // prior (must match the house record at connect)
    uint32_t nPrevEpisodeAnchor;           // priors of the episode counters a DEFER sets
    uint32_t nPrevEpisodeDeferBlocks;
    uint8_t nPrevEpisodeFloorUsed;
    uint8_t nPrevDeferInEpisode;
    // vout[0] MUST lock the house's attested till into consensus custody:
    // an escrow-script output worth at least amountLastAttestReserves, on a
    // FRESH attestation (within one cadence). A house that attested reserves it no longer
    // holds therefore cannot suspend at all - it must first re-attest, truthfully
    // and lower, and lock what it actually has. The lock is what the last fresh
    // ATTEST proved, no more: consensus can't make a house prove coins it holds
    // in plain keys.
    std::vector<uint32_t> vApproverIndex;
    std::vector<std::vector<unsigned char>> vApproverSig;
    /** The approval's last valid height, an optional trailer (credittrailer.h): required from the family rules' switch,
     *  refused below it, so a payload before the switch keeps its bytes, its binding form and its digests. Bound (not
     *  stripped), so the approvers' whole-tx signatures cover it. 0: none. */
    uint32_t nExpiryHeight = 0;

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
        SerU32Trailer(s, nExpiryHeight, ser_action);
    }
};

/** RENEW: RETIRED (a suspension has no fixed end date, so there is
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


/** RELEASE: once the clause has been LIFTED (the house is
 * effectively Open again), the house takes its locked till back out of consensus
 * custody so it can pay the queued holders. Valid only at effective Open, spends
 * only reserve-lock coins, M-of-N approved with the destination bound. While the
 * house is Stressed, Deferred or Insolvent the till stays where the holders can
 * reach it. */
struct HouseRelease {
    uint32_t nHouseID;
    std::vector<uint32_t> vApproverIndex;
    std::vector<std::vector<unsigned char>> vApproverSig;
    /** The approval's last valid height, an optional trailer (credittrailer.h): required from the family rules' switch,
     *  refused below it, so a payload before the switch keeps its bytes, its binding form and its digests. Bound (not
     *  stripped), so the approvers' whole-tx signatures cover it. 0: none. */
    uint32_t nExpiryHeight = 0;

    HouseRelease() : nHouseID(0) {}

    ADD_SERIALIZE_METHODS

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        READWRITE(nHouseID);
        READWRITE(vApproverIndex);
        READWRITE(vApproverSig);
        SerU32Trailer(s, nExpiryHeight, ser_action);
    }
};

/** Reclaim a tail-expired (or solo wound-down) pledge: spends the partner's
 * pledge UTXO(s). The partner signs HouseReclaimSigHash (the whole transaction,
 * so the destination is bound). Valid when partner status == tail AND height >= nTailUnlockHeight. */
/** CLOSE: the house id is the whole payload - the outputs are fixed by the rules (FAILED_HOUSE_DESIGN.md E). It
 * changes the partner statuses (and may materialize insolvency in the same block); the block record undoes it. */

/** HOUSE_OP_ESCROW_MERGE payload: the house and which escrow list. No signature: the inputs are the house's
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
/** Is mtx an ESCROW_MERGE (the mempool's input-conflict rules for it)? (A pure byte test, like IsHouseRatePostTx.) */
inline bool IsHouseEscrowMergeTx(const CTransaction& mtx)
{
    return mtx.nVersion == TRANSACTION_HOUSE_VERSION && mtx.nHouseOp == HOUSE_OP_ESCROW_MERGE;
}

/** HOUSE_OP_RATE payload. POST: nBid, nAsk (sats per gram) and vchRateSig, the rate key's signature over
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
    // The house's declared id (CHouse::houseID), signed with the rest. The dense nHouseID is assigned at connect, so
    // without it a reorg that reorders two REGISTERs sharing a rate key could land a signed op on the other house;
    // CheckHouseOperation refuses one whose houseID isn't that house's. Last in the payload, so the leading bytes the
    // pool reads (IsHouseRatePostTx, HouseRateOpOf) don't move.
    uint256 houseID;
    // D-2026-11-27-2 (2): the count this op follows, signed - a SETKEY the key count (HouseRateKeySeqKey), a POST
    // the post count (HouseRatePostSeqKey) - so one displaced from the pool by a newer one is stale once that connects
    // (an A->B->A key rotation included), and the rate key's POSTs can't make the partners' SETKEY stale.
    uint64_t nPrevSeq;

    uint64_t nUsdBid;    // HOUSE_RATE_POST_USD only: cents per gram
    uint64_t nUsdAsk;

    HouseRate() : nHouseID(0), nKind(HOUSE_RATE_POST), nBid(0), nAsk(0), nPrevSeq(0), nUsdBid(0), nUsdAsk(0) {}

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
        if (nKind == HOUSE_RATE_POST_USD) {   // the kind is read first: the fields follow from it, never from the size
            READWRITE(nUsdBid);
            READWRITE(nUsdAsk);
        }
    }
};

/** HOUSE_OP_CHARTER payload. ADD: the token (chain id, contract, decimals, grams per token as nGramsNum /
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
    uint256 houseID;   // the house's declared id, signed with the rest (HouseRate's note)
    uint64_t nPrevSeq;   // the house's charter-op count this op follows (HouseCharterSeqKey), signed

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

/** HOUSE_OP_VAULT payload (D-2026-12-23-3). ADD: an Ethereum chain id (non-zero), an address (20 bytes, not all zero)
 *  and that address's signature blob over HouseVaultTypedData (0 to MAX_HOUSE_VAULT_SIG bytes; size only is checked);
 *  nIndex 0. REMOVE: nIndex, the entry to remove, with its chain id and address (it must be that entry), and no blob.
 *  The M-of-N approvers sign HouseVaultSigHash, which covers the blob. houseID and nPrevSeq as in HouseCharter. */
struct HouseVault {
    uint32_t nHouseID;                         // first: the house slot reads payload bytes 0-3
    uint8_t nKind;                             // HOUSE_VAULT_ADD / _REMOVE
    uint64_t nChainID;
    std::vector<unsigned char> vchAddress;     // 20 bytes
    std::vector<unsigned char> vchAddressSig;  // the address's signature over HouseVaultTypedData
    uint32_t nIndex;
    std::vector<uint32_t> vApproverIndex;
    std::vector<std::vector<unsigned char>> vApproverSig;
    uint256 houseID;     // the house's declared id, signed with the rest (HouseRate's note)
    uint64_t nPrevSeq;   // the house's vault-op count this op follows (HouseVaultSeqKey), signed

    HouseVault() : nHouseID(0), nKind(HOUSE_VAULT_ADD), nChainID(0), nIndex(0), nPrevSeq(0) {}

    ADD_SERIALIZE_METHODS

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        READWRITE(nHouseID);
        READWRITE(nKind);
        READWRITE(nChainID);
        READWRITE(vchAddress);
        READWRITE(vchAddressSig);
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

/** REGISTER_MO: a REGISTER plus the house-type flags (spec 4.2). A separate op, not a new field on HouseRegister:
 * DecodeHousePayload rejects any payload that does not decode exactly, so a field added there would make every
 * REGISTER without it fail to decode. */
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


/** The houses a block registers, in the order it registers them, with lookups by id, hash and class id (ConnectBlock's
 *  reads of the block so far). A block's new houses have distinct ids, hashes and class ids (REGISTER refuses a taken
 *  hash or class); a lookup finds the first house added with the key, as a scan of Records() in order would. */
class BlockNewHouses
{
    std::vector<CHouse> m_v;
    std::map<uint32_t, size_t> m_mapID;
    std::set<uint256> m_setHash;
    std::set<std::string> m_setClass;

public:
    void Add(const CHouse& house);
    /** The new house nID, or nullptr. */
    const CHouse* Find(uint32_t nID) const;
    bool HaveHash(const uint256& hash) const { return m_setHash.count(hash) != 0; }
    bool HaveClass(const std::string& strClassID) const { return m_setClass.count(strClassID) != 0; }
    const std::vector<CHouse>& Records() const { return m_v; }
    size_t size() const { return m_v.size(); }
    bool empty() const { return m_v.empty(); }
};
/** HR1-1's class guard (Michael 2026-12-03: the node refuses to save a house record that was built from an out-of-date
 *  copy). The pre-existing houses a block changes, each staged record stamped with its version in the block (1, 2, ...).
 *  A writer builds on Get's copy (the staged record) or on a database read (stamp 0, the block's start, as
 *  ReadHouse hands out); Stage takes its result only if it was built on the house's current record, so a write
 *  based on an older copy can't silently drop a same-block change (HR1-1: a slot-free ESCROW_MERGE's list edit). A
 *  refusal logs a BUG: line on every network and makes the block invalid with no peer score. There is no other mutator,
 *  so every write site goes through Stage. */
class HouseBlockStage
{
    /** One house's list changes in this block, relative to pBase (the source its first staged record read from: the
     *  house database, or none for a house this block registered). */
    struct StagedLists {
        const HouseEscrowListSource* pBase = nullptr;
        std::set<COutPoint> setAdded[2];     // not in pBase
        std::set<COutPoint> setRemoved[2];   // in pBase
    };
    /** The staged records' lists: each house's base with the block's changes over it. */
    class Source : public HouseEscrowListSource
    {
    public:
        explicit Source(const HouseBlockStage& stageIn) : stage(stageIn) {}
        bool IsEscrowListed(uint32_t nHouseID, uint8_t nList, const COutPoint& out) const override;
        std::vector<COutPoint> GetEscrowList(uint32_t nHouseID, uint8_t nList) const override;
        bool ForEachEscrowListed(uint32_t nHouseID, uint8_t nList,
                                 const std::function<bool(const COutPoint&)>& fn) const override;
        uint64_t WriteGeneration() const override;
    private:
        const HouseBlockStage& stage;
    };
    std::map<uint32_t, CHouse> mapHouse;   // each with no list changes of its own, read through source
    std::map<uint32_t, CHouseHeader> mapHeader;   // houses staged by their header alone, the same way
    std::map<uint32_t, StagedLists> mapLists;
    Source source;
    uint64_t nGeneration;
    /** The stale-copy check and the list changes, for either kind of record. */
    bool StageCommon(const CHouseHeader& record, uint32_t nCurrent, const uint256& txid, CValidationState& state);
    void StageStamp(CHouseHeader& staged, uint32_t nCurrent);
    template <typename Record>
    std::vector<Record> StagedRecords(const std::map<uint32_t, Record>& mapRecord) const;
public:
    HouseBlockStage();
    HouseBlockStage(const HouseBlockStage&) = delete;
    HouseBlockStage& operator=(const HouseBlockStage&) = delete;
    /** The staged record of house nID (stamped with its version); false if this block hasn't staged it. Its lists read
     *  through this stage, so the copy holds none of the block's list changes. */
    bool Get(uint32_t nID, CHouse& house) const;
    /** Stage house (built by txid; null for the block's end) if it was built on the current record. Its list changes
     *  join the house's changes in this stage. */
    bool Stage(const CHouse& house, const uint256& txid, CValidationState& state);
    /** The staged header of house nID: its staged record's, or the header staged alone; false if neither. */
    bool GetHeader(uint32_t nID, CHouseHeader& header) const;
    /** Stage a house's header alone (built on GetHeader's copy or a header read, as Stage): the block writes only its
     *  'D' record. Refused (a BUG: line) for a house whose whole record this block staged, and Stage refuses a whole
     *  record of a house staged by its header: a whole record's writer reads Get's copy. */
    bool StageHeader(const CHouseHeader& header, const uint256& txid, CValidationState& state);
    /** Every staged record, in house order, with the block's list changes on it again relative to its base: the
     *  records as the house database writes them. */
    std::vector<CHouse> Records() const;
    /** The headers staged alone, the same way. */
    std::vector<CHouseHeader> HeaderRecords() const;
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

/** A member record's state before an op: the prior (must equal the member record at connect). */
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
 * priors must equal the records, so the op can't be replayed; the M-of-N approvals also bind the inputs. */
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

/** One block's member-record effects, written in the house batch (HouseDB::WriteBlockEffects). The final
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

/** Digest of the declaration fields every founding signature commits to. A REGISTER_MO house (nFlags != 0) hashes
 * its flags too, under its own tag, so no relay can flip a flag; an open house's digest has neither. */
uint256 HouseDeclarationDigest(const HouseRegister& reg, uint8_t nFlags = 0);

/** REGISTER or REGISTER_MO. Every site that treats a registration specially asks this. */
inline bool IsHouseRegisterOp(uint8_t nHouseOp) { return nHouseOp == HOUSE_OP_REGISTER || nHouseOp == HOUSE_OP_REGISTER_MO; }
/** A member-list op (MEMBER_ADD / REMOVE / PURGE). They take the member slot, not the house slot. */
inline bool IsHouseMemberOp(uint8_t nHouseOp) { return nHouseOp >= HOUSE_OP_MEMBER_ADD && nHouseOp <= HOUSE_OP_MEMBER_PURGE; }
/** D-2026-11-11-3: a rate op (POST, SETKEY). It changes no house record, so it takes the rate slot (one per
 *  house per block), not the house slot. */
inline bool IsHouseRateOp(uint8_t nHouseOp) { return nHouseOp == HOUSE_OP_RATE; }
/** The ops that take a house's one-op-per-block slot: every house op but the register ops, the member ops, the rate
 *  ops and ESCROW_MERGE. */
/** D-2026-12-02-1: ESCROW_MERGE takes no slot (it commutes with every op in a block), so a third party holding a
 *  house's slot every block can't keep its consolidation out. */
inline bool IsHouseSlotOp(uint8_t nHouseOp) { return !IsHouseRegisterOp(nHouseOp) && !IsHouseMemberOp(nHouseOp) && !IsHouseRateOp(nHouseOp) && nHouseOp != HOUSE_OP_ESCROW_MERGE; }
/** A member record after one member op (nHouseOp) at height nH, from its state before (cur). False, with the reject
 * reason, if the op cannot apply to that record. Used by the contextual check. The house's own keys and the count are
 * the caller's. */
bool HouseMemberNext(uint8_t nHouseOp, const HouseMemberPrior& cur, uint32_t nH, HouseMemberPrior& next, std::string& strReject);

/** The declaration of either register op, with its flags (0 for a plain REGISTER). False if tx is not a
 * register op or its payload does not decode. */
bool DecodeHouseRegisterAny(const CTransaction& tx, HouseRegister& reg, uint8_t& nFlags);

/** What a member op's M-of-N approvers sign: the whole transaction except the signatures (CreditTxSigHash: the op, its
 * keyids, priors and count, and the tx's inputs) and the house's permanent id (spec 4.4: no replay). */
uint256 HouseMemberSigHash(const CTransaction& tx, const uint256& houseID);

/** The house's own keys, implicit members of a members-only house (spec 4.2): its redemption destination, the key it
 * mints to and presents notes from. Fixed at registration; never stored, so never removable. Partners' personal keys
 * are not implicit members (an exited partner's would stay one forever): add them with MEMBER_ADD. */
std::vector<uint160> HouseOwnKeyIDs(const CHouseHeader& house);

uint256 HouseRegisterSigHash(const uint256& declDigest, uint32_t nPartnerIndex, const CAmount& amountPledge);
uint256 HouseTopupSigHash(const CTransaction& tx, const uint256& houseID);   // CreditTxSigHash, with the house id
uint256 HouseAdmitSigHash(const uint256& houseID, const std::vector<unsigned char>& vchNewPubKey, const CAmount& amountPledge,
                          uint32_t nExpiryHeight);
uint256 HouseExitSigHash(const CTransaction& tx, const uint256& houseID);   // CreditTxSigHash, with the house id
uint256 HouseWinddownSigHash(const CTransaction& tx, const uint256& houseID);   // CreditTxSigHash, with the house id
uint256 HouseReclaimSigHash(const CTransaction& tx, const uint256& houseID);   // CreditTxSigHash, with the house id
uint256 HouseDeferSigHash(const CTransaction& tx, const uint256& houseID);   // CreditTxSigHash, with the house id
uint256 HouseReleaseSigHash(const CTransaction& tx, const uint256& houseID);   // CreditTxSigHash, with the house id
/** HOUSE_OP_RATE: what the rate key (POST) or the approvers (SETKEY) sign - the whole transaction except the signatures
 *  (CreditTxSigHash), so an approval can't be replayed into another transaction. No house id argument: the payload
 *  carries the house (its number and its declared id, HouseRate::houseID), which ConnectIssuedTx has without the house
 *  record. */
uint256 HouseRateSigHash(const CTransaction& tx);
/** HOUSE_OP_CHARTER: what the approvers sign - the whole transaction except the signatures (CreditTxSigHash); the
 *  payload carries the house's declared id. */
uint256 HouseCharterSigHash(const CTransaction& tx);
/** HOUSE_OP_VAULT: what the approvers sign - the whole transaction except their signatures (CreditTxSigHash), the
 *  address's signature blob included; the payload carries the house's declared id. */
uint256 HouseVaultSigHash(const CTransaction& tx);
/** What a vault address signs (D-2026-12-23-3): the EIP-712 typed data HouseAddress(freebankGenesis, houseId, account)
 *  in the domain {FreeBank, 1, chainId}, as the JSON eth_signTypedData_v4 takes. The node never checks the signature;
 *  gethousevaultmessage returns this JSON to the house and the app, so both sign and verify one message. Exact form in
 *  house.cpp. */
std::string HouseVaultTypedData(const uint256& houseID, const uint256& hashGenesis, uint64_t nChainID,
                                const std::vector<unsigned char>& vchAddress);

/** The per-coin reserve-proof challenge: sha256d over a domain tag, the house
 * identity (cross-house replay bar), the as-of height AND that height's block
 * hash on the validating branch (recency: a reorg past nAsOfHeight invalidates
 * every proof), and the outpoint itself. Signed by the coin's own key. */
uint256 HouseAttestChallenge(const uint256& houseID, uint32_t nAsOfHeight,
                             const uint256& hashAsOfBlock, const COutPoint& outpoint);

/** Digest of the proof set (outpoint + owner key per entry; NOT the proof
 * signatures, which may be gathered in parallel after the set is fixed). */
uint256 HouseAttestProofSetHash(const std::vector<AttestProof>& vProofs);

/** What the M-of-N approvers sign: the whole transaction except the signatures
 * (CreditTxSigHash: the as-of height, the claimed reserve total, the priors,
 * the proof set without its signatures, every input and output) and the
 * house's permanent id. */
uint256 HouseAttestSigHash(const CTransaction& tx, const uint256& houseID);

/** Pledge escrow lock: <house_id> OP_DROP OP_TRUE (the bill escrow's family). */
CScript HouseEscrowScript(const uint256& houseID);
bool IsHouseEscrowScript(const CScript& script);

/** The noteholders' mutual fund output (FAILED_HOUSE_DESIGN.md E): <"FreeBank mutual fund v1"> OP_DROP OP_TRUE. Open
 * at the script layer, LOCKED by consensus: every input spending it is refused (no spender is defined). A 23-byte
 * push, so it can never pass for a 32-byte escrow script. */
CScript MutualFundScript();
bool IsMutualFundScript(const CScript& script);

/** Every outpoint that could hold this house's escrow: the partner pledge lists, the waterfall's escrow change, and the
 * locked till (DEFER) plus repayments into escrow (ops 10/11). Defined in validation_credit.cpp. */
std::vector<COutPoint> HouseEscrowOutpoints(const CHouse& house);

// The house's failure clock: every lifecycle date and the transitions that write its inputs (house_clock.cpp).
// Its declarations need CHouse complete.
#include <house_clock.h>

/** HR3-2: partner p's live pledge (its vOutPledge coins: unspent, escrow-tagged, this house's), split into the older
 *  money (amountWeight) and the late money (amountPar: TOPUP and ADMIT coins HousePledgeCoinIsLate; the REGISTER's
 *  founding pledges never are) for an episode starting at nEpisodeStart - the split materialization freezes. The
 *  partner's merged pledge coin (HousePartner::outMerged) is split by its money: the founding amount to the weight, each
 *  part by HousePledgeCoinIsLate at the part's height. False, with the damage recorded (DamageScope), if the merged
 *  coin's founding amount and parts don't sum to its value: the record is damaged, and the outputs are not set.
 *  Defined in validation_credit.cpp; the wallet's CLOSE and settle builders call it too. */
FB_NODISCARD bool HousePartnerLiveSplit(const CHouse& house, const HousePartner& p, uint32_t nEpisodeStart,
                                        const std::function<bool(const COutPoint&, Coin&)>& fnGetCoin,
                                        CAmount& amountWeight, CAmount& amountPar);

/** True if strClassID is [a-z0-9]{1,MAX_HOUSE_CLASS_ID_BYTES}. */
bool IsValidHouseClassID(const std::string& strClassID);

/** Clocks in time (GOLD_B.md §6): the credit layer's windows count clock blocks - 600 s each of chain active time
 *  (houserate.h CChainClock) - so sparse blocks don't stretch them. The server installs g_fnClockAt
 *  (ClockBlocksForChecks); without it, and on regtest, the clock is the height. Stored starts stay real heights.
 *  Each read is Unknown where a past clock record is missing (a damaged units DB): the read recorded the damage in the
 *  open DamageScope (damage.h), whose owner discards the verdict. */
typedef Readout<int64_t> (*ClockAtFn)(int nHeight);
extern ClockAtFn g_fnClockAt;
FB_NODISCARD Readout<int64_t> ClockAtHeight(int nHeight);
/** Clock blocks from block nStart to block nNow (0 if nNow <= nStart). Unknown if either read is. */
FB_NODISCARD Readout<int64_t> ClockSince(uint32_t nStart, int nNow);
/** What a caller that folds an Unknown clock read takes instead: the in-band value these reads returned before they
 *  returned a Readout, so the result is unchanged (and, on an intact DB, never used). */
static const int64_t CLOCK_IF_UNKNOWN = -1;
static const uint32_t DEADLINE_IF_UNKNOWN = std::numeric_limits<uint32_t>::max();
/** D-2026-11-29-1: nNewestOut = the index of the partner's newest escrow tranche (its
 *  last in vEscrowTranche), or vEscrowTranche.size() if it has none. True when a TOPUP must merge into it: it started
 *  less than one ramp period ago (so it still counts at 1x). A partner gains at most one tranche per ramp period. */
bool HouseTopupMergeRequired(const CHouse& house, uint32_t nPartner, int nHeight, size_t& nNewestOut);
/** The merged tranche's start - the amount-weighted mean of the two starts, rounded up (toward
 *  the newer, the conservative side). False unless 0 < amounts, nStartOld <= nStartNew and the sum is a money amount;
 *  then nStartOld <= nMergedOut <= nStartNew. Taking the newer height outright would keep anyone who tops up more often
 *  than once a period at 1x forever; the weighted start ages the merged lump, and since a merge needs the old part under
 *  one period old, the new money is at most one doubling ahead of its own age. */
bool HouseTopupMergedStart(CAmount amountOld, uint32_t nStartOld, CAmount amountNew, uint32_t nStartNew, uint32_t& nMergedOut);
/** The clean ramp periods at which a tranche counts at the capacity read's largest multiple whatever the floor
 *  (issued_connect.cpp: m = 2^periods, and from this many on the largest). */
static const int64_t HOUSE_RAMP_FULL_PERIODS = 16;
/** The fold at partner nPartner's pledge MERGE: its tranches whose clean age (since max(start, the house's last protest,
 *  the end of its last suspension)) has reached HOUSE_RAMP_FULL_PERIODS ramp periods become one, at the first one's
 *  position, with their summed amount and the latest of their starts; every tranche it folds counts at the largest
 *  multiple before and after, and a later protest or suspension end resets them all alike, so capacity doesn't change.
 *  Which tranches fold is decided on houseStart, the record as of the block's start, so no other tx of the block changes
 *  it; they fold in house, the record so far (a same-block op only appends a tranche or grows a young one, so the same
 *  entries are there). Nothing folds (house unchanged) when fewer than two qualify, when the network's gram schedule has
 *  more than one entry (a later entry's longer period would put a folded tranche, started at the latest of its parts,
 *  below its oldest part's multiple), when the partner's tranches sum past its amountPledge, when a clock record is
 *  missing, or when house's entries differ from houseStart's. Returns whether it folded. */
bool HouseFoldRampedTranches(const CHouse& houseStart, CHouse& house, uint32_t nPartner, int nHeight);
/** The first height at which nSpan clock blocks have run since block nStart: searched in [nStart, nNow] when they have
 *  run by nNow; otherwise an estimate, nNow plus the clock blocks still to run (exact when the clock is the height).
 *  nNow < nStart estimates from nStart. Saturated at UINT32_MAX. "Reached at nHeight" == nHeight >= the result.
 *  Unknown if a clock read is, the search's included. */
FB_NODISCARD Readout<uint32_t> ClockDeadlineHeight(uint32_t nStart, uint64_t nSpan, int nNow);
/** A term from nStart (a bill's issue, a deposit's origination) to the target height nTarget its payload named, plus
 *  nAfter: the first height that much clock time has run, as ClockDeadlineHeight. The term counts nTarget - nStart
 *  clock blocks; nStart 0 or past nTarget counts from nTarget. Exact (nTarget + nAfter) when the clock is the height. */
FB_NODISCARD Readout<uint32_t> TermDeadlineHeight(uint32_t nStart, uint32_t nTarget, uint64_t nAfter, int nNow);
/** The clock block a term runs out at: its start's clock (ClockAtHeight) plus the term in blocks, as TermDeadlineHeight
 *  judges it (without an after-span). The match-funding weights are principal (or face) times this, so the durations
 *  count what is left on the clock, as the terms mature. Fixed from the start's own block on (ClockAtHeight reads its
 *  parent's clock record), so the weight an op adds is the weight its exit takes out. A record with no start (none on a
 *  chain started with this rule) counts at its nominal target. Unknown if the start's clock read is; a caller that
 *  folds it takes the term alone (nTarget - nStart), the start's clock counted as 0 as before. */
FB_NODISCARD Readout<uint64_t> TermClockMaturity(uint32_t nStart, uint32_t nTarget);

/** The pre-gram attestation rule: the nStressSinceHeight value an attestation
 * of amountReserves (ECX, against rho) at nHeight would leave behind (T2
 * below-floor / T4 recovery-with-hysteresis / in-band preserve). Pure, and no
 * consensus rule calls it: ATTEST's own recovery test is in validation_house.cpp
 * (the till in mg against nTillMinBps, no buffer). Operates on the ATTEST
 * FAMILY only: a live protest neither enters the returned value nor blocks
 * the T4 zero. */
uint32_t HouseAttestNewStressOrigin(const CHouse& house, const CAmount& amountReserves, int nHeight);

/** The pre-gram capital cap: lambda_tier * active escrow (sats). No consensus rule calls it; the issuing cap is
 *  CapitalCapUnits (validation_credit.h). */
uint64_t HouseCapitalCapUnits(const CHouse& house);

/** The pre-gram reserve cap: the note units the house's ATTESTED liquid till
 * supports, N <= R / rho; zero for a house that has never attested. No
 * consensus rule calls it: a MINT carries its own reserve proofs, and the till
 * cap is TillCapUnits (validation_credit.h). */
uint64_t HouseReserveCapUnits(const CHouse& house);

/** The pre-gram pair: min(HouseCapitalCapUnits, HouseReserveCapUnits). No
 * consensus rule calls it. */
uint64_t HouseMintCapUnits(const CHouse& house);

/** The house's ATTESTED ECX reserve ratio in basis points (R / N). Returns
 * 10000 (100%) when there are no liabilities. This is the last ATTESTED value,
 * not a live one. Read by the pre-gram helpers (HouseBrassageBps,
 * HouseParEligible), which no consensus rule calls. */
uint32_t HouseAttestedRatioBps(const CHouse& house);

/** The dynamic-brassage curve, basis points: zero at or above the floor nRho (PAR); ramps quadratically - the
 * sim's prox^2, so it opens gently rather than with a cliff at the floor - to HOUSE_BRASSAGE_MAX_BPS at or below
 * theta = nRho / 4. Ratios and nRho in basis points. */
uint32_t BrassageBpsAt(uint32_t nRatio, uint32_t nRho);

/** The PRE-GRAM spread: the curve on the attested ECX ratio against rho = 10%. Not read by consensus: the spread a
 * redemption owes is GoldBrassageAmount (issued.h): the till (attested sECX at A30) against the till floor
 * (nTillMinBps, 2%). */
uint32_t HouseBrassageBps(const CHouse& house);

/** The spread owed on redeeming nUnits at nBps. Floor division; 128-bit. No consensus rule calls it. */
CAmount HouseBrassageAmount(uint64_t nUnits, uint32_t nBps);
/** The spread nUnits owe at ratio nRatio against floor nRho, rounded UP once over the exact curve (0 at or above
 *  the floor; the full HOUSE_BRASSAGE_MAX_BPS at or below rho/4; the quadratic between). Rounded down (fUp false) only
 *  for the deduction from a holder's floor, from the family rules' switch, on a payment of at least 1 g or a deposit
 *  receipt: the pot always takes the ceiling. */
CAmount BrassageAmountAt(uint64_t nUnits, uint32_t nRatio, uint32_t nRho, bool fUp = true);

/** The pre-gram par-eligibility - pure derivation, no state: effective-Open
 * AND attested ECX ratio at/above rho AND the attestation RECENT (within one
 * cadence). No consensus rule calls it: settlement asks GoldParEligible
 * (issued.h). */
bool HouseParEligible(const CHouse& house, int nHeight);

/** Weighted-average REMAINING term (blocks) of the house's outstanding term
 * deposits at height nHeight: (Sigma(principal*maturity) / Sigma(principal)) -
 * nHeight, clamped to >= 0. 0 if no deposits. 128-bit intermediate. */
uint32_t HouseDepositWAM(const CHouse& house, int nHeight);

//
// The loan book L and the match-funding rule.
//
// The rule compares deposit maturity against "the deposit-funded slice of the
// loan book (the book beyond what escrow capacity supports)" - TWO conjuncts,
// and implementing either one alone is broken:
//   * capacity = the issuing cap makes the slice UNREACHABLE: notes + deposits
//     already fit under it (CapitalCapUnits), so any book funded by the house's
//     own liabilities does too, and the rule would never bind.
//   * capacity = the escrow alone, as a cap on the book, holds the bill book at
//     1:1 with equity and deletes leverage - the credit-creation thesis becomes
//     unreachable through the very op built to deliver it.
// So: excess = the book beyond permanent capital (the escrow, in mg at the
// house's rate), slice = min(excess, D) = bounded by the term money that
// actually exists. D == 0 => slice == 0 structurally, so the
// flagship mint-funded flow is never touched however large the book grows.
//
// EVERY helper below is written in explicit unsigned form with explicit guards.
// That is not style: the obvious mathematical notation - max(0, nLoanBookFace -
// ActiveEscrow()) - is a uint64_t minus an int64_t, which WRAPS whenever L < E
// (the flagship case, and every house's state at registration), and an
// average-maturity helper fed by it would divide by a zero book: a remote
// SIGFPE reachable by the first term deposit on a chain with no bills at all.
// Do not "simplify" these back.
//

/** Book face beyond permanent capital: max(0, L - E), unsigned, both in mg: E is the active escrow at the house's
 *  highest ask of the last 30 days at nHeight (HouseEscrowMgForChecks; 0 with no rate). Defined in issued_connect.cpp
 *  (server): it reads the house's rate. */
uint64_t HouseLoanBookExcess(const CHouse& house, int nHeight);

/** The DEPOSIT-FUNDED slice of the loan book: min(excess, D), in mg. */
uint64_t HouseLoanBookSlice(const CHouse& house, int nHeight);

/** Dollar-duration of the loan book at nHeight: Sigma(face_i * remaining_i), each remaining term on the clock,
 * computed as WtMat - ClockAtHeight(nHeight)*L (the weights are TermClockMaturity's) and clamped at 0.
 *
 * Duration, not average maturity. A face-weighted AVERAGE RISES when
 * below-average paper leaves the book, and RETIRE has no maturity gate -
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
 * never hostage to the house's book. */
bool HouseMatchFundingOK(const CHouse& house, int nHeight);

template <typename T>
bool DecodeHousePayload(const std::vector<unsigned char>& vch, T& payload);

/** Refactor step 3c (3b): a REGISTER's decoded partner count, for IsHouseEscrowOutput called once per output (AddCoins
 * tags every output; D-2026-11-11-3: decode once per transaction). */
struct HouseTagCache {
    bool fTried = false;
    size_t nPledges = 0;
};

/** Whether output n of tx is house escrow: the one rule for the block view (AddCoins, which stamps the connected house
 * id) and the mempool view (PooledOutputCoin, id 0), read from the op table's coinTag (HOUSE_PLEDGES: vout[0..N-1], N the
 * decoded declaration's partners; HOUSE_VOUT0: vout[0]). Payload-pure. */
bool IsHouseEscrowOutput(const CTransaction& tx, uint32_t n, HouseTagCache* pCache = nullptr);

/** Context-free shape rules for v12 house txs (no DB, no sig verification -
 * ECDSA runs contextually in CheckHouseOperation, Bills DoS-pricing pattern). */
bool CheckHouseTransactionShape(const CTransaction& tx, CValidationState& state);

#endif // BITCOIN_HOUSE_H
