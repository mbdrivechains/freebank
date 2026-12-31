// Copyright (c) 2026 The FreeBank developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_CONSENSUS_OPS_H
#define BITCOIN_CONSENSUS_OPS_H

#include <primitives/transaction.h>   // COutPoint: OpStages keeps its tx's inputs

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>
#include <vector>

class uint256;
enum class OpPath : uint8_t;   // consensus/validation.h

/** One table entry per operation code (gateway/docs/freebank/REFACTOR_STEP2_DESIGN.md).
 *
 * Each FreeBank family (tx version 11-16, 18) has one row per op byte from 0 to its highest code, row i for op byte i
 * (static_asserts in consensus_ops.cpp), and one default row for every byte above that. Every other version has no
 * family: all its op bytes get the empty row. A row says, in one place, what the readers below would otherwise list:
 * which house slot the op takes, whether it is protective, whether it reads a house's status, whether it rides the
 * clock lane, and which token-slot and identity keys it has; and (step 3c) what apply writes, where a crash replay finds
 * the id on its tagged outputs, whether connect passes AddCoins its own id, and which outputs the house and deposit
 * taggers tag. The rules themselves (the checks, the key derivations, the protective special cases, apply's bodies)
 * stay where they are; undo is a snapshot and crash replay a redo record (steps 3 and 3b), so they need no entry.
 *
 * The table is const and never changes at run time. consensus_ops_tests.cpp proves the readers give exactly the
 * answers of its frozen per-op classifiers (consensus_ops_frozen.h) for every version, op byte and payload shape, but
 * for ESCROW_MERGE's slot (D-2026-12-02-1); consensus_ops3c_tests.cpp does the same for step 3c's fields against
 * consensus_ops3c_frozen.h. */

enum class OpStatus : uint8_t {
    UNKNOWN,   // no op has this code: Check*TransactionShape refuses it
    LIVE,
    RETIRED,   // once an op, now refused (house 9 and 16-18, token 7-8, settle 2-3)
};

/** The house slot the op takes: the id is a pure memcpy from the payload, never a decode. */
enum class OpSlot : uint8_t {
    NONE,
    BYTE0,        // the house id leads the payload (needs >= 4 bytes)
    BYTE4,        // the leading-8 contract: the house id at bytes 4..8 (needs >= 8 bytes)
    SETTLE_SET,   // two or more houses: SettleSlotHouses reads them
};

/** Is the op protective, so that no non-protective holder of the slot may keep it out by outbidding it? The house-slot
 *  guard reads it (IsHouseSlotProtective), and so do the id guards (a bill id, a swap lock, a token slot), where every
 *  value but NO counts: there the op protects its own bill, lock or token, not a house. */
enum class OpProtect : uint8_t {
    NO,
    YES,
    DISCHARGE_HOUSE_AUTH,   // a pre-authorised discharge (a note REDEEM flagged as one, a deposit DISCHARGE), only
                            // when the house authorised it (its rate key in the payload; checked at connect)
    RECOURSE_NAMES_HOUSE,   // a RECOURSE naming the op-8 house (bytes 4..8 nonzero)
    RECLAIM_INSOLVENT,      // a RECLAIM at a house whose effective status is Insolvent
};

/** The token slots (TokenSlotKeys derives each kind's keys). */
enum class OpTokenKeys : uint8_t {
    NONE,
    ISSUER_MINT,     // the issuer's slot on one token, from an IssuedMint
    ISSUER_FREEZE,   // the same slot, from an IssuedFreeze (FREEZE and UNFREEZE)
    ISSUER_ROTATE,   // the same slot, from a key rotation (ROTATE_ISSUER, ROTATE_FREEZE; D-2026-12-23-4)
    POST,            // (house, B) and (house, Y) for each issued and spent entry
    KEYSET,          // (house, keyset id)
};

/** The mempool identity keys besides the token slots (PooledIdentityKeys derives each kind's keys). */
enum class OpIdKeys : uint8_t {
    NONE,
    BILL_ISSUE,       // the encrypted body
    BILL_ID,          // the raw first 4 payload bytes (any other bill op byte)
    TOKEN_CLAIM,      // (house, Y) per claimed entry
    TOKEN_LP,         // the pool's token (pool CREATE, ADD and REMOVE; not SWAP)
    HOUSE_REGISTER,   // the house id and the class id
};

/** Refactor step 3c (gateway docs/freebank/REFACTOR_STEP3C_DESIGN.md): where a crash replay finds the bill or house id
 * that AddCoins stamps on the op's tagged outputs (OpReplayTagID). */
enum class OpTagId : uint8_t {
    NONE,
    NEW,           // the id the op created, looked up by hash: bill ISSUE by its body, house REGISTER by its declaration
    DECODED,       // the decoded payload's id (bill ENDORSE; house TOPUP, ADMIT, DEFER, ESCROW_MERGE)
    LEADING_U32,   // the payload's first 4 bytes, when it has them (bill ops from DISCOUNT up, unknown bytes included)
};

/** Which of the op's outputs the shared taggers make house escrow or a deposit receipt (IsHouseEscrowOutput,
 * ApplyDepositCoinTags): the block view and the mempool view both read this. */
enum class OpCoinTag : uint8_t {
    NONE,
    HOUSE_PLEDGES,          // vout[0..N-1], N the decoded declaration's partners (REGISTER, REGISTER_MO)
    HOUSE_VOUT0,            // vout[0] (TOPUP, ADMIT, DEFER's locked till, ESCROW_MERGE)
    DEPOSIT_RECEIPTS,       // vout[i] for each originated receipt i (ORIGINATE)
    DEPOSIT_VOUT0,          // vout[0], the receipt moved or re-issued (TRANSFER, DEMAND, PROTEST)
    DEPOSIT_ESCROW_VOUT1,   // vout[1], the house's escrow change, when the payload says there is one (CLAIM)
};

/** Who authorizes the op, which fixes the order of its checker's stages (RULE-A; gateway docs/freebank/fr1/rulea_ban.md
 * 3.1.2). An authorizer signature counts only if its key was fixed before the tx existed (a record's key, or a spent
 * coin's) and its digest commits to the tx (its inputs and outputs): a self-named key or a standing signature (one
 * made earlier over terms, which anyone can copy into another tx) proves nothing. */
enum class OpAuth : uint8_t {
    NONE,      // nothing in the payload authorizes it (anyone may send it, or its only signatures are self-named or
               // standing): its guards run before its work, with no latch
    SCRIPT,    // the spent coins' own scripts authorize it, so it starts authorized
    PAYLOAD,   // a payload signature as above: no index or scan read before it verifies
    BEARER,    // the token CLAIM: its authority is payload-sized curve work, checked in its own order
};

/** How many key-giving records the op reads in AUTH, before its authorizer verifies. */
enum class OpAuthKeys : uint8_t {
    FIXED,       // two, besides one per authorizer verified
    PER_NAMED,   // also one per record the payload names, bounded by the shape check (AllowAuthKeys): settle NET,
                 // whose digest needs every named house's permanent id
};

/** The op's side of the gold-and-USD switch (NativeTokensOn), read by CheckOpSwitch from bytes and height alone
 * (gateway docs/freebank/fr1/optable.md 3.1b). */
enum class OpSwitch : uint8_t {
    NONE,      // valid on both sides
    FROM,      // only from the switch: house VAULT; token CREATE_V2, BURN_V2, ROTATE_ISSUER, ROTATE_FREEZE
    BEFORE,    // only before it: token CREATE and BURN, which CREATE_V2 and BURN_V2 replace
    SUBKIND,   // one sub-kind only from it: house RATE's POST_USD; a house CHARTER entry naming a FreeBank token
               // (CHARTER_CHAIN_NATIVE), whatever its kind
};

/** A variable-length payload field the op's shape check bounds (gateway docs/freebank/fr1/optable.md 3.1c (b)): its
 * name, as op_bounds_tests' builders know it, and the least and most it may hold, in bytes (in elements for a vector
 * of items). nMax OP_FIELD_CAP: no bound but the family's payload cap (or, where the family has none, the
 * transaction's size). Names: "proof.vchSig" is a field of each item of a list; "POST:vchRateSig" holds only for that
 * sub-kind of the op. Nothing in consensus reads these: the shape checks enforce the bounds, and op_bounds_tests
 * proves each declared bound is the enforced one. A list ends with {nullptr, 0, 0}. */
struct OpField {
    const char* pszName;
    uint32_t nMin;
    uint32_t nMax;
};
static constexpr uint32_t OP_FIELD_CAP = 0xffffffff;

/** What a connected op writes besides its coins (OpRule::apply). Each live op has at least one bit; one that writes
 * nothing else has APPLY_COINS_ONLY. testing's coverage check (gateway docs/freebank/REFACTOR_STEP3C_DESIGN.md (d))
 * compares these with the record kinds each block writes (FBWRITES). Some writes are conditional (a RECOURSE writes its
 * house only when it names one); the bit says the op may write it. */
enum : uint16_t {
    APPLY_BILL_NEW = 1 << 0,     // a new bill record (BillDB)
    APPLY_BILL_SET = 1 << 1,     // its bill's record (BillDB)
    APPLY_HOUSE_NEW = 1 << 2,    // a new house record (HouseDB)
    APPLY_HOUSE_SET = 1 << 3,    // its house's record or escrow lists (HouseDB)
    APPLY_MEMBERS = 1 << 4,      // the house's member records (HouseDB)
    APPLY_TOKEN = 1 << 5,        // the house's token records: keysets, posts, claims (HouseDB)
    APPLY_RATE = 1 << 6,         // the house's rate key and rate records (units DB)
    APPLY_UNITS = 1 << 7,        // its units records: charter, demand bid, swaps, issued tokens (units DB)
    APPLY_POOL = 1 << 8,         // its pool's record (PoolDB)
    APPLY_CAPS_LOG = 1 << 9,     // regtest only: its cap inputs are logged as it connects (FB6CAPS)
    APPLY_COINS_ONLY = 1 << 10,  // nothing but its coins
};

/** The op's part in a house's escrow (OpRule::escrow; gateway docs/freebank/fr1/optable.md 3.3a): what it may spend
 * (CheckTxInputs' house escrow guard reads ESC_SPENDS and ESC_FROM_SWITCH), and what ApplyEscrowLists does to the
 * house's two lists after it. Every output the taggers tag house escrow is accounted for by an ADD, MERGE or PLEDGE
 * bit (op_bounds_tests check 13). */
enum : uint8_t {
    ESC_SPENDS = 1 << 0,        // may spend its house's escrow coins
    ESC_FROM_SWITCH = 1 << 1,   // ... only from the family rules' switch (FamilyRulesOn): WINDDOWN
    ESC_PRUNE = 1 << 2,         // drops the coins it spends from the lists
    ESC_ADD_CHANGE = 1 << 3,    // lists its tagged escrow outputs as CHANGE
    ESC_ADD_RESERVE = 1 << 4,   // lists its tagged escrow outputs as RESERVE (the locked till)
    ESC_MERGE = 1 << 5,         // ESCROW_MERGE: its own list edit
    ESC_PLEDGE = 1 << 6,        // its tagged escrow outputs are pledges (vOutPledge), on no list
};
/** An op with an ADD bit has its tagged escrow output at vout[0] or vout[1]: ApplyEscrowLists tags only these (the
 * taggers put each such op's escrow at one fixed position; op_bounds_tests check 13 holds every row's samples to
 * it). */
static constexpr uint32_t ESC_ADD_VOUTS = 2;

/** Block cost, part 3 (the signature-check count): what one call of each verify primitive counts, in checks, one being
 * an FbVerifyStrict's work. Each weight is the primitive's work against FbVerifyStrict's, the larger of the native
 * figure (block_cost_sigchecks_weights) and the proof's, rounded up. A script's CheckSig counts one, as its tx's
 * signature operations. */
static constexpr uint64_t CHECKS_VERIFY = 1;            // FbVerifyStrict
static constexpr uint64_t CHECKS_DLEQ = 4;              // FbVerifyDLEQ (CashuVerifyDLEQ)
static constexpr uint64_t CHECKS_POINT_SUB = 1;         // CashuPointSub
static constexpr uint64_t CHECKS_CURVE_TRY = 1;         // a hash-to-curve try (a token claim at TokenClaimBlockTryBudget)
static constexpr uint64_t CHECKS_REFUND_REQUEST = 2;    // a withdrawal refund request's key recovery (RecoverCompact)

/** An op's signature-check column (OpRule::checks): the most checks its own checks can make for tx's payload, read
 * from the payload's bytes alone: its fixed signatures, and each list of signatures it verifies one by one (approvers,
 * reserve proofs, discharge entries, token entries), at the weights above. 0 for a payload that doesn't decode (its
 * checker refuses it before any check). */
typedef uint64_t (*OpChecksFn)(const CTransaction& tx);

struct OpRule {
    uint8_t nOp;
    OpStatus status;
    OpSlot slot;
    OpProtect protect;
    bool fStatusReader;   // reads the status of the house at payload byte 0 without taking its slot
    bool fClock;          // the template's clock lane
    OpTokenKeys tokenKeys;
    OpIdKeys idKeys;
    OpTagId tagId;        // where a crash replay finds the id on its tagged outputs
    bool fTagLive;        // the connect path passes AddCoins the op's own id (else 0: the spent coin's id is used)
    uint16_t apply;       // APPLY_* bits
    OpCoinTag coinTag;    // which outputs the house and deposit taggers tag
    OpSwitch sw;          // its side of the gold-and-USD switch (CheckOpSwitch)
    const OpField* fields;   // its payload's variable-length fields and their bounds (OpField)
    uint8_t nFields;
    uint16_t nFixedBytes;    // its payload's size with every field above empty (each keeps its length byte)
    OpAuth auth;          // RULE-A: who authorizes the op
    OpAuthKeys authKeys;  // RULE-A: the key records it reads before its authorizer
    const char* pszName;
    bool fFundOut;        // a mutual-fund output is part of the op (CLOSE, RECLAIM): the stray-output rule allows it
    bool fIdGuardYields;  // pooled, it gives up its id guard (a bill id, a swap lock, a token slot) to a protective
                          // incomer of its family, which displaces it free; never set on a protective row
    uint8_t escrow;       // ESC_* bits: its part in its house's escrow
    OpChecksFn checks;    // block cost, part 3: its signature-check column (null on a row that isn't live)
    uint16_t nBaseWalkUnits;   // block cost: its fixed walk units, charged once an op (BlockWalkMeter); 0 on a row that
                               // isn't live
    uint8_t nTrancheWalkUnits; // block cost: its walk units for each escrow tranche of its slot's house as the block
                               // found it (BlockWalkMeter); set on the rows whose checks walk the tranches (the
                               // capital read), 0 on every other row
    uint16_t nKiBWalkUnits;    // block cost: its walk units for each KiB of the tx's weight / 4, rounded up once an op
                               // (BlockWalkMeter, TxKiBWalkUnits); set on the rows whose work grows with the entries the
                               // tx carries (inputs, outputs, payload lists), 0 on every other row
};

/** Whether an op whose row is r may spend its house's escrow coins in a block at nSpendHeight (CheckTxInputs). A row
 * with ESC_FROM_SWITCH may only from the family rules' switch. */
bool OpMaySpendHouseEscrow(const OpRule& r, int nSpendHeight);

/** The row for tx's version and op byte (the empty row for a version with no family). */
const OpRule& GetOpRule(const CTransaction& tx);
/** The row for nOp in the family of tx version nVersion. */
const OpRule& GetOpRule(int nVersion, uint8_t nOp);
/** Block cost, part 3: the signature checks tx's op can make, its row's column (0 for a tx with no family op, or a row
 * that isn't live: refused before any check). */
uint64_t OpChecks(const CTransaction& tx);
/** tx's own op byte and payload: the fields of its version's family (0 and empty for a version with no family). */
uint8_t OpByte(const CTransaction& tx);
const std::vector<unsigned char>& OpPayload(const CTransaction& tx);
/** Refactor step 3c: the bill id (bill tx) or house id (house tx) a crash replay stamps on tx's tagged outputs, by the
 * row's tagId; 0 for any other tx. A replay re-runs no check: a NEW id is looked up by hash (fnBillIDByHash,
 * fnHouseIDByHash: the DBs already hold the block's effects), the other kinds read the payload. */
uint32_t OpReplayTagID(const CTransaction& tx, const std::function<bool(const uint256&, uint32_t&)>& fnBillIDByHash,
                       const std::function<bool(const uint256&, uint32_t&)>& fnHouseIDByHash);

/** The op's side of the gold-and-USD switch (its sw column), from bytes and height only: false, with strReject the
 * op's own not-yet or replaced reason, when tx is on the wrong side at nHeight. Its checkers call it first, before any
 * record read or signature. */
bool CheckOpSwitch(const CTransaction& tx, int nHeight, std::string& strReject);

/** Whether the tip-change sweep re-runs the contextual check for this version's ops (per family, never per op, so no
 * op of a listed family can be left out). */
bool OpFamilySwept(int nVersion);

/** For the completeness test: each family's version, rows and default. */
struct OpFamilyRule {
    int nVersion;
    const char* pszName;
    const OpRule* pRows;
    unsigned nRows;
    const OpRule* pDefault;
    bool fSwept;
};
const std::vector<OpFamilyRule>& GetOpFamilies();

/** RULE-A's stages (rulea_ban.md 3.1.2). Each op checker runs one fixed sequence: BYTES (decode, shape, rules that read
 * only the params), AUTH (the authorizer's key records and its verify), GUARD (bounded index reads: standing and the
 * guards), WORK (payload-sized loops, scans, effects). A checker declares an OpStages scope and marks each boundary with
 * Enter(); every consensus state reader calls OpRead() first, and a read its stage doesn't allow is a violation. Outside
 * any scope OpRead does nothing, and the gate never changes a verdict. */
enum class OpStage : uint8_t { OUTSIDE, BYTES, AUTH, GUARD, WORK };
enum class OpReadKind : uint8_t {
    INPUT,   // the tx's own input coins (loaded by CheckTxInputs before any checker): allowed in every stage
    KEY,     // a record that gives an authorizer's key: house, bill, rate key at block start, keyset, issuer
    INDEX,   // a bounded lookup: status, clock, priors and count records, caps, fixed-length rate windows, freeze
    SCAN,    // grows with state or payload: escrow and till walks, ledgers, per-output member lookups, materialize
};

/** The gate. Every consensus state reader calls it first, naming itself: its function's name, or for a resolver lambda
 * the parameter name the checkers call it by (stage_order_check.py reads these names). */
void OpRead(OpReadKind kind, const char* pszReader);
/** A coin read: INPUT when the scope's tx spends the coin, else INDEX. */
void OpReadCoin(const COutPoint& out, const char* pszReader);

/** Reads per stage and kind, and the stage the scope ended in (for a refused check, the stage of its refusal). */
struct OpStageCounts {
    uint32_t n[5][4];
    OpStage refusedAt;
};

/** The life of the per-scope read memos (the clock's: houserate.cpp ClockBlocksForChecks), RAII: the outermost of an
 * OpStages scope, ConnectBlock's tx loop and one mempool sweep. No record such a memo keeps changes inside that life
 * (for the clock: its only writer, AdvanceChainClock, runs after the block's tx loop). Each outermost scope starts a new
 * generation; outside every scope the generation is 0 and nothing is memoized. Per thread, like OpStages. */
class OpMemoScope {
public:
    OpMemoScope();
    ~OpMemoScope() { Close(); }
    OpMemoScope(const OpMemoScope&) = delete;
    OpMemoScope& operator=(const OpMemoScope&) = delete;
    /** Ends the scope before the object does (ConnectBlock's, at the end of its tx loop). Once only; the destructor then
     *  does nothing. */
    void Close();

private:
    bool m_fOpen = true;
};

/** The memo generation on this thread: 0 outside every OpMemoScope, else the outermost scope's (unique per thread). */
uint64_t OpMemoGeneration();

/** One checker's stage scope (RAII, declared at the top of the checker beside its score guard). It enters BYTES, and
 * saves and restores an outer scope (CheckSettleTx around a settle op's checker). Outermost, it is the memo scope too. */
class OpStages {
public:
    OpStages(const OpRule& rule, OpPath path);
    OpStages(const CTransaction& tx, OpPath path);   // tx's row; OpReadCoin then knows tx's inputs (sorted once here)
    ~OpStages();
    OpStages(const OpStages&) = delete;
    OpStages& operator=(const OpStages&) = delete;
    /** Never backwards. Leaving AUTH (for GUARD or WORK) on a PAYLOAD row needs an Authorized() first. */
    void Enter(OpStage s);
    /** After a tx-binding authorizer signature verified (may repeat; each one allows one more key read in AUTH). */
    void Authorized();
    /** In BYTES only, PAYLOAD to NONE: this form has no tx-binding authorizer (a discharge without the house's key). */
    void SetForm(OpAuth auth);
    /** In BYTES only, on a PER_NAMED row: n more key reads in AUTH, n bounded by the shape check. */
    void AllowAuthKeys(size_t n);

private:
    friend void OpRead(OpReadKind kind, const char* pszReader);
    friend void OpReadCoin(const COutPoint& out, const char* pszReader);
    void Read(OpReadKind kind, const char* pszReader);
    void Violation(const char* pszWhat, const char* pszReader) const;

    const OpRule& m_rule;
    const OpPath m_path;
    std::vector<COutPoint> m_vPrevouts;   // the scope's tx's inputs, sorted: OpReadCoin's lookup, O(log n) a read
    OpStages* const m_pOuter;
    OpStage m_stage = OpStage::BYTES;
    OpAuth m_auth;
    uint32_t m_nAuthorized = 0;
    uint32_t m_nKeyAllow = 0;
    uint32_t m_nKeyInAuth = 0;
    OpStageCounts m_counts = {};
    OpMemoScope m_memo;
};

/** The counts of the last scope to end on this thread (an outer scope ends after the scopes inside it). Tests only. */
const OpStageCounts& OpStageLast();
/** Violations seen so far, in every mode. Tests only. */
uint64_t OpStageViolations();

/** -checkstages (init.cpp; on by default for regtest and the unit tests, off on every other network). On, a violation
 * asserts; off, each is counted and logged once per op and reader, the line starting with STAGE_ORDER_LOG_TAG.
 * g_fRecordStages (-checkstages=record) logs every violation and every index or scan read a PAYLOAD row makes before
 * its authorizer, and never asserts: it lists each arm's moves before a step reorders it. */
extern std::atomic<bool> g_fCheckStages;
extern std::atomic<bool> g_fRecordStages;

/** The fixed first word of the line the gate logs, off, for each new violation (one per op and reader), for alerts. */
static const char* const STAGE_ORDER_LOG_TAG = "FB-STAGE-ORDER";

/** May a node on strNetworkID run with the gate on (fCheck) or in record mode (fRecord)? Regtest only: on a public
 * network a stage-order bug would become a remote crash (on) or an unbounded log (record). Off is allowed everywhere. */
bool CheckStagesAllowed(const std::string& strNetworkID, bool fCheck, bool fRecord);

#endif // BITCOIN_CONSENSUS_OPS_H
