// Copyright (c) 2026 The FreeBank developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_CONSENSUS_OPS_H
#define BITCOIN_CONSENSUS_OPS_H

#include <cstdint>
#include <functional>
#include <vector>

class CTransaction;
class uint256;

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

/** Is the op protective, so that no non-protective holder of the slot may keep it out by outbidding it? */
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
    const char* pszName;
};

/** The row for tx's version and op byte (the empty row for a version with no family). */
const OpRule& GetOpRule(const CTransaction& tx);
/** The row for nOp in the family of tx version nVersion. */
const OpRule& GetOpRule(int nVersion, uint8_t nOp);
/** tx's own op byte and payload: the fields of its version's family (0 and empty for a version with no family). */
uint8_t OpByte(const CTransaction& tx);
const std::vector<unsigned char>& OpPayload(const CTransaction& tx);
/** Refactor step 3c: the bill id (bill tx) or house id (house tx) a crash replay stamps on tx's tagged outputs, by the
 * row's tagId; 0 for any other tx. A replay re-runs no check: a NEW id is looked up by hash (fnBillIDByHash,
 * fnHouseIDByHash: the DBs already hold the block's effects), the other kinds read the payload. */
uint32_t OpReplayTagID(const CTransaction& tx, const std::function<bool(const uint256&, uint32_t&)>& fnBillIDByHash,
                       const std::function<bool(const uint256&, uint32_t&)>& fnHouseIDByHash);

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

#endif // BITCOIN_CONSENSUS_OPS_H
