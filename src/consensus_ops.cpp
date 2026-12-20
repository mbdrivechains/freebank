// Copyright (c) 2026 The FreeBank developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <consensus_ops.h>

#include <bill.h>
#include <crypto/common.h>
#include <house.h>
#include <primitives/transaction.h>
#include <uint256.h>

namespace {

// One row: op byte, status, house slot, protective, status reader, clock lane, token-slot keys, identity keys; then
// (step 3c) the replay's tag id, whether connect passes its own id, the apply bits, the coin taggers' outputs; name.
#define OP(nOp, st, slot, prot, fReader, fClock, tk, id, tag, fTagLive, apply, coin, name) \
    {nOp, OpStatus::st, OpSlot::slot, OpProtect::prot, fReader, fClock, OpTokenKeys::tk, OpIdKeys::id, \
     OpTagId::tag, fTagLive, apply, OpCoinTag::coin, name}

// The apply bits, short (consensus_ops.h).
constexpr uint16_t BN = APPLY_BILL_NEW, BS = APPLY_BILL_SET, HN = APPLY_HOUSE_NEW, HS = APPLY_HOUSE_SET,
                   MB = APPLY_MEMBERS, TK = APPLY_TOKEN, RT = APPLY_RATE, UN = APPLY_UNITS, PL = APPLY_POOL,
                   CL = APPLY_CAPS_LOG, CO = APPLY_COINS_ONLY;

/** Version 11, bills (op field nBillOp). DISCOUNT, RECOURSE and the house ops 7-11 mutate a CHouse, so they take its
 * slot; each carries the house id at bytes 4..8 (the leading-8 contract), a pure memcpy, because resolving the owner
 * from BillDB would put an unpriced read in every guard scan and go stale under reorg. A RECOURSE names the op-8 house
 * there, any other RECOURSE names 0 and so takes no slot. The house ops 7-11 are protective, and RECOURSE is when it
 * names a house. Every bill op but ISSUE has the raw-id identity key. */
constexpr OpRule kBill[] = {
    OP(0,  UNKNOWN, NONE,  NO,                   false, false, NONE, BILL_ID,    NONE,        false, 0,        NONE, ""),
    OP(1,  LIVE,    NONE,  NO,                   false, false, NONE, BILL_ISSUE, NEW,         true,  BN,       NONE, "ISSUE"),
    OP(2,  LIVE,    NONE,  NO,                   false, false, NONE, BILL_ID,    DECODED,     false, BS,       NONE, "ENDORSE"),
    OP(3,  LIVE,    NONE,  NO,                   false, false, NONE, BILL_ID,    NONE,        false, BS,       NONE, "RETIRE"),
    OP(4,  LIVE,    NONE,  NO,                   false, false, NONE, BILL_ID,    NONE,        false, BS,       NONE, "CLAIM"),
    OP(5,  LIVE,    BYTE4, NO,                   false, false, NONE, BILL_ID,    LEADING_U32, false, BS|HS|CL, NONE, "DISCOUNT"),
    OP(6,  LIVE,    BYTE4, RECOURSE_NAMES_HOUSE, false, false, NONE, BILL_ID,    LEADING_U32, false, BS|HS,    NONE, "RECOURSE"),
    OP(7,  LIVE,    BYTE4, YES,                  false, false, NONE, BILL_ID,    LEADING_U32, false, BS|HS,    NONE, "HRETIRE"),
    OP(8,  LIVE,    BYTE4, YES,                  false, false, NONE, BILL_ID,    LEADING_U32, false, BS|HS,    NONE, "HCLAIM"),
    OP(9,  LIVE,    BYTE4, YES,                  false, false, NONE, BILL_ID,    LEADING_U32, false, BS|HS,    NONE, "HRETIRE_NOTES"),
    OP(10, LIVE,    BYTE4, YES,                  false, false, NONE, BILL_ID,    LEADING_U32, false, BS|HS,    NONE, "HRETIRE_ESCROW"),
    OP(11, LIVE,    BYTE4, YES,                  false, false, NONE, BILL_ID,    LEADING_U32, false, BS|HS,    NONE, "HCLAIM_ESCROW"),
    OP(12, LIVE,    NONE,  NO,                   false, false, NONE, BILL_ID,    LEADING_U32, false, BS,       NONE, "TITLE_RELEASE"),
};
constexpr OpRule kBillDefault = OP(0, UNKNOWN, NONE, NO, false, false, NONE, BILL_ID, LEADING_U32, false, 0, NONE, "");

/** Version 12, houses (nHouseOp). Every house op but the register, member and rate ops and ESCROW_MERGE
 * (D-2026-12-02-1) takes the house's slot, the id leading the payload (IsHouseSlotOp, which answers for other callers
 * too and which the table must agree with) - unknown and retired bytes included: Check*TransactionShape refuses those
 * before any slot matters.
 * DEFER and CLOSE are protective, and RECLAIM is at an insolvent house (the partners' residual settle). ATTEST rides
 * the clock lane. The register ops have the house-id and class-id identity keys. */
constexpr OpRule kHouse[] = {
    OP(0,  UNKNOWN, BYTE0, NO,                false, false, NONE, NONE,           NONE,    false, 0,     NONE,          ""),
    OP(1,  LIVE,    NONE,  NO,                false, false, NONE, HOUSE_REGISTER, NEW,     true,  HN,    HOUSE_PLEDGES, "REGISTER"),
    OP(2,  LIVE,    BYTE0, NO,                false, false, NONE, NONE,           DECODED, true,  HS,    HOUSE_VOUT0,   "TOPUP"),
    OP(3,  LIVE,    BYTE0, NO,                false, false, NONE, NONE,           DECODED, true,  HS,    HOUSE_VOUT0,   "ADMIT"),
    OP(4,  LIVE,    BYTE0, NO,                false, false, NONE, NONE,           NONE,    false, HS|CL, NONE,          "EXIT"),
    OP(5,  LIVE,    BYTE0, NO,                false, false, NONE, NONE,           NONE,    false, HS,    NONE,          "WINDDOWN"),
    OP(6,  LIVE,    BYTE0, RECLAIM_INSOLVENT, false, false, NONE, NONE,           NONE,    false, HS|CL, NONE,          "RECLAIM"),
    OP(7,  LIVE,    BYTE0, NO,                false, true,  NONE, NONE,           NONE,    false, HS,    NONE,          "ATTEST"),
    OP(8,  LIVE,    BYTE0, YES,               false, false, NONE, NONE,           DECODED, true,  HS,    HOUSE_VOUT0,   "DEFER"),
    OP(9,  RETIRED, BYTE0, NO,                false, false, NONE, NONE,           NONE,    false, 0,     NONE,          "RETIRED_RENEW"),
    OP(10, LIVE,    BYTE0, NO,                false, false, NONE, NONE,           NONE,    false, HS,    NONE,          "RELEASE"),
    OP(11, LIVE,    NONE,  NO,                false, false, NONE, HOUSE_REGISTER, NEW,     true,  HN,    HOUSE_PLEDGES, "REGISTER_MO"),
    OP(12, LIVE,    NONE,  NO,                false, false, NONE, NONE,           NONE,    false, MB,    NONE,          "MEMBER_ADD"),
    OP(13, LIVE,    NONE,  NO,                false, false, NONE, NONE,           NONE,    false, MB,    NONE,          "MEMBER_REMOVE"),
    OP(14, LIVE,    NONE,  NO,                false, false, NONE, NONE,           NONE,    false, MB,    NONE,          "MEMBER_PURGE"),
    OP(15, LIVE,    BYTE0, YES,               false, false, NONE, NONE,           NONE,    false, HS,    NONE,          "CLOSE"),
    OP(16, RETIRED, BYTE0, NO,                false, false, NONE, NONE,           NONE,    false, 0,     NONE,          "RETIRED_TILL"),
    OP(17, RETIRED, BYTE0, NO,                false, false, NONE, NONE,           NONE,    false, 0,     NONE,          "RETIRED_EQUITY"),
    OP(18, RETIRED, BYTE0, NO,                false, false, NONE, NONE,           NONE,    false, 0,     NONE,          "RETIRED_TILL_DECLARE"),
    OP(19, LIVE,    NONE,  NO,                false, false, NONE, NONE,           NONE,    false, RT,    NONE,          "RATE"),
    OP(20, LIVE,    BYTE0, NO,                false, false, NONE, NONE,           NONE,    false, HS|UN, NONE,          "CHARTER"),
    OP(21, LIVE,    NONE,  NO,                false, false, NONE, NONE,           DECODED, true,  HS,    HOUSE_VOUT0,   "ESCROW_MERGE"),   // no slot
};
constexpr OpRule kHouseDefault = OP(0, UNKNOWN, BYTE0, NO, false, false, NONE, NONE, NONE, false, 0, NONE, "");

/** Version 13, notes and the note-version token ops (nNoteOp). The ops that write the CHouse take its slot: MINT,
 * REDEEM, CLAIM, PROTEST (the protest fields), LOCK and UNLOCK (nTokenUnits), the token COLLECT, and the swap ops that
 * move the house's position. DEMAND does not (it re-issues coins and writes nothing onto the house), but it reads the
 * house's status. A token CLAIM takes no slot (its totals are added at the block's end, so any number of holders claim
 * in one block). Protective: PROTEST, CLAIM, the token COLLECT, SWAP_PAY, SWAP_PROTEST,
 * SWAP_CLAIM, and a REDEEM as the pre-authorised DISCHARGE. The clock lane: REDEEM, DEMAND, PROTEST, CLAIM, the token
 * holders' turn (CLAIM, COLLECT), and every swap op (deadline, pay window, claim). */
constexpr OpRule kNote[] = {
    OP(0,  UNKNOWN, NONE,  NO,             false, false, NONE,   NONE,        NONE, false, 0,     NONE, ""),
    OP(1,  LIVE,    BYTE0, NO,             false, false, NONE,   NONE,        NONE, false, HS|CL, NONE, "MINT"),
    OP(2,  LIVE,    NONE,  NO,             false, false, NONE,   NONE,        NONE, false, CO,    NONE, "TRANSFER"),
    OP(3,  LIVE,    BYTE0, DISCHARGE_HOUSE_AUTH, false, true, NONE, NONE,     NONE, false, HS,    NONE, "REDEEM"),
    OP(4,  LIVE,    BYTE0, NO,             false, false, NONE,   NONE,        NONE, false, HS,    NONE, "LOCK"),
    OP(5,  LIVE,    BYTE0, NO,             false, false, NONE,   NONE,        NONE, false, HS,    NONE, "UNLOCK"),
    OP(6,  LIVE,    BYTE0, YES,            false, true,  NONE,   NONE,        NONE, false, HS,    NONE, "CLAIM"),
    OP(7,  LIVE,    NONE,  NO,             true,  true,  NONE,   NONE,        NONE, false, UN,    NONE, "DEMAND"),
    OP(8,  LIVE,    BYTE0, YES,            false, true,  NONE,   NONE,        NONE, false, HS,    NONE, "PROTEST"),
    OP(9,  LIVE,    NONE,  NO,             false, false, KEYSET, NONE,        NONE, false, TK,    NONE, "TOKEN_KEYSET"),
    OP(10, LIVE,    NONE,  NO,             false, false, POST,   NONE,        NONE, false, TK,    NONE, "TOKEN_POST"),
    OP(11, LIVE,    NONE,  NO,             false, true,  NONE,   TOKEN_CLAIM, NONE, false, TK|HS, NONE, "TOKEN_CLAIM"),
    OP(12, LIVE,    BYTE0, YES,            false, true,  NONE,   NONE,        NONE, false, TK|HS, NONE, "TOKEN_COLLECT"),
    OP(13, LIVE,    BYTE0, NO,             false, true,  NONE,   NONE,        NONE, false, HS|UN, NONE, "SWAP"),
    OP(14, LIVE,    NONE,  NO,             false, true,  NONE,   NONE,        NONE, false, UN,    NONE, "SWAP_DONE"),
    OP(15, LIVE,    BYTE0, YES,            false, true,  NONE,   NONE,        NONE, false, HS|UN, NONE, "SWAP_PAY"),
    OP(16, LIVE,    BYTE0, YES,            false, true,  NONE,   NONE,        NONE, false, HS|UN, NONE, "SWAP_PROTEST"),
    OP(17, LIVE,    NONE,  NO,             false, true,  NONE,   NONE,        NONE, false, UN,    NONE, "SWAP_EXPIRE"),
    OP(18, LIVE,    BYTE0, YES,            false, true,  NONE,   NONE,        NONE, false, HS|UN, NONE, "SWAP_CLAIM"),
};
constexpr OpRule kNoteDefault = OP(0, UNKNOWN, NONE, NO, false, false, NONE, NONE, NONE, false, 0, NONE, "");

/** Version 14, term deposits (nDepositOp). ORIGINATE, WITHDRAW, CLAIM, PROTEST and DISCHARGE take the house's slot;
 * DEMAND reads its status (as the note DEMAND). PROTEST, DISCHARGE and CLAIM are protective. Every op but
 * ORIGINATE and TRANSFER rides the clock lane. */
constexpr OpRule kDeposit[] = {
    OP(0, UNKNOWN, NONE,  NO,  false, false, NONE, NONE, NONE, false, 0,     NONE,                 ""),
    OP(1, LIVE,    BYTE0, NO,  false, false, NONE, NONE, NONE, false, HS|CL, DEPOSIT_RECEIPTS,     "ORIGINATE"),
    OP(2, LIVE,    NONE,  NO,  false, false, NONE, NONE, NONE, false, CO,    DEPOSIT_VOUT0,        "TRANSFER"),
    OP(3, LIVE,    BYTE0, NO,  false, true,  NONE, NONE, NONE, false, HS,    NONE,                 "WITHDRAW"),
    OP(4, LIVE,    BYTE0, YES, false, true,  NONE, NONE, NONE, false, HS,    DEPOSIT_ESCROW_VOUT1, "CLAIM"),
    OP(5, LIVE,    NONE,  NO,  true,  true,  NONE, NONE, NONE, false, UN,    DEPOSIT_VOUT0,        "DEMAND"),
    OP(6, LIVE,    BYTE0, YES, false, true,  NONE, NONE, NONE, false, HS,    DEPOSIT_VOUT0,        "PROTEST"),
    OP(7, LIVE,    BYTE0, DISCHARGE_HOUSE_AUTH, false, true, NONE, NONE, NONE, false, HS,
       DEPOSIT_ESCROW_VOUT1, "DISCHARGE"),
};
constexpr OpRule kDepositDefault = OP(0, UNKNOWN, NONE, NO, false, false, NONE, NONE, NONE, false, 0, NONE, "");

/** Version 15, pools (nPoolOp; nPoolID == nHouseID). RETIRE takes the house's slot; CREATE reads its status (it needs
 * the house effectively Open). */
constexpr OpRule kPool[] = {
    OP(0, UNKNOWN, NONE,  NO, false, false, NONE, NONE, NONE, false, 0,     NONE, ""),
    OP(1, LIVE,    NONE,  NO, true,  false, NONE, NONE, NONE, false, PL,    NONE, "CREATE"),
    OP(2, LIVE,    NONE,  NO, false, false, NONE, NONE, NONE, false, PL,    NONE, "ADD_LIQ"),
    OP(3, LIVE,    NONE,  NO, false, false, NONE, NONE, NONE, false, PL,    NONE, "REMOVE_LIQ"),
    OP(4, LIVE,    NONE,  NO, false, false, NONE, NONE, NONE, false, PL,    NONE, "SWAP"),
    OP(5, LIVE,    BYTE0, NO, false, false, NONE, NONE, NONE, false, PL|HS, NONE, "RETIRE"),
};
constexpr OpRule kPoolDefault = OP(0, UNKNOWN, NONE, NO, false, false, NONE, NONE, NONE, false, 0, NONE, "");

/** Version 16, settles (nSettleOp). Every settle byte goes to SettleSlotHouses, which reads both houses of an EXCHANGE
 * and every house of a NET and takes no slot for any other byte. */
constexpr OpRule kSettle[] = {
    OP(0, UNKNOWN, SETTLE_SET, NO, false, false, NONE, NONE, NONE, false, 0,  NONE, ""),
    OP(1, LIVE,    SETTLE_SET, NO, false, false, NONE, NONE, NONE, false, HS, NONE, "EXCHANGE"),
    OP(2, RETIRED, SETTLE_SET, NO, false, false, NONE, NONE, NONE, false, 0,  NONE, "RETIRED_2"),
    OP(3, RETIRED, SETTLE_SET, NO, false, false, NONE, NONE, NONE, false, 0,  NONE, "RETIRED_3"),
    OP(4, LIVE,    SETTLE_SET, NO, false, false, NONE, NONE, NONE, false, HS, NONE, "NET"),
};
constexpr OpRule kSettleDefault = OP(0, UNKNOWN, SETTLE_SET, NO, false, false, NONE, NONE, NONE, false, 0, NONE, "");

/** Version 18, issued tokens (nIssuedOp). The issuer's ops - MINT, FREEZE, UNFREEZE - share one slot per token (a
 * BURN takes none). The pool ops but SWAP have the LP identity key. */
constexpr OpRule kToken[] = {
    OP(0,  UNKNOWN, NONE, NO, false, false, NONE,          NONE,     NONE, false, 0,  NONE, ""),
    OP(1,  LIVE,    NONE, NO, false, false, NONE,          NONE,     NONE, false, UN, NONE, "CREATE"),
    OP(2,  LIVE,    NONE, NO, false, false, ISSUER_MINT,   NONE,     NONE, false, UN, NONE, "MINT"),
    OP(3,  LIVE,    NONE, NO, false, false, NONE,          NONE,     NONE, false, UN, NONE, "BURN"),
    OP(4,  LIVE,    NONE, NO, false, false, NONE,          NONE,     NONE, false, CO, NONE, "TRANSFER"),
    OP(5,  LIVE,    NONE, NO, false, false, ISSUER_FREEZE, NONE,     NONE, false, UN, NONE, "FREEZE"),
    OP(6,  LIVE,    NONE, NO, false, false, ISSUER_FREEZE, NONE,     NONE, false, UN, NONE, "UNFREEZE"),
    OP(7,  RETIRED, NONE, NO, false, false, NONE,          NONE,     NONE, false, 0,  NONE, "RETIRED_BOND"),
    OP(8,  RETIRED, NONE, NO, false, false, NONE,          NONE,     NONE, false, 0,  NONE, "RETIRED_UNBOND"),
    OP(9,  LIVE,    NONE, NO, false, false, NONE,          TOKEN_LP, NONE, false, UN, NONE, "POOL_CREATE"),
    OP(10, LIVE,    NONE, NO, false, false, NONE,          TOKEN_LP, NONE, false, UN, NONE, "POOL_ADD"),
    OP(11, LIVE,    NONE, NO, false, false, NONE,          TOKEN_LP, NONE, false, UN, NONE, "POOL_REMOVE"),
    OP(12, LIVE,    NONE, NO, false, false, NONE,          NONE,     NONE, false, UN, NONE, "POOL_SWAP"),
};
constexpr OpRule kTokenDefault = OP(0, UNKNOWN, NONE, NO, false, false, NONE, NONE, NONE, false, 0, NONE, "");

/** Every version without a family. */
constexpr OpRule kNone = OP(0, UNKNOWN, NONE, NO, false, false, NONE, NONE, NONE, false, 0, NONE, "");

#undef OP

// Row i is op byte i, so a shifted or missing row can't move every later op's traits.
template <unsigned N>
constexpr bool RowsInOrder(const OpRule (&rows)[N], unsigned i = 0)
{
    return i == N || (rows[i].nOp == i && RowsInOrder(rows, i + 1));
}
static_assert(RowsInOrder(kBill) && sizeof(kBill) / sizeof(kBill[0]) == 13, "bill rows: op bytes 0-12 in order");
static_assert(RowsInOrder(kHouse) && sizeof(kHouse) / sizeof(kHouse[0]) == 22, "house rows: op bytes 0-21 in order");
static_assert(RowsInOrder(kNote) && sizeof(kNote) / sizeof(kNote[0]) == 19, "note rows: op bytes 0-18 in order");
static_assert(RowsInOrder(kDeposit) && sizeof(kDeposit) / sizeof(kDeposit[0]) == 8, "deposit rows: op bytes 0-7 in order");
static_assert(RowsInOrder(kPool) && sizeof(kPool) / sizeof(kPool[0]) == 6, "pool rows: op bytes 0-5 in order");
static_assert(RowsInOrder(kSettle) && sizeof(kSettle) / sizeof(kSettle[0]) == 5, "settle rows: op bytes 0-4 in order");
static_assert(RowsInOrder(kToken) && sizeof(kToken) / sizeof(kToken[0]) == 13, "token rows: op bytes 0-12 in order");

template <unsigned N>
const OpRule& Row(const OpRule (&rows)[N], const OpRule& def, uint8_t nOp)
{
    return nOp < N ? rows[nOp] : def;
}

const std::vector<unsigned char> vchNoPayload;

} // namespace

const OpRule& GetOpRule(int nVersion, uint8_t nOp)
{
    switch (nVersion) {
    case TRANSACTION_BILL_VERSION:    return Row(kBill, kBillDefault, nOp);
    case TRANSACTION_HOUSE_VERSION:   return Row(kHouse, kHouseDefault, nOp);
    case TRANSACTION_NOTE_VERSION:    return Row(kNote, kNoteDefault, nOp);
    case TRANSACTION_DEPOSIT_VERSION: return Row(kDeposit, kDepositDefault, nOp);
    case TRANSACTION_POOL_VERSION:    return Row(kPool, kPoolDefault, nOp);
    case TRANSACTION_SETTLE_VERSION:  return Row(kSettle, kSettleDefault, nOp);
    case TRANSACTION_TOKEN_VERSION:   return Row(kToken, kTokenDefault, nOp);
    default:                          return kNone;
    }
}

uint8_t OpByte(const CTransaction& tx)
{
    switch (tx.nVersion) {
    case TRANSACTION_BILL_VERSION:    return tx.nBillOp;
    case TRANSACTION_HOUSE_VERSION:   return tx.nHouseOp;
    case TRANSACTION_NOTE_VERSION:    return tx.nNoteOp;
    case TRANSACTION_DEPOSIT_VERSION: return tx.nDepositOp;
    case TRANSACTION_POOL_VERSION:    return tx.nPoolOp;
    case TRANSACTION_SETTLE_VERSION:  return tx.nSettleOp;
    case TRANSACTION_TOKEN_VERSION:   return tx.nIssuedOp;
    default:                          return 0;
    }
}

const std::vector<unsigned char>& OpPayload(const CTransaction& tx)
{
    switch (tx.nVersion) {
    case TRANSACTION_BILL_VERSION:    return tx.vchBillPayload;
    case TRANSACTION_HOUSE_VERSION:   return tx.vchHousePayload;
    case TRANSACTION_NOTE_VERSION:    return tx.vchNotePayload;
    case TRANSACTION_DEPOSIT_VERSION: return tx.vchDepositPayload;
    case TRANSACTION_POOL_VERSION:    return tx.vchPoolPayload;
    case TRANSACTION_SETTLE_VERSION:  return tx.vchSettlePayload;
    case TRANSACTION_TOKEN_VERSION:   return tx.vchIssuedPayload;
    default:                          return vchNoPayload;
    }
}

const OpRule& GetOpRule(const CTransaction& tx)
{
    return GetOpRule(tx.nVersion, OpByte(tx));
}

namespace {

/** OpTagId::DECODED: the id in the op's decoded payload (0 if it doesn't decode). */
uint32_t DecodedTagID(const CTransaction& tx)
{
    if (tx.nVersion == TRANSACTION_BILL_VERSION) {
        if (tx.nBillOp == BILL_OP_ENDORSE) {
            BillEndorse endorse;
            if (DecodeBillPayload(tx.vchBillPayload, endorse))
                return endorse.nBillID;
        }
        return 0;
    }
    if (tx.nVersion != TRANSACTION_HOUSE_VERSION)
        return 0;
    switch (tx.nHouseOp) {
    case HOUSE_OP_TOPUP: {
        HouseTopup topup;
        return DecodeHousePayload(tx.vchHousePayload, topup) ? topup.nHouseID : 0;
    }
    case HOUSE_OP_ADMIT: {
        HouseAdmit admit;
        return DecodeHousePayload(tx.vchHousePayload, admit) ? admit.nHouseID : 0;
    }
    case HOUSE_OP_DEFER: {
        HouseDefer def;
        return DecodeHousePayload(tx.vchHousePayload, def) ? def.nHouseID : 0;
    }
    case HOUSE_OP_ESCROW_MERGE: {
        HouseEscrowMerge m;
        return DecodeHousePayload(tx.vchHousePayload, m) ? m.nHouseID : 0;
    }
    default:
        return 0;
    }
}

} // namespace

uint32_t OpReplayTagID(const CTransaction& tx, const std::function<bool(const uint256&, uint32_t&)>& fnBillIDByHash,
                       const std::function<bool(const uint256&, uint32_t&)>& fnHouseIDByHash)
{
    uint32_t nID = 0;
    switch (GetOpRule(tx).tagId) {
    case OpTagId::NONE:
        break;
    case OpTagId::NEW:
        if (tx.nVersion == TRANSACTION_BILL_VERSION) {
            BillIssue issue;
            if (DecodeBillPayload(tx.vchBillPayload, issue))
                fnBillIDByHash(BillIDFromBody(issue.vchEncryptedBody), nID);
        } else if (tx.nVersion == TRANSACTION_HOUSE_VERSION) {
            HouseRegister reg;
            uint8_t nFlags = 0;
            if (DecodeHouseRegisterAny(tx, reg, nFlags))
                fnHouseIDByHash(HouseIDFromDeclaration(reg, nFlags), nID);
        }
        break;
    case OpTagId::DECODED:
        nID = DecodedTagID(tx);
        break;
    case OpTagId::LEADING_U32: {
        const std::vector<unsigned char>& vch = OpPayload(tx);
        if (vch.size() >= 4)
            nID = ReadLE32(vch.data());
        break;
    }
    }
    return nID;
}

const std::vector<OpFamilyRule>& GetOpFamilies()
{
    static const std::vector<OpFamilyRule> v = {
        {TRANSACTION_BILL_VERSION,    "bill",    kBill,    13, &kBillDefault,    true},
        {TRANSACTION_HOUSE_VERSION,   "house",   kHouse,   22, &kHouseDefault,   true},
        {TRANSACTION_NOTE_VERSION,    "note",    kNote,    19, &kNoteDefault,    true},
        {TRANSACTION_DEPOSIT_VERSION, "deposit", kDeposit, 8,  &kDepositDefault, true},
        {TRANSACTION_POOL_VERSION,    "pool",    kPool,    6,  &kPoolDefault,    true},
        {TRANSACTION_SETTLE_VERSION,  "settle",  kSettle,  5,  &kSettleDefault,  true},
        {TRANSACTION_TOKEN_VERSION,   "token",   kToken,   13, &kTokenDefault,   true},
    };
    return v;
}

bool OpFamilySwept(int nVersion)
{
    for (const OpFamilyRule& f : GetOpFamilies())
        if (f.nVersion == nVersion)
            return f.fSwept;
    return false;
}
