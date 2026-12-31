// Copyright (c) 2026 The FreeBank developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <consensus_ops.h>

#include <asset.h>
#include <bill.h>
#include <chainparams.h>
#include <chainparamsbase.h>
#include <consensus/validation.h>
#include <crypto/common.h>
#include <deposit.h>
#include <house.h>
#include <issued.h>
#include <note.h>
#include <pool.h>
#include <primitives/transaction.h>
#include <settle.h>
#include <tinyformat.h>
#include <token.h>
#include <uint256.h>
#include <util.h>

#include <algorithm>
#include <cassert>
#include <cstdio>
#include <limits>
#include <mutex>
#include <set>
#include <string>
#include <utility>

namespace {

// One row: op byte, status, house slot, protective, status reader, clock lane, token-slot keys, identity keys; then
// (step 3c) the replay's tag id, whether connect passes its own id, the apply bits, the coin taggers' outputs; then
// (RULE-A) who authorizes the op and the key records it reads before its authorizer; name. Every row that isn't live
// is NONE, FIXED. Whether a mutual-fund output is the op's own (fFundOut): OP_FUND rows, house CLOSE and RECLAIM, set
// it. (OP-2) Each row's side of the gold-and-USD switch (sw) comes after its coin tag. Whether a pooled op gives up its
// id guard to a protective incomer (fIdGuardYields): OP_YIELD rows set it. (EC-1) Its part in its house's escrow
// (escrow, the ESC_* bits): OP_ESC and OP_FUND rows give it after the name; every other row has none. (Block cost,
// part 3) Its signature-check column (checks, an OpChecksFn below; ckNone on a row that isn't live) comes right after
// the name in every row, its base walk units (nBaseWalkUnits: the fixed walk units BlockWalkMeter charges each op of
// the row; 0 on a row that isn't live) right after that, and its walk units a tranche (nTrancheWalkUnits: charged for
// each of its house's escrow tranches as the block found them, on the rows whose checks walk them; 0 on every other
// row) right after the base, and its walk units a KiB (nKiBWalkUnits: charged for each KiB of the tx's weight / 4, on
// the rows whose work grows with what the tx carries; 0 on every other row) right after that.
#define OP_ROW(nOp, st, slot, prot, fReader, fClock, tk, id, tag, fTagLive, apply, coin, sw, flds, nfixed, auth, keys, \
               name, ck, base, tr, kib, fFund, fYield, esc) \
    {nOp, OpStatus::st, OpSlot::slot, OpProtect::prot, fReader, fClock, OpTokenKeys::tk, OpIdKeys::id, \
     OpTagId::tag, fTagLive, apply, OpCoinTag::coin, OpSwitch::sw, flds, OpFieldCount(flds), nfixed, OpAuth::auth, \
     OpAuthKeys::keys, name, fFund, fYield, esc, ck, base, tr, kib}
#define OP(nOp, st, slot, prot, fReader, fClock, tk, id, tag, fTagLive, apply, coin, sw, flds, nfixed, auth, keys, name, \
           ck, base, tr, kib) \
    OP_ROW(nOp, st, slot, prot, fReader, fClock, tk, id, tag, fTagLive, apply, coin, sw, flds, nfixed, auth, keys, name, \
           ck, base, tr, kib, false, false, 0)
#define OP_FUND(nOp, st, slot, prot, fReader, fClock, tk, id, tag, fTagLive, apply, coin, sw, flds, nfixed, auth, keys, \
                name, ck, base, tr, kib, esc) \
    OP_ROW(nOp, st, slot, prot, fReader, fClock, tk, id, tag, fTagLive, apply, coin, sw, flds, nfixed, auth, keys, name, \
           ck, base, tr, kib, true, false, esc)
#define OP_YIELD(nOp, st, slot, prot, fReader, fClock, tk, id, tag, fTagLive, apply, coin, sw, flds, nfixed, auth, keys, \
                 name, ck, base, tr, kib) \
    OP_ROW(nOp, st, slot, prot, fReader, fClock, tk, id, tag, fTagLive, apply, coin, sw, flds, nfixed, auth, keys, name, \
           ck, base, tr, kib, false, true, 0)
#define OP_ESC(nOp, st, slot, prot, fReader, fClock, tk, id, tag, fTagLive, apply, coin, sw, flds, nfixed, auth, keys, \
               name, ck, base, tr, kib, esc) \
    OP_ROW(nOp, st, slot, prot, fReader, fClock, tk, id, tag, fTagLive, apply, coin, sw, flds, nfixed, auth, keys, name, \
           ck, base, tr, kib, false, false, esc)

// Block cost, part 3: the signature-check columns (OpChecksFn). An op whose checks verify a fixed number of signatures
// has ck<N>; one that verifies a list one by one decodes its payload as its checker does and counts what the payload
// carries: approvers (VerifyHouseApprovers verifies each), reserve proofs (VerifyReserveProofs, one each), discharge
// and token entries. block_cost_sigcheck_tests holds every live op's largest shape to its column.
uint64_t Verifies(uint64_t n) { return n * CHECKS_VERIFY; }
template <uint64_t N>
uint64_t ChecksFixed(const CTransaction&) { return Verifies(N); }
constexpr OpChecksFn ckNone = nullptr;
constexpr OpChecksFn ck0 = &ChecksFixed<0>;
constexpr OpChecksFn ck1 = &ChecksFixed<1>;
constexpr OpChecksFn ck2 = &ChecksFixed<2>;   // bill ISSUE (drawer, acceptor); note DEMAND (holder, pre-auth);
                                              // deposit PROTEST (holder, pre-auth); token CREATE_V2 (issuer, freeze key)
                                              // and ROTATE_ISSUER (issuer, new key)
constexpr OpChecksFn ck3 = &ChecksFixed<3>;   // token ROTATE_FREEZE (issuer, freeze key, new key)

// Each founding partner's signature (REGISTER, REGISTER_MO)
uint64_t ckHouseRegister(const CTransaction& tx)
{
    HouseRegister p;
    uint8_t nFlags = 0;
    if (!DecodeHouseRegisterAny(tx, p, nFlags))
        return 0;
    return Verifies(std::max(p.vPartnerPubKey.size(), p.vPartnerSig.size()));
}
// The new partner's signature and the approvers
uint64_t ckHouseAdmit(const CTransaction& tx)
{
    HouseAdmit p;
    return DecodeHousePayload(tx.vchHousePayload, p) ? Verifies(1 + p.vApproverSig.size()) : 0;
}
// The partner's signature (a voluntary exit), or the approvers (an expulsion)
uint64_t ckHouseExit(const CTransaction& tx)
{
    HouseExit p;
    return DecodeHousePayload(tx.vchHousePayload, p) ? Verifies(1 + p.vApproverSig.size()) : 0;
}
uint64_t ckHouseWinddown(const CTransaction& tx)
{
    HouseWinddown p;
    return DecodeHousePayload(tx.vchHousePayload, p) ? Verifies(p.vApproverSig.size()) : 0;
}
uint64_t ckHouseAttest(const CTransaction& tx)
{
    HouseAttest p;
    return DecodeHousePayload(tx.vchHousePayload, p) ? Verifies(p.vApproverSig.size() + p.vProofs.size()) : 0;
}
uint64_t ckHouseDefer(const CTransaction& tx)
{
    HouseDefer p;
    return DecodeHousePayload(tx.vchHousePayload, p) ? Verifies(p.vApproverSig.size()) : 0;
}
uint64_t ckHouseRelease(const CTransaction& tx)
{
    HouseRelease p;
    return DecodeHousePayload(tx.vchHousePayload, p) ? Verifies(p.vApproverSig.size()) : 0;
}
// MEMBER_ADD, MEMBER_REMOVE, MEMBER_PURGE (the member keys are records, not signatures)
uint64_t ckHouseMember(const CTransaction& tx)
{
    HouseMemberOp p;
    return DecodeHousePayload(tx.vchHousePayload, p) ? Verifies(p.vApproverSig.size()) : 0;
}
// A POST's rate-key signature, or a SETKEY's approvers
uint64_t ckHouseRate(const CTransaction& tx)
{
    HouseRate p;
    return DecodeHousePayload(tx.vchHousePayload, p) ? Verifies(1 + p.vApproverSig.size()) : 0;
}
uint64_t ckHouseCharter(const CTransaction& tx)
{
    HouseCharter p;
    return DecodeHousePayload(tx.vchHousePayload, p) ? Verifies(p.vApproverSig.size()) : 0;
}
// The approvers (the address's signature is kept, not verified)
uint64_t ckHouseVault(const CTransaction& tx)
{
    HouseVault p;
    return DecodeHousePayload(tx.vchHousePayload, p) ? Verifies(p.vApproverSig.size()) : 0;
}
// The endorsement's and the seller's signatures, the approvers and the reserve proofs
uint64_t ckBillDiscount(const CTransaction& tx)
{
    BillDiscount p;
    return DecodeBillPayload(tx.vchBillPayload, p) ? Verifies(2 + p.vApproverSig.size() + p.vReserveProofs.size()) : 0;
}
uint64_t ckBillHClaim(const CTransaction& tx)
{
    BillHClaim p;
    return DecodeBillPayload(tx.vchBillPayload, p) ? Verifies(p.vApproverSig.size()) : 0;
}
uint64_t ckNoteMint(const CTransaction& tx)
{
    NoteMint p;
    return DecodeNotePayload(tx.vchNotePayload, p) ? Verifies(p.vApproverSig.size() + p.vReserveProofs.size()) : 0;
}
// The holder's signature (a plain redeem) or the house's, and each discharge entry's pre-authorization
uint64_t ckNoteRedeem(const CTransaction& tx)
{
    NoteRedeem p;
    return DecodeNotePayload(tx.vchNotePayload, p) ? Verifies(1 + p.vDischarge.size()) : 0;
}
// The holder's signature and the approvers
uint64_t ckNoteLock(const CTransaction& tx)
{
    NoteLock p;
    return DecodeNotePayload(tx.vchNotePayload, p) ? Verifies(1 + p.vApproverSig.size()) : 0;
}
uint64_t ckNoteUnlock(const CTransaction& tx)
{
    NoteUnlock p;
    return DecodeNotePayload(tx.vchNotePayload, p) ? Verifies(p.vApproverSig.size()) : 0;
}
// The approvers (the keyset's keys are records, not signatures)
uint64_t ckTokenKeyset(const CTransaction& tx)
{
    NoteTokenKeyset p;
    return DecodeNotePayload(tx.vchNotePayload, p) ? Verifies(p.vApproverSig.size()) : 0;
}
// Each entry: the holder's signature under B_ - Y (a point subtraction and a verify) and the mint's DLEQ; and the
// claim's hash-to-curve tries at its block budget
uint64_t ckTokenClaim(const CTransaction& tx)
{
    NoteTokenClaim p;
    if (!DecodeNotePayload(tx.vchNotePayload, p))
        return 0;
    const uint64_t n = p.vEntry.size();
    return n * (CHECKS_VERIFY + CHECKS_POINT_SUB + CHECKS_DLEQ) +
           (uint64_t)TokenClaimBlockTryBudget(p.vEntry.size()) * CHECKS_CURVE_TRY;
}
uint64_t ckDepositOriginate(const CTransaction& tx)
{
    DepositOriginate p;
    return DecodeDepositPayload(tx.vchDepositPayload, p) ? Verifies(p.vApproverSig.size()) : 0;
}
// The house's signature, and each entry's pre-authorization
uint64_t ckDepositDischarge(const CTransaction& tx)
{
    DepositDischarge p;
    return DecodeDepositPayload(tx.vchDepositPayload, p) ? Verifies(1 + p.vEntries.size()) : 0;
}
// The creator's signature and the approvers
uint64_t ckPoolCreate(const CTransaction& tx)
{
    PoolCreate p;
    return DecodePoolPayload(tx.vchPoolPayload, p) ? Verifies(1 + p.vApproverSig.size()) : 0;
}
// The trigger partner's signature (an insolvent house), or the approvers
uint64_t ckPoolRetire(const CTransaction& tx)
{
    PoolRetire p;
    return DecodePoolPayload(tx.vchPoolPayload, p) ? Verifies(1 + p.vApproverSig.size()) : 0;
}
// The two presenters' signatures and both houses' approvers
uint64_t ckSettleExchange(const CTransaction& tx)
{
    SettleExchange p;
    return DecodeSettlePayload(tx.vchSettlePayload, p)
               ? Verifies(2 + p.vApproverSigA.size() + p.vApproverSigB.size()) : 0;
}
// Each house's presenter signature and approvers
uint64_t ckSettleNet(const CTransaction& tx)
{
    SettleNet p;
    if (!DecodeSettlePayload(tx.vchSettlePayload, p))
        return 0;
    uint64_t n = p.vPresentSig.size();
    for (const std::vector<std::vector<unsigned char>>& v : p.vApproverSig)
        n += v.size();
    return Verifies(n);
}

template <size_t N>
constexpr uint8_t OpFieldCount(const OpField (&)[N])
{
    return (uint8_t)(N - 1);   // the list's end marker isn't a field
}
#define OP_FIELDS_END {nullptr, 0, 0}
constexpr OpField kfNone[] = {OP_FIELDS_END};

// The apply bits, short (consensus_ops.h).
constexpr uint16_t BN = APPLY_BILL_NEW, BS = APPLY_BILL_SET, HN = APPLY_HOUSE_NEW, HS = APPLY_HOUSE_SET,
                   MB = APPLY_MEMBERS, TK = APPLY_TOKEN, RT = APPLY_RATE, UN = APPLY_UNITS, PL = APPLY_POOL,
                   CL = APPLY_CAPS_LOG, CO = APPLY_COINS_ONLY;
// The escrow bits, short (consensus_ops.h).
constexpr uint8_t E_SP = ESC_SPENDS, E_FS = ESC_FROM_SWITCH, E_PR = ESC_PRUNE, E_AC = ESC_ADD_CHANGE,
                  E_AR = ESC_ADD_RESERVE, E_MG = ESC_MERGE, E_PG = ESC_PLEDGE;

/** Version 11, bills (op field nBillOp). DISCOUNT, RECOURSE and the house ops 7-11 mutate a CHouse, so they take its
 * slot; each carries the house id at bytes 4..8 (the leading-8 contract), a pure memcpy, because resolving the owner
 * from BillDB would put an unpriced read in every guard scan and go stale under reorg. A RECOURSE names the op-8 house
 * there, any other RECOURSE names 0 and so takes no slot. The house ops 7-11 are protective, and at the house slot
 * RECOURSE is when it names a house. At the bill id the drawee's RETIRE, the holder's CLAIM and every RECOURSE are
 * protective too (they take no house slot, so only the bill-id guard reads them), and a pooled ENDORSE or DISCOUNT
 * yields the bill id to them. Every bill op but ISSUE has the raw-id identity key. A crash replay finds a bill id only on ISSUE's,
 * ENDORSE's and DISCOUNT's tagged outputs: ops 6-12 stamp no bill id (RECOURSE and ops 10 and 11 tag only a house
 * escrow output, ops 7-9 and TITLE_RELEASE nothing), so their tagId is NONE. */
// Each live bill op's variable-length payload fields and the bounds CheckBillTransactionShape enforces (OpField).
constexpr OpField kfBillIssue[] = {{"vchEncryptedBody", 1, MAX_BILL_BODY_BYTES}, {"vchDrawerPubKey", 33, 33},
                                   {"vchAcceptorPubKey", 33, 33}, {"vchHolderPubKey", 33, 33},
                                   {"vchDrawerSig", 0, OP_FIELD_CAP}, {"vchAcceptorSig", 0, OP_FIELD_CAP}, OP_FIELDS_END};
constexpr OpField kfBillEndorse[] = {{"endorsement.vchFrom", 33, 33}, {"endorsement.vchTo", 33, 33},
                                     {"endorsement.vchSig", 0, OP_FIELD_CAP}, OP_FIELDS_END};
constexpr OpField kfBillRetire[] = {{"vchAcceptorSig", 0, OP_FIELD_CAP}, OP_FIELDS_END};
constexpr OpField kfBillClaim[] = {{"vchHolderSig", 0, OP_FIELD_CAP}, OP_FIELDS_END};
// A canonical signature (strict DER, low S, no sighash byte) is 8 to 71 bytes: 72 needs a high S.
constexpr OpField kfBillDiscount[] = {{"vUnits", 1, MAX_NOTE_OUTPUTS}, {"vchCustodyPubKey", 33, 33},
                                      {"vReserveProofs", 0, MAX_ATTEST_PROOFS}, {"proof.vchPubKey", 33, 33},
                                      {"proof.vchSig", 8, 71}, {"endorsement.vchFrom", 33, 33},
                                      {"endorsement.vchTo", 33, 33}, {"endorsement.vchSig", 8, 71},
                                      {"vchSellerSig", 8, 71}, {"approvers", 1, MAX_HOUSE_PARTNERS},
                                      {"approver.sig", 8, 71}, OP_FIELDS_END};
constexpr OpField kfBillRecourse[] = {{"vchPayerPubKey", 33, 33}, {"vchPrevHolderPubKey", 33, 33}, {"vchPayerSig", 8, 71},
                                      OP_FIELDS_END};
constexpr OpField kfBillAcceptorSig[] = {{"vchAcceptorSig", 8, 71}, OP_FIELDS_END};
constexpr OpField kfBillHClaim[] = {{"approvers", 1, MAX_HOUSE_PARTNERS}, {"approver.sig", 8, 71}, OP_FIELDS_END};

constexpr OpRule kBill[] = {
    OP(0,  UNKNOWN, NONE,  NO,                   false, false, NONE, BILL_ID,    NONE,        false, 0,        NONE, NONE, kfNone, 0,             NONE,    FIXED,     "", ckNone, 0, 0, 0),
    OP(1,  LIVE,    NONE,  NO,                   false, false, NONE, BILL_ISSUE, NEW,         true,  BN,       NONE, NONE, kfBillIssue, 26,       SCRIPT,  FIXED,     "ISSUE", ck2, 148, 0, 0),
    OP_YIELD(2,  LIVE,    NONE,  NO,                   false, false, NONE, BILL_ID,    DECODED,     false, BS,       NONE, NONE, kfBillEndorse, 11,     NONE,    FIXED,     "ENDORSE", ck1, 114, 0, 0),
    OP(3,  LIVE,    NONE,  YES,                  false, false, NONE, BILL_ID,    NONE,        false, BS,       NONE, NONE, kfBillRetire, 13,      PAYLOAD, FIXED,     "RETIRE", ck1, 147, 0, 0),
    OP(4,  LIVE,    NONE,  YES,                  false, false, NONE, BILL_ID,    NONE,        false, BS,       NONE, NONE, kfBillClaim, 5,        PAYLOAD, FIXED,     "CLAIM", ck1, 63, 0, 0),
    OP_YIELD(5,  LIVE,    BYTE4, NO,                   false, false, NONE, BILL_ID,    LEADING_U32, false, BS|HS|CL, NONE, NONE, kfBillDiscount, 83,    PAYLOAD, FIXED,     "DISCOUNT", ckBillDiscount, 1219, 3, 0),
    OP_ESC(6,  LIVE,    BYTE4, RECOURSE_NAMES_HOUSE, false, false, NONE, BILL_ID,    NONE,        false, BS|HS,    NONE, NONE, kfBillRecourse, 28,    PAYLOAD, FIXED,     "RECOURSE", ck1, 154, 0, 0, E_AR),
    OP(7,  LIVE,    BYTE4, YES,                  false, false, NONE, BILL_ID,    NONE,        false, BS|HS,    NONE, NONE, kfBillAcceptorSig, 53, PAYLOAD, FIXED,     "HRETIRE", ck1, 191, 0, 0),
    OP(8,  LIVE,    BYTE4, YES,                  false, false, NONE, BILL_ID,    NONE,        false, BS|HS,    NONE, NONE, kfBillHClaim, 46,      PAYLOAD, FIXED,     "HCLAIM", ckBillHClaim, 255, 0, 0),
    OP(9,  LIVE,    BYTE4, YES,                  false, false, NONE, BILL_ID,    NONE,        false, BS|HS,    NONE, NONE, kfBillAcceptorSig, 69, PAYLOAD, FIXED,     "HRETIRE_NOTES", ck1, 179, 0, 0),
    OP_ESC(10, LIVE,    BYTE4, YES,                  false, false, NONE, BILL_ID,    NONE,        false, BS|HS,    NONE, NONE, kfBillAcceptorSig, 69, PAYLOAD, FIXED,     "HRETIRE_ESCROW", ck1, 221, 0, 0, E_AR),
    OP_ESC(11, LIVE,    BYTE4, YES,                  false, false, NONE, BILL_ID,    NONE,        false, BS|HS,    NONE, NONE, kfNone, 44,            NONE,    FIXED,     "HCLAIM_ESCROW", ck0, 149, 0, 0, E_AR),
    OP_YIELD(12, LIVE,    NONE,  NO,                   false, false, NONE, BILL_ID,    NONE,        false, BS,       NONE, NONE, kfNone, 8,             NONE,    FIXED,     "TITLE_RELEASE", ck0, 100, 0, 0),
};
constexpr OpRule kBillDefault = OP(0, UNKNOWN, NONE, NO, false, false, NONE, BILL_ID, LEADING_U32, false, 0, NONE, NONE, kfNone, 0, NONE, FIXED, "", ckNone, 0, 0, 0);

/** Version 12, houses (nHouseOp). Every house op but the register, member and rate ops and ESCROW_MERGE
 * (D-2026-12-02-1) takes the house's slot, the id leading the payload (IsHouseSlotOp, which answers for other callers
 * too and which the table must agree with) - unknown and retired bytes included: Check*TransactionShape refuses those
 * before any slot matters.
 * DEFER and CLOSE are protective, and RECLAIM is at an insolvent house (the partners' residual settle). ATTEST rides
 * the clock lane. The register ops have the house-id and class-id identity keys. VAULT (D-2026-12-23-3, from the gold
 * and USD switch) has CHARTER's traits: the house's slot, its units records. */
// Each live house op's variable-length fields and the bounds CheckHouseTransactionShape enforces. A signature that only
// connect verifies (TOPUP's, ADMIT's new partner's, REGISTER's partners', EXIT's own) is bounded by the payload cap alone.
constexpr OpField kfHouseRegister[] = {{"strClassID", 1, MAX_HOUSE_CLASS_ID_BYTES}, {"vchRedemptionDestPK", 33, 33},
                                       {"partners", 2, MAX_HOUSE_PARTNERS},   // a multi-partner house; a solo one has 1
                                       {"partner.pubkey", 33, 33}, {"partner.sig", 0, OP_FIELD_CAP}, OP_FIELDS_END};
constexpr OpField kfHouseTopup[] = {{"vchSig", 0, OP_FIELD_CAP}, OP_FIELDS_END};
constexpr OpField kfHouseAdmit[] = {{"vchNewPubKey", 33, 33}, {"vchNewSig", 0, OP_FIELD_CAP},
                                    {"approvers", 1, MAX_HOUSE_PARTNERS}, {"approver.sig", 1, 80}, OP_FIELDS_END};
constexpr OpField kfHouseExit[] = {{"VOL:vchPartnerSig", 1, OP_FIELD_CAP}, {"EXPEL:approvers", 1, MAX_HOUSE_PARTNERS},
                                   {"EXPEL:approver.sig", 1, 80}, OP_FIELDS_END};
constexpr OpField kfHouseApprovers[] = {{"approvers", 1, MAX_HOUSE_PARTNERS}, {"approver.sig", 1, 80}, OP_FIELDS_END};
constexpr OpField kfHouseReclaim[] = {{"vchSig", 1, 80}, OP_FIELDS_END};
constexpr OpField kfHouseAttest[] = {{"vProofs", 0, MAX_ATTEST_PROOFS}, {"proof.vchPubKey", 33, 33}, {"proof.vchSig", 1, 80},
                                     {"approvers", 1, MAX_HOUSE_PARTNERS}, {"approver.sig", 1, 80}, OP_FIELDS_END};
constexpr OpField kfHouseMember[] = {{"members", 1, MAX_HOUSE_MEMBER_BATCH}, {"approvers", 1, MAX_HOUSE_PARTNERS},
                                     {"approver.sig", 1, 80}, OP_FIELDS_END};
constexpr OpField kfHouseRate[] = {{"POST:vchRateSig", 1, 73}, {"SETKEY:vchRatePubKey", 33, 33},
                                   {"SETKEY:approvers", 1, MAX_HOUSE_PARTNERS}, {"SETKEY:approver.sig", 1, 80}, OP_FIELDS_END};
constexpr OpField kfHouseCharter[] = {{"ETH:vchContract", 20, 20}, {"NATIVE:vchContract", 32, 32},
                                      {"approvers", 1, MAX_HOUSE_PARTNERS}, {"approver.sig", 1, 80}, OP_FIELDS_END};
constexpr OpField kfHouseVault[] = {{"vchAddress", 20, 20}, {"vchAddressSig", 0, MAX_HOUSE_VAULT_SIG},
                                    {"approvers", 1, MAX_HOUSE_PARTNERS}, {"approver.sig", 1, 80}, OP_FIELDS_END};

constexpr OpRule kHouse[] = {
    OP(0,  UNKNOWN, BYTE0, NO,                false, false, NONE, NONE,           NONE,    false, 0,     NONE, NONE, kfNone, 0,            NONE,    FIXED,              "", ckNone, 0, 0, 0),
    OP_ESC(1,  LIVE,    NONE,  NO,                false, false, NONE, HOUSE_REGISTER, NEW,     true,  HN,    HOUSE_PLEDGES, NONE, kfHouseRegister, 18,  SCRIPT,  FIXED,     "REGISTER", ckHouseRegister, 65, 0, 111, E_PG),
    OP_ESC(2,  LIVE,    BYTE0, NO,                false, false, NONE, NONE,           DECODED, true,  HS,    HOUSE_VOUT0, NONE, kfHouseTopup, 21,     PAYLOAD, FIXED,       "TOPUP", ck1, 104, 0, 0, E_PG),
    OP_ESC(3,  LIVE,    BYTE0, NO,                false, false, NONE, NONE,           DECODED, true,  HS,    HOUSE_VOUT0, NONE, kfHouseAdmit, 12,     NONE,    FIXED,       "ADMIT", ckHouseAdmit, 119, 0, 0, E_PG),
    OP(4,  LIVE,    BYTE0, NO,                false, false, NONE, NONE,           NONE,    false, HS|CL, NONE, NONE, kfHouseExit, 11,      PAYLOAD, FIXED,              "EXIT", ckHouseExit, 180, 3, 0),
    OP_ESC(5,  LIVE,    BYTE0, NO,                false, false, NONE, NONE,           NONE,    false, HS,    NONE, NONE, kfHouseApprovers, 6,  PAYLOAD, FIXED,              "WINDDOWN", ckHouseWinddown, 122, 0, 0, E_SP | E_FS | E_PR),
    OP_FUND(6, LIVE, BYTE0, RECLAIM_INSOLVENT, false, false, NONE, NONE,          NONE,    false, HS|CL, NONE, NONE, kfHouseReclaim, 9,    PAYLOAD, FIXED,              "RECLAIM", ck1, 153, 3, 0, E_SP | E_PR),
    OP(7,  LIVE,    BYTE0, NO,                false, true,  NONE, NONE,           NONE,    false, HS,    NONE, NONE, kfHouseAttest, 62,    PAYLOAD, FIXED,              "ATTEST", ckHouseAttest, 1584, 0, 0),
    OP_ESC(8,  LIVE,    BYTE0, YES,               false, false, NONE, NONE,           DECODED, true,  HS,    HOUSE_VOUT0, NONE, kfHouseApprovers, 20, PAYLOAD, FIXED,       "DEFER", ckHouseDefer, 532, 0, 0, E_AR),
    OP(9,  RETIRED, BYTE0, NO,                false, false, NONE, NONE,           NONE,    false, 0,     NONE, NONE, kfNone, 0,            NONE,    FIXED,              "RETIRED_RENEW", ckNone, 0, 0, 0),
    OP_ESC(10, LIVE,    BYTE0, NO,                false, false, NONE, NONE,           NONE,    false, HS,    NONE, NONE, kfHouseApprovers, 6,  PAYLOAD, FIXED,              "RELEASE", ckHouseRelease, 125, 0, 0, E_SP | E_PR),
    OP_ESC(11, LIVE,    NONE,  NO,                false, false, NONE, HOUSE_REGISTER, NEW,     true,  HN,    HOUSE_PLEDGES, NONE, kfHouseRegister, 19,  SCRIPT,  FIXED,     "REGISTER_MO", ckHouseRegister, 73, 0, 98, E_PG),
    OP(12, LIVE,    NONE,  NO,                false, false, NONE, NONE,           NONE,    false, MB,    NONE, NONE, kfHouseMember, 12,    PAYLOAD, FIXED,              "MEMBER_ADD", ckHouseMember, 99, 0, 194),
    OP(13, LIVE,    NONE,  NO,                false, false, NONE, NONE,           NONE,    false, MB,    NONE, NONE, kfHouseMember, 12,    PAYLOAD, FIXED,              "MEMBER_REMOVE", ckHouseMember, 52, 0, 237),
    OP(14, LIVE,    NONE,  NO,                false, false, NONE, NONE,           NONE,    false, MB,    NONE, NONE, kfHouseMember, 12,    PAYLOAD, FIXED,              "MEMBER_PURGE", ckHouseMember, 25, 0, 237),
    OP_FUND(15, LIVE, BYTE0, YES,             false, false, NONE, NONE,           NONE,    false, HS,    NONE, NONE, kfNone, 4,            NONE,    FIXED,              "CLOSE", ck0, 0, 0, 0, E_SP | E_PR),
    OP(16, RETIRED, BYTE0, NO,                false, false, NONE, NONE,           NONE,    false, 0,     NONE, NONE, kfNone, 0,            NONE,    FIXED,              "RETIRED_TILL", ckNone, 0, 0, 0),
    OP(17, RETIRED, BYTE0, NO,                false, false, NONE, NONE,           NONE,    false, 0,     NONE, NONE, kfNone, 0,            NONE,    FIXED,              "RETIRED_EQUITY", ckNone, 0, 0, 0),
    OP(18, RETIRED, BYTE0, NO,                false, false, NONE, NONE,           NONE,    false, 0,     NONE, NONE, kfNone, 0,            NONE,    FIXED,              "RETIRED_TILL_DECLARE", ckNone, 0, 0, 0),
    OP(19, LIVE,    NONE,  NO,                false, false, NONE, NONE,           NONE,    false, RT,    NONE, SUBKIND, kfHouseRate, 65,      PAYLOAD, FIXED,              "RATE", ckHouseRate, 1393, 0, 0),
    OP(20, LIVE,    BYTE0, NO,                false, false, NONE, NONE,           NONE,    false, HS|UN, NONE, SUBKIND, kfHouseCharter, 78,   PAYLOAD, FIXED,              "CHARTER", ckHouseCharter, 318, 0, 0),
    OP_ESC(21, LIVE,    NONE,  NO,                false, false, NONE, NONE,           DECODED, true,  HS,    HOUSE_VOUT0, NONE, kfNone, 5,            NONE,    FIXED,       "ESCROW_MERGE", ck0, 167, 0, 0, E_SP | E_MG),   // no slot
    OP(22, LIVE,    BYTE0, NO,                false, false, NONE, NONE,           NONE,    false, HS|UN, NONE, FROM, kfHouseVault, 61,     PAYLOAD, FIXED,              "VAULT", ckHouseVault, 588, 0, 0),
};
constexpr OpRule kHouseDefault = OP(0, UNKNOWN, BYTE0, NO, false, false, NONE, NONE, NONE, false, 0, NONE, NONE, kfNone, 0, NONE, FIXED, "", ckNone, 0, 0, 0);

/** Version 13, notes and the note-version token ops (nNoteOp). The ops that write the CHouse take its slot: MINT,
 * REDEEM, CLAIM, PROTEST (the protest fields), LOCK and UNLOCK (nTokenUnits), the token COLLECT, the failed-house
 * CLAIM_COLLECT, and the swap ops that move the house's position. DEMAND does not (it re-issues coins and writes nothing onto the house), but it reads the
 * house's status. A token CLAIM takes no slot (its totals are added at the block's end, so any number of holders claim
 * in one block), nor does a failed-house claim registration (CLAIM_REGISTER, D-2026-12-24-4: its record is new, and
 * its count is added at the block's end; it reads the confirmed house, so it is no status reader). Protective: PROTEST,
 * CLAIM, the token COLLECT, CLAIM_COLLECT, SWAP_PAY, SWAP_PROTEST, SWAP_CLAIM, and a REDEEM as the pre-authorised
 * DISCHARGE. A pooled SWAP_EXPIRE (it only fixes the bid) yields its swap lock to a protective swap op. The clock lane:
 * REDEEM, DEMAND, PROTEST, CLAIM, the token holders' turn (CLAIM, COLLECT), every swap op (deadline, pay window,
 * claim), CLAIM_REGISTER (the claim window) and CLAIM_COLLECT (the collection wait). */
// Notes: CheckNoteTransactionShape's bounds. A REDEEM, DEMAND or DISCHARGE in its fullest form (pre-authorized, with
// token choices) carries every field its other forms bound. A token claim's scripts must be standard payable ones
// (P2WPKH 22 bytes to P2WSH 34). TOKEN_POST bounds its issued and spent lists by their total.
constexpr OpField kfNoteMint[] = {{"vUnits", 1, MAX_NOTE_OUTPUTS}, {"vReserveProofs", 0, MAX_ATTEST_PROOFS},
                                  {"proof.vchPubKey", 33, 33}, {"proof.vchSig", 1, 80},
                                  {"approvers", 1, MAX_HOUSE_PARTNERS}, {"approver.sig", 1, 80}, OP_FIELDS_END};
constexpr OpField kfNoteTransfer[] = {{"vUnits", 1, MAX_NOTE_OUTPUTS}, {"vchSenderPubKey", 33, 33},
                                      {"vchSenderSig", 1, 80}, OP_FIELDS_END};
constexpr OpField kfNoteRedeem[] = {{"vchHolderPubKey", 33, 33}, {"vchHolderSig", 1, 80},
                                    {"vDischarge", 1, MAX_NOTE_DISCHARGE_ENTRIES}, {"entry.vchHolderPubKey", 33, 33},
                                    {"entry.vPreAuthUnits", 1, MAX_NOTE_OUTPUTS},
                                    {"entry.vchPayoutScript", 1, MAX_NOTE_PAYOUT_SCRIPT}, {"entry.vchPreAuthSig", 1, 80},
                                    {"choice.vTokenID", 1, MAX_DEMAND_CHOICE_TOKENS}, OP_FIELDS_END};
constexpr OpField kfNoteLock[] = {{"vChangeUnits", 0, MAX_NOTE_OUTPUTS}, {"vchHolderPubKey", 33, 33},
                                  {"vchHolderSig", 1, 80}, {"approvers", 1, MAX_HOUSE_PARTNERS}, {"approver.sig", 1, 80},
                                  OP_FIELDS_END};
constexpr OpField kfNoteUnlock[] = {{"vUnits", 1, MAX_NOTE_OUTPUTS}, {"approvers", 1, MAX_HOUSE_PARTNERS},
                                    {"approver.sig", 1, 80}, OP_FIELDS_END};
constexpr OpField kfHolderKeySig[] = {{"vchHolderPubKey", 33, 33}, {"vchHolderSig", 1, 80}, OP_FIELDS_END};
constexpr OpField kfNoteDemand[] = {{"vUnits", 1, MAX_NOTE_OUTPUTS}, {"vchHolderPubKey", 33, 33}, {"vchHolderSig", 1, 80},
                                    {"vchPayoutScript", 1, MAX_NOTE_PAYOUT_SCRIPT}, {"vchPreAuthSig", 1, 80},
                                    {"choice.vTokenID", 1, MAX_DEMAND_CHOICE_TOKENS}, OP_FIELDS_END};
constexpr OpField kfNoteProtest[] = {{"vUnits", 1, MAX_NOTE_OUTPUTS}, {"vchHolderPubKey", 33, 33}, {"vchHolderSig", 1, 80},
                                     OP_FIELDS_END};
constexpr OpField kfNoteTokenKeyset[] = {{"vchPostingPubKey", 33, 33}, {"vKey", 1, MAX_TOKEN_AMOUNT_EXP + 1},
                                         {"key.vchPubKey", 33, 33}, {"approvers", 1, MAX_HOUSE_PARTNERS},
                                         {"approver.sig", 1, 80}, OP_FIELDS_END};
constexpr OpField kfNoteTokenPost[] = {{"vIssued+vSpent", 1, MAX_TOKEN_POST_ENTRIES}, {"issued.vchB", 33, 33},
                                       {"vchSig", 1, 80}, OP_FIELDS_END};
constexpr OpField kfNoteTokenClaim[] = {{"vEntry", 1, MAX_TOKEN_CLAIM_ENTRIES}, {"entry.vchSecret", 1, MAX_TOKEN_SECRET_SIZE},
                                        {"entry.vchB", 33, 33}, {"entry.vchC", 33, 33}, {"entry.vchE", 32, 32},
                                        {"entry.vchS", 32, 32}, {"entry.vchPayoutScript", 22, MAX_TOKEN_PAYOUT_SCRIPT},
                                        {"entry.vchRelayerScript", 22, MAX_TOKEN_RELAYER_SCRIPT}, {"entry.vchSig", 1, 80},
                                        OP_FIELDS_END};
constexpr OpField kfNoteTokenCollect[] = {{"vY", 0, MAX_TOKEN_COLLECT_ENTRIES}, OP_FIELDS_END};
constexpr OpField kfNoteSwap[] = {{"vchHolderPubKey", 33, 33}, {"vchHolderSig", 1, 80}, {"vchContract", 20, 20},
                                  {"vchEthAddress", 20, 20}, {"vchPayoutScript", 1, 128}, OP_FIELDS_END};
constexpr OpField kfNoteSwapDone[] = {{"vchPreimage", 32, 32}, OP_FIELDS_END};

// A failed-house claim registration (note op 19, deposit op 8; the same payload, token.h): its scripts are ones a
// house can pay (P2WPKH 22 bytes to P2WSH 34); the relayer's is empty iff there is no fee.
constexpr OpField kfFailedClaimRegister[] = {{"vchHolderPubKey", 33, 33}, {"vchPayoutScript", 22, MAX_TOKEN_PAYOUT_SCRIPT},
                                             {"vchRelayerScript", 0, MAX_TOKEN_RELAYER_SCRIPT}, {"vchHolderSig", 1, 80},
                                             OP_FIELDS_END};
// A failed-house claim COLLECT (note op 20): the claim outpoints it pays, as TOKEN_COLLECT's Ys.
constexpr OpField kfFailedClaimCollect[] = {{"vClaim", 1, MAX_FAILED_CLAIM_COLLECT_ENTRIES}, OP_FIELDS_END};

constexpr OpRule kNote[] = {
    OP(0,  UNKNOWN, NONE,  NO,             false, false, NONE,   NONE,        NONE, false, 0,     NONE, NONE, kfNone, 0,             NONE,    FIXED,     "", ckNone, 0, 0, 0),
    OP(1,  LIVE,    BYTE0, NO,             false, false, NONE,   NONE,        NONE, false, HS|CL, NONE, NONE, kfNoteMint, 12,        PAYLOAD, FIXED,     "MINT", ckNoteMint, 1604, 3, 0),
    OP(2,  LIVE,    NONE,  NO,             false, false, NONE,   NONE,        NONE, false, CO,    NONE, NONE, kfNoteTransfer, 11,    PAYLOAD, FIXED,     "TRANSFER", ck1, 0, 0, 179),
    OP_ESC(3,  LIVE,    BYTE0, DISCHARGE_HOUSE_AUTH, false, true, NONE, NONE,     NONE, false, HS,    NONE, NONE, kfNoteRedeem, 18,      PAYLOAD, FIXED,     "REDEEM", ckNoteRedeem, 116, 0, 260, E_AC),
    OP(4,  LIVE,    BYTE0, NO,             false, false, NONE,   NONE,        NONE, false, HS,    NONE, NONE, kfNoteLock, 17,        PAYLOAD, FIXED,     "LOCK", ckNoteLock, 80, 0, 68),
    OP(5,  LIVE,    BYTE0, NO,             false, false, NONE,   NONE,        NONE, false, HS,    NONE, NONE, kfNoteUnlock, 7,       PAYLOAD, FIXED,     "UNLOCK", ckNoteUnlock, 56, 0, 109),
    OP_ESC(6,  LIVE,    BYTE0, YES,            false, true,  NONE,   NONE,        NONE, false, HS,    NONE, NONE, kfHolderKeySig, 7,     PAYLOAD, FIXED,     "CLAIM", ck1, 0, 0, 0, E_SP | E_PR | E_AC),
    OP(7,  LIVE,    NONE,  NO,             true,  true,  NONE,   NONE,        NONE, false, UN,    NONE, NONE, kfNoteDemand, 16,      PAYLOAD, FIXED,     "DEMAND", ck2, 0, 0, 204),
    OP(8,  LIVE,    BYTE0, YES,            false, true,  NONE,   NONE,        NONE, false, HS,    NONE, NONE, kfNoteProtest, 23,     PAYLOAD, FIXED,     "PROTEST", ck1, 68, 0, 89),
    OP(9,  LIVE,    NONE,  NO,             false, false, KEYSET, NONE,        NONE, false, TK,    NONE, NONE, kfNoteTokenKeyset, 8,  PAYLOAD, FIXED,     "TOKEN_KEYSET", ckTokenKeyset, 374, 0, 0),
    OP(10, LIVE,    NONE,  NO,             false, false, POST,   NONE,        NONE, false, TK,    NONE, NONE, kfNoteTokenPost, 15,   PAYLOAD, FIXED,     "TOKEN_POST", ck1, 0, 0, 293),
    OP(11, LIVE,    NONE,  NO,             false, true,  NONE,   TOKEN_CLAIM, NONE, false, TK|HS, NONE, NONE, kfNoteTokenClaim, 5,   BEARER,  FIXED,     "TOKEN_CLAIM", ckTokenClaim, 144, 0, 172),
    OP_ESC(12, LIVE,    BYTE0, YES,            false, true,  NONE,   NONE,        NONE, false, TK|HS, NONE, NONE, kfNoteTokenCollect, 6, NONE,    FIXED,     "TOKEN_COLLECT", ck0, 0, 0, 256, E_SP | E_PR | E_AC),
    OP(13, LIVE,    BYTE0, NO,             false, true,  NONE,   NONE,        NONE, false, HS|UN, NONE, NONE, kfNoteSwap, 65,        PAYLOAD, FIXED,     "SWAP", ck1, 322, 0, 0),
    OP(14, LIVE,    NONE,  NO,             false, true,  NONE,   NONE,        NONE, false, UN,    NONE, NONE, kfNoteSwapDone, 37,    NONE,    FIXED,     "SWAP_DONE", ck0, 48, 0, 0),
    OP(15, LIVE,    BYTE0, YES,            false, true,  NONE,   NONE,        NONE, false, HS|UN, NONE, NONE, kfNone, 45,            NONE,    FIXED,     "SWAP_PAY", ck0, 78, 0, 0),
    OP(16, LIVE,    BYTE0, YES,            false, true,  NONE,   NONE,        NONE, false, HS|UN, NONE, NONE, kfNone, 48,            NONE,    FIXED,     "SWAP_PROTEST", ck0, 95, 0, 0),
    OP_YIELD(17, LIVE,    NONE,  NO,             false, true,  NONE,   NONE,        NONE, false, UN,    NONE, NONE, kfNone, 44,            NONE,    FIXED,     "SWAP_EXPIRE", ck0, 48, 0, 0),
    OP_ESC(18, LIVE,    BYTE0, YES,            false, true,  NONE,   NONE,        NONE, false, HS|UN, NONE, NONE, kfNone, 37,            NONE,    FIXED,     "SWAP_CLAIM", ck0, 62, 0, 0, E_SP | E_PR | E_AC),
    OP(19, LIVE,    NONE,  NO,             false, true,  NONE,   NONE,        NONE, false, TK|HS, NONE, NONE, kfFailedClaimRegister, 10, PAYLOAD, FIXED,     "CLAIM_REGISTER", ck1, 132, 0, 0),
    OP_ESC(20, LIVE,    BYTE0, YES,            false, true,  NONE,   NONE,        NONE, false, TK|HS, NONE, NONE, kfFailedClaimCollect, 6, NONE,    FIXED,     "CLAIM_COLLECT", ck0, 0, 0, 285, E_SP | E_PR | E_AC),
};
constexpr OpRule kNoteDefault = OP(0, UNKNOWN, NONE, NO, false, false, NONE, NONE, NONE, false, 0, NONE, NONE, kfNone, 0, NONE, FIXED, "", ckNone, 0, 0, 0);

/** Version 14, term deposits (nDepositOp). ORIGINATE, WITHDRAW, CLAIM, PROTEST and DISCHARGE take the house's slot;
 * DEMAND reads its status (as the note DEMAND). PROTEST, DISCHARGE and CLAIM are protective. CLAIM_REGISTER takes no
 * slot, as the note one. Every op but ORIGINATE and TRANSFER rides the clock lane. */
// Term deposits: CheckDepositTransactionShape's bounds. ORIGINATE's approvers and PROTEST's copies of its demand's
// payout script and pre-auth signature have no bound but the payload cap (connect reads them against the house and
// the demand).
constexpr OpField kfDepositOriginate[] = {{"receipts", 1, MAX_DEPOSIT_OUTPUTS}, {"approvers", 1, OP_FIELD_CAP},
                                          {"approver.sig", 1, 80}, OP_FIELDS_END};
constexpr OpField kfDepositTransfer[] = {{"vchSenderPubKey", 33, 33}, {"vchSenderSig", 1, 80}, OP_FIELDS_END};
constexpr OpField kfDepositDemand[] = {{"vchHolderPubKey", 33, 33}, {"vchPayoutScript", 1, 128}, {"vchPreAuthSig", 1, 80},
                                       {"choice.vTokenID", 1, MAX_DEMAND_CHOICE_TOKENS}, OP_FIELDS_END};
constexpr OpField kfDepositProtest[] = {{"vchHolderPubKey", 33, 33}, {"vchPayoutScript", 1, 128},
                                        {"vchPreAuthSig", 1, 80}, {"vchHolderSig", 1, 80},
                                        {"choice.vTokenID", 1, MAX_DEMAND_CHOICE_TOKENS}, OP_FIELDS_END};
constexpr OpField kfDepositDischarge[] = {{"vEntries", 1, MAX_DEPOSIT_DISCHARGE_ENTRIES}, {"entry.vchHolderPubKey", 33, 33},
                                          {"entry.vchPayoutScript", 1, 128}, {"entry.vchPreAuthSig", 1, 80},
                                          {"vchHousePubKey", 33, 33}, {"vchHouseSig", 1, 80},
                                          {"choice.vTokenID", 1, MAX_DEMAND_CHOICE_TOKENS}, OP_FIELDS_END};

constexpr OpRule kDeposit[] = {
    OP(0, UNKNOWN, NONE,  NO,  false, false, NONE, NONE, NONE, false, 0,     NONE, NONE, kfNone, 0,              NONE,    FIXED,                     "", ckNone, 0, 0, 0),
    OP(1, LIVE,    BYTE0, NO,  false, false, NONE, NONE, NONE, false, HS|CL, DEPOSIT_RECEIPTS, NONE, kfDepositOriginate, 9,  PAYLOAD, FIXED,         "ORIGINATE", ckDepositOriginate, 614, 3, 0),
    OP(2, LIVE,    NONE,  NO,  false, false, NONE, NONE, NONE, false, CO,    DEPOSIT_VOUT0, NONE, kfDepositTransfer, 26,  PAYLOAD, FIXED,            "TRANSFER", ck1, 112, 0, 0),
    OP(3, LIVE,    BYTE0, NO,  false, true,  NONE, NONE, NONE, false, HS,    NONE, NONE, kfHolderKeySig, 14,     PAYLOAD, FIXED,                     "WITHDRAW", ck1, 141, 0, 0),
    OP_ESC(4, LIVE,    BYTE0, YES, false, true,  NONE, NONE, NONE, false, HS,    DEPOSIT_ESCROW_VOUT1, NONE, kfHolderKeySig, 7,      PAYLOAD, FIXED,     "CLAIM", ck1, 0, 0, 0, E_SP | E_PR | E_AC),
    OP(5, LIVE,    NONE,  NO,  true,  true,  NONE, NONE, NONE, false, UN,    DEPOSIT_VOUT0, NONE, kfDepositDemand, 29,    NONE,    FIXED,            "DEMAND", ck1, 172, 0, 0),
    OP(6, LIVE,    BYTE0, YES, false, true,  NONE, NONE, NONE, false, HS,    DEPOSIT_VOUT0, NONE, kfDepositProtest, 46,   PAYLOAD, FIXED,            "PROTEST", ck2, 135, 0, 0),
    OP_ESC(7, LIVE,    BYTE0, DISCHARGE_HOUSE_AUTH, false, true, NONE, NONE, NONE, false, HS,
       DEPOSIT_ESCROW_VOUT1, NONE, kfDepositDischarge, 20, PAYLOAD, FIXED,     "DISCHARGE", ckDepositDischarge, 242, 0, 106, E_AC),
    OP(8, LIVE,    NONE,  NO,  false, true,  NONE, NONE, NONE, false, TK|HS, NONE, NONE, kfFailedClaimRegister, 10, PAYLOAD, FIXED, "CLAIM_REGISTER", ck1, 142, 0, 0),
};
constexpr OpRule kDepositDefault = OP(0, UNKNOWN, NONE, NO, false, false, NONE, NONE, NONE, false, 0, NONE, NONE, kfNone, 0, NONE, FIXED, "", ckNone, 0, 0, 0);

/** Version 15, pools (nPoolOp; nPoolID == nHouseID). RETIRE takes the house's slot; CREATE reads its status (it needs
 * the house effectively Open). */
// Pools: CheckPoolTransactionShape's bounds. CREATE's and RETIRE's approvers have no count bound but the payload cap
// (the contextual check reads each against the house).
constexpr OpField kfPoolCreate[] = {{"vchCreatorPubKey", 33, 33}, {"vchCreatorSig", 1, 80}, {"approvers", 1, OP_FIELD_CAP},
                                    {"approver.sig", 1, 80}, OP_FIELDS_END};
constexpr OpField kfPoolProvider[] = {{"vchProviderPubKey", 33, 33}, {"vchProviderSig", 1, 80}, OP_FIELDS_END};
constexpr OpField kfPoolSwap[] = {{"vchTraderPubKey", 33, 33}, {"vchTraderSig", 1, 80}, OP_FIELDS_END};
constexpr OpField kfPoolRetire[] = {{"SINGLE:vchTriggerSig", 1, 80}, {"MULTI:approvers", 1, OP_FIELD_CAP},
                                    {"MULTI:approver.sig", 1, 80}, OP_FIELDS_END};

constexpr OpRule kPool[] = {
    OP(0, UNKNOWN, NONE,  NO, false, false, NONE, NONE, NONE, false, 0,     NONE, NONE, kfNone, 0,          NONE,    FIXED,     "", ckNone, 0, 0, 0),
    OP(1, LIVE,    NONE,  NO, true,  false, NONE, NONE, NONE, false, PL,    NONE, NONE, kfPoolCreate, 36,   PAYLOAD, FIXED,     "CREATE", ckPoolCreate, 96, 0, 0),
    OP(2, LIVE,    NONE,  NO, false, false, NONE, NONE, NONE, false, PL,    NONE, NONE, kfPoolProvider, 62, PAYLOAD, FIXED,     "ADD_LIQ", ck1, 70, 0, 0),
    OP(3, LIVE,    NONE,  NO, false, false, NONE, NONE, NONE, false, PL,    NONE, NONE, kfPoolProvider, 62, PAYLOAD, FIXED,     "REMOVE_LIQ", ck1, 0, 0, 153),
    OP(4, LIVE,    NONE,  NO, false, false, NONE, NONE, NONE, false, PL,    NONE, NONE, kfPoolSwap, 63,     PAYLOAD, FIXED,     "SWAP", ck1, 90, 0, 0),
    OP(5, LIVE,    BYTE0, NO, false, false, NONE, NONE, NONE, false, PL|HS, NONE, NONE, kfPoolRetire, 43,   PAYLOAD, FIXED,     "RETIRE", ckPoolRetire, 72, 0, 41),
};
constexpr OpRule kPoolDefault = OP(0, UNKNOWN, NONE, NO, false, false, NONE, NONE, NONE, false, 0, NONE, NONE, kfNone, 0, NONE, FIXED, "", ckNone, 0, 0, 0);

/** Version 16, settles (nSettleOp). Every settle byte goes to SettleSlotHouses, which reads both houses of an EXCHANGE
 * and every house of a NET and takes no slot for any other byte. */
// Settlement: CheckSettleTransactionShape's bounds. A NET round's houses and bundles have no cap but the transaction's
// size (consensus keeps none; MAX_SETTLE_NET_HOUSES_POLICY is relay policy).
constexpr OpField kfSettleExchange[] = {{"vchPresentKeyOfANotes", 33, 33}, {"vchPresentKeyOfBNotes", 33, 33},
                                        {"vchPresentSigOfANotes", 1, 80}, {"vchPresentSigOfBNotes", 1, 80},
                                        {"approversA", 1, MAX_HOUSE_PARTNERS}, {"approverA.sig", 1, 80},
                                        {"approversB", 1, MAX_HOUSE_PARTNERS}, {"approverB.sig", 1, 80}, OP_FIELDS_END};
constexpr OpField kfSettleNet[] = {{"houses", 2, OP_FIELD_CAP}, {"house.vchPresentKey", 33, 33},
                                   {"house.vchPresentSig", 1, 80}, {"house.approvers", 1, MAX_HOUSE_PARTNERS},
                                   {"house.approver.sig", 1, 80}, {"vBundle", 1, OP_FIELD_CAP}, OP_FIELDS_END};

constexpr OpRule kSettle[] = {
    OP(0, UNKNOWN, SETTLE_SET, NO, false, false, NONE, NONE, NONE, false, 0,  NONE, NONE, kfNone, 0,            NONE,    FIXED,     "", ckNone, 0, 0, 0),
    OP(1, LIVE,    SETTLE_SET, NO, false, false, NONE, NONE, NONE, false, HS, NONE, NONE, kfSettleExchange, 73, PAYLOAD, FIXED,     "EXCHANGE", ckSettleExchange, 0, 0, 0),
    OP(2, RETIRED, SETTLE_SET, NO, false, false, NONE, NONE, NONE, false, 0,  NONE, NONE, kfNone, 0,            NONE,    FIXED,     "RETIRED_2", ckNone, 0, 0, 0),
    OP(3, RETIRED, SETTLE_SET, NO, false, false, NONE, NONE, NONE, false, 0,  NONE, NONE, kfNone, 0,            NONE,    FIXED,     "RETIRED_3", ckNone, 0, 0, 0),
    OP(4, LIVE,    SETTLE_SET, NO, false, false, NONE, NONE, NONE, false, HS, NONE, NONE, kfSettleNet, 13,      PAYLOAD, PER_NAMED, "NET", ckSettleNet, 0, 0, 28),
};
constexpr OpRule kSettleDefault = OP(0, UNKNOWN, SETTLE_SET, NO, false, false, NONE, NONE, NONE, false, 0, NONE, NONE, kfNone, 0, NONE, FIXED, "", ckNone, 0, 0, 0);

/** Version 18, issued tokens (nIssuedOp). The issuer's ops - MINT, FREEZE, UNFREEZE - share one slot per token (a
 * BURN takes none). The pool ops but SWAP have the LP identity key. CREATE_V2 and BURN_V2 (D-2026-12-23-3) replace
 * CREATE and BURN from the gold and USD switch (ConnectIssuedTx refuses each on the wrong side of it). The key
 * rotations (D-2026-12-23-4, from the switch) take the issuer's slot, so a new key signs from the next block.
 * ROTATE_FREEZE, which the issuer key and the freeze key sign together, is protective at that slot: a pooled MINT,
 * FREEZE or UNFREEZE yields it, so whoever holds the freeze key can't keep a change of that key out by keeping a
 * FREEZE pooled. The freeze key outranks nothing of the issuer's: a pooled ROTATE_ISSUER, the issuer key's alone,
 * keeps the slot against it, and ROTATE_ISSUER stays first-seen. */
// Tokens: CheckIssuedShape's bounds; the ticker's, unit name's, statement's and upstream's maximums are also the
// serializer's (LIMITED_STRING), so one over is refused at decode. A signature connect verifies is bounded by the
// payload cap alone; a named key's signature is 1 to 72 bytes. CREATE's freeze key is optional (absent, or a key).
constexpr OpField kfTokenCreate[] = {{"strTicker", 1, ASSET_TICKER_MAX}, {"vchIssuerKey", 33, 33}, {"vchFreezeKey", 0, 33},
                                     {"vchBackingContract", 20, 20}, {"vchBackingAddress", 20, 20},
                                     {"strUpstream", 1, ISSUED_UPSTREAM_MAX}, {"vchIssuerSig", 0, OP_FIELD_CAP},
                                     OP_FIELDS_END};
constexpr OpField kfTokenMint[] = {{"vchIssuerSig", 0, OP_FIELD_CAP}, OP_FIELDS_END};
constexpr OpField kfTokenBurn[] = {{"vchEthDest", 20, 20}, OP_FIELDS_END};
constexpr OpField kfTokenFreeze[] = {{"outpoints", 1, MAX_ISSUED_FREEZE_OUTPOINTS}, {"vchFreezeSig", 0, OP_FIELD_CAP},
                                     OP_FIELDS_END};
constexpr OpField kfTokenCreateV2[] = {{"strTicker", 1, ASSET_TICKER_MAX}, {"strUnitName", 1, ISSUED_UNIT_NAME_MAX},
                                       {"vchIssuerKey", 33, 33}, {"vchFreezeKey", 33, 33},
                                       {"ETH:vchBackingContract", 20, 20}, {"ETH:vchBackingAddress", 20, 20},
                                       {"OFFCHAIN:strBackingStatement", 1, ISSUED_STATEMENT_MAX},
                                       {"strUpstream", 1, ISSUED_UPSTREAM_MAX}, {"vchIssuerSig", 0, OP_FIELD_CAP},
                                       {"vchFreezeKeySig", 1, 72}, OP_FIELDS_END};
constexpr OpField kfTokenBurnV2[] = {{"ETH:vchDest", 20, 20}, {"OFFCHAIN:vchDest", ISSUED_BURN_REF_SIZE, ISSUED_BURN_REF_SIZE},
                                     OP_FIELDS_END};
constexpr OpField kfTokenRotateIssuer[] = {{"vchNewKey", 33, 33}, {"vchIssuerSig", 0, OP_FIELD_CAP}, {"vchNewKeySig", 1, 72},
                                           OP_FIELDS_END};
constexpr OpField kfTokenRotateFreeze[] = {{"vchNewKey", 33, 33}, {"vchIssuerSig", 0, OP_FIELD_CAP},
                                           {"vchFreezeSig", 0, OP_FIELD_CAP}, {"vchNewKeySig", 1, 72}, OP_FIELDS_END};

constexpr OpRule kToken[] = {
    OP(0,  UNKNOWN, NONE, NO, false, false, NONE,          NONE,     NONE, false, 0,  NONE, NONE, kfNone, 0,               NONE,    FIXED,     "", ckNone, 0, 0, 0),
    OP(1,  LIVE,    NONE, NO, false, false, NONE,          NONE,     NONE, false, UN, NONE, BEFORE, kfTokenCreate, 12,       NONE,    FIXED,     "CREATE", ck1, 62, 0, 0),
    OP_YIELD(2,  LIVE,    NONE, NO, false, false, ISSUER_MINT,   NONE,     NONE, false, UN, NONE, NONE, kfTokenMint, 41,         PAYLOAD, FIXED,     "MINT", ck1, 23, 0, 60),
    OP(3,  LIVE,    NONE, NO, false, false, NONE,          NONE,     NONE, false, UN, NONE, BEFORE, kfTokenBurn, 41,         NONE,    FIXED,     "BURN", ck0, 0, 0, 153),
    OP(4,  LIVE,    NONE, NO, false, false, NONE,          NONE,     NONE, false, CO, NONE, NONE, kfNone, 0,               NONE,    FIXED,     "TRANSFER", ck0, 28, 0, 0),
    OP_YIELD(5,  LIVE,    NONE, NO, false, false, ISSUER_FREEZE, NONE,     NONE, false, UN, NONE, NONE, kfTokenFreeze, 35,       PAYLOAD, FIXED,     "FREEZE", ck1, 0, 0, 1016),
    OP_YIELD(6,  LIVE,    NONE, NO, false, false, ISSUER_FREEZE, NONE,     NONE, false, UN, NONE, NONE, kfTokenFreeze, 35,       PAYLOAD, FIXED,     "UNFREEZE", ck1, 0, 0, 1062),
    OP(7,  RETIRED, NONE, NO, false, false, NONE,          NONE,     NONE, false, 0,  NONE, NONE, kfNone, 0,               NONE,    FIXED,     "RETIRED_BOND", ckNone, 0, 0, 0),
    OP(8,  RETIRED, NONE, NO, false, false, NONE,          NONE,     NONE, false, 0,  NONE, NONE, kfNone, 0,               NONE,    FIXED,     "RETIRED_UNBOND", ckNone, 0, 0, 0),
    OP(9,  LIVE,    NONE, NO, false, false, NONE,          TOKEN_LP, NONE, false, UN, NONE, NONE, kfNone, 60,              NONE,    FIXED,     "POOL_CREATE", ck0, 98, 0, 0),
    OP(10, LIVE,    NONE, NO, false, false, NONE,          TOKEN_LP, NONE, false, UN, NONE, NONE, kfNone, 64,              NONE,    FIXED,     "POOL_ADD", ck0, 92, 0, 0),
    OP(11, LIVE,    NONE, NO, false, false, NONE,          TOKEN_LP, NONE, false, UN, NONE, NONE, kfNone, 64,              NONE,    FIXED,     "POOL_REMOVE", ck0, 114, 0, 0),
    OP(12, LIVE,    NONE, NO, false, false, NONE,          NONE,     NONE, false, UN, NONE, NONE, kfNone, 49,              SCRIPT,  FIXED,     "POOL_SWAP", ck0, 101, 0, 0),
    OP(13, LIVE,    NONE, NO, false, false, NONE,          NONE,     NONE, false, UN, NONE, FROM, kfTokenCreateV2, 27,     NONE,    FIXED,     "CREATE_V2", ck2, 51, 0, 0),
    OP(14, LIVE,    NONE, NO, false, false, NONE,          NONE,     NONE, false, UN, NONE, FROM, kfTokenBurnV2, 42,       NONE,    FIXED,     "BURN_V2", ck0, 0, 0, 153),
    OP(15, LIVE,    NONE, NO, false, false, ISSUER_ROTATE, NONE,     NONE, false, UN, NONE, FROM, kfTokenRotateIssuer, 35, PAYLOAD, FIXED,     "ROTATE_ISSUER", ck2, 53, 0, 0),
    OP(16, LIVE,    NONE, YES, false, false, ISSUER_ROTATE, NONE,     NONE, false, UN, NONE, FROM, kfTokenRotateFreeze, 36, PAYLOAD, FIXED,     "ROTATE_FREEZE", ck3, 55, 0, 0),
};
constexpr OpRule kTokenDefault = OP(0, UNKNOWN, NONE, NO, false, false, NONE, NONE, NONE, false, 0, NONE, NONE, kfNone, 0, NONE, FIXED, "", ckNone, 0, 0, 0);

/** Every version without a family. */
constexpr OpRule kNone = OP(0, UNKNOWN, NONE, NO, false, false, NONE, NONE, NONE, false, 0, NONE, NONE, kfNone, 0, NONE, FIXED, "", ckNone, 0, 0, 0);

#undef OP

// Row i is op byte i, so a shifted or missing row can't move every later op's traits.
template <unsigned N>
constexpr bool RowsInOrder(const OpRule (&rows)[N], unsigned i = 0)
{
    return i == N || (rows[i].nOp == i && RowsInOrder(rows, i + 1));
}
static_assert(RowsInOrder(kBill) && sizeof(kBill) / sizeof(kBill[0]) == 13, "bill rows: op bytes 0-12 in order");
static_assert(RowsInOrder(kHouse) && sizeof(kHouse) / sizeof(kHouse[0]) == 23, "house rows: op bytes 0-22 in order");
static_assert(RowsInOrder(kNote) && sizeof(kNote) / sizeof(kNote[0]) == 21, "note rows: op bytes 0-20 in order");
static_assert(RowsInOrder(kDeposit) && sizeof(kDeposit) / sizeof(kDeposit[0]) == 9, "deposit rows: op bytes 0-8 in order");
static_assert(RowsInOrder(kPool) && sizeof(kPool) / sizeof(kPool[0]) == 6, "pool rows: op bytes 0-5 in order");
static_assert(RowsInOrder(kSettle) && sizeof(kSettle) / sizeof(kSettle[0]) == 5, "settle rows: op bytes 0-4 in order");
static_assert(RowsInOrder(kToken) && sizeof(kToken) / sizeof(kToken[0]) == 17, "token rows: op bytes 0-16 in order");

// Block cost, part 3: a live row has a signature-check column, and only a live row.
template <unsigned N>
constexpr bool LiveRowsCounted(const OpRule (&rows)[N], unsigned i = 0)
{
    return i == N || ((rows[i].status == OpStatus::LIVE) == (rows[i].checks != nullptr) && LiveRowsCounted(rows, i + 1));
}
static_assert(LiveRowsCounted(kBill) && LiveRowsCounted(kHouse) && LiveRowsCounted(kNote) && LiveRowsCounted(kDeposit) &&
                  LiveRowsCounted(kPool) && LiveRowsCounted(kSettle) && LiveRowsCounted(kToken),
              "every live row has a signature-check column, and no other row");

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

uint64_t OpChecks(const CTransaction& tx)
{
    const OpRule& r = GetOpRule(tx);
    return r.checks ? r.checks(tx) : 0;
}

bool OpMaySpendHouseEscrow(const OpRule& r, int nSpendHeight)
{
    if (!(r.escrow & ESC_SPENDS))
        return false;
    return !(r.escrow & ESC_FROM_SWITCH) || Params().GetConsensus().FamilyRulesOn(nSpendHeight);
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
        {TRANSACTION_HOUSE_VERSION,   "house",   kHouse,   23, &kHouseDefault,   true},
        {TRANSACTION_NOTE_VERSION,    "note",    kNote,    21, &kNoteDefault,    true},
        {TRANSACTION_DEPOSIT_VERSION, "deposit", kDeposit, 9,  &kDepositDefault, true},
        {TRANSACTION_POOL_VERSION,    "pool",    kPool,    6,  &kPoolDefault,    true},
        {TRANSACTION_SETTLE_VERSION,  "settle",  kSettle,  5,  &kSettleDefault,  true},
        {TRANSACTION_TOKEN_VERSION,   "token",   kToken,   17, &kTokenDefault,   true},
    };
    return v;
}

namespace {
/** The SUBKIND rows' readers, one per row (op_switch_tests checks each against its sub-kinds): whether tx is the
 * sub-kind that waits for the switch, with its reason. A payload that doesn't decode isn't: its checker refuses it. */
bool SubKindWaitsForSwitch(const CTransaction& tx, std::string& strReject)
{
    if (tx.nVersion == TRANSACTION_HOUSE_VERSION && tx.nHouseOp == HOUSE_OP_RATE) {
        HouseRate rate;
        if (DecodeHousePayload(tx.vchHousePayload, rate) && rate.nKind == HOUSE_RATE_POST_USD) {
            strReject = "bad-house-rate-not-yet";
            return true;
        }
    } else if (tx.nVersion == TRANSACTION_HOUSE_VERSION && tx.nHouseOp == HOUSE_OP_CHARTER) {
        HouseCharter ch;   // every kind names its token by chain id (ADD, REMOVE and RELATED alike)
        if (DecodeHousePayload(tx.vchHousePayload, ch) && ch.nChainID == CHARTER_CHAIN_NATIVE) {
            strReject = "bad-house-charter-not-yet";
            return true;
        }
    }
    return false;
}
} // namespace

bool CheckOpSwitch(const CTransaction& tx, int nHeight, std::string& strReject)
{
    const OpRule& rule = GetOpRule(tx);
    if (rule.sw == OpSwitch::NONE)
        return true;
    const bool fNative = Params().GetConsensus().NativeTokensOn(nHeight);
    switch (rule.sw) {
    case OpSwitch::NONE:
        return true;
    case OpSwitch::FROM:   // token ops 13-16, house VAULT (op_switch_tests pins the rows)
        if (fNative)
            return true;
        strReject = tx.nVersion == TRANSACTION_TOKEN_VERSION ? "bad-issued-op-not-yet" : "bad-house-vault-not-yet";
        return false;
    case OpSwitch::BEFORE:
        if (!fNative)
            return true;
        strReject = "bad-issued-op-replaced";
        return false;
    case OpSwitch::SUBKIND:
        return fNative || !SubKindWaitsForSwitch(tx, strReject);
    }
    return true;
}

bool OpFamilySwept(int nVersion)
{
    for (const OpFamilyRule& f : GetOpFamilies())
        if (f.nVersion == nVersion)
            return f.fSwept;
    return false;
}

// ---------------------------------------------------------------------------------------------------------------------
// RULE-A's stage gate (rulea_ban.md 3.1.2). Data and one thread-local: the checkers that declare scopes are in the
// server library, the readers anywhere.

std::atomic<bool> g_fCheckStages{false};
std::atomic<bool> g_fRecordStages{false};

namespace {

thread_local OpStages* g_pStages = nullptr;
thread_local OpStageCounts g_stageLast = {};
std::atomic<uint64_t> g_nStageViolations{0};
std::mutex g_csStageLogged;
std::set<std::pair<std::string, std::string>> g_setStageLogged;   // (op, reader) logged once each when the gate is off

const char* StageName(OpStage s)
{
    switch (s) {
    case OpStage::OUTSIDE: return "OUTSIDE";
    case OpStage::BYTES:   return "BYTES";
    case OpStage::AUTH:    return "AUTH";
    case OpStage::GUARD:   return "GUARD";
    case OpStage::WORK:    return "WORK";
    }
    return "?";
}

const char* ReadKindName(OpReadKind k)
{
    switch (k) {
    case OpReadKind::INPUT: return "INPUT";
    case OpReadKind::KEY:   return "KEY";
    case OpReadKind::INDEX: return "INDEX";
    case OpReadKind::SCAN:  return "SCAN";
    }
    return "?";
}

/** The family of a row of the table (for the logs: several families name an op CLAIM). */
const char* FamilyName(const OpRule& rule)
{
    for (const OpFamilyRule& f : GetOpFamilies())
        if ((&rule >= f.pRows && &rule < f.pRows + f.nRows) || &rule == f.pDefault)
            return f.pszName;
    return "none";
}

/** The stage table: BYTES reads only inputs, AUTH inputs and key records, GUARD anything bounded, WORK anything. */
bool StageAllows(OpStage s, OpReadKind k)
{
    switch (s) {
    case OpStage::BYTES: return k == OpReadKind::INPUT;
    case OpStage::AUTH:  return k == OpReadKind::INPUT || k == OpReadKind::KEY;
    case OpStage::GUARD: return k != OpReadKind::SCAN;
    default:             return true;
    }
}

/** An order on outpoints that compares one word in the common case: the txid's first 8 bytes, then the index, then the
 *  whole txid (a total order, so a sorted vector and binary_search find exactly the outpoints it holds). */
struct PrevoutOrder {
    bool operator()(const COutPoint& a, const COutPoint& b) const
    {
        const uint64_t x = a.hash.GetCheapHash(), y = b.hash.GetCheapHash();
        if (x != y)
            return x < y;
        if (a.n != b.n)
            return a.n < b.n;
        return a.hash < b.hash;
    }
};

} // namespace

namespace {
thread_local uint32_t g_nMemoDepth = 0;
thread_local uint64_t g_nMemoGen = 0;
thread_local uint64_t g_nMemoGenLast = 0;
} // namespace

OpMemoScope::OpMemoScope()
{
    if (g_nMemoDepth++ == 0)
        g_nMemoGen = ++g_nMemoGenLast;
}

void OpMemoScope::Close()
{
    if (!m_fOpen)
        return;
    m_fOpen = false;
    assert(g_nMemoDepth > 0);
    if (--g_nMemoDepth == 0)
        g_nMemoGen = 0;
}

uint64_t OpMemoGeneration() { return g_nMemoGen; }

OpStages::OpStages(const OpRule& rule, OpPath path)
    : m_rule(rule), m_path(path), m_pOuter(g_pStages), m_auth(rule.auth)
{
    m_counts.refusedAt = OpStage::BYTES;
    g_pStages = this;
}

OpStages::OpStages(const CTransaction& tx, OpPath path) : OpStages(GetOpRule(tx), path)
{
    m_vPrevouts.reserve(tx.vin.size());
    for (const CTxIn& in : tx.vin)
        m_vPrevouts.push_back(in.prevout);
    std::sort(m_vPrevouts.begin(), m_vPrevouts.end(), PrevoutOrder());
}

OpStages::~OpStages()
{
    m_counts.refusedAt = m_stage;
    g_stageLast = m_counts;
    g_pStages = m_pOuter;
}

void OpStages::Violation(const char* pszWhat, const char* pszReader) const
{
    g_nStageViolations++;
    const std::string strOp = strprintf("%s %s", FamilyName(m_rule), m_rule.pszName);
    const char* pszPath = m_path == OpPath::ATMP ? "ATMP" : m_path == OpPath::SWEEP ? "SWEEP" : "BLOCK";
    if (g_fRecordStages) {
        LogPrintf("checkstages record: %s (%s): %s: %s in %s\n", strOp, pszPath, pszReader, pszWhat, StageName(m_stage));
        return;
    }
    if (g_fCheckStages) {
        const std::string strMsg = strprintf("checkstages: %s (%s): %s: %s in %s", strOp, pszPath, pszReader, pszWhat,
                                             StageName(m_stage));
        LogPrintf("%s\n", strMsg);
        fprintf(stderr, "%s\n", strMsg.c_str());
        assert(!"a FreeBank op check broke its stage order (-checkstages)");
    }
    std::lock_guard<std::mutex> lock(g_csStageLogged);
    if (g_setStageLogged.size() < 4096 && g_setStageLogged.emplace(strOp, pszReader).second)
        LogPrintf("%s checkstages: %s (%s): %s: %s in %s (logged once per op and reader)\n", STAGE_ORDER_LOG_TAG, strOp,
                  pszPath, pszReader, pszWhat, StageName(m_stage));
}

void OpStages::Read(OpReadKind kind, const char* pszReader)
{
    m_counts.n[(int)m_stage][(int)kind]++;
    if (!StageAllows(m_stage, kind)) {
        Violation(strprintf("a %s read", ReadKindName(kind)).c_str(), pszReader);
    } else if (kind == OpReadKind::KEY && m_stage == OpStage::AUTH &&
               ++m_nKeyInAuth > (uint64_t)m_nAuthorized + 2 + m_nKeyAllow) {
        Violation("a KEY read past its authorizers' allowance", pszReader);
    } else if (g_fRecordStages && m_auth == OpAuth::PAYLOAD && m_nAuthorized == 0 &&
               (kind == OpReadKind::INDEX || kind == OpReadKind::SCAN)) {
        LogPrintf("checkstages record: %s %s: %s: a %s read before its authorizer, in %s\n", FamilyName(m_rule),
                  m_rule.pszName, pszReader, ReadKindName(kind), StageName(m_stage));
    }
}

void OpStages::Enter(OpStage s)
{
    if (s < m_stage) {
        Violation("enters a stage backwards", StageName(s));
        return;
    }
    if (m_auth == OpAuth::PAYLOAD && m_nAuthorized == 0 && s >= OpStage::GUARD && m_stage < OpStage::GUARD)
        Violation("leaves AUTH before its authorizer verified", StageName(s));
    m_stage = s;
}

void OpStages::Authorized()
{
    m_nAuthorized++;
}

void OpStages::SetForm(OpAuth auth)
{
    if (m_stage != OpStage::BYTES || auth != OpAuth::NONE || m_rule.auth != OpAuth::PAYLOAD) {
        Violation("SetForm outside BYTES, on a row that isn't PAYLOAD, or to a form other than NONE", "SetForm");
        return;
    }
    m_auth = auth;
}

void OpStages::AllowAuthKeys(size_t n)
{
    if (m_stage != OpStage::BYTES || m_rule.authKeys != OpAuthKeys::PER_NAMED) {
        Violation("AllowAuthKeys outside BYTES or on a row that isn't PER_NAMED", "AllowAuthKeys");
        return;
    }
    m_nKeyAllow = (uint32_t)std::min<size_t>(n, std::numeric_limits<uint32_t>::max());
}

bool CheckStagesAllowed(const std::string& strNetworkID, bool fCheck, bool fRecord)
{
    return !(fCheck || fRecord) || strNetworkID == CBaseChainParams::REGTEST;
}

void OpRead(OpReadKind kind, const char* pszReader)
{
    if (g_pStages)
        g_pStages->Read(kind, pszReader);
}

void OpReadCoin(const COutPoint& out, const char* pszReader)
{
    OpStages* const p = g_pStages;
    if (!p)
        return;
    const bool fInput = std::binary_search(p->m_vPrevouts.begin(), p->m_vPrevouts.end(), out, PrevoutOrder());
    p->Read(fInput ? OpReadKind::INPUT : OpReadKind::INDEX, pszReader);
}

const OpStageCounts& OpStageLast()
{
    return g_stageLast;
}

uint64_t OpStageViolations()
{
    return g_nStageViolations.load();
}
