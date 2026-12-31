// Copyright (c) 2026 The FreeBank developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// Family refactor OP-2 (gateway docs/freebank/fr1/optable.md 3.1c, testing's amendment): each op table row declares its
// payload's variable-length fields with the bounds its shape check enforces, and the size of the rest (OpField,
// nFixedBytes). op_bounds_complete holds the table to the code. It fails when:
//   1. a live row has no sample here (a builder of a tx that passes CheckTransaction);
//   2. a sample fills a field its row doesn't declare, or a row declares a field its sample never fills;
//   3. a declared bound isn't the enforced one: each field at its min and its max passes CheckTransaction, and at max+1
//      (and at min-1 where min > 0) is refused at 100. A field bounded only by the payload cap (OP_FIELD_CAP) passes at
//      the most that keeps the payload within the cap and is refused at one more;
//   4. a payload struct gains a field: the sample with every declared field empty must serialize to nFixedBytes.
// A builder asks Len(name, default) for each field it fills, and fills it with valid content of that length where the
// length allows (a real compressed key, a canonical low-S DER signature, printable text), so the bound is what refuses.
// A field of each item of a list ("proof.vchSig") takes the asked length on every item, or on the first alone where
// the payload cap bounds it. A row whose sub-kinds bound different fields has a builder per sub-kind (Sample), and
// declares each such field with its sub-kind ("POST:vchRateSig"). CheckTransaction reads no chain state, so each of
// its refusals is state-independent.

#include <arith_uint256.h>
#include <asset.h>
#include <bill.h>
#include <coins.h>
#include <consensus/family_outputs.h>
#include <consensus/tx_verify.h>
#include <consensus/validation.h>
#include <consensus_ops.h>
#include <crypto/common.h>
#include <deposit.h>
#include <house.h>
#include <issued.h>
#include <key.h>
#include <note.h>
#include <pool.h>
#include <primitives/transaction.h>
#include <pubkey.h>
#include <script/standard.h>
#include <settle.h>
#include <streams.h>
#include <token.h>
#include <test/test_bitcoin.h>
#include <tinyformat.h>
#include <txmempool.h>
#include <validation.h>
#include <version.h>

#include <boost/test/unit_test.hpp>

#include <functional>
#include <map>
#include <set>
#include <string>
#include <vector>

namespace {

typedef std::vector<unsigned char> Bytes;

/** The lengths a probe asks for. A builder calls it once per field it fills, with the field's name and its default. */
class Len
{
    std::map<std::string, size_t> m_want;
    mutable std::set<std::string> m_asked;

public:
    explicit Len(std::map<std::string, size_t> want = {}) : m_want(std::move(want)) {}
    size_t operator()(const std::string& strName, size_t nDefault) const
    {
        m_asked.insert(strName);
        const auto it = m_want.find(strName);
        return it == m_want.end() ? nDefault : it->second;
    }
    const std::set<std::string>& Asked() const { return m_asked; }
};

typedef std::function<CMutableTransaction(const Len&)> Builder;

// -- content of a given length ----------------------------------------------------------------------------------------

const CKey& Key(int n)
{
    static std::map<int, CKey> keys;
    auto it = keys.find(n);
    if (it == keys.end()) {
        CKey k;
        k.MakeNewKey(true);
        it = keys.emplace(n, k).first;
    }
    return it->second;
}

Bytes PubBytes(int nKey)
{
    const CPubKey pub = Key(nKey).GetPubKey();
    return Bytes(pub.begin(), pub.end());
}

/** Key nKey's compressed point at 33 bytes; otherwise n bytes no key check takes. */
Bytes Pub(size_t n, int nKey = 1)
{
    if (n == CPubKey::COMPRESSED_PUBLIC_KEY_SIZE)
        return PubBytes(nKey);
    Bytes v(n, 0x02);
    return v;
}

/** A strict-DER, low-S signature body (no sighash byte) of n bytes for 8 <= n <= 71; any other n gives n bytes the
 *  encoding checks refuse (72: a high S, the only way to that length). */
Bytes Der(size_t n)
{
    if (n == 0)
        return Bytes();
    if (n < 8 || n > 72)
        return Bytes(n, 0x30);
    size_t nBody = n - 6;
    if (n == 72) {   // r and s of 33 bytes each: s has its top bit set, so it's high
        Bytes v = {0x30, 70, 0x02, 33, 0x00};
        v.insert(v.end(), 32, 0x81);
        v.insert(v.end(), {0x02, 33, 0x00});
        v.insert(v.end(), 32, 0x81);
        return v;
    }
    const size_t nS = std::min<size_t>(32, nBody - 1);
    const size_t nR = nBody - nS;   // 1..33
    Bytes v = {0x30, (unsigned char)(n - 2), 0x02, (unsigned char)nR};
    if (nR == 33) {
        v.push_back(0x00);
        v.insert(v.end(), 32, 0x81);
    } else {
        v.insert(v.end(), nR, 0x11);
    }
    v.insert(v.end(), {0x02, (unsigned char)nS});
    v.insert(v.end(), nS, 0x22);
    return v;
}

Bytes Fill(size_t n, unsigned char c = 0x5a) { return Bytes(n, c); }

std::string Text(size_t n, char c = 'a') { return std::string(n, c); }

/** n strictly ascending partner indexes, and n signatures of nSig bytes from fnSig. */
void Approvers(std::vector<uint32_t>& vIndex, std::vector<Bytes>& vSig, size_t n, size_t nSig,
               const std::function<Bytes(size_t)>& fnSig = Der)
{
    vIndex.clear();
    vSig.clear();
    for (size_t i = 0; i < n; i++) {
        vIndex.push_back((uint32_t)i);
        vSig.push_back(fnSig(nSig));
    }
}

template <typename T>
Bytes Ser(const T& x)
{
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << x;
    return Bytes(ss.begin(), ss.end());
}

CScript P2pkh(int nKey = 1) { return GetScriptForDestination(Key(nKey).GetPubKey().GetID()); }

/** A plain change output, for an op that pins none. */
CMutableTransaction Change(CMutableTransaction m)
{
    m.vout.push_back(CTxOut(COIN, P2pkh(9)));
    return m;
}

CMutableTransaction Tx(int nVersion, uint8_t nOp, const Bytes& vchPayload)
{
    CMutableTransaction m;
    m.nVersion = nVersion;
    switch (nVersion) {
    case TRANSACTION_BILL_VERSION: m.nBillOp = nOp; m.vchBillPayload = vchPayload; break;
    case TRANSACTION_HOUSE_VERSION: m.nHouseOp = nOp; m.vchHousePayload = vchPayload; break;
    case TRANSACTION_NOTE_VERSION: m.nNoteOp = nOp; m.vchNotePayload = vchPayload; break;
    case TRANSACTION_DEPOSIT_VERSION: m.nDepositOp = nOp; m.vchDepositPayload = vchPayload; break;
    case TRANSACTION_POOL_VERSION: m.nPoolOp = nOp; m.vchPoolPayload = vchPayload; break;
    case TRANSACTION_SETTLE_VERSION: m.nSettleOp = nOp; m.vchSettlePayload = vchPayload; break;
    case TRANSACTION_TOKEN_VERSION: m.nIssuedOp = nOp; m.vchIssuedPayload = vchPayload; break;
    }
    for (uint32_t i = 0; i < 4; i++)
        m.vin.push_back(CTxIn(COutPoint(uint256S("0b0b"), i)));
    return m;
}

const uint32_t BILL = 7, HOUSE = 9;

// -- bills (v11) ---------------------------------------------------------------------------------------------------------

CMutableTransaction BillIssueTx(const Len& L)
{
    BillIssue p;
    p.vchEncryptedBody = Fill(L("vchEncryptedBody", 64));
    p.amount = 5 * COIN;
    p.nMaturityHeight = 500;
    p.nGraceBlocks = 10;
    p.vchDrawerPubKey = Pub(L("vchDrawerPubKey", 33), 1);
    p.vchAcceptorPubKey = Pub(L("vchAcceptorPubKey", 33), 2);
    p.vchHolderPubKey = Pub(L("vchHolderPubKey", 33), 3);
    p.vchDrawerSig = Fill(L("vchDrawerSig", 71));
    p.vchAcceptorSig = Fill(L("vchAcceptorSig", 71));
    p.nRefHouseID = 0;
    CMutableTransaction m = Tx(TRANSACTION_BILL_VERSION, BILL_OP_ISSUE, Ser(p));
    m.vout.push_back(CTxOut(BILL_TITLE_VALUE, P2pkh(3)));
    m.vout.push_back(CTxOut(COIN, BillEscrowScript(BillIDFromBody(p.vchEncryptedBody))));
    return m;
}

BillEndorsement Endorsement(const Len& L, int nFrom, int nTo, bool fDer)
{
    BillEndorsement e;
    e.vchFrom = Pub(L("endorsement.vchFrom", 33), nFrom);
    e.vchTo = Pub(L("endorsement.vchTo", 33), nTo);
    e.nAtHeight = 100;
    e.vchSig = fDer ? Der(L("endorsement.vchSig", 70)) : Fill(L("endorsement.vchSig", 70));
    return e;
}

CMutableTransaction BillEndorseTx(const Len& L)
{
    BillEndorse p;
    p.nBillID = BILL;
    p.endorsement = Endorsement(L, 1, 2, false);
    CMutableTransaction m = Tx(TRANSACTION_BILL_VERSION, BILL_OP_ENDORSE, Ser(p));
    m.vout.push_back(CTxOut(BILL_TITLE_VALUE, P2pkh(2)));
    return m;
}

CMutableTransaction BillRetireTx(const Len& L)
{
    BillRetire p;
    p.nBillID = BILL;
    p.vchAcceptorSig = Fill(L("vchAcceptorSig", 71));
    return Change(Tx(TRANSACTION_BILL_VERSION, BILL_OP_RETIRE, Ser(p)));
}

CMutableTransaction BillClaimTx(const Len& L)
{
    BillClaim p;
    p.nBillID = BILL;
    p.vchHolderSig = Fill(L("vchHolderSig", 71));
    return Change(Tx(TRANSACTION_BILL_VERSION, BILL_OP_CLAIM, Ser(p)));
}

CMutableTransaction BillDiscountTx(const Len& L)
{
    BillDiscount p;
    p.nBillID = BILL;
    p.nHouseID = HOUSE;
    const size_t nNotes = L("vUnits", 2);
    p.amountFace = 10 * COIN;
    p.amountPrice = nNotes ? (CAmount)nNotes * 1000 : 1000;
    p.nBillMaturityHeight = 500;
    p.nNoteOutputs = (uint16_t)nNotes;
    p.vUnits.assign(nNotes, 1000);
    p.vchCustodyPubKey = Pub(L("vchCustodyPubKey", 33), 4);
    p.nExpiryHeight = 300;
    p.nAsOfHeight = 200;
    const size_t nProofs = L("vReserveProofs", 1);
    for (size_t i = 0; i < nProofs; i++) {
        AttestProof a;
        a.outpoint = COutPoint(uint256S("a11e57"), (uint32_t)i);
        a.vchPubKey = Pub(L("proof.vchPubKey", 33), 5);
        a.vchSig = Der(L("proof.vchSig", 70));
        p.vReserveProofs.push_back(a);
    }
    p.endorsement = Endorsement(L, 1, 4, true);
    p.vchSellerSig = Der(L("vchSellerSig", 70));
    Approvers(p.vApproverIndex, p.vApproverSig, L("approvers", 2), L("approver.sig", 8));
    CMutableTransaction m = Tx(TRANSACTION_BILL_VERSION, BILL_OP_DISCOUNT, Ser(p));
    m.vout.push_back(CTxOut(BILL_TITLE_VALUE, P2pkh(4)));
    for (size_t i = 0; i < nNotes; i++)
        m.vout.push_back(CTxOut(NOTE_DUST_VALUE, P2pkh(6)));
    return m;
}

CMutableTransaction BillRecourseTx(const Len& L)
{
    BillRecourse p;
    p.nBillID = BILL;
    p.nEscrowHouseID = HOUSE;   // it names the house whose escrow it pays (its slot)
    p.vchPayerPubKey = Pub(L("vchPayerPubKey", 33), 1);
    p.vchPrevHolderPubKey = Pub(L("vchPrevHolderPubKey", 33), 2);
    p.nPrevStatus = (uint8_t)BILL_STATUS_ACTIVE;
    p.amountPrevEscrow = COIN;
    p.vchPayerSig = Der(L("vchPayerSig", 70));
    CMutableTransaction m = Tx(TRANSACTION_BILL_VERSION, BILL_OP_RECOURSE, Ser(p));
    m.vout.push_back(CTxOut(COIN, HouseEscrowScript(uint256S("ab"))));
    return m;
}

template <typename T>
void HouseBillFields(T& p)
{
    p.nBillID = BILL;
    p.nOwnerHouseID = HOUSE;
    p.amountFace = 10 * COIN;
    p.nBillMaturityHeight = 500;
    p.nPrevLoanBookFace = 10 * COIN;
    p.nPrevLoanWtMatHi = 0;
    p.nPrevLoanWtMatLo = 5000;
}

CMutableTransaction BillHRetireTx(const Len& L)
{
    BillHRetire p;
    HouseBillFields(p);
    p.vchAcceptorSig = Der(L("vchAcceptorSig", 70));
    return Change(Tx(TRANSACTION_BILL_VERSION, BILL_OP_HRETIRE, Ser(p)));
}

CMutableTransaction BillHClaimTx(const Len& L)
{
    BillHClaim p;
    HouseBillFields(p);
    Approvers(p.vApproverIndex, p.vApproverSig, L("approvers", 2), L("approver.sig", 8));
    return Change(Tx(TRANSACTION_BILL_VERSION, BILL_OP_HCLAIM, Ser(p)));
}

CMutableTransaction BillHRetireNotesTx(uint8_t nOp, const Len& L)
{
    BillHRetireNotes p;
    HouseBillFields(p);
    p.nUnitsBurned = 1000;
    p.nPrevMintedUnits = 5000;
    p.vchAcceptorSig = Der(L("vchAcceptorSig", 70));
    CMutableTransaction m = Tx(TRANSACTION_BILL_VERSION, nOp, Ser(p));
    if (nOp == BILL_OP_HRETIRE_ESCROW)
        m.vout.push_back(CTxOut(COIN, BillEscrowScript(uint256S("e5c0"))));
    return Change(m);
}

CMutableTransaction BillHClaimEscrowTx(const Len&)
{
    BillHClaimEscrow p;
    HouseBillFields(p);
    CMutableTransaction m = Tx(TRANSACTION_BILL_VERSION, BILL_OP_HCLAIM_ESCROW, Ser(p));
    m.vout.push_back(CTxOut(COIN, BillEscrowScript(uint256S("e5c0"))));
    return m;
}

CMutableTransaction BillTitleReleaseTx(const Len&)
{
    BillTitleRelease p;
    p.nBillID = BILL;
    p.nHClaimHouseID = HOUSE;
    CMutableTransaction m = Tx(TRANSACTION_BILL_VERSION, BILL_OP_TITLE_RELEASE, Ser(p));
    m.vout.push_back(CTxOut(BILL_TITLE_VALUE, P2pkh(1)));
    return m;
}

// -- houses (v12) --------------------------------------------------------------------------------------------------------

/** A house's approvers (houses, notes, deposits): n strictly ascending indexes, each with a signature of nSig bytes
 *  (1..80, no encoding rule). */
template <typename T>
void FillApprovers(T& p, const Len& L)
{
    Approvers(p.vApproverIndex, p.vApproverSig, L("approvers", 2), L("approver.sig", 8), [](size_t n) { return Fill(n); });
}

CMutableTransaction HouseRegisterTx(uint8_t nOp, const Len& L)
{
    HouseRegister reg;
    reg.nTier = HOUSE_TIER_MULTI_PARTNER;   // 2 to 64 partners; a solo tier has exactly one
    reg.nThresholdM = 2;
    reg.strClassID = Text(L("strClassID", 4));
    reg.nDenomMgGold = 1000;
    reg.vchRedemptionDestPK = Pub(L("vchRedemptionDestPK", 33), 1);
    const size_t nPartners = L("partners", 2);
    for (size_t i = 0; i < nPartners; i++) {
        reg.vPartnerPubKey.push_back(i == 0 ? Pub(L("partner.pubkey", 33), 10) : PubBytes(10 + (int)i));
        reg.vPledgeAmount.push_back(HOUSE_MIN_PLEDGE);
        reg.vPartnerSig.push_back(Fill(i == 0 ? L("partner.sig", 70) : 70));   // verified at connect, not here
    }
    const uint8_t nFlags = nOp == HOUSE_OP_REGISTER_MO ? HOUSE_FLAG_MEMBERS_ONLY : 0;
    Bytes vch;
    if (nOp == HOUSE_OP_REGISTER_MO) {
        HouseRegisterMO mo;
        mo.reg = reg;
        mo.nFlags = nFlags;
        vch = Ser(mo);
    } else {
        vch = Ser(reg);
    }
    CMutableTransaction m = Tx(TRANSACTION_HOUSE_VERSION, nOp, vch);
    const CScript escrow = HouseEscrowScript(HouseIDFromDeclaration(reg, nFlags));
    for (size_t i = 0; i < nPartners; i++)
        m.vout.push_back(CTxOut(HOUSE_MIN_PLEDGE, escrow));
    return m;
}

CMutableTransaction HouseTopupTx(const Len& L)
{
    HouseTopup p;
    p.nHouseID = HOUSE;
    p.nPartnerIndex = 0;
    p.amountMergePrior = 0;
    p.nMergePriorStart = 0;
    p.vchSig = Fill(L("vchSig", 70));   // verified at connect
    CMutableTransaction m = Tx(TRANSACTION_HOUSE_VERSION, HOUSE_OP_TOPUP, Ser(p));
    m.vout.push_back(CTxOut(HOUSE_MIN_PLEDGE, HouseEscrowScript(uint256S("ab"))));
    return m;
}

CMutableTransaction HouseAdmitTx(const Len& L)
{
    HouseAdmit p;
    p.nHouseID = HOUSE;
    p.vchNewPubKey = Pub(L("vchNewPubKey", 33), 11);
    p.vchNewSig = Fill(L("vchNewSig", 70));   // verified at connect
    FillApprovers(p, L);
    p.nExpiryHeight = 300;
    CMutableTransaction m = Tx(TRANSACTION_HOUSE_VERSION, HOUSE_OP_ADMIT, Ser(p));
    m.vout.push_back(CTxOut(HOUSE_MIN_PLEDGE, HouseEscrowScript(uint256S("ab"))));
    return m;
}

/** EXIT: the partner's own signature (voluntary), or the approvers' (expulsion), never both. */
CMutableTransaction HouseExitTx(bool fVoluntary, const Len& L)
{
    HouseExit p;
    p.nHouseID = HOUSE;
    p.nPartnerIndex = 1;
    if (fVoluntary)
        p.vchPartnerSig = Fill(L("vchPartnerSig", 70));
    else
        FillApprovers(p, L);
    return Change(Tx(TRANSACTION_HOUSE_VERSION, HOUSE_OP_EXIT, Ser(p)));
}

template <typename T>
CMutableTransaction HouseApproversOnlyTx(uint8_t nOp, const Len& L)
{
    T p;
    p.nHouseID = HOUSE;
    FillApprovers(p, L);
    return Change(Tx(TRANSACTION_HOUSE_VERSION, nOp, Ser(p)));
}

CMutableTransaction HouseCloseTx(const Len&)
{
    HouseClose p;
    p.nHouseID = HOUSE;
    return Change(Tx(TRANSACTION_HOUSE_VERSION, HOUSE_OP_CLOSE, Ser(p)));
}

CMutableTransaction HouseReclaimTx(const Len& L)
{
    HouseReclaim p;
    p.nHouseID = HOUSE;
    p.nPartnerIndex = 0;
    p.vchSig = Fill(L("vchSig", 70));
    return Change(Tx(TRANSACTION_HOUSE_VERSION, HOUSE_OP_RECLAIM, Ser(p)));
}

CMutableTransaction HouseAttestTx(const Len& L)
{
    HouseAttest p;
    p.nHouseID = HOUSE;
    p.nSchemaVersion = 1;
    p.nAsOfHeight = 200;
    p.nPrevLastAttestHeight = p.nPrevStressSince = p.nPrevDeferInvokedHeight = p.nPrevDeferRenewals = 0;
    p.nPrevDeferCumBlocks = p.nPrevDeferEndedHeight = p.nPrevCureLeft = p.nPrevEpisodeDeferBlocks = 0;
    p.nPrevEpisodeFloorUsed = p.nPrevDeferInEpisode = 0;
    p.amountPrevReserves = 0;
    const size_t nProofs = L("vProofs", 1);
    for (size_t i = 0; i < nProofs; i++) {
        AttestProof a;
        a.outpoint = COutPoint(uint256S("a11e57"), (uint32_t)i);
        a.vchPubKey = Pub(L("proof.vchPubKey", 33), 5);
        a.vchSig = Fill(L("proof.vchSig", 70));
        p.vProofs.push_back(a);
    }
    p.amountReserves = nProofs ? COIN : 0;   // no proofs exactly when no reserves
    FillApprovers(p, L);
    return Change(Tx(TRANSACTION_HOUSE_VERSION, HOUSE_OP_ATTEST, Ser(p)));
}

CMutableTransaction HouseDeferTx(const Len& L)
{
    HouseDefer p;
    p.nHouseID = HOUSE;
    p.nPrevLastActivation = p.nPrevEpisodeAnchor = p.nPrevEpisodeDeferBlocks = 0;
    p.nPrevEpisodeFloorUsed = p.nPrevDeferInEpisode = 0;
    FillApprovers(p, L);
    return Change(Tx(TRANSACTION_HOUSE_VERSION, HOUSE_OP_DEFER, Ser(p)));
}

CMutableTransaction HouseMemberTx(uint8_t nOp, const Len& L)
{
    HouseMemberOp p;
    p.nHouseID = HOUSE;
    const size_t nMembers = L("members", 2);
    for (size_t i = 0; i < nMembers; i++) {
        uint160 k;
        *k.begin() = (unsigned char)(i & 0xff);
        *(k.begin() + 1) = (unsigned char)((i >> 8) + 1);   // never null, all distinct
        p.vKeyID.push_back(k);
        HouseMemberPrior prior;
        prior.fPresent = 0;
        prior.rec.nAddHeight = prior.rec.nRemoveHeight = 0;
        p.vPrior.push_back(prior);
    }
    p.nPrevCount = 0;
    FillApprovers(p, L);
    return Change(Tx(TRANSACTION_HOUSE_VERSION, nOp, Ser(p)));
}

/** RATE: a posted rate (signed by the rate key), or a new rate key (signed by the approvers). */
CMutableTransaction HouseRateTx(bool fPost, const Len& L)
{
    HouseRate p;
    p.nHouseID = HOUSE;
    p.houseID = uint256S("ab");
    p.nPrevSeq = 0;
    if (fPost) {
        p.nKind = HOUSE_RATE_POST;
        p.nBid = 100;
        p.nAsk = 110;
        p.vchRateSig = Fill(L("vchRateSig", 70));
    } else {
        p.nKind = HOUSE_RATE_SETKEY;
        p.nBid = p.nAsk = 0;
        p.vchRatePubKey = Pub(L("vchRatePubKey", 33), 12);
        FillApprovers(p, L);
    }
    return Change(Tx(TRANSACTION_HOUSE_VERSION, HOUSE_OP_RATE, Ser(p)));
}

/** CHARTER ADD: an Ethereum token's 20-byte contract, or a native token's 32-byte id. */
CMutableTransaction HouseCharterTx(bool fNative, const Len& L)
{
    HouseCharter p;
    p.nHouseID = HOUSE;
    p.houseID = uint256S("ab");
    p.nPrevSeq = 0;
    p.nKind = HOUSE_CHARTER_ADD;
    p.nChainID = fNative ? CHARTER_CHAIN_NATIVE : 1;
    p.vchContract = Fill(L("vchContract", fNative ? 32 : 20), 0x11);
    p.nDecimals = fNative ? 0 : 18;
    p.nGramsNum = p.nGramsDen = fNative ? 0 : 1;
    p.nRelated = HOUSE_RELATED_NO;
    p.nIndex = 0;
    FillApprovers(p, L);
    return Change(Tx(TRANSACTION_HOUSE_VERSION, HOUSE_OP_CHARTER, Ser(p)));
}

CMutableTransaction HouseVaultTx(const Len& L)
{
    HouseVault p;
    p.nHouseID = HOUSE;
    p.houseID = uint256S("ab");
    p.nPrevSeq = 0;
    p.nKind = HOUSE_VAULT_ADD;
    p.nChainID = 1;
    p.vchAddress = Fill(L("vchAddress", 20), 0x11);
    p.vchAddressSig = Fill(L("vchAddressSig", 65));
    p.nIndex = 0;
    FillApprovers(p, L);
    return Change(Tx(TRANSACTION_HOUSE_VERSION, HOUSE_OP_VAULT, Ser(p)));
}

CMutableTransaction HouseEscrowMergeTx(const Len&)
{
    HouseEscrowMerge p;
    p.nHouseID = HOUSE;
    p.nList = HOUSE_ESCROW_LIST_CHANGE;
    CMutableTransaction m = Tx(TRANSACTION_HOUSE_VERSION, HOUSE_OP_ESCROW_MERGE, Ser(p));
    m.vout.push_back(CTxOut(COIN, HouseEscrowScript(uint256S("ab"))));
    return m;
}

// -- settlement (v16) ----------------------------------------------------------------------------------------------------

CMutableTransaction SettleExchangeTx(const Len& L)
{
    SettleExchange x;
    x.nHouseA = 1;
    x.nHouseB = 2;
    x.nMode = 0;   // equal units: no residual
    x.nUnitsANotes = x.nUnitsBNotes = 1000;
    x.nCountANotes = x.nCountBNotes = 1;
    x.vchPresentKeyOfANotes = Pub(L("vchPresentKeyOfANotes", 33), 1);
    x.vchPresentKeyOfBNotes = Pub(L("vchPresentKeyOfBNotes", 33), 2);
    x.amountResidual = 0;
    x.nPrevMintedUnitsA = x.nPrevMintedUnitsB = 5000;
    x.nPrevLastSettleHeightA = x.nPrevLastSettleHeightB = 0;
    x.nExpiryHeight = 300;
    x.vchPresentSigOfANotes = Fill(L("vchPresentSigOfANotes", 70));
    x.vchPresentSigOfBNotes = Fill(L("vchPresentSigOfBNotes", 70));
    const auto fnSig = [](size_t n) { return Fill(n); };
    Approvers(x.vApproverIndexA, x.vApproverSigA, L("approversA", 2), L("approverA.sig", 8), fnSig);
    Approvers(x.vApproverIndexB, x.vApproverSigB, L("approversB", 2), L("approverB.sig", 8), fnSig);
    return Change(Tx(TRANSACTION_SETTLE_VERSION, SETTLE_OP_EXCHANGE, Ser(x)));
}

/** A NET round over n houses (ids 1..n), each presenting the next one's notes. With fewer bundles than houses, a house
 *  that presents nothing names no presenting key, and a house left with a net gain is paid its residual. */
CMutableTransaction SettleNetTx(const Len& L)
{
    SettleNet n;
    const size_t nHouses = L("houses", 2);
    const size_t nBundles = L("vBundle", nHouses);
    for (size_t i = 0; i < nBundles; i++) {
        SettleNetBundle b;
        b.nPresenter = (uint32_t)(i % std::max<size_t>(nHouses, 1)) + 1;
        b.nIssuer = (uint32_t)((i + 1) % std::max<size_t>(nHouses, 1)) + 1;
        b.nUnits = 1000;
        b.nCount = 1;
        n.vBundle.push_back(b);
    }
    for (size_t i = 0; i < nHouses; i++) {
        const bool fPresents = i < nBundles;
        n.vHouseID.push_back((uint32_t)i + 1);
        n.vReceive.push_back(0);
        n.vPrevMintedUnits.push_back(5000);
        n.vPrevLastSettleHeight.push_back(0);
        n.vPresentKey.push_back(!fPresents ? Bytes() : i == 0 ? Pub(L("house.vchPresentKey", 33), 1) : PubBytes((int)i + 1));
        n.vPresentSig.push_back(!fPresents ? Bytes() : Fill(i == 0 ? L("house.vchPresentSig", 70) : 70));
        std::vector<uint32_t> vIndex;
        std::vector<Bytes> vSig;
        Approvers(vIndex, vSig, i == 0 ? L("house.approvers", 1) : 1, i == 0 ? L("house.approver.sig", 8) : 8,
                  [](size_t k) { return Fill(k); });
        n.vApproverIndex.push_back(vIndex);
        n.vApproverSig.push_back(vSig);
    }
    n.nExpiryHeight = 300;
    std::vector<int64_t> vNet;
    std::vector<uint64_t> vBurn;
    CMutableTransaction m;
    if (SettleNetPositions(n, vNet, vBurn)) {
        for (size_t i = 0; i < nHouses; i++)
            if (vNet[i] > 0)
                n.vReceive[i] = SETTLE_MIN_RESIDUAL_SATS;
    }
    m = Tx(TRANSACTION_SETTLE_VERSION, SETTLE_OP_NET, Ser(n));
    for (size_t i = 0; i < nHouses; i++)
        if (n.vReceive[i] > 0)
            m.vout.push_back(CTxOut(n.vReceive[i], P2pkh(7)));
    return Change(m);
}

// -- notes (v13) ---------------------------------------------------------------------------------------------------------

uint256 Id(uint64_t n) { return ArithToUint256(arith_uint256(n)); }

/** The i-th of a list that must ascend as uint256 compares (bytewise, from the first byte); never null. */
uint256 Ordered(size_t i)
{
    uint256 h;
    *h.begin() = (unsigned char)(i >> 8);
    *(h.begin() + 1) = (unsigned char)(i & 0xff);
    *(h.begin() + 31) = 0x01;
    return h;
}

/** The custody form a pre-auth re-issue moves coins onto: the holder's keyid and the demand id (57 bytes). */
const CScript& CustodyScript()
{
    static const CScript s = CScript() << Bytes(20, 0x44) << OP_DROP << Bytes(32, 0x45) << OP_DROP << OP_TRUE;
    return s;
}

/** n dust note outputs, P2PKH or (fCustody) the pre-auth custody shape, then a change output. */
CMutableTransaction NoteOuts(CMutableTransaction m, size_t n, bool fCustody = false)
{
    for (size_t i = 0; i < n; i++)
        m.vout.push_back(CTxOut(NOTE_DUST_VALUE, fCustody ? CustodyScript() : P2pkh(6)));
    return Change(m);
}

/** The i-th of a list's distinct compressed-key shapes (no curve check reads a list's keys in the shape checks). */
Bytes KeyShape(size_t i)
{
    Bytes v(33, 0x00);
    v[0] = 0x02;
    v[1] = (unsigned char)(i & 0xff);
    v[2] = (unsigned char)(i >> 8);
    v[3] = 0x01;
    return v;
}

/** A token choice: the gold kind and n ascending ids. */
DemandTokenChoice Choice(size_t n)
{
    DemandTokenChoice c;
    c.nKind = ISSUED_KIND_GOLD_MG;
    for (size_t i = 0; i < n; i++)
        c.vTokenID.push_back(Ordered(i));
    return c;
}

/** A standard payable script of n bytes where one exists (P2WPKH 22, P2SH 23, P2PKH 25, P2WSH 34), else n filler
 *  bytes, which no standard form takes. */
Bytes Payable(size_t n)
{
    CScript s;
    if (n == 22)
        s = CScript() << OP_0 << Bytes(20, 0x31);
    else if (n == 23)
        s = CScript() << OP_HASH160 << Bytes(20, 0x32) << OP_EQUAL;
    else if (n == 25)
        s = P2pkh(8);
    else if (n == 34)
        s = CScript() << OP_0 << Bytes(32, 0x33);
    else
        return Bytes(n, 0x6a);
    return Bytes(s.begin(), s.end());
}

CMutableTransaction NoteMintTx(const Len& L)
{
    NoteMint p;
    p.nHouseID = HOUSE;
    p.vUnits.assign(L("vUnits", 2), 1000);
    p.nAsOfHeight = 200;
    const size_t nProofs = L("vReserveProofs", 1);
    for (size_t i = 0; i < nProofs; i++) {
        AttestProof a;
        a.outpoint = COutPoint(uint256S("a11e57"), (uint32_t)i);
        a.vchPubKey = Pub(L("proof.vchPubKey", 33), 5);
        a.vchSig = Fill(L("proof.vchSig", 70));
        p.vReserveProofs.push_back(a);
    }
    FillApprovers(p, L);
    return NoteOuts(Tx(TRANSACTION_NOTE_VERSION, NOTE_OP_MINT, Ser(p)), p.vUnits.size());
}

CMutableTransaction NoteTransferTx(const Len& L)
{
    NoteTransfer p;
    p.nHouseID = HOUSE;
    p.vUnits.assign(L("vUnits", 2), 1000);
    p.nDemandHeight = 0;
    p.vchSenderPubKey = Pub(L("vchSenderPubKey", 33), 1);
    p.vchSenderSig = Fill(L("vchSenderSig", 70));
    return NoteOuts(Tx(TRANSACTION_NOTE_VERSION, NOTE_OP_TRANSFER, Ser(p)), p.vUnits.size());
}

/** REDEEM in its fullest form, a house-authorized discharge with token choices: it fills every field a form bounds (the
 *  holder's own form bounds the same key and signature). */
CMutableTransaction NoteRedeemTx(const Len& L)
{
    NoteRedeem p;
    p.nHouseID = HOUSE;
    p.fBrassage = 0;
    p.vchHolderPubKey = Pub(L("vchHolderPubKey", 33), 1);
    p.vchHolderSig = Fill(L("vchHolderSig", 70));
    p.fPreAuthDischarge = NOTE_DISCHARGE_CHOICE;
    const size_t nEntries = L("vDischarge", 2);
    for (size_t i = 0; i < nEntries; i++) {
        NoteDischargeEntry e;
        e.demandId = Ordered(i);
        e.vchHolderPubKey = i == 0 ? Pub(L("entry.vchHolderPubKey", 33), 2) : KeyShape(i);
        e.vPreAuthUnits.assign(i == 0 ? L("entry.vPreAuthUnits", 1) : 1, 1000);
        e.vchPayoutScript = Fill(i == 0 ? L("entry.vchPayoutScript", 25) : 25);
        e.vchPreAuthSig = Fill(i == 0 ? L("entry.vchPreAuthSig", 70) : 70);
        p.vDischarge.push_back(e);
        p.vDischargeChoice.push_back(i == 0 ? Choice(L("choice.vTokenID", 1)) : DemandTokenChoice());
    }
    p.nRateNamed = 0;
    CMutableTransaction m = Tx(TRANSACTION_NOTE_VERSION, NOTE_OP_REDEEM, Ser(p));
    for (size_t i = 0; i < nEntries; i++)
        m.vout.push_back(CTxOut(COIN, P2pkh(7)));
    return Change(m);
}

CMutableTransaction NoteLockTx(const Len& L)
{
    NoteLock p;
    p.nHouseID = HOUSE;
    p.nUnits = 1000;
    p.vChangeUnits.assign(L("vChangeUnits", 1), 1000);
    p.vchHolderPubKey = Pub(L("vchHolderPubKey", 33), 1);
    p.vchHolderSig = Fill(L("vchHolderSig", 70));
    FillApprovers(p, L);
    return NoteOuts(Tx(TRANSACTION_NOTE_VERSION, NOTE_OP_LOCK, Ser(p)), p.vChangeUnits.size());
}

CMutableTransaction NoteUnlockTx(const Len& L)
{
    NoteUnlock p;
    p.nHouseID = HOUSE;
    p.vUnits.assign(L("vUnits", 2), 1000);
    FillApprovers(p, L);
    return NoteOuts(Tx(TRANSACTION_NOTE_VERSION, NOTE_OP_UNLOCK, Ser(p)), p.vUnits.size());
}

CMutableTransaction NoteClaimTx(const Len& L)
{
    NoteClaim p;
    p.nHouseID = HOUSE;
    p.fEscrowChange = 0;
    p.vchHolderPubKey = Pub(L("vchHolderPubKey", 33), 1);
    p.vchHolderSig = Fill(L("vchHolderSig", 70));
    return Change(Tx(TRANSACTION_NOTE_VERSION, NOTE_OP_CLAIM, Ser(p)));
}

/** DEMAND in its fullest mode, pre-authorized with a token choice: it fills every field a mode bounds. */
CMutableTransaction NoteDemandTx(const Len& L)
{
    NoteDemand p;
    p.nHouseID = HOUSE;
    p.vUnits.assign(L("vUnits", 1), NOTE_SWAP_MIN_MG);
    p.vchHolderPubKey = Pub(L("vchHolderPubKey", 33), 1);
    p.vchHolderSig = Fill(L("vchHolderSig", 70));
    p.fPreAuth = NOTE_DEMAND_MODE_PREAUTH_CHOICE;
    p.nPriorDemandHeight = 0;
    p.vchPayoutScript = Fill(L("vchPayoutScript", 25));
    p.vchPreAuthSig = Fill(L("vchPreAuthSig", 70));
    p.choice = Choice(L("choice.vTokenID", 1));
    return NoteOuts(Tx(TRANSACTION_NOTE_VERSION, NOTE_OP_DEMAND, Ser(p)), p.vUnits.size(), /*fCustody=*/true);
}

CMutableTransaction NoteProtestTx(const Len& L)
{
    NoteProtest p;
    p.nHouseID = HOUSE;
    p.vUnits.assign(L("vUnits", 1), 1000);
    p.vchHolderPubKey = Pub(L("vchHolderPubKey", 33), 1);
    p.vchHolderSig = Fill(L("vchHolderSig", 70));
    p.nDemandTag = 100 | NOTE_DEMAND_PREAUTH_BIT;
    p.nPrevProtestOpen = p.nPrevProtestHeight = p.nPrevProtestDemandHeight = 0;
    return NoteOuts(Tx(TRANSACTION_NOTE_VERSION, NOTE_OP_PROTEST, Ser(p)), p.vUnits.size(), /*fCustody=*/true);
}

CMutableTransaction NoteTokenKeysetTx(const Len& L)
{
    NoteTokenKeyset p;
    p.nHouseID = HOUSE;
    p.vchPostingPubKey = Pub(L("vchPostingPubKey", 33), 1);
    const size_t nKeys = L("vKey", 2);
    for (size_t i = 0; i < nKeys; i++) {
        TokenKey k;
        k.nExp = (uint8_t)i;
        k.vchPubKey = i == 0 ? Pub(L("key.vchPubKey", 33), 2) : KeyShape(i);
        p.vKey.push_back(k);
    }
    FillApprovers(p, L);
    return Change(Tx(TRANSACTION_NOTE_VERSION, NOTE_OP_TOKEN_KEYSET, Ser(p)));
}

/** TOKEN_POST: the issued and spent lists share one bound, on their total; n entries split between them. */
CMutableTransaction NoteTokenPostTx(const Len& L)
{
    NoteTokenPost p;
    p.nHouseID = HOUSE;
    p.nKeysetID = 1;
    const size_t n = L("vIssued+vSpent", 2);
    for (size_t i = 0; i < (n + 1) / 2; i++) {
        TokenIssued iss;
        iss.vchB = i == 0 ? Pub(L("issued.vchB", 33), 3) : KeyShape(i);
        iss.nAmount = 1;
        p.vIssued.push_back(iss);
    }
    for (size_t i = 0; i < n / 2; i++)
        p.vSpent.push_back(Id(i + 1));
    p.vchSig = Fill(L("vchSig", 70));
    return Change(Tx(TRANSACTION_NOTE_VERSION, NOTE_OP_TOKEN_POST, Ser(p)));
}

CMutableTransaction NoteTokenClaimTx(const Len& L)
{
    NoteTokenClaim p;
    p.nHouseID = HOUSE;
    const size_t n = L("vEntry", 1);
    for (size_t i = 0; i < n; i++) {
        TokenClaimEntry e;
        e.nKeysetID = 1;
        e.nAmount = 1;
        e.vchSecret = Fill(L("entry.vchSecret", 32));
        e.vchB = Pub(L("entry.vchB", 33), 3);
        e.vchC = Pub(L("entry.vchC", 33), 4);
        e.vchE = Fill(L("entry.vchE", 32));
        e.vchS = Fill(L("entry.vchS", 32));
        e.vchPayoutScript = Payable(L("entry.vchPayoutScript", 25));
        e.nFeeBps = 10;   // a relayer is paid, so one is named
        e.vchRelayerScript = Payable(L("entry.vchRelayerScript", 22));
        e.vchSig = Fill(L("entry.vchSig", 70));
        p.vEntry.push_back(e);
    }
    return Change(Tx(TRANSACTION_NOTE_VERSION, NOTE_OP_TOKEN_CLAIM, Ser(p)));
}

CMutableTransaction NoteTokenCollectTx(const Len& L)
{
    NoteTokenCollect p;
    p.nHouseID = HOUSE;
    p.fEscrowChange = 0;
    const size_t n = L("vY", 2);
    for (size_t i = 0; i < n; i++)
        p.vY.push_back(Id(i + 1));
    return Change(Tx(TRANSACTION_NOTE_VERSION, NOTE_OP_TOKEN_COLLECT, Ser(p)));
}

/** A failed-house claim registration (note op 19, deposit op 8; one payload): vout[0] burns the price to a bare
 *  OP_RETURN; a relayer is named iff it is paid. */
CMutableTransaction ClaimRegisterTx(int nVersion, uint8_t nOp, const Len& L)
{
    FailedClaimRegister p;
    p.nHouseID = HOUSE;
    p.vchHolderPubKey = Pub(L("vchHolderPubKey", 33));
    p.vchPayoutScript = Payable(L("vchPayoutScript", 22));
    const size_t nRelayer = L("vchRelayerScript", 22);
    p.nFeeBps = nRelayer == 0 ? 0 : 10;
    p.vchRelayerScript = Payable(nRelayer);
    p.vchHolderSig = Fill(L("vchHolderSig", 70));
    CMutableTransaction m = Tx(nVersion, nOp, Ser(p));
    m.vout.insert(m.vout.begin(), CTxOut(FAILED_CLAIM_REGISTER_BURN, CScript() << OP_RETURN));
    return Change(m);
}

/** A failed-house claim COLLECT (note op 20): the claim keys it pays, no escrow change. */
CMutableTransaction ClaimCollectTx(const Len& L)
{
    FailedClaimCollect p;
    p.nHouseID = HOUSE;
    p.fEscrowChange = 0;
    const size_t n = L("vClaim", 2);
    for (size_t i = 0; i < n; i++)
        p.vClaim.push_back(COutPoint(Id(i + 1), (uint32_t)i));
    return Change(Tx(TRANSACTION_NOTE_VERSION, NOTE_OP_CLAIM_COLLECT, Ser(p)));
}

CMutableTransaction NoteSwapTx(const Len& L)
{
    NoteSwap p;
    p.nHouseID = HOUSE;
    p.nUnits = NOTE_SWAP_MIN_MG;
    p.vchHolderPubKey = Pub(L("vchHolderPubKey", 33), 1);
    p.vchHolderSig = Fill(L("vchHolderSig", 70));
    p.nChainID = 1;
    p.vchContract = Fill(L("vchContract", 20), 0x11);
    p.vchEthAddress = Fill(L("vchEthAddress", 20), 0x12);
    p.hashLock = Id(7);
    p.nRateNamed = 0;
    p.vchPayoutScript = Fill(L("vchPayoutScript", 25));
    return Change(Tx(TRANSACTION_NOTE_VERSION, NOTE_OP_SWAP, Ser(p)));
}

CMutableTransaction NoteSwapDoneTx(const Len& L)
{
    NoteSwapDone p;
    p.nHouseID = HOUSE;
    p.hashLock = Id(7);
    p.vchPreimage = Fill(L("vchPreimage", 32));
    return Change(Tx(TRANSACTION_NOTE_VERSION, NOTE_OP_SWAP_DONE, Ser(p)));
}

/** The swap ops with no variable-length field: a house, a lock, and fixed fields. */
template <typename T>
CMutableTransaction NoteSwapFixedTx(uint8_t nOp)
{
    T p;
    p.nHouseID = HOUSE;
    p.hashLock = Id(7);
    return Change(Tx(TRANSACTION_NOTE_VERSION, nOp, Ser(p)));
}

// -- term deposits (v14) -------------------------------------------------------------------------------------------------

CMutableTransaction DepositReceipts(CMutableTransaction m, size_t n)
{
    for (size_t i = 0; i < n; i++)
        m.vout.push_back(CTxOut(DEPOSIT_DUST_VALUE, P2pkh(6)));
    return Change(m);
}

CMutableTransaction DepositCustody(CMutableTransaction m)
{
    m.vout.push_back(CTxOut(DEPOSIT_DUST_VALUE, CustodyScript()));
    return Change(m);
}

/** ORIGINATE: its approvers have no count bound but the payload cap (the contextual check reads each index against
 *  the house's partners). */
CMutableTransaction DepositOriginateTx(const Len& L)
{
    DepositOriginate p;
    p.nHouseID = HOUSE;
    const size_t n = L("receipts", 2);
    p.vPrincipal.assign(n, 1000);
    p.vRateBps.assign(n, 500);
    p.vMaturityHeight.assign(n, 1000);
    FillApprovers(p, L);
    return DepositReceipts(Tx(TRANSACTION_DEPOSIT_VERSION, DEPOSIT_OP_ORIGINATE, Ser(p)), n);
}

CMutableTransaction DepositTransferTx(const Len& L)
{
    DepositTransfer p;
    p.nHouseID = HOUSE;
    p.nPrincipal = 1000;
    p.nRateBps = 500;
    p.nMaturityHeight = 1000;
    p.nOriginationHeight = 100;
    p.vchSenderPubKey = Pub(L("vchSenderPubKey", 33), 1);
    p.vchSenderSig = Fill(L("vchSenderSig", 70));
    return DepositReceipts(Tx(TRANSACTION_DEPOSIT_VERSION, DEPOSIT_OP_TRANSFER, Ser(p)), 1);
}

CMutableTransaction DepositWithdrawTx(const Len& L)
{
    DepositWithdraw p;
    p.nHouseID = HOUSE;
    p.vchHolderPubKey = Pub(L("vchHolderPubKey", 33), 1);
    p.vchHolderSig = Fill(L("vchHolderSig", 70));
    p.nRateNamed = 0;
    return Change(Tx(TRANSACTION_DEPOSIT_VERSION, DEPOSIT_OP_WITHDRAW, Ser(p)));
}

CMutableTransaction DepositClaimTx(const Len& L)
{
    DepositClaim p;
    p.nHouseID = HOUSE;
    p.fEscrowChange = 1;   // vout[1] is the house's escrow change
    p.vchHolderPubKey = Pub(L("vchHolderPubKey", 33), 1);
    p.vchHolderSig = Fill(L("vchHolderSig", 70));
    CMutableTransaction m = Tx(TRANSACTION_DEPOSIT_VERSION, DEPOSIT_OP_CLAIM, Ser(p));
    m.vout.push_back(CTxOut(COIN, P2pkh(7)));
    m.vout.push_back(CTxOut(COIN, HouseEscrowScript(uint256S("ab"))));
    return m;
}

CMutableTransaction DepositDemandTx(const Len& L)
{
    DepositDemand p;
    p.nHouseID = HOUSE;
    p.nPrincipal = NOTE_SWAP_MIN_MG;
    p.nRateBps = 500;
    p.nMaturityHeight = 1000;
    p.nOriginationHeight = 100;
    p.vchHolderPubKey = Pub(L("vchHolderPubKey", 33), 1);
    p.vchPayoutScript = Fill(L("vchPayoutScript", 25));
    p.vchPreAuthSig = Fill(L("vchPreAuthSig", 70));
    p.choice = Choice(L("choice.vTokenID", 1));
    p.nBidHeight = 0;
    return DepositCustody(Tx(TRANSACTION_DEPOSIT_VERSION, DEPOSIT_OP_DEMAND, Ser(p)));
}

/** PROTEST: the demand's payout script and pre-auth signature ride along unchecked here (connect matches them to the
 *  demand), so only the payload cap bounds them. */
CMutableTransaction DepositProtestTx(const Len& L)
{
    DepositProtest p;
    p.nHouseID = HOUSE;
    p.nPrincipal = NOTE_SWAP_MIN_MG;
    p.nRateBps = 500;
    p.nMaturityHeight = 1000;
    p.nOriginationHeight = 100;
    p.nDemandTag = 100 | NOTE_DEMAND_PREAUTH_BIT;
    p.vchHolderPubKey = Pub(L("vchHolderPubKey", 33), 1);
    p.nPrevProtestOpen = p.nPrevProtestHeight = p.nPrevProtestDemandHeight = 0;
    p.vchPayoutScript = Fill(L("vchPayoutScript", 25));
    p.vchPreAuthSig = Fill(L("vchPreAuthSig", 70));
    p.vchHolderSig = Fill(L("vchHolderSig", 70));
    p.choice = Choice(L("choice.vTokenID", 1));
    return DepositCustody(Tx(TRANSACTION_DEPOSIT_VERSION, DEPOSIT_OP_PROTEST, Ser(p)));
}

/** DISCHARGE in its fullest form: house-authorized, with token choices and the spread. */
CMutableTransaction DepositDischargeTx(const Len& L)
{
    DepositDischarge p;
    p.nHouseID = HOUSE;
    const size_t n = L("vEntries", 2);
    for (size_t i = 0; i < n; i++) {
        DepositDischargeEntry e;
        e.vchHolderPubKey = i == 0 ? Pub(L("entry.vchHolderPubKey", 33), 2) : KeyShape(i);
        e.vchPayoutScript = Fill(i == 0 ? L("entry.vchPayoutScript", 25) : 25);
        e.vchPreAuthSig = Fill(i == 0 ? L("entry.vchPreAuthSig", 70) : 70);
        p.vEntries.push_back(e);
        p.vChoice.push_back(i == 0 ? Choice(L("choice.vTokenID", 1)) : DemandTokenChoice());
    }
    p.nPrevProtestOpen = 0;
    p.nRateNamed = 0;
    p.fBrassage = 1;   // the spread is owed: vout[1] is its escrow output, the entries' payouts around it
    p.vchHousePubKey = Pub(L("vchHousePubKey", 33), 1);
    p.vchHouseSig = Fill(L("vchHouseSig", 70));
    CMutableTransaction m = Tx(TRANSACTION_DEPOSIT_VERSION, DEPOSIT_OP_DISCHARGE, Ser(p));
    for (size_t i = 0; i < n + 1; i++)
        m.vout.push_back(i == 1 ? CTxOut(COIN, HouseEscrowScript(uint256S("ab"))) : CTxOut(COIN, P2pkh(7)));
    return Change(m);
}

// -- pools (v15) ---------------------------------------------------------------------------------------------------------

const uint32_t POOL = 5;
const uint64_t RESERVE = 1000000;

/** vout[0] and vout[1]: the pool's note-side and BTX-side escrow. */
CMutableTransaction PoolEscrow(CMutableTransaction m, CAmount amountBtx)
{
    m.vout.push_back(CTxOut(POOL_DUST_VALUE, PoolEscrowScript(POOL)));
    m.vout.push_back(CTxOut(amountBtx, PoolEscrowScript(POOL)));
    return m;
}

CTxOut PoolDustTo(const Bytes& vchPubKey) { return CTxOut(POOL_DUST_VALUE, PoolScriptForPubKey(vchPubKey)); }

/** CREATE: its approvers have no count bound but the payload cap (the contextual check reads each against the house). */
CMutableTransaction PoolCreateTx(const Len& L)
{
    PoolCreate p;
    p.nPoolID = POOL;
    p.nFeeBps = 30;
    p.nInitNoteUnits = RESERVE;
    p.amountInitBtx = RESERVE;
    p.nNoteChangeUnits = 0;
    p.vchCreatorPubKey = Pub(L("vchCreatorPubKey", 33), 1);
    p.vchCreatorSig = Fill(L("vchCreatorSig", 70));
    FillApprovers(p, L);
    CMutableTransaction m = PoolEscrow(Tx(TRANSACTION_POOL_VERSION, POOL_OP_CREATE, Ser(p)), p.amountInitBtx);
    m.vout.push_back(PoolDustTo(p.vchCreatorPubKey));
    return m;
}

CMutableTransaction PoolAddLiqTx(const Len& L)
{
    PoolAddLiq p;
    p.nPoolID = POOL;
    p.nPriorNoteReserve = p.nPriorLpSupply = RESERVE;
    p.amountPriorBtxReserve = RESERVE;
    p.nAddNoteUnits = 1000;
    p.amountAddBtx = 1000;
    BOOST_REQUIRE(PoolLpMintProportional(p.nAddNoteUnits, p.amountAddBtx, p.nPriorNoteReserve, p.amountPriorBtxReserve,
                                         p.nPriorLpSupply, p.nLpMinted));
    p.nNoteChangeUnits = 0;
    p.vchProviderPubKey = Pub(L("vchProviderPubKey", 33), 1);
    p.vchProviderSig = Fill(L("vchProviderSig", 70));
    CMutableTransaction m = PoolEscrow(Tx(TRANSACTION_POOL_VERSION, POOL_OP_ADD_LIQ, Ser(p)),
                                       p.amountPriorBtxReserve + p.amountAddBtx);
    m.vout.push_back(PoolDustTo(p.vchProviderPubKey));
    return m;
}

CMutableTransaction PoolRemoveLiqTx(const Len& L)
{
    PoolRemoveLiq p;
    p.nPoolID = POOL;
    p.nPriorNoteReserve = p.nPriorLpSupply = RESERVE;
    p.amountPriorBtxReserve = RESERVE;
    p.nBurnLp = 1000;
    BOOST_REQUIRE(PoolLpRedeemAmounts(p.nBurnLp, p.nPriorNoteReserve, p.amountPriorBtxReserve, p.nPriorLpSupply,
                                      p.nNoteOut, p.amountBtxOut));
    p.nLpChangeUnits = 0;
    p.vchProviderPubKey = Pub(L("vchProviderPubKey", 33), 1);
    p.vchProviderSig = Fill(L("vchProviderSig", 70));
    CMutableTransaction m = PoolEscrow(Tx(TRANSACTION_POOL_VERSION, POOL_OP_REMOVE_LIQ, Ser(p)),
                                       p.amountPriorBtxReserve - p.amountBtxOut);
    m.vout.push_back(PoolDustTo(p.vchProviderPubKey));
    m.vout.push_back(CTxOut(p.amountBtxOut, PoolScriptForPubKey(p.vchProviderPubKey)));
    return m;
}

CMutableTransaction PoolSwapTx(const Len& L)
{
    PoolSwap p;
    p.nPoolID = POOL;
    p.nPriorNoteReserve = p.nPriorLpSupply = RESERVE;
    p.amountPriorBtxReserve = RESERVE;
    p.nDirection = POOL_SWAP_NOTE_TO_BTX;
    p.nAmountIn = 1000;
    p.nMinOut = 900;
    p.nAmountOut = 990;
    p.nNoteChangeUnits = 0;
    p.vchTraderPubKey = Pub(L("vchTraderPubKey", 33), 1);
    p.vchTraderSig = Fill(L("vchTraderSig", 70));
    CMutableTransaction m = PoolEscrow(Tx(TRANSACTION_POOL_VERSION, POOL_OP_SWAP, Ser(p)),
                                       p.amountPriorBtxReserve - (CAmount)p.nAmountOut);
    m.vout.push_back(CTxOut((CAmount)p.nAmountOut, PoolScriptForPubKey(p.vchTraderPubKey)));
    return m;
}

/** RETIRE: one partner's trigger signature, or the approvers' (whose count only the payload cap bounds). */
CMutableTransaction PoolRetireTx(bool fSingle, const Len& L)
{
    PoolRetire p;
    p.nPoolID = POOL;
    p.nPriorNoteReserve = RESERVE;
    p.amountPriorBtxReserve = RESERVE;
    p.nPriorLpSupply = POOL_MIN_LIQUIDITY;
    p.nFeeBps = 30;
    p.nCreateHeight = 100;
    p.nTriggerPartnerIndex = 0;
    if (fSingle)
        p.vchTriggerSig = Fill(L("vchTriggerSig", 70));
    else
        FillApprovers(p, L);
    CMutableTransaction m = Tx(TRANSACTION_POOL_VERSION, POOL_OP_RETIRE, Ser(p));
    m.vout.push_back(CTxOut(p.amountPriorBtxReserve, P2pkh(7)));
    return m;
}

// -- tokens (v18) --------------------------------------------------------------------------------------------------------

const uint256 TOKEN = uint256S("70ce");

CMutableTransaction TokenTx(uint8_t nOp, const Bytes& vchPayload) { return Tx(TRANSACTION_TOKEN_VERSION, nOp, vchPayload); }

/** An annex entry: output nOut carries nUnits of token. */
CIssuedOut Annex(uint32_t nOut, const uint256& token, uint64_t nUnits)
{
    CIssuedOut o;
    o.nOut = nOut;
    o.tokenID = token;
    o.nUnits = nUnits;
    return o;
}

CMutableTransaction TokenCreateTx(const Len& L)
{
    IssuedCreate p;
    p.nKind = ISSUED_KIND_USD_CENTS;
    p.strTicker = Text(L("strTicker", 4), 'T');
    p.vchIssuerKey = Pub(L("vchIssuerKey", 33), 1);
    p.vchFreezeKey = Pub(L("vchFreezeKey", 33), 2);   // optional: absent, or a key
    p.vchBackingContract = Fill(L("vchBackingContract", 20), 0x11);
    p.vchBackingAddress = Fill(L("vchBackingAddress", 20), 0x12);
    p.strUpstream = Text(L("strUpstream", 4));
    p.nIssuerHouseID = 0;
    p.vchIssuerSig = Fill(L("vchIssuerSig", 70));   // verified at connect
    return Change(TokenTx(ISSUED_OP_CREATE, Ser(p)));
}

/** CREATE_V2: a general unit, backed on Ethereum (contract and account) or off FreeBank (a statement). */
CMutableTransaction TokenCreateV2Tx(bool fEthereum, const Len& L)
{
    IssuedCreateV2 p;
    p.nVersion = ISSUED_CREATE_V2_VERSION;
    p.nKind = ISSUED_KIND_GENERAL;
    p.strTicker = Text(L("strTicker", 4), 'T');
    p.strUnitName = Text(L("strUnitName", 4));
    p.nDecimals = 2;
    p.vchIssuerKey = Pub(L("vchIssuerKey", 33), 1);
    p.vchFreezeKey = Pub(L("vchFreezeKey", 33), 2);
    p.nBackingForm = fEthereum ? ISSUED_BACKING_ETHEREUM : ISSUED_BACKING_OFFCHAIN;
    if (fEthereum) {
        p.vchBackingContract = Fill(L("vchBackingContract", 20), 0x11);
        p.vchBackingAddress = Fill(L("vchBackingAddress", 20), 0x12);
    } else {
        p.strBackingStatement = Text(L("strBackingStatement", 16));
    }
    p.nBurnForms = ISSUED_BURN_FORMS_ALL;
    p.nBurnMinUnits = std::max<uint64_t>(IssuedBurnMinFloor(p.nKind), 1000);
    p.strUpstream = Text(L("strUpstream", 4));
    p.nIssuerHouseID = 0;
    p.vchIssuerSig = Fill(L("vchIssuerSig", 70));   // verified at connect
    p.vchFreezeKeySig = Fill(L("vchFreezeKeySig", 70));
    return Change(TokenTx(ISSUED_OP_CREATE_V2, Ser(p)));
}

CMutableTransaction TokenMintTx(const Len& L)
{
    IssuedMint p;
    p.tokenID = TOKEN;
    p.nUnits = 1000;
    p.vchIssuerSig = Fill(L("vchIssuerSig", 70));   // verified at connect
    CMutableTransaction m = Change(TokenTx(ISSUED_OP_MINT, Ser(p)));
    m.vIssuedOut.push_back(Annex(0, TOKEN, 1000));
    return m;
}

CMutableTransaction TokenBurnTx(const Len& L)
{
    IssuedBurn p;
    p.tokenID = TOKEN;
    p.nUnits = ISSUED_BURN_MIN_UNITS;
    p.vchEthDest = Fill(L("vchEthDest", 20), 0x13);
    return Change(TokenTx(ISSUED_OP_BURN, Ser(p)));
}

/** BURN_V2: paid on Ethereum (a 20-byte account) or off FreeBank (a 32-byte reference). */
CMutableTransaction TokenBurnV2Tx(bool fEthereum, const Len& L)
{
    IssuedBurnV2 p;
    p.tokenID = TOKEN;
    p.nUnits = ISSUED_BURN_MIN_UNITS;
    p.nForm = fEthereum ? ISSUED_BURN_ETHEREUM : ISSUED_BURN_OFFCHAIN;
    p.vchDest = Fill(L("vchDest", fEthereum ? 20 : ISSUED_BURN_REF_SIZE), 0x13);
    return Change(TokenTx(ISSUED_OP_BURN_V2, Ser(p)));
}

CMutableTransaction TokenTransferTx(const Len&)
{
    CMutableTransaction m = Change(TokenTx(ISSUED_OP_TRANSFER, Bytes()));
    m.vIssuedOut.push_back(Annex(0, TOKEN, 1000));
    return m;
}

CMutableTransaction TokenFreezeTx(uint8_t nOp, const Len& L)
{
    IssuedFreeze p;
    p.tokenID = TOKEN;
    const size_t n = L("outpoints", 2);
    for (size_t i = 0; i < n; i++) {
        p.vOutpoint.push_back(COutPoint(uint256S("f2"), (uint32_t)i));
        p.vFrozen.push_back(1000);
    }
    p.vchFreezeSig = Fill(L("vchFreezeSig", 70));   // verified at connect
    return Change(TokenTx(nOp, Ser(p)));
}

CMutableTransaction TokenRotateIssuerTx(const Len& L)
{
    IssuedRotateIssuer p;
    p.tokenID = TOKEN;
    p.vchNewKey = Pub(L("vchNewKey", 33), 3);
    p.vchIssuerSig = Fill(L("vchIssuerSig", 70));   // verified at connect
    p.vchNewKeySig = Fill(L("vchNewKeySig", 70));
    return Change(TokenTx(ISSUED_OP_ROTATE_ISSUER, Ser(p)));
}

CMutableTransaction TokenRotateFreezeTx(const Len& L)
{
    IssuedRotateFreeze p;
    p.tokenID = TOKEN;
    p.vchNewKey = Pub(L("vchNewKey", 33), 3);
    p.vchIssuerSig = Fill(L("vchIssuerSig", 70));   // verified at connect
    p.vchFreezeSig = Fill(L("vchFreezeSig", 70));   // verified at connect
    p.vchNewKeySig = Fill(L("vchNewKeySig", 70));
    return Change(TokenTx(ISSUED_OP_ROTATE_FREEZE, Ser(p)));
}

/** A pool op's custody outputs: vout[0] carries nUnits of the token, vout[1] nSats, both at the token's pool script;
 *  then, where nLp > 0, vout[2] carries nLp of the pool's LP token. */
CMutableTransaction TokenPoolOuts(CMutableTransaction m, uint64_t nUnits, CAmount nSats, uint64_t nLp)
{
    m.vout.push_back(CTxOut(0, TokenPoolScript(TOKEN)));
    m.vout.push_back(CTxOut(nSats, TokenPoolScript(TOKEN)));
    m.vIssuedOut.push_back(Annex(0, TOKEN, nUnits));
    if (nLp > 0) {
        m.vout.push_back(CTxOut(0, P2pkh(6)));
        m.vIssuedOut.push_back(Annex(2, LpTokenID(TOKEN), nLp));
    }
    return Change(m);
}

CMutableTransaction TokenPoolCreateTx(const Len&)
{
    IssuedPoolCreate p;
    p.tokenID = TOKEN;
    p.nFeeBps = 30;
    p.nInitUnits = 100000;
    p.nInitSats = 100000;
    p.nLpOut = 99000;
    return TokenPoolOuts(TokenTx(ISSUED_OP_POOL_CREATE, Ser(p)), p.nInitUnits, p.nInitSats, p.nLpOut);
}

CMutableTransaction TokenPoolAddTx(const Len&)
{
    IssuedPoolAdd p;
    p.tokenID = TOKEN;
    p.nPriorLpSupply = 100000;
    p.nAddUnits = 1000;
    p.nAddSats = 1000;
    p.nLpMinted = 1000;
    return TokenPoolOuts(TokenTx(ISSUED_OP_POOL_ADD, Ser(p)), 101000, 101000, p.nLpMinted);
}

CMutableTransaction TokenPoolRemoveTx(const Len&)
{
    IssuedPoolRemove p;
    p.tokenID = TOKEN;
    p.nPriorLpSupply = 100000;
    p.nBurnLp = 1000;
    p.nUnitsOut = 1000;
    p.nSatsOut = 1000;
    return TokenPoolOuts(TokenTx(ISSUED_OP_POOL_REMOVE, Ser(p)), 99000, 99000, 0);
}

CMutableTransaction TokenPoolSwapTx(const Len&)
{
    IssuedPoolSwap p;
    p.tokenID = TOKEN;
    p.fSellTokens = 1;
    p.nAmountIn = 1000;
    p.nAmountOut = 990;
    return TokenPoolOuts(TokenTx(ISSUED_OP_POOL_SWAP, Ser(p)), 101000, 99010, 0);
}

// -- the registry -----------------------------------------------------------------------------------------------------

/** One sample builder, or several for a row whose sub-kinds bound different fields: a field the row declares as
 *  "KIND:name" is probed on the variant KIND, an unprefixed field on the row's first variant (and every variant must
 *  fill it). */
struct Sample {
    std::string strVariant;
    Builder build;
};

std::map<std::pair<int, int>, std::vector<Sample>> Samples()
{
    std::map<std::pair<int, int>, std::vector<Sample>> m;
    const auto one = [](Builder b) { return std::vector<Sample>{{"", std::move(b)}}; };
    const int B = TRANSACTION_BILL_VERSION;
    m[{B, BILL_OP_ISSUE}] = one(BillIssueTx);
    m[{B, BILL_OP_ENDORSE}] = one(BillEndorseTx);
    m[{B, BILL_OP_RETIRE}] = one(BillRetireTx);
    m[{B, BILL_OP_CLAIM}] = one(BillClaimTx);
    m[{B, BILL_OP_DISCOUNT}] = one(BillDiscountTx);
    m[{B, BILL_OP_RECOURSE}] = one(BillRecourseTx);
    m[{B, BILL_OP_HRETIRE}] = one(BillHRetireTx);
    m[{B, BILL_OP_HCLAIM}] = one(BillHClaimTx);
    m[{B, BILL_OP_HRETIRE_NOTES}] = one([](const Len& L) { return BillHRetireNotesTx(BILL_OP_HRETIRE_NOTES, L); });
    m[{B, BILL_OP_HRETIRE_ESCROW}] = one([](const Len& L) { return BillHRetireNotesTx(BILL_OP_HRETIRE_ESCROW, L); });
    m[{B, BILL_OP_HCLAIM_ESCROW}] = one(BillHClaimEscrowTx);
    m[{B, BILL_OP_TITLE_RELEASE}] = one(BillTitleReleaseTx);
    const int H = TRANSACTION_HOUSE_VERSION;
    m[{H, HOUSE_OP_REGISTER}] = one([](const Len& L) { return HouseRegisterTx(HOUSE_OP_REGISTER, L); });
    m[{H, HOUSE_OP_REGISTER_MO}] = one([](const Len& L) { return HouseRegisterTx(HOUSE_OP_REGISTER_MO, L); });
    m[{H, HOUSE_OP_TOPUP}] = one(HouseTopupTx);
    m[{H, HOUSE_OP_ADMIT}] = one(HouseAdmitTx);
    m[{H, HOUSE_OP_EXIT}] = {{"VOL", [](const Len& L) { return HouseExitTx(true, L); }},
                             {"EXPEL", [](const Len& L) { return HouseExitTx(false, L); }}};
    m[{H, HOUSE_OP_WINDDOWN}] = one([](const Len& L) { return HouseApproversOnlyTx<HouseWinddown>(HOUSE_OP_WINDDOWN, L); });
    m[{H, HOUSE_OP_RECLAIM}] = one(HouseReclaimTx);
    m[{H, HOUSE_OP_ATTEST}] = one(HouseAttestTx);
    m[{H, HOUSE_OP_DEFER}] = one(HouseDeferTx);
    m[{H, HOUSE_OP_RELEASE}] = one([](const Len& L) { return HouseApproversOnlyTx<HouseRelease>(HOUSE_OP_RELEASE, L); });
    for (const uint8_t nOp : {HOUSE_OP_MEMBER_ADD, HOUSE_OP_MEMBER_REMOVE, HOUSE_OP_MEMBER_PURGE})
        m[{H, nOp}] = one([nOp](const Len& L) { return HouseMemberTx(nOp, L); });
    m[{H, HOUSE_OP_CLOSE}] = one(HouseCloseTx);
    m[{H, HOUSE_OP_RATE}] = {{"POST", [](const Len& L) { return HouseRateTx(true, L); }},
                             {"SETKEY", [](const Len& L) { return HouseRateTx(false, L); }}};
    m[{H, HOUSE_OP_CHARTER}] = {{"ETH", [](const Len& L) { return HouseCharterTx(false, L); }},
                                {"NATIVE", [](const Len& L) { return HouseCharterTx(true, L); }}};
    m[{H, HOUSE_OP_ESCROW_MERGE}] = one(HouseEscrowMergeTx);
    m[{H, HOUSE_OP_VAULT}] = one(HouseVaultTx);
    const int N = TRANSACTION_NOTE_VERSION;
    m[{N, NOTE_OP_MINT}] = one(NoteMintTx);
    m[{N, NOTE_OP_TRANSFER}] = one(NoteTransferTx);
    m[{N, NOTE_OP_REDEEM}] = one(NoteRedeemTx);
    m[{N, NOTE_OP_LOCK}] = one(NoteLockTx);
    m[{N, NOTE_OP_UNLOCK}] = one(NoteUnlockTx);
    m[{N, NOTE_OP_CLAIM}] = one(NoteClaimTx);
    m[{N, NOTE_OP_DEMAND}] = one(NoteDemandTx);
    m[{N, NOTE_OP_PROTEST}] = one(NoteProtestTx);
    m[{N, NOTE_OP_TOKEN_KEYSET}] = one(NoteTokenKeysetTx);
    m[{N, NOTE_OP_TOKEN_POST}] = one(NoteTokenPostTx);
    m[{N, NOTE_OP_TOKEN_CLAIM}] = one(NoteTokenClaimTx);
    m[{N, NOTE_OP_TOKEN_COLLECT}] = one(NoteTokenCollectTx);
    m[{N, NOTE_OP_SWAP}] = one(NoteSwapTx);
    m[{N, NOTE_OP_SWAP_DONE}] = one(NoteSwapDoneTx);
    m[{N, NOTE_OP_SWAP_PAY}] = one([](const Len&) { return NoteSwapFixedTx<NoteSwapPay>(NOTE_OP_SWAP_PAY); });
    m[{N, NOTE_OP_SWAP_PROTEST}] = one([](const Len&) { return NoteSwapFixedTx<NoteSwapProtest>(NOTE_OP_SWAP_PROTEST); });
    m[{N, NOTE_OP_SWAP_EXPIRE}] = one([](const Len&) { return NoteSwapFixedTx<NoteSwapExpire>(NOTE_OP_SWAP_EXPIRE); });
    m[{N, NOTE_OP_SWAP_CLAIM}] = one([](const Len&) { return NoteSwapFixedTx<NoteSwapClaim>(NOTE_OP_SWAP_CLAIM); });
    m[{N, NOTE_OP_CLAIM_REGISTER}] = one([](const Len& L) { return ClaimRegisterTx(N, NOTE_OP_CLAIM_REGISTER, L); });
    m[{N, NOTE_OP_CLAIM_COLLECT}] = one(ClaimCollectTx);
    const int D = TRANSACTION_DEPOSIT_VERSION;
    m[{D, DEPOSIT_OP_ORIGINATE}] = one(DepositOriginateTx);
    m[{D, DEPOSIT_OP_TRANSFER}] = one(DepositTransferTx);
    m[{D, DEPOSIT_OP_WITHDRAW}] = one(DepositWithdrawTx);
    m[{D, DEPOSIT_OP_CLAIM}] = one(DepositClaimTx);
    m[{D, DEPOSIT_OP_DEMAND}] = one(DepositDemandTx);
    m[{D, DEPOSIT_OP_PROTEST}] = one(DepositProtestTx);
    m[{D, DEPOSIT_OP_DISCHARGE}] = one(DepositDischargeTx);
    m[{D, DEPOSIT_OP_CLAIM_REGISTER}] = one([](const Len& L) { return ClaimRegisterTx(D, DEPOSIT_OP_CLAIM_REGISTER, L); });
    const int P = TRANSACTION_POOL_VERSION;
    m[{P, POOL_OP_CREATE}] = one(PoolCreateTx);
    m[{P, POOL_OP_ADD_LIQ}] = one(PoolAddLiqTx);
    m[{P, POOL_OP_REMOVE_LIQ}] = one(PoolRemoveLiqTx);
    m[{P, POOL_OP_SWAP}] = one(PoolSwapTx);
    m[{P, POOL_OP_RETIRE}] = {{"SINGLE", [](const Len& L) { return PoolRetireTx(true, L); }},
                              {"MULTI", [](const Len& L) { return PoolRetireTx(false, L); }}};
    const int T = TRANSACTION_TOKEN_VERSION;
    m[{T, ISSUED_OP_CREATE}] = one(TokenCreateTx);
    m[{T, ISSUED_OP_MINT}] = one(TokenMintTx);
    m[{T, ISSUED_OP_BURN}] = one(TokenBurnTx);
    m[{T, ISSUED_OP_TRANSFER}] = one(TokenTransferTx);
    m[{T, ISSUED_OP_FREEZE}] = one([](const Len& L) { return TokenFreezeTx(ISSUED_OP_FREEZE, L); });
    m[{T, ISSUED_OP_UNFREEZE}] = one([](const Len& L) { return TokenFreezeTx(ISSUED_OP_UNFREEZE, L); });
    m[{T, ISSUED_OP_POOL_CREATE}] = one(TokenPoolCreateTx);
    m[{T, ISSUED_OP_POOL_ADD}] = one(TokenPoolAddTx);
    m[{T, ISSUED_OP_POOL_REMOVE}] = one(TokenPoolRemoveTx);
    m[{T, ISSUED_OP_POOL_SWAP}] = one(TokenPoolSwapTx);
    m[{T, ISSUED_OP_CREATE_V2}] = {{"ETH", [](const Len& L) { return TokenCreateV2Tx(true, L); }},
                                   {"OFFCHAIN", [](const Len& L) { return TokenCreateV2Tx(false, L); }}};
    m[{T, ISSUED_OP_BURN_V2}] = {{"ETH", [](const Len& L) { return TokenBurnV2Tx(true, L); }},
                                 {"OFFCHAIN", [](const Len& L) { return TokenBurnV2Tx(false, L); }}};
    m[{T, ISSUED_OP_ROTATE_ISSUER}] = one(TokenRotateIssuerTx);
    m[{T, ISSUED_OP_ROTATE_FREEZE}] = one(TokenRotateFreezeTx);
    const int S = TRANSACTION_SETTLE_VERSION;
    m[{S, SETTLE_OP_EXCHANGE}] = one(SettleExchangeTx);
    m[{S, SETTLE_OP_NET}] = one(SettleNetTx);
    return m;
}

// -- the probes -------------------------------------------------------------------------------------------------------

/** CheckTransaction's verdict: "" for a pass, else the reason and its score. */
std::pair<std::string, int> Shape(const CMutableTransaction& m)
{
    CValidationState state;
    if (CheckTransaction(CTransaction(m), state))
        return {"", 0};
    int nDoS = -1;
    state.IsInvalid(nDoS);
    return {state.GetRejectReason(), nDoS};
}

/** The payload cap a field bounded only by it (OP_FIELD_CAP) is probed against; 0 where no payload cap applies and
 *  only the transaction's own size limit bounds the field (settlement NET: consensus keeps no cap on a round's houses,
 *  settle.h's MAX_SETTLE_NET_HOUSES_POLICY is relay policy). */
size_t PayloadCap(const CMutableTransaction& m)
{
    switch (m.nVersion) {
    case TRANSACTION_BILL_VERSION:
        return m.nBillOp == BILL_OP_DISCOUNT ? MAX_BILL_DISCOUNT_PAYLOAD
                                             : m.nBillOp > BILL_OP_DISCOUNT ? MAX_BILL_OP_PAYLOAD : MAX_BILL_BODY_BYTES + 1024;
    case TRANSACTION_HOUSE_VERSION:
        return 16384;   // CheckHouseTransactionShape's cap
    case TRANSACTION_NOTE_VERSION:   // CheckNoteTransactionShape's caps (none before a swap op's branch)
        return (m.nNoteOp == NOTE_OP_TOKEN_POST || m.nNoteOp == NOTE_OP_TOKEN_CLAIM || m.nNoteOp == NOTE_OP_REDEEM) ? 100000
                                                                                                             : 32768;
    case TRANSACTION_DEPOSIT_VERSION:   // CheckDepositTransactionShape's caps
        return m.nDepositOp == DEPOSIT_OP_DISCHARGE ? 100000 : 32768;
    case TRANSACTION_POOL_VERSION:
        return MAX_POOL_PAYLOAD;
    case TRANSACTION_TOKEN_VERSION:
        return MAX_ISSUED_PAYLOAD;
    case TRANSACTION_SETTLE_VERSION:
        return m.nSettleOp == SETTLE_OP_EXCHANGE ? MAX_SETTLE_PAYLOAD : 0;
    }
    return 0;
}

/** Check 13's other direction: the sample with its escrow output, for a row whose sample leaves it out by a payload
 *  flag (the brassage REDEEM, the note CLAIM and SWAP_CLAIM with escrow change, the token COLLECT with change). */
template <typename T>
CMutableTransaction WithEscrowFlag(CMutableTransaction m, uint8_t T::*pFlag, size_t nOuts)
{
    T p;
    BOOST_REQUIRE(DecodeNotePayload(m.vchNotePayload, p));
    p.*pFlag = 1;
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << p;
    m.vchNotePayload.assign(ss.begin(), ss.end());
    while (m.vout.size() < nOuts)
        m.vout.push_back(CTxOut(COIN, P2pkh(7)));
    return m;
}
CMutableTransaction EscrowForm(int nVersion, uint8_t nOp, const CMutableTransaction& m)
{
    if (nVersion == TRANSACTION_NOTE_VERSION && nOp == NOTE_OP_REDEEM)
        return WithEscrowFlag(m, &NoteRedeem::fBrassage, 2);
    if (nVersion == TRANSACTION_NOTE_VERSION && nOp == NOTE_OP_CLAIM)
        return WithEscrowFlag(m, &NoteClaim::fEscrowChange, 2);
    if (nVersion == TRANSACTION_NOTE_VERSION && nOp == NOTE_OP_SWAP_CLAIM)
        return WithEscrowFlag(m, &NoteSwapClaim::fEscrowChange, 2);
    if (nVersion == TRANSACTION_NOTE_VERSION && nOp == NOTE_OP_TOKEN_COLLECT)
        return WithEscrowFlag(m, &NoteTokenCollect::fEscrowChange, 1);
    if (nVersion == TRANSACTION_NOTE_VERSION && nOp == NOTE_OP_CLAIM_COLLECT)
        return WithEscrowFlag(m, &FailedClaimCollect::fEscrowChange, 1);
    return m;
}

/** A coin's bytes as the chainstate stores them, tags included. */
std::vector<unsigned char> CoinBytes(const Coin& coin)
{
    CDataStream ss(SER_DISK, PROTOCOL_VERSION);
    ss << coin;
    return std::vector<unsigned char>(ss.begin(), ss.end());
}

/** The outputs of tx the taggers make house escrow. */
std::set<uint32_t> EscrowOutputs(const CTransaction& tx)
{
    std::set<uint32_t> set;
    const std::vector<Coin> vTag = FamilyOutputTags(tx);
    for (uint32_t o = 0; o < vTag.size(); o++)
        if (vTag[o].fHouseEscrow)
            set.insert(o);
    return set;
}

std::string VariantOf(const std::string& strField, std::string& strName)
{
    const size_t nColon = strField.find(':');
    strName = nColon == std::string::npos ? strField : strField.substr(nColon + 1);
    return nColon == std::string::npos ? "" : strField.substr(0, nColon);
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(op_bounds_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(op_bounds_complete)
{
    const auto mapSample = Samples();
    unsigned nRows = 0, nFields = 0, nProbes = 0;
    for (const OpFamilyRule& f : GetOpFamilies()) {
        for (unsigned i = 0; i < f.nRows; i++) {
            const OpRule& r = f.pRows[i];
            const std::string strRow = strprintf("v%d op %d (%s)", f.nVersion, r.nOp, r.pszName);
            if (r.status != OpStatus::LIVE) {
                BOOST_CHECK_MESSAGE(r.nFields == 0 && r.nFixedBytes == 0, strRow + ": a row that isn't live declares fields");
                continue;
            }
            const auto it = mapSample.find({f.nVersion, r.nOp});
            BOOST_CHECK_MESSAGE(it != mapSample.end(), strRow + ": no sample");
            if (it == mapSample.end())
                continue;
            nRows++;
            const std::vector<Sample>& vSample = it->second;
            // Each variant passes, fills exactly the fields declared for it, and has the declared fixed size.
            std::map<std::string, std::set<std::string>> mapDeclared;   // variant -> field names
            for (const Sample& smp : vSample)
                mapDeclared[smp.strVariant];
            for (uint8_t k = 0; k < r.nFields; k++) {
                std::string strName;
                const std::string strVariant = VariantOf(r.fields[k].pszName, strName);
                BOOST_CHECK_MESSAGE(strVariant.empty() || mapDeclared.count(strVariant),
                                    strRow + ": no variant " + strVariant + " for " + strName);
                for (auto& vd : mapDeclared)
                    if (strVariant.empty() || vd.first == strVariant)
                        vd.second.insert(strName);
            }
            for (const Sample& smp : vSample) {
                const std::string strSample = strRow + (smp.strVariant.empty() ? "" : " " + smp.strVariant);
                const Len dflt;
                const auto v = Shape(smp.build(dflt));
                BOOST_CHECK_MESSAGE(v.first.empty(), strSample + ": the sample is refused: " + v.first);
                const std::set<std::string>& setDeclared = mapDeclared[smp.strVariant];
                for (const std::string& s : dflt.Asked())
                    BOOST_CHECK_MESSAGE(setDeclared.count(s), strSample + ": the sample fills " + s + ", which the row doesn't declare");
                for (const std::string& s : setDeclared)
                    BOOST_CHECK_MESSAGE(dflt.Asked().count(s), strSample + ": the row declares " + s + ", which the sample never fills");
                std::map<std::string, size_t> mapZero;
                for (const std::string& s : setDeclared)
                    mapZero[s] = 0;
                const size_t nFixed = OpPayload(CTransaction(smp.build(Len(mapZero)))).size();
                BOOST_CHECK_MESSAGE(nFixed == r.nFixedBytes, strprintf("%s: the payload with every declared field empty is %u "
                                                                       "bytes, the row says %u", strSample, nFixed, r.nFixedBytes));
            }
            // Each bound, on its variant.
            for (uint8_t k = 0; k < r.nFields; k++) {
                const OpField& fd = r.fields[k];
                std::string strName;
                const std::string strVariant = VariantOf(fd.pszName, strName);
                const Sample* pSample = &vSample[0];
                for (const Sample& smp : vSample)
                    if (smp.strVariant == strVariant)
                        pSample = &smp;
                const Builder& build = pSample->build;
                nFields++;
                const auto fnAt = [&](size_t n) { nProbes++; return Shape(build(Len({{strName, n}}))); };
                const std::string strField = strprintf("%s field %s", strRow, fd.pszName);
                const auto atMin = fnAt(fd.nMin);
                BOOST_CHECK_MESSAGE(atMin.first.empty(), strField + ": refused at its min: " + atMin.first);
                std::string strUnder = "-";
                if (fd.nMin > 0) {
                    const auto under = fnAt(fd.nMin - 1);
                    strUnder = under.first;
                    BOOST_CHECK_MESSAGE(!under.first.empty() && under.second == 100, strField + ": not refused at 100 below its min");
                }
                if (fd.nMax != OP_FIELD_CAP) {
                    const auto at = fnAt(fd.nMax), over = fnAt((size_t)fd.nMax + 1);
                    BOOST_CHECK_MESSAGE(at.first.empty(), strField + ": refused at its max: " + at.first);
                    BOOST_CHECK_MESSAGE(!over.first.empty() && over.second == 100,
                                        strField + ": not refused at 100 above its max (" + over.first + ")");
                    BOOST_TEST_MESSAGE(strprintf("%s [%u, %u]: under %s, over %s", strField, fd.nMin, fd.nMax, strUnder, over.first));
                    continue;
                }
                // Bounded only by the payload cap: the most that fits under the cap passes, one more is refused.
                const size_t nCap = PayloadCap(build(Len()));
                if (nCap == 0) {   // only the transaction's size bounds it
                    BOOST_TEST_MESSAGE(strprintf("%s [%u, tx size]: under %s", strField, fd.nMin, strUnder));
                    continue;
                }
                const auto fnSize = [&](size_t n) { return OpPayload(CTransaction(build(Len({{strName, n}})))).size(); };
                size_t nLo = fd.nMin, nHi = fd.nMin + 1;   // fnSize(nLo) <= nCap < fnSize(nHi)
                while (fnSize(nHi) <= nCap) {
                    nLo = nHi;
                    nHi *= 2;
                }
                while (nHi - nLo > 1) {
                    const size_t nMid = nLo + (nHi - nLo) / 2;
                    (fnSize(nMid) <= nCap ? nLo : nHi) = nMid;
                }
                const auto at = fnAt(nLo), over = fnAt(nHi);
                BOOST_TEST_MESSAGE(strprintf("%s [%u, cap]: under %s, at %u fits, over %s", strField, fd.nMin, strUnder, nLo,
                                             over.first));
                BOOST_CHECK_MESSAGE(at.first.empty(), strprintf("%s: refused at %u, a %u-byte payload: %s", strField, nLo,
                                                                fnSize(nLo), at.first));
                BOOST_CHECK_MESSAGE(!over.first.empty() && over.second == 100,
                                    strprintf("%s: not refused at 100 at %u, a %u-byte payload over the cap", strField, nHi,
                                              fnSize(nHi)));
            }
        }
    }
    BOOST_TEST_MESSAGE(strprintf("op bounds: %u live rows, %u fields, %u probes", nRows, nFields, nProbes));
}

// The table's own consistency (optable.md 3.1c, the amendment's second half), on the samples above. Numbers are the
// design's. Checked elsewhere: 11 (the switch column against CheckOpSwitch on a sample of each row) is
// op_switch_tests'; 12's first half (fFundOut only on CLOSE and RECLAIM) is family_outputs_tests' op1_fund_half; 15 (the
// crossing: every family swept) is op_table_complete's. 13 (the escrow column) comes with its column, at EC-1. 14 (apply
// bits against the stores a sample's connect writes) needs a connect harness this file doesn't have: later.
BOOST_AUTO_TEST_CASE(op_table_consistency)
{
    const auto mapSample = Samples();
    const auto fnNoHash = [](const uint256&, uint32_t&) { return false; };
    unsigned nSamples = 0;
    for (const OpFamilyRule& f : GetOpFamilies()) {
        // 4. A retired row is its family's default row but for its status and name: no live trait left on it.
        const OpRule& d = *f.pDefault;
        for (unsigned i = 0; i < f.nRows; i++) {
            const OpRule& r = f.pRows[i];
            const std::string strRow = strprintf("v%d op %d (%s)", f.nVersion, r.nOp, r.pszName);
            if (r.status == OpStatus::RETIRED) {
                BOOST_CHECK_MESSAGE(r.slot == d.slot && r.protect == d.protect && r.fStatusReader == d.fStatusReader &&
                                        r.fClock == d.fClock && r.tokenKeys == d.tokenKeys && r.idKeys == d.idKeys &&
                                        r.tagId == d.tagId && r.fTagLive == d.fTagLive && r.apply == d.apply &&
                                        r.coinTag == d.coinTag && r.sw == d.sw && r.fields == d.fields &&
                                        r.nFields == d.nFields && r.nFixedBytes == d.nFixedBytes && r.auth == d.auth &&
                                        r.authKeys == d.authKeys && r.fFundOut == d.fFundOut &&
                                        r.fIdGuardYields == d.fIdGuardYields && r.escrow == d.escrow,
                                    strRow + ": a retired row differs from its family's default row");
            }
            // 5. The conditional protect values sit on the op whose payload IsHouseSlotProtective decodes for them.
            if (r.protect == OpProtect::DISCHARGE_HOUSE_AUTH)
                BOOST_CHECK_MESSAGE((f.nVersion == TRANSACTION_NOTE_VERSION && r.nOp == NOTE_OP_REDEEM) ||
                                        (f.nVersion == TRANSACTION_DEPOSIT_VERSION && r.nOp == DEPOSIT_OP_DISCHARGE),
                                    strRow + ": DISCHARGE_HOUSE_AUTH off note REDEEM and deposit DISCHARGE");
            if (r.protect == OpProtect::RECOURSE_NAMES_HOUSE)
                BOOST_CHECK_MESSAGE(f.nVersion == TRANSACTION_BILL_VERSION && r.nOp == BILL_OP_RECOURSE,
                                    strRow + ": RECOURSE_NAMES_HOUSE off bill RECOURSE");
            if (r.protect == OpProtect::RECLAIM_INSOLVENT)
                BOOST_CHECK_MESSAGE(f.nVersion == TRANSACTION_HOUSE_VERSION && r.nOp == HOUSE_OP_RECLAIM,
                                    strRow + ": RECLAIM_INSOLVENT off house RECLAIM");
            // 6. A protective row is seen by some guard: a house slot, an identity key, a token slot or a swap lock.
            if (r.protect != OpProtect::NO)
                BOOST_CHECK_MESSAGE(r.slot != OpSlot::NONE || r.idKeys != OpIdKeys::NONE || r.tokenKeys != OpTokenKeys::NONE ||
                                        (f.nVersion == TRANSACTION_NOTE_VERSION && IsNoteSwapOp(r.nOp)),
                                    strRow + ": protective, but no guard sees it");
            // 7. (Y-1) A yielder isn't protective, and holds an id-guard key (a bill or other identity key, a token
            // slot, or a swap lock): a yielder that is also protective would meet itself, and one with no key never
            // meets a guard.
            if (r.fIdGuardYields)
                BOOST_CHECK_MESSAGE(r.protect == OpProtect::NO &&
                                        (r.idKeys != OpIdKeys::NONE || r.tokenKeys != OpTokenKeys::NONE ||
                                         (f.nVersion == TRANSACTION_NOTE_VERSION && IsNoteSwapOp(r.nOp))),
                                    strRow + ": a yielder that is protective, or meets no id guard");
            // 13. (EC-1) The escrow column against itself: pruning, merging or a spend from the switch is a spend, and
            // a row lists its escrow outputs on one list at most. Against the taggers: below, on the samples.
            if (r.escrow & (ESC_PRUNE | ESC_MERGE | ESC_FROM_SWITCH))
                BOOST_CHECK_MESSAGE(r.escrow & ESC_SPENDS, strRow + ": prunes, merges or spends from the switch, but no ESC_SPENDS");
            BOOST_CHECK_MESSAGE((r.escrow & (ESC_ADD_CHANGE | ESC_ADD_RESERVE)) != (ESC_ADD_CHANGE | ESC_ADD_RESERVE),
                                strRow + ": lists its escrow outputs on both lists");
            if (r.status != OpStatus::LIVE) {
                BOOST_CHECK_MESSAGE(r.escrow == 0, strRow + ": a row that isn't live has escrow bits");
                continue;
            }
            // 8, 9. A status reader takes no slot; the house it reads, or the slot it takes, sits within the fixed
            // bytes (and below, on the samples, doesn't move with any field).
            if (r.fStatusReader)
                BOOST_CHECK_MESSAGE(r.slot == OpSlot::NONE && r.nFixedBytes >= 4, strRow + ": status reader with a slot");
            if (r.slot == OpSlot::BYTE0 || r.slot == OpSlot::BYTE4)
                BOOST_CHECK_MESSAGE(r.nFixedBytes >= (r.slot == OpSlot::BYTE0 ? 4 : 8), strRow + ": slot past the fixed bytes");
            const auto it = mapSample.find({f.nVersion, r.nOp});
            if (it == mapSample.end())
                continue;   // op_bounds_complete reports it
            // The house id the op's own check reads: a pool is its house's (one per house).
            const uint32_t nHouse = f.nVersion == TRANSACTION_POOL_VERSION ? POOL : HOUSE;
            const uint8_t escAccounted = ESC_ADD_CHANGE | ESC_ADD_RESERVE | ESC_MERGE | ESC_PLEDGE;
            bool fRowMakesEscrow = false;   // 13: some sample, or its escrow form, has a house-escrow output
            for (const Sample& smp : it->second) {
                const CMutableTransaction mEscrow = EscrowForm(f.nVersion, r.nOp, smp.build(Len()));
                const std::set<uint32_t> setFormEscrow = EscrowOutputs(CTransaction(mEscrow));
                if (!setFormEscrow.empty())
                    fRowMakesEscrow = true;
                // 13. ApplyEscrowLists tags only an ADD op's first ESC_ADD_VOUTS outputs: its escrow output is there.
                if ((r.escrow & (ESC_ADD_CHANGE | ESC_ADD_RESERVE)) && !setFormEscrow.empty())
                    BOOST_CHECK_MESSAGE(*setFormEscrow.rbegin() < ESC_ADD_VOUTS,
                                        strRow + strprintf(": an escrow output at vout[%u], past ESC_ADD_VOUTS",
                                                           *setFormEscrow.rbegin()));
                // The tags of some outputs are those of the whole pass (FamilyOutputTagsAt against FamilyOutputTags).
                for (const CMutableTransaction& m : {mEscrow, smp.build(Len())}) {
                    const CTransaction t(m);
                    const std::vector<Coin> vAll = FamilyOutputTags(t);
                    std::vector<uint32_t> vPos;
                    for (uint32_t o = t.vout.size(); o-- > 0;)
                        vPos.push_back(o);   // descending: the order is the caller's
                    const std::vector<Coin> vAt = FamilyOutputTagsAt(t, vPos);
                    BOOST_REQUIRE_EQUAL(vAt.size(), vPos.size());
                    for (size_t k = 0; k < vPos.size(); k++) {
                        // An unspendable output (a claim registration's burn) makes no coin, so no pass's tag of it
                        // is ever read: the whole pass leaves it out.
                        if (t.vout[vPos[k]].scriptPubKey.IsUnspendable()) {
                            BOOST_CHECK_MESSAGE(vAll[vPos[k]].IsSpent(), strRow + strprintf(": a coin at unspendable "
                                                                                            "output %u", vPos[k]));
                            continue;
                        }
                        BOOST_CHECK_MESSAGE(CoinBytes(vAt[k]) == CoinBytes(vAll[vPos[k]]),
                                            strRow + strprintf(": output %u tagged differently on its own", vPos[k]));
                    }
                }
                nSamples++;
                const std::string strSample = strRow + (smp.strVariant.empty() ? "" : " " + smp.strVariant);
                const CTransaction tx(smp.build(Len()));
                // The sample with each declared field at its min and at its max: the bytes a slot or status read takes
                // must not move with any of them (8, 9).
                std::vector<CTransaction> vtxStretched{tx};
                for (uint8_t k = 0; k < r.nFields; k++) {
                    std::string strName;
                    const std::string strVariant = VariantOf(r.fields[k].pszName, strName);
                    if (!strVariant.empty() && strVariant != smp.strVariant)
                        continue;
                    const uint32_t nMax = r.fields[k].nMax == OP_FIELD_CAP ? r.fields[k].nMin + 300 : r.fields[k].nMax;
                    for (const uint32_t n : {r.fields[k].nMin, nMax})
                        vtxStretched.emplace_back(smp.build(Len({{strName, n}})));
                }
                for (const CTransaction& t : vtxStretched) {
                    if (r.fStatusReader)
                        BOOST_CHECK_MESSAGE(OpPayload(t).size() >= 4 && ReadLE32(OpPayload(t).data()) == nHouse,
                                            strSample + ": the status read isn't the op's house at byte 0");
                    if (r.slot == OpSlot::BYTE0 || r.slot == OpSlot::BYTE4) {
                        std::vector<uint32_t> vSlot;
                        BOOST_CHECK_MESSAGE(GetHouseSlotSet(t, vSlot) && vSlot == std::vector<uint32_t>{nHouse},
                                            strSample + ": the slot read isn't the op's house");
                    }
                }
                // 10. The identity and token-slot keys exist exactly where the row declares them (PooledIdentityKeys
                // ends with the token slots: TokenSlotKeys appends them).
                std::vector<uint256> vIdentity, vToken;
                PooledIdentityKeys(tx, vIdentity);
                TokenSlotKeys(tx, vToken);
                BOOST_CHECK_MESSAGE(vToken.empty() == (r.tokenKeys == OpTokenKeys::NONE), strSample + ": token keys vs tokenKeys");
                BOOST_CHECK_MESSAGE(vIdentity.size() >= vToken.size() &&
                                        (vIdentity.size() == vToken.size()) == (r.idKeys == OpIdKeys::NONE),
                                    strSample + ": identity keys vs idKeys");
                // 12. The sample passes the stray-output rule as built; with a mutual-fund output added, only an op
                // whose row says the fund is its own still does.
                std::string strReject;
                BOOST_CHECK_MESSAGE(CheckFamilyOutputs(tx, strReject), strSample + ": refused by the stray-output rule: " + strReject);
                CMutableTransaction mFund(tx);
                mFund.vout.push_back(CTxOut(COIN, MutualFundScript()));
                strReject.clear();
                BOOST_CHECK_MESSAGE(CheckFamilyOutputs(CTransaction(mFund), strReject) == r.fFundOut,
                                    strSample + ": a fund output against fFundOut: " + strReject);
                // AddCoins on the sample, passed ids it can't have read from the payload.
                const uint32_t nPassBill = 0xb111, nPassHouse = 0x4011;
                CCoinsView viewEmpty;
                CCoinsViewCache cache(&viewEmpty);
                AddCoins(cache, tx, 1, AssetTags(), nPassBill, nPassHouse, false);
                std::set<uint32_t> setPassedID, setEscrow, setDeposit;
                for (uint32_t o = 0; o < tx.vout.size(); o++) {
                    const Coin& c = cache.AccessCoin(COutPoint(tx.GetHash(), o));
                    if ((c.fBill || c.fBillEscrow) && c.nBillID == nPassBill)
                        setPassedID.insert(o);
                    if (c.fHouseEscrow && c.nHouseID == nPassHouse && f.nVersion == TRANSACTION_HOUSE_VERSION)
                        setPassedID.insert(o);
                    if (c.fHouseEscrow)
                        setEscrow.insert(o);
                    if (c.fDeposit)
                        setDeposit.insert(o);
                }
                // 13. An output the taggers make house escrow is on a list, a pledge or a merge's: the escrow column
                // accounts for it (ApplyEscrowLists lists what the ADD bits name).
                if (!setEscrow.empty())
                    BOOST_CHECK_MESSAGE(r.escrow & escAccounted,
                                        strprintf("%s: %u house-escrow outputs, but no ADD, MERGE or PLEDGE bit", strSample,
                                                  setEscrow.size()));
                if (f.nVersion == TRANSACTION_BILL_VERSION || f.nVersion == TRANSACTION_HOUSE_VERSION) {
                    // 1. tagId NONE exactly when no output carries the id connect passes (a bill id on a bill title or
                    // escrow; a house id on house escrow): a replay has nothing to restore.
                    BOOST_CHECK_MESSAGE(setPassedID.empty() == (r.tagId == OpTagId::NONE),
                                        strprintf("%s: tagId %d, but %u outputs carry the passed id", strSample, (int)r.tagId,
                                                  setPassedID.size()));
                    // 2. A replay that reads the payload restores the op's own id, the one connect stamps.
                    if (r.tagId == OpTagId::LEADING_U32 || r.tagId == OpTagId::DECODED)
                        BOOST_CHECK_MESSAGE(OpReplayTagID(tx, fnNoHash, fnNoHash) ==
                                                (f.nVersion == TRANSACTION_BILL_VERSION ? BILL : HOUSE),
                                            strSample + ": the replay id isn't the op's own");
                }
                // 3. coinTag is what the house and deposit taggers tag on the sample (2 partners, 2 receipts).
                if (f.nVersion == TRANSACTION_HOUSE_VERSION || f.nVersion == TRANSACTION_DEPOSIT_VERSION) {
                    std::set<uint32_t> setWantEscrow, setWantDeposit;
                    switch (r.coinTag) {
                    case OpCoinTag::NONE: break;
                    case OpCoinTag::HOUSE_PLEDGES: setWantEscrow = {0, 1}; break;
                    case OpCoinTag::HOUSE_VOUT0: setWantEscrow = {0}; break;
                    case OpCoinTag::DEPOSIT_RECEIPTS: setWantDeposit = {0, 1}; break;
                    case OpCoinTag::DEPOSIT_VOUT0: setWantDeposit = {0}; break;
                    case OpCoinTag::DEPOSIT_ESCROW_VOUT1: setWantEscrow = {1}; break;
                    }
                    BOOST_CHECK_MESSAGE(setEscrow == setWantEscrow && setDeposit == setWantDeposit,
                                        strprintf("%s: coinTag %d, but %u escrow and %u receipt outputs tagged", strSample,
                                                  (int)r.coinTag, setEscrow.size(), setDeposit.size()));
                }
            }
            // 13. A row with an ADD, MERGE or PLEDGE bit makes a house-escrow output (or its form with the flag does).
            BOOST_CHECK_MESSAGE(fRowMakesEscrow == ((r.escrow & escAccounted) != 0),
                                strprintf("%s: escrow bits %#x, but %s sample makes a house-escrow output", strRow,
                                          (unsigned)r.escrow, fRowMakesEscrow ? "a" : "no"));
        }
    }
    BOOST_TEST_MESSAGE(strprintf("op table consistency: %u samples", nSamples));
}

// R5-34 (family refactor OP-3, optable.md 3.1d; no node change): consensus tells the escrow families apart by tag, never
// by script. A bill escrow coin on a script equal to a house's escrow script is refused by each house-escrow spender on
// its tag: house CLOSE, RELEASE and ESCROW_MERGE, and the note and deposit CLAIMs ("bad-txns-spend-bill-coin").
BOOST_AUTO_TEST_CASE(op3_r5_34_escrow_families_by_tag)
{
    const auto mapSample = Samples();
    const CScript scriptHouseEscrow = HouseEscrowScript(uint256S("ab"));
    const std::vector<std::pair<int, int>> vSpender{{TRANSACTION_HOUSE_VERSION, HOUSE_OP_CLOSE},
                                                     {TRANSACTION_HOUSE_VERSION, HOUSE_OP_RELEASE},
                                                     {TRANSACTION_HOUSE_VERSION, HOUSE_OP_ESCROW_MERGE},
                                                     {TRANSACTION_NOTE_VERSION, NOTE_OP_CLAIM},
                                                     {TRANSACTION_DEPOSIT_VERSION, DEPOSIT_OP_CLAIM}};
    for (const auto& vo : vSpender) {
        const auto it = mapSample.find(vo);
        BOOST_REQUIRE(it != mapSample.end());
        const CTransaction tx(it->second.front().build(Len()));
        const std::string where = strprintf("v%d op %d", vo.first, vo.second);
        for (const bool fBillTag : {true, false}) {
            CCoinsView base;
            CCoinsViewCache view(&base);
            for (size_t i = 0; i < tx.vin.size(); i++) {
                Coin c(CTxOut(COIN, i == 0 ? scriptHouseEscrow : P2pkh(9)), 1, false, false, false, uint256());
                if (i == 0 && fBillTag)
                    c.SetBill(true, BILL);
                else if (i == 0)
                    c.SetHouseEscrow(HOUSE);
                view.AddCoin(tx.vin[i].prevout, std::move(c), false);
            }
            CValidationState state;
            CAmount nFee = 0;
            const bool fOK = Consensus::CheckTxInputs(tx, state, view, 100, nFee);
            if (fBillTag)
                BOOST_CHECK_MESSAGE(!fOK && state.GetRejectReason() == "bad-txns-spend-bill-coin",
                                    where + ": a bill escrow coin on a house escrow script: " + state.GetRejectReason());
            else   // the same coin tagged house escrow passes the bill guard (the op's own rules judge it after)
                BOOST_CHECK_MESSAGE(state.GetRejectReason() != "bad-txns-spend-bill-coin", where + ": house escrow taken for a bill's");
        }
    }
}

BOOST_AUTO_TEST_SUITE_END()
