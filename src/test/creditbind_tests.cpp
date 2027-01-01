// Copyright (c) 2026 The FreeBank developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// v1.0.2 credit binding (NEXT 40, docs-local/CREDIT_SIGHASH_SPEC.md): a credit transaction's input signatures bind its
// op and its payload minus the payload's own signature fields.

#include <creditbind.h>

#include <bill.h>
#include <chainparams.h>
#include <chainparamsbase.h>
#include <coins.h>
#include <consensus/validation.h>
#include <deposit.h>
#include <hash.h>
#include <house.h>
#include <key.h>
#include <miner.h>
#include <note.h>
#include <issued.h>
#include <policy/policy.h>
#include <pool.h>
#include <script/interpreter.h>
#include <script/standard.h>
#include <settle.h>
#include <streams.h>
#include <token.h>
#include <txmempool.h>
#include <utiltime.h>
#include <validation.h>
#include <version.h>

#include <test/test_bitcoin.h>

#include <functional>
#include <limits>
#include <string.h>

#include <boost/test/unit_test.hpp>

namespace {

/** Reads an endless run of 0x01 bytes: every integer non-zero, every vector and string one element long, so a struct
 *  decoded from it has every field set, and a binding form that drops a field the test did not list shows. */
class OnesReader
{
public:
    int GetType() const { return SER_NETWORK; }
    int GetVersion() const { return PROTOCOL_VERSION; }
    void read(char* dst, size_t n) { memset(dst, 0x01, n); }
    // Never at its end: a payload's optional trailer (GU-1, the deposit ops' token choice) is populated too.
    bool empty() const { return false; }
    template <typename T>
    OnesReader& operator>>(T& obj)
    {
        ::Unserialize(*this, obj);
        return *this;
    }
};

template <typename T>
T Populated()
{
    T p;
    OnesReader r;
    r >> p;
    return p;
}

template <typename T>
std::vector<unsigned char> Enc(const T& p)
{
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << p;
    return std::vector<unsigned char>(ss.begin(), ss.end());
}

CMutableTransaction Credit(int32_t nVersion, uint8_t nOp, const std::vector<unsigned char>& vch)
{
    CMutableTransaction m;
    m.nVersion = nVersion;
    switch (nVersion) {
    case TRANSACTION_BILL_VERSION: m.nBillOp = nOp; m.vchBillPayload = vch; break;
    case TRANSACTION_HOUSE_VERSION: m.nHouseOp = nOp; m.vchHousePayload = vch; break;
    case TRANSACTION_NOTE_VERSION: m.nNoteOp = nOp; m.vchNotePayload = vch; break;
    case TRANSACTION_DEPOSIT_VERSION: m.nDepositOp = nOp; m.vchDepositPayload = vch; break;
    case TRANSACTION_POOL_VERSION: m.nPoolOp = nOp; m.vchPoolPayload = vch; break;
    case TRANSACTION_SETTLE_VERSION: m.nSettleOp = nOp; m.vchSettlePayload = vch; break;
    case TRANSACTION_TOKEN_VERSION: m.nIssuedOp = nOp; m.vchIssuedPayload = vch; break;
    }
    m.vin.push_back(CTxIn(COutPoint(uint256S("0a"), 0)));
    m.vout.push_back(CTxOut(1000, CScript() << OP_TRUE));
    return m;
}

uint256 Bind(const CMutableTransaction& m) { return CreditBindingHash(CTransaction(m)); }

uint256 Expected(uint8_t nOp, uint8_t nTag, const std::vector<unsigned char>& vchForm)
{
    // The consensus encoding: op, tag (1 = decoded, 0 = raw), then the form; a decoded form is the struct's own
    // serialization, appended as is.
    CHashWriter ss(SER_GETHASH, 0);
    ss << nOp << nTag;
    if (nTag == 1)
        ss.write((const char*)vchForm.data(), vchForm.size());
    else
        ss << vchForm;
    ss << std::vector<CIssuedOut>();   // gram-notes release: every credit version binds its (here empty) annex
    return ss.GetHash();
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(creditbind_tests, BasicTestingSetup)

// Each op's binding form, field by field: binding_fields_tests.cpp (it replaced the per-op size pins here).

BOOST_AUTO_TEST_CASE(binding_covers_the_issued_annex)
{
    // Gram-notes release: which outputs carry which issued units is bound whole, in every credit version.
    for (int32_t nVersion = TRANSACTION_BILL_VERSION; nVersion <= TRANSACTION_TOKEN_VERSION; nVersion++) {
        if (nVersion == TRANSACTION_ORACLE_VERSION)
            continue;   // retired (Gold B): no annex
        CMutableTransaction m = Credit(nVersion, 1, std::vector<unsigned char>());
        m.vout.push_back(CTxOut(1000, CScript() << OP_TRUE));
        CIssuedOut o;
        o.tokenID = uint256S("aa");
        o.nUnits = 5;
        m.vIssuedOut = {o};
        const uint256 h = Bind(m);
        m.vIssuedOut[0].nOut = 1;
        BOOST_CHECK_MESSAGE(Bind(m) != h, strprintf("v%d: annex output not bound", nVersion));
        m.vIssuedOut[0].nFrozen = 5;
        const uint256 h2 = Bind(m);
        m.vIssuedOut[0].nFrozen = 0;
        BOOST_CHECK_MESSAGE(Bind(m) != h2, strprintf("v%d: annex frozen units not bound", nVersion));
    }
}

BOOST_AUTO_TEST_CASE(binding_raw_payloads)
{
    // Undecodable, trailing bytes, an unknown op: bound as the raw bytes, tag 0.
    const std::vector<unsigned char> vchJunk = {0xde, 0xad};
    BOOST_CHECK(Bind(Credit(TRANSACTION_BILL_VERSION, BILL_OP_DISCOUNT, vchJunk)) == Expected(BILL_OP_DISCOUNT, 0, vchJunk));
    std::vector<unsigned char> vchTrail = Enc(Populated<BillEndorse>());
    vchTrail.push_back(0x00);
    BOOST_CHECK(Bind(Credit(TRANSACTION_BILL_VERSION, BILL_OP_ENDORSE, vchTrail)) == Expected(BILL_OP_ENDORSE, 0, vchTrail));
    const std::vector<unsigned char> vchClose = Enc(Populated<HouseClose>());
    BOOST_CHECK(Bind(Credit(TRANSACTION_HOUSE_VERSION, 200, vchClose)) == Expected(200, 0, vchClose));
    // A raw form never equals a decoded one of the same bytes.
    BOOST_CHECK(Bind(Credit(TRANSACTION_HOUSE_VERSION, HOUSE_OP_CLOSE, vchClose)) != Expected(HOUSE_OP_CLOSE, 0, vchClose));
}

BOOST_AUTO_TEST_CASE(binding_versions)
{
    for (int32_t v = -1; v <= 20; v++)
        BOOST_CHECK_EQUAL(IsCreditBindingVersion(v), v >= TRANSACTION_BILL_VERSION && v <= TRANSACTION_TOKEN_VERSION);
    // Outside the credit versions the flag changes nothing (v10 keeps its A2 metadata binding as before).
    const CScript code = CScript() << OP_DUP << OP_HASH160 << std::vector<unsigned char>(20, 7) << OP_EQUALVERIFY << OP_CHECKSIG;
    for (int32_t v : {1, 2, 3, TRANSACTION_BITASSET_CREATE_VERSION}) {
        CMutableTransaction m;
        m.nVersion = v;
        m.vin.push_back(CTxIn(COutPoint(uint256S("0a"), 0)));
        m.vout.push_back(CTxOut(1000, code));
        const CTransaction tx(m);
        for (SigVersion sv : {SIGVERSION_BASE, SIGVERSION_WITNESS_V0})
            BOOST_CHECK(SignatureHash(code, tx, 0, SIGHASH_ALL, 1000, sv, nullptr, true) ==
                        SignatureHash(code, tx, 0, SIGHASH_ALL, 1000, sv, nullptr, false));
    }
}

namespace {

/** One credit transaction with a P2PKH input (vin[0]) and a P2WPKH input (vin[1]), signed with the given binding. */
struct SignedCredit {
    CKey keyA, keyB;
    CScript spkA, spkB, codeB;
    CAmount AMOUNT = 50000;
    CMutableTransaction mtx;

    SignedCredit(int32_t nVersion, uint8_t nOp, const std::vector<unsigned char>& vch)
    {
        keyA.MakeNewKey(true);
        keyB.MakeNewKey(true);
        spkA = GetScriptForDestination(keyA.GetPubKey().GetID());
        codeB = GetScriptForDestination(keyB.GetPubKey().GetID());
        spkB = CScript() << OP_0 << ToByteVector(keyB.GetPubKey().GetID());
        mtx = Credit(nVersion, nOp, vch);
        mtx.vin.push_back(CTxIn(COutPoint(uint256S("0b"), 1)));
    }

    void Sign(bool fBinding, int nHashType = SIGHASH_ALL)
    {
        const CTransaction tx(mtx);
        std::vector<unsigned char> sigA, sigB;
        BOOST_REQUIRE(keyA.Sign(SignatureHash(spkA, tx, 0, nHashType, AMOUNT, SIGVERSION_BASE, nullptr, fBinding), sigA));
        BOOST_REQUIRE(keyB.Sign(SignatureHash(codeB, tx, 1, nHashType, AMOUNT, SIGVERSION_WITNESS_V0, nullptr, fBinding), sigB));
        sigA.push_back((unsigned char)nHashType);
        sigB.push_back((unsigned char)nHashType);
        mtx.vin[0].scriptSig = CScript() << sigA << ToByteVector(keyA.GetPubKey());
        mtx.vin[1].scriptWitness.stack = {sigB, ToByteVector(keyB.GetPubKey())};
    }

    /** Both inputs, the way CScriptCheck runs them: the binding comes from the flags. */
    bool Verify(bool fBinding) const
    {
        const CTransaction tx(mtx);
        const PrecomputedTransactionData txdata(tx);
        unsigned int flags = STANDARD_SCRIPT_VERIFY_FLAGS;
        if (!fBinding)
            flags &= ~SCRIPT_VERIFY_CREDIT_BINDING;
        ScriptError err;
        return VerifyScript(tx.vin[0].scriptSig, spkA, &tx.vin[0].scriptWitness, flags,
                            TransactionSignatureChecker(&tx, 0, AMOUNT, txdata, fBinding), &err) &&
               VerifyScript(tx.vin[1].scriptSig, spkB, &tx.vin[1].scriptWitness, flags,
                            TransactionSignatureChecker(&tx, 1, AMOUNT, txdata, fBinding), &err);
    }
};

} // namespace

BOOST_AUTO_TEST_CASE(input_signatures_bind_op_and_payload)
{
    // A lock: the customer signs its inputs, then the house adds its approvals (note_lock ceremony).
    NoteLock lock = Populated<NoteLock>();
    lock.vApproverIndex.clear();
    lock.vApproverSig.clear();
    SignedCredit c(TRANSACTION_NOTE_VERSION, NOTE_OP_LOCK, Enc(lock));
    c.Sign(true);
    BOOST_CHECK(c.Verify(true));
    // A bound signature is not an unbound one: below the binding height it fails.
    BOOST_CHECK(!c.Verify(false));

    // The house's approvals land after the inputs are signed: still valid.
    NoteLock approved = lock;
    approved.vApproverIndex = {0, 1};
    approved.vApproverSig = {std::vector<unsigned char>(71, 0x31), std::vector<unsigned char>(71, 0x32)};
    approved.vchHolderSig = std::vector<unsigned char>(70, 0x33);
    SignedCredit d = c;
    d.mtx.vchNotePayload = Enc(approved);
    BOOST_CHECK(d.Verify(true));

    // Anything else in the payload, or the op, breaks both inputs.
    NoteLock moved = lock;
    moved.nUnits += 1;
    d = c;
    d.mtx.vchNotePayload = Enc(moved);
    BOOST_CHECK(!d.Verify(true));
    d = c;
    d.mtx.nNoteOp = NOTE_OP_UNLOCK;
    BOOST_CHECK(!d.Verify(true));
    d = c;
    d.mtx.vchNotePayload.push_back(0x00);
    BOOST_CHECK(!d.Verify(true));

    // Whatever the hash type.
    SignedCredit e(TRANSACTION_NOTE_VERSION, NOTE_OP_LOCK, Enc(lock));
    e.Sign(true, SIGHASH_NONE | SIGHASH_ANYONECANPAY);
    BOOST_CHECK(e.Verify(true));
    e.mtx.vchNotePayload = Enc(moved);
    BOOST_CHECK(!e.Verify(true));

    // The precomputed hash and a fresh one agree.
    const CTransaction tx(c.mtx);
    const PrecomputedTransactionData txdata(tx);
    BOOST_CHECK(txdata.fCreditBindingReady && txdata.hashCreditBinding == CreditBindingHash(tx));
}

BOOST_AUTO_TEST_CASE(e1_discount_rewritten_as_endorse)
{
    // The seller's title input and the house's funding input sign a DISCOUNT. A relay rewrites it as a plain ENDORSE
    // carrying the same link: the house's custody key gets the bill, the seller gets dust, no notes are minted.
    BillDiscount disc = Populated<BillDiscount>();
    BillEndorse endorse;
    endorse.nBillID = disc.nBillID;
    endorse.endorsement = disc.endorsement;

    // Before v1.0.2 (or below the binding height) the rewrite kept every input signature.
    SignedCredit before(TRANSACTION_BILL_VERSION, BILL_OP_DISCOUNT, Enc(disc));
    before.Sign(false);
    before.mtx.nBillOp = BILL_OP_ENDORSE;
    before.mtx.vchBillPayload = Enc(endorse);
    BOOST_CHECK(before.Verify(false));

    SignedCredit after(TRANSACTION_BILL_VERSION, BILL_OP_DISCOUNT, Enc(disc));
    after.Sign(true);
    BOOST_CHECK(after.Verify(true));
    after.mtx.nBillOp = BILL_OP_ENDORSE;
    after.mtx.vchBillPayload = Enc(endorse);
    BOOST_CHECK(!after.Verify(true));

    // Round 3 still works: the seller fills the link's height and signature and its own signature last.
    SignedCredit round3(TRANSACTION_BILL_VERSION, BILL_OP_DISCOUNT, Enc(disc));
    round3.Sign(true);
    BillDiscount filled = disc;
    filled.endorsement.nAtHeight += 7;
    filled.endorsement.vchSig = std::vector<unsigned char>(70, 0x44);
    filled.vchSellerSig = std::vector<unsigned char>(70, 0x45);
    round3.mtx.vchBillPayload = Enc(filled);
    BOOST_CHECK(round3.Verify(true));
}

BOOST_AUTO_TEST_CASE(e2_recourse_payer_swap)
{
    // P pays the holder and signs as payer; a second liable party Q swaps in its own key and signature to take the
    // bill P paid for.
    BillRecourse rec = Populated<BillRecourse>();
    BillRecourse swapped = rec;
    swapped.vchPayerPubKey = std::vector<unsigned char>(33, 0x02);
    swapped.vchPayerSig = std::vector<unsigned char>(70, 0x46);

    SignedCredit before(TRANSACTION_BILL_VERSION, BILL_OP_RECOURSE, Enc(rec));
    before.Sign(false);
    before.mtx.vchBillPayload = Enc(swapped);
    BOOST_CHECK(before.Verify(false));

    SignedCredit after(TRANSACTION_BILL_VERSION, BILL_OP_RECOURSE, Enc(rec));
    after.Sign(true);
    after.mtx.vchBillPayload = Enc(swapped);
    BOOST_CHECK(!after.Verify(true));
}

BOOST_AUTO_TEST_CASE(e3_topup_partner_swap)
{
    // Partner 1 funds a top-up; a co-partner swaps the index (and signs) to be credited with it.
    HouseTopup top = Populated<HouseTopup>();
    HouseTopup swapped = top;
    swapped.nPartnerIndex += 1;
    swapped.vchSig = std::vector<unsigned char>(70, 0x47);

    SignedCredit before(TRANSACTION_HOUSE_VERSION, HOUSE_OP_TOPUP, Enc(top));
    before.Sign(false);
    before.mtx.vchHousePayload = Enc(swapped);
    BOOST_CHECK(before.Verify(false));

    SignedCredit after(TRANSACTION_HOUSE_VERSION, HOUSE_OP_TOPUP, Enc(top));
    after.Sign(true);
    after.mtx.vchHousePayload = Enc(swapped);
    BOOST_CHECK(!after.Verify(true));
}

BOOST_AUTO_TEST_CASE(binding_height_per_network)
{
    BOOST_CHECK_EQUAL(CreateChainParams(CBaseChainParams::MAIN)->GetConsensus().nCreditBindingHeight, 0);
    BOOST_CHECK_EQUAL(CreateChainParams(CBaseChainParams::REGTEST)->GetConsensus().nCreditBindingHeight, 0);
    // v1.1.0: FreeBank-easynet restarts as a fresh chain (scope 7h), so it binds from genesis too (was 600)
    BOOST_CHECK_EQUAL(CreateChainParams(CBaseChainParams::EASYNET)->GetConsensus().nCreditBindingHeight, 0);
    BOOST_CHECK_EQUAL(CreateChainParams(CBaseChainParams::BETA)->GetConsensus().nCreditBindingHeight, 0);
    const std::unique_ptr<CChainParams> easynet = CreateChainParams(CBaseChainParams::EASYNET);
    BOOST_CHECK(easynet->GetConsensus().CreditBindingActive(0));
    // ...and credits treasury changes only from its deposit start (L1 2,058 for the v1.2.2 restart; 1,676 at v1.2.0,
    // 1,100 at v1.1.0); every other network from the start. Building the params also checks easynet's genesis hash.
    BOOST_CHECK_EQUAL(easynet->GetConsensus().nDepositStartL1Height, 9263);   // v1.2.14 restart
    BOOST_CHECK(easynet->GetConsensus().hashGenesisBlock == uint256S("0x2b7d795d39274cb5e2d412eb7712d289f6f9f4913eb985f8a7728928ac89291a"));
    BOOST_CHECK_EQUAL(easynet->MessageStart()[3], 0x14);   // a fresh chain's magic (v1.2.14, D-2026-11-23-1)
    BOOST_CHECK_EQUAL(easynet->GetConsensus().nNativeTokenHeight, 1);   // gold and USD from block 1 (D-2027-01-01-2)
    BOOST_CHECK_EQUAL(easynet->GetConsensus().nFamilyRuleHeight, 1);
    BOOST_CHECK_EQUAL(CreateChainParams(CBaseChainParams::MAIN)->GetConsensus().nDepositStartL1Height, 0);
    BOOST_CHECK_EQUAL(CreateChainParams(CBaseChainParams::REGTEST)->GetConsensus().nDepositStartL1Height, 0);
}

// NT2-3 (notes pass 2 #3, Low; Michael 12-19 in the security session: fix it "before" switch-on, quoted in gateway
// docs/security/reviews/2026-12-18-notes-run2-ratings.md under NT2-3). The binding strips every discharge entry's
// pre-auth signature (creditbind.cpp Strip(NoteRedeem), Strip(DepositDischarge)) and every TOKEN_CLAIM entry signature
// (Strip(NoteTokenClaim)), and consensus accepts any valid signature by the entry's key. So an entry's own signer can
// swap in a fresh signature (a new nonce: strict DER and low S leave a third party nothing to change) and give the
// discharge a new txid, while the payer's input signatures and the house's authorisation (CreditTxSigHash, built on the
// binding) still hold. Funds and effects are unchanged; the house's unconfirmed children of the discharge break.
// The rule these cases test (security's suggestion, 12-18): each entry's pre-auth signature is bound. It exists at
// DEMAND, before the house signs the discharge, so binding it costs the house nothing. They fail until the fix.
namespace {

/** Two different signatures by one key over one digest, both passing the consensus check: what an entry's signer can
 *  always make (RFC 6979 with and without extra entropy). */
void TwoValidSigs(const CKey& k, const uint256& h, std::vector<unsigned char>& a, std::vector<unsigned char>& b)
{
    BOOST_REQUIRE(k.Sign(h, a));
    BOOST_REQUIRE(k.Sign(h, b, 1));
    BOOST_REQUIRE(a != b);
    BOOST_REQUIRE(FbVerifyStrict(k.GetPubKey(), h, a));
    BOOST_REQUIRE(FbVerifyStrict(k.GetPubKey(), h, b));
}

/** c is a signed credit tx; d is c with one entry's signature re-made by its own signer. The binding must move, so
 *  the inputs c signed no longer verify on d. */
void CheckResignBreaksBinding(const SignedCredit& c, const SignedCredit& d, const char* name)
{
    BOOST_REQUIRE_MESSAGE(c.Verify(true), name);
    const CTransaction tc(c.mtx), td(d.mtx);
    BOOST_REQUIRE_MESSAGE(tc.GetHash() != td.GetHash(), name);   // the re-signed tx has its own txid
    BOOST_CHECK_MESSAGE(CreditBindingHash(td) != CreditBindingHash(tc),
                        strprintf("%s: a re-signed entry leaves the credit binding unchanged", name));
    BOOST_CHECK_MESSAGE(!d.Verify(true),
                        strprintf("%s: the payer's input signatures still hold under the re-signed entry's new txid", name));
}

} // namespace

BOOST_AUTO_TEST_CASE(nt2_3_resigned_note_discharge_entry_breaks_the_binding)
{
    const uint32_t nHouse = 7;
    const uint256 houseID = uint256S("0707");
    CKey kHouse, k1, k2;
    kHouse.MakeNewKey(true);
    k1.MakeNewKey(true);
    k2.MakeNewKey(true);

    // A house-authorised discharge of two holders' demands (D-2026-12-18-1's batch).
    NoteRedeem r;
    r.nHouseID = nHouse;
    r.fPreAuthDischarge = 1;
    r.nRateNamed = 1000;
    r.vchHolderPubKey = ToByteVector(kHouse.GetPubKey());   // the house's authorisation key (bound)
    std::vector<unsigned char> vchFresh;
    for (int i = 0; i < 2; i++) {
        const CKey& k = i ? k2 : k1;
        NoteDischargeEntry e;
        e.demandId = uint256S(i ? "d2" : "d1");   // ascending
        e.vchHolderPubKey = ToByteVector(k.GetPubKey());
        e.vPreAuthUnits = {5};
        e.vchPayoutScript = ToByteVector(GetScriptForDestination(k.GetPubKey().GetID()));
        // Made at DEMAND; the second holder can make another at any time.
        const uint256 h = NotePreAuthSigHash(nHouse, e.vPreAuthUnits, e.vchPayoutScript, e.demandId);
        std::vector<unsigned char> vchOther;
        TwoValidSigs(k, h, e.vchPreAuthSig, vchOther);
        if (i == 1)
            vchFresh = vchOther;
        r.vDischarge.push_back(e);
    }
    SignedCredit c(TRANSACTION_NOTE_VERSION, NOTE_OP_REDEEM, Enc(r));
    c.Sign(true);
    // The house signs its authorisation over the whole tx (NoteDischargeHouseSigHash); its signature is stripped.
    BOOST_REQUIRE(kHouse.Sign(NoteDischargeHouseSigHash(CTransaction(c.mtx), houseID), r.vchHolderSig));
    c.mtx.vchNotePayload = Enc(r);

    // The second holder re-signs its entry.
    NoteRedeem moved = r;
    moved.vDischarge[1].vchPreAuthSig = vchFresh;
    SignedCredit d = c;
    d.mtx.vchNotePayload = Enc(moved);

    CheckResignBreaksBinding(c, d, "NT2-3 NOTE REDEEM discharge");
    BOOST_CHECK_MESSAGE(!FbVerifyStrict(kHouse.GetPubKey(), NoteDischargeHouseSigHash(CTransaction(d.mtx), houseID),
                                        r.vchHolderSig),
                        "NT2-3 NOTE REDEEM discharge: the house's authorisation still holds under the new txid");
}

BOOST_AUTO_TEST_CASE(nt2_3_resigned_deposit_discharge_entry_breaks_the_binding)
{
    const uint32_t nHouse = 7;
    const uint256 houseID = uint256S("0707");
    CKey kHouse, k1, k2;
    kHouse.MakeNewKey(true);
    k1.MakeNewKey(true);
    k2.MakeNewKey(true);

    DepositDischarge dc;
    dc.nHouseID = nHouse;
    dc.nPrevProtestOpen = 0;
    dc.nRateNamed = 1000;
    dc.vchHousePubKey = ToByteVector(kHouse.GetPubKey());
    std::vector<unsigned char> vchFresh;
    for (int i = 0; i < 2; i++) {
        const CKey& k = i ? k2 : k1;
        DepositDischargeEntry e;
        e.vchHolderPubKey = ToByteVector(k.GetPubKey());
        e.vchPayoutScript = ToByteVector(GetScriptForDestination(k.GetPubKey().GetID()));
        // The receipt's terms and its custody script's demand id (validation_deposit.cpp's re-verification).
        const uint256 h = DepositPreAuthSigHash(nHouse, 100000, 500, 2000, 1000, e.vchPayoutScript, uint256S(i ? "e2" : "e1"));
        std::vector<unsigned char> vchOther;
        TwoValidSigs(k, h, e.vchPreAuthSig, vchOther);
        if (i == 1)
            vchFresh = vchOther;
        dc.vEntries.push_back(e);
    }
    SignedCredit c(TRANSACTION_DEPOSIT_VERSION, DEPOSIT_OP_DISCHARGE, Enc(dc));
    c.Sign(true);
    BOOST_REQUIRE(kHouse.Sign(DepositDischargeHouseSigHash(CTransaction(c.mtx), houseID), dc.vchHouseSig));
    c.mtx.vchDepositPayload = Enc(dc);

    DepositDischarge moved = dc;
    moved.vEntries[1].vchPreAuthSig = vchFresh;
    SignedCredit d = c;
    d.mtx.vchDepositPayload = Enc(moved);

    CheckResignBreaksBinding(c, d, "NT2-3 DEPOSIT DISCHARGE");
    BOOST_CHECK_MESSAGE(!FbVerifyStrict(kHouse.GetPubKey(), DepositDischargeHouseSigHash(CTransaction(d.mtx), houseID),
                                        dc.vchHouseSig),
                        "NT2-3 DEPOSIT DISCHARGE: the house's authorisation still holds under the new txid");
}

// TOKEN_CLAIM: the same shape (a relayer's inputs pay for entries each signed under its token's key P), so the same
// rule is tested. Security (12-18) said TOKEN_CLAIM needs its own look: if its rule comes out differently, this case
// follows that rule, not the discharges'.
BOOST_AUTO_TEST_CASE(nt2_3_resigned_token_claim_entry_breaks_the_binding)
{
    const uint32_t nHouse = 7;
    CKey kP1, kP2;
    kP1.MakeNewKey(true);
    kP2.MakeNewKey(true);
    CKey kRelayer;
    kRelayer.MakeNewKey(true);
    const std::vector<unsigned char> vchRelayer = ToByteVector(GetScriptForDestination(kRelayer.GetPubKey().GetID()));

    NoteTokenClaim tc;
    tc.nHouseID = nHouse;
    std::vector<unsigned char> vchFresh;
    for (int i = 0; i < 2; i++) {
        const CKey& k = i ? kP2 : kP1;
        TokenClaimEntry e;
        e.nKeysetID = 1;
        e.nAmount = 8;
        e.vchSecret = std::vector<unsigned char>(32, i ? 0x22 : 0x11);
        e.vchPayoutScript = ToByteVector(GetScriptForDestination(k.GetPubKey().GetID()));
        e.nFeeBps = 50;
        e.vchRelayerScript = vchRelayer;
        // Y comes from the secret (token.cpp); its value doesn't move the binding, so any fixed one does here.
        const uint256 y = uint256S(i ? "f2" : "f1");
        const uint256 h = TokenClaimSigHash(nHouse, y, e.vchPayoutScript, e.nFeeBps, e.vchRelayerScript);
        std::vector<unsigned char> vchOther;
        TwoValidSigs(k, h, e.vchSig, vchOther);
        if (i == 1)
            vchFresh = vchOther;
        tc.vEntry.push_back(e);
    }
    SignedCredit c(TRANSACTION_NOTE_VERSION, NOTE_OP_TOKEN_CLAIM, Enc(tc));
    c.Sign(true);

    NoteTokenClaim moved = tc;
    moved.vEntry[1].vchSig = vchFresh;
    SignedCredit d = c;
    d.mtx.vchNotePayload = Enc(moved);

    CheckResignBreaksBinding(c, d, "NT2-3 NOTE TOKEN_CLAIM");
}

BOOST_AUTO_TEST_SUITE_END()

namespace {

/** Moves the consensus nCreditBindingHeight for one test (never a CLI knob) and restores it however the test exits. */
struct BindingHeightScope {
    Consensus::Params& consensus;
    const int nSaved;
    BindingHeightScope()
        : consensus(const_cast<Consensus::Params&>(Params().GetConsensus())),
          nSaved(consensus.nCreditBindingHeight) {}
    void Set(int nHeight) { consensus.nCreditBindingHeight = nHeight; }
    ~BindingHeightScope() { consensus.nCreditBindingHeight = nSaved; }
};

/** A CLOSE of an unknown house: shape-valid (CheckTransaction passes), never connectable. */
CMutableTransaction CloseTx(const CTransaction& txFunding)
{
    HouseClose cl;
    cl.nHouseID = 7;
    CMutableTransaction m;
    m.nVersion = TRANSACTION_HOUSE_VERSION;
    m.nHouseOp = HOUSE_OP_CLOSE;
    m.vchHousePayload = Enc(cl);
    m.vin.push_back(CTxIn(COutPoint(txFunding.GetHash(), 0)));
    // Standard and not dust, so the mempool reaches the gate; a sidechain coinbase pays 0, so it never connects.
    m.vout.push_back(CTxOut(100000, CScript() << OP_DUP << OP_HASH160 << std::vector<unsigned char>(20, 7) << OP_EQUALVERIFY << OP_CHECKSIG));
    return m;
}

} // namespace

bool CheckInputs(const CTransaction& tx, CValidationState &state, const CCoinsViewCache &inputs, bool fScriptChecks, unsigned int flags, bool cacheSigStore, bool cacheFullScriptStore, PrecomputedTransactionData& txdata, std::vector<CScriptCheck> *pvChecks);

BOOST_FIXTURE_TEST_SUITE(creditbind_chain_tests, TestChain100Setup)

BOOST_AUTO_TEST_CASE(mempool_refuses_credit_below_binding_height)
{
    BindingHeightScope scope;
    const CTransactionRef ptx = MakeTransactionRef(CloseTx(coinbaseTxns[0]));
    LOCK(cs_main);

    scope.Set(chainActive.Height() + 2);
    CValidationState state;
    BOOST_CHECK(!AcceptToMemoryPool(mempool, state, ptx, nullptr, nullptr, true, 0));
    BOOST_CHECK_EQUAL(state.GetRejectReason(), "credit-binding-not-active");
    int nDoS = -1;
    BOOST_CHECK(state.IsInvalid(nDoS) && nDoS == 0);

    // From the binding height (the next block binds) the gate is open; this CLOSE then fails on its own merits.
    scope.Set(chainActive.Height() + 1);
    CValidationState state2;
    BOOST_CHECK(!AcceptToMemoryPool(mempool, state2, ptx, nullptr, nullptr, true, 0));
    BOOST_CHECK(state2.GetRejectReason() != "credit-binding-not-active");
}

// The binding is not a soft fork (a bound signature fails without it), so the re-run that tells policy from consensus
// failures keeps it: a bound credit transaction that breaks only a policy rule, or one an older node signed unbound,
// is DoS 0; a signature that holds under neither digest is a ban.
BOOST_AUTO_TEST_CASE(policy_failures_of_credit_txs_are_not_bans)
{
    CKey key;
    key.MakeNewKey(true);
    const CScript spk = GetScriptForDestination(key.GetPubKey().GetID());
    const CAmount nValue = 100000;
    const COutPoint prevout(uint256S("0c"), 0);
    LOCK(cs_main);
    CCoinsViewCache view(pcoinsTip.get());
    view.AddCoin(prevout, Coin(CTxOut(nValue, spk), 1, false, false, false, uint256()), false);

    CMutableTransaction m = Credit(TRANSACTION_NOTE_VERSION, NOTE_OP_LOCK, Enc(Populated<NoteLock>()));
    m.vin[0].prevout = prevout;
    auto Sign = [&](bool fBinding, bool fMinimalPush) {
        std::vector<unsigned char> sig;
        BOOST_REQUIRE(key.Sign(SignatureHash(spk, CTransaction(m), 0, SIGHASH_ALL, nValue, SIGVERSION_BASE, nullptr, fBinding), sig));
        sig.push_back(SIGHASH_ALL);
        CScript scriptSig;
        if (fMinimalPush) {
            scriptSig << sig;
        } else {   // OP_PUSHDATA1 where a direct push fits: MINIMALDATA, a policy rule
            scriptSig.push_back(OP_PUSHDATA1);
            scriptSig.push_back((unsigned char)sig.size());
            scriptSig.insert(scriptSig.end(), sig.begin(), sig.end());
        }
        scriptSig << ToByteVector(key.GetPubKey());
        m.vin[0].scriptSig = scriptSig;
    };
    auto Check = [&](std::string& strReason) {
        const CTransaction tx(m);
        PrecomputedTransactionData txdata(tx);
        CValidationState state;
        const bool fOk = CheckInputs(tx, state, view, true, STANDARD_SCRIPT_VERIFY_FLAGS, true, false, txdata, nullptr);
        strReason = state.GetRejectReason();
        int nDoS = 0;
        state.IsInvalid(nDoS);
        return fOk ? -1 : nDoS;
    };
    std::string r;
    Sign(true, true);
    BOOST_CHECK_EQUAL(Check(r), -1);
    Sign(true, false);
    BOOST_CHECK_EQUAL(Check(r), 0);
    BOOST_CHECK_MESSAGE(r.find("non-mandatory-script-verify-flag") == 0, r);
    Sign(false, true);
    BOOST_CHECK_EQUAL(Check(r), 0);
    BOOST_CHECK_MESSAGE(r.find("non-mandatory-script-verify-flag") == 0, r);
    Sign(true, true);
    m.vchNotePayload.push_back(0x00);   // rewritten after signing
    BOOST_CHECK_EQUAL(Check(r), 100);
    BOOST_CHECK_MESSAGE(r.find("mandatory-script-verify-flag-failed") == 0, r);
}

BOOST_AUTO_TEST_CASE(template_skips_credit_below_binding_height)
{
    BindingHeightScope scope;
    const CTransactionRef ptx = MakeTransactionRef(CloseTx(coinbaseTxns[0]));
    {
        LOCK2(cs_main, mempool.cs);
        TestMemPoolEntryHelper entry;
        mempool.addUnchecked(ptx->GetHash(), entry.Fee(10000).Time(GetTime()).SpendsCoinbase(true).FromTx(*ptx));
        scope.Set(chainActive.Height() + 2);
    }
    // Below the binding height the template skips it: not in the block, still pooled.
    CBlock block;
    std::string strError;
    BOOST_REQUIRE_MESSAGE(BlockAssembler(Params()).GenerateBMMBlock(block, strError, nullptr,
        std::vector<CMutableTransaction>(), uint256(), CScript() << OP_TRUE), strError);
    for (const CTransactionRef& tx : block.vtx)
        BOOST_CHECK(tx->GetHash() != ptx->GetHash());
    {
        LOCK(mempool.cs);
        BOOST_CHECK(mempool.exists(ptx->GetHash()));
    }
    // From it the template takes the transaction; this one can't connect, so the template drops it from the pool.
    // That it stayed pooled above is the skip.
    {
        LOCK(cs_main);
        scope.Set(chainActive.Height() + 1);
    }
    CBlock block2;
    BOOST_REQUIRE_MESSAGE(BlockAssembler(Params()).GenerateBMMBlock(block2, strError, nullptr,
        std::vector<CMutableTransaction>(), uint256(), CScript() << OP_TRUE), strError);
    LOCK(mempool.cs);
    BOOST_CHECK(!mempool.exists(ptx->GetHash()));
    mempool.clear();
}


// S1X-5n (security 11-24 nit; Michael 11-25 yes, as a test): HouseSwapsSettledGiven (InsolvencySwapsSettled before
// step L1b) reads nSwapDeadlineSecs at GramAt(E). A later schedule entry that SHORTENED it would under-cover swaps opened
// under the earlier, longer one, so the schedule may never shorten it, on any network. (No rule change: today each
// network has one entry.)
BOOST_AUTO_TEST_CASE(s1x_5n_swap_deadline_never_shortens)
{
    for (const std::string& chain : {CBaseChainParams::MAIN, CBaseChainParams::BETA, CBaseChainParams::REGTEST,
                                     CBaseChainParams::EASYNET}) {
        const auto params = CreateChainParams(chain);
        const auto& vSched = params->GetConsensus().vGramSchedule;
        BOOST_REQUIRE_MESSAGE(!vSched.empty(), chain);
        for (size_t i = 1; i < vSched.size(); i++)
            BOOST_CHECK_MESSAGE(vSched[i].p.nSwapDeadlineSecs >= vSched[i - 1].p.nSwapDeadlineSecs,
                                chain + ": a later gram schedule entry shortens nSwapDeadlineSecs");
    }
}

// GU-1 (draft 4 A): the token choice a note DEMAND (modes 3 and 4) and a discharge's form 2 carry is bound, as the
// deposit ops' trailers are (binding_form_per_op): a relay can't swap the kind or the set under the funder.
BOOST_AUTO_TEST_CASE(gu_note_token_choices_are_bound)
{
    DemandTokenChoice a, b;
    a.nKind = b.nKind = ISSUED_KIND_GOLD_MG;
    a.vTokenID = {uint256S("901d")};
    b.vTokenID = {uint256S("901d"), uint256S("901e")};
    NoteDemand d = Populated<NoteDemand>();
    d.fPreAuth = NOTE_DEMAND_MODE_PREAUTH_CHOICE;
    d.choice = a;
    const uint256 hA = Bind(Credit(TRANSACTION_NOTE_VERSION, NOTE_OP_DEMAND, Enc(d)));
    NoteDemand form = d;
    form.vchHolderSig.clear();
    form.vchPreAuthSig.clear();
    BOOST_CHECK(hA == Expected(NOTE_OP_DEMAND, 1, Enc(form)));
    d.choice = b;
    BOOST_CHECK(Bind(Credit(TRANSACTION_NOTE_VERSION, NOTE_OP_DEMAND, Enc(d))) != hA);
    NoteRedeem r = Populated<NoteRedeem>();
    r.fPreAuthDischarge = NOTE_DISCHARGE_CHOICE;
    r.vDischargeChoice.assign(r.vDischarge.size(), a);
    const uint256 rA = Bind(Credit(TRANSACTION_NOTE_VERSION, NOTE_OP_REDEEM, Enc(r)));
    NoteRedeem rForm = r;
    rForm.vchHolderSig.clear();
    BOOST_CHECK(rA == Expected(NOTE_OP_REDEEM, 1, Enc(rForm)));
    r.vDischargeChoice.assign(r.vDischarge.size(), b);
    BOOST_CHECK(Bind(Credit(TRANSACTION_NOTE_VERSION, NOTE_OP_REDEEM, Enc(r))) != rA);
}

BOOST_AUTO_TEST_SUITE_END()

// Every network's genesis is a valid block, and a fresh node (an empty data directory) connects it as its tip.
BOOST_AUTO_TEST_SUITE(genesis_tests)

BOOST_AUTO_TEST_CASE(every_network_genesis_connects)
{
    // The clock is set 30 days past each genesis while its node runs: a genesis under a day old (easynet's, on its
    // release day) would end initial block download, and IsInitialBlockDownload() latches that for the whole process,
    // changing every later case.
    struct MockTimeReset {
        ~MockTimeReset() { SetMockTime(0); }
    } mockTimeReset;
    for (const std::string& net : {CBaseChainParams::MAIN, CBaseChainParams::BETA, CBaseChainParams::EASYNET,
                                   CBaseChainParams::REGTEST}) {
        int64_t nGenesisTime = 0;
        {
            BasicTestingSetup basic(net);
            const CBlock& genesis = Params().GenesisBlock();
            nGenesisTime = genesis.GetBlockTime();
            BOOST_REQUIRE_EQUAL(genesis.vtx.size(), 1U);
            const size_t nScriptSig = genesis.vtx[0]->vin[0].scriptSig.size();
            BOOST_CHECK_MESSAGE(nScriptSig >= 2 && nScriptSig <= 100,
                                strprintf("%s: the genesis coinbase's scriptSig is %u bytes", net, nScriptSig));
            CValidationState state;
            const bool fValid = CheckBlock(genesis, state, Params().GetConsensus(), true, false);   // before the message reads state
            BOOST_REQUIRE_MESSAGE(fValid, net + ": the genesis fails CheckBlock: " + FormatStateMessage(state));
        }
        SetMockTime(nGenesisTime + 30 * 24 * 60 * 60);
        {
            TestingSetup node(net);   // loads the genesis and connects it, as a fresh node's start does
            LOCK(cs_main);
            BOOST_REQUIRE_MESSAGE(chainActive.Tip() != nullptr, net + ": no tip");
            BOOST_CHECK_EQUAL(chainActive.Height(), 0);
            BOOST_CHECK_MESSAGE(chainActive.Tip()->GetBlockHash() == Params().GetConsensus().hashGenesisBlock, net + ": the tip isn't the genesis");
            BOOST_CHECK_MESSAGE(IsInitialBlockDownload(), net + ": the node left initial block download");
        }
        SetMockTime(0);
    }
}

BOOST_AUTO_TEST_SUITE_END()
