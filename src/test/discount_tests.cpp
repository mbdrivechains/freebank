// Copyright (c) 2016 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <bill.h>
#include <creditbind.h>  // BL2-4: CreditBindingHashUncached
#include <deposit.h>     // S1X-63: a real ORIGINATE before the DISCOUNT
#include <house.h>
#include <houserate.h>   // SwapPendingKey (UR-ext-11)
#include <issued.h>      // UnitsCheckScope, g_fnCapitalForChecksTestOverride (UR-ext-11)
#include <note.h>
#include <pool.h>
#include <token.h>
#include <units.h>       // CUnitsView (UR-ext-11)

#include <chainparams.h>
#include <coins.h>
#include <txdb.h>
#include <consensus/tx_verify.h>
#include <consensus/validation.h>
#include <key.h>
#include <random.h>
#include <script/standard.h>
#include <streams.h>
#include <test/test_bitcoin.h>
#include <utilstrencodings.h>
#include <version.h>

#include <algorithm>
#include <functional>
#include <memory>
#include <string>

#include <validation_credit.h>   // VerifyReserveProofs, CheckBillOperation, CheckNoteOperation; it includes nothing itself

#include <boost/test/unit_test.hpp>
#include <test/sidedb_test_access.h>

// The bill- and note-op validators are declared in validation_credit.h (included above).
// S1X-63 (testing 2026-12-02): the deposit-op validator (validation_deposit.cpp, external linkage), for a real ORIGINATE.
bool CheckDepositOperation(const CTransaction& tx, CValidationState& state, int nHeight,
                           const std::function<bool(uint32_t, CHouse&)>& fnGetHouse,
                           const std::function<bool(const COutPoint&, Coin&)>& fnGetCoin,
                           CHouse& houseOut, bool& fHouseChanged, bool fMempool);

BOOST_FIXTURE_TEST_SUITE(discount_tests, BasicTestingSetup)

// Stage 0 C1 shim for the digest tests: the payload goes into a bill tx whose input is hp and whose output pays a script
// made from ho, and the digest is taken over that tx (C1 digests take the whole transaction).
template <typename P>
static CTransaction C1BillTx(uint8_t nOp, const P& p, const uint256& hp, const uint256& ho)
{
    CMutableTransaction m;
    m.nVersion = TRANSACTION_BILL_VERSION;
    m.nBillOp = nOp;
    m.vin.push_back(CTxIn(COutPoint(hp, 0)));
    m.vout.push_back(CTxOut(1000, CScript() << std::vector<unsigned char>(ho.begin(), ho.end())));
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << p;
    m.vchBillPayload.assign(ss.begin(), ss.end());
    return CTransaction(m);
}

//
// The scene, throughout: the spec's worked example (PHASE3_9_DISCOUNT.md 2.6).
// Bill 7, face 40,000,000 sats, escrow bond 8,000,000, maturity H+8640. House 3
// "Ayr", one partner, ample pledge and reserves. Ayr discounts at 39,500,000.
//
static const int      H              = 10000;      // the connect height
static const uint32_t BILL_ID        = 7;
static const uint32_t HOUSE_ID       = 3;
static const CAmount  FACE           = 40000000;
static const CAmount  PRICE          = 39500000;
static const CAmount  ESCROW_BOND    = 8000000;
static const uint32_t MATURITY       = (uint32_t)H + 8640;
static const uint32_t GRACE          = 1008;
static const uint32_t ASOF           = (uint32_t)H - 10;

struct Scene {
    CKey seller;        // the bill's current holder
    CKey custody;       // house 3's redemption/custody key
    CKey partner;       // house 3's single approver
    CKey reserve;       // the key over the reserve coin
    CKey drawer;
    CKey acceptor;
    CKey stranger;

    CBill bill;
    CHouse house;
    COutPoint outReserve;
    Coin coinReserve;
};

static std::vector<unsigned char> Pub(const CKey& k)
{
    const CPubKey p = k.GetPubKey();
    return std::vector<unsigned char>(p.begin(), p.end());
}

static Scene MakeScene()
{
    Scene s;
    s.seller.MakeNewKey(true);
    s.custody.MakeNewKey(true);
    s.partner.MakeNewKey(true);
    s.reserve.MakeNewKey(true);
    s.drawer.MakeNewKey(true);
    s.acceptor.MakeNewKey(true);
    s.stranger.MakeNewKey(true);

    s.bill = CBill();
    s.bill.nBillID = BILL_ID;
    s.bill.billID = uint256S("b111");
    s.bill.amount = FACE;
    s.bill.amountEscrow = ESCROW_BOND;
    s.bill.nIssuedHeight = H - 100;
    s.bill.nMaturityHeight = MATURITY;
    s.bill.nGraceBlocks = GRACE;
    s.bill.vchDrawerPubKey = Pub(s.drawer);
    s.bill.vchAcceptorPubKey = Pub(s.acceptor);
    s.bill.vchHolderPubKey = Pub(s.seller);
    s.bill.status = BILL_STATUS_ACTIVE;
    s.bill.nOwnerHouseID = 0;

    s.house = CHouse();
    s.house.nHouseID = HOUSE_ID;
    s.house.houseID = uint256S("f00d");
    s.house.nTier = HOUSE_TIER_MULTI_PARTNER;
    s.house.nThresholdM = 1;
    s.house.status = HOUSE_STATUS_OPEN;
    s.house.nRegisteredHeight = H - 5000;
    s.house.nLastAttestHeight = (uint32_t)H - 10;
    s.house.amountLastAttestReserves = 100 * COIN;
    s.house.vchRedemptionDestPK = Pub(s.custody);
    HousePartner p;
    p.vchPubKey = Pub(s.partner);
    p.amountPledge = 100 * COIN;
    p.status = HOUSE_PARTNER_ACTIVE;
    s.house.vPartner.push_back(p);

    // One plain P2PKH reserve coin, old enough to have existed at ASOF.
    s.outReserve = COutPoint(uint256S("cafe"), 0);
    s.coinReserve = Coin(CTxOut(100 * COIN,
            GetScriptForDestination(s.reserve.GetPubKey().GetID())), H - 500, false, false, false, uint256());
    return s;
}

// Deterministic stand-in for the chain: any height below H resolves.
static bool SceneBlockHash(uint32_t nH, uint256& hash)
{
    if ((int)nH >= H)
        return false;
    hash = uint256S("dead");
    return true;
}

static AttestProof MakeReserveProof(const Scene& s)
{
    AttestProof p;
    p.outpoint = s.outReserve;
    p.vchPubKey = Pub(s.reserve);
    uint256 hashAsOf;
    BOOST_REQUIRE(SceneBlockHash(ASOF, hashAsOf));
    const uint256 challenge = HouseAttestChallenge(s.house.houseID, ASOF, hashAsOf, p.outpoint);
    BOOST_REQUIRE(s.reserve.Sign(challenge, p.vchSig));
    return p;
}

static void SetPayload(CMutableTransaction& mtx, const BillDiscount& d)
{
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << d;
    mtx.vchBillPayload = std::vector<unsigned char>(ss.begin(), ss.end());
}

/** Build a fully valid DISCOUNT and sign it. Both signatures bind the finished
 * transaction, so the outputs must be in place before signing - the caller
 * mutates through the `pre` hook, which runs BEFORE signing (so a mutation
 * still produces correctly signed bytes and isolates the check under test). */
static CMutableTransaction MakeDiscount(const Scene& s, BillDiscount& dOut,
        const std::function<void(BillDiscount&, CMutableTransaction&)>& pre =
            std::function<void(BillDiscount&, CMutableTransaction&)>())
{
    BillDiscount d;
    d.nBillID = BILL_ID;
    d.nHouseID = HOUSE_ID;
    d.amountPrice = PRICE;
    d.amountFace = FACE;
    d.nBillMaturityHeight = MATURITY;
    d.nNoteOutputs = 1;
    d.vUnits.push_back((uint64_t)PRICE);
    d.vchCustodyPubKey = Pub(s.custody);
    d.nExpiryHeight = (uint32_t)H + 100;
    d.nAsOfHeight = ASOF;
    d.vReserveProofs.push_back(MakeReserveProof(s));
    d.nPrevMintedUnits = s.house.nMintedUnits;
    d.nPrevLoanBookFace = s.house.nLoanBookFace;
    d.nPrevLoanWtMatHi = s.house.nLoanWtMatHi;
    d.nPrevLoanWtMatLo = s.house.nLoanWtMatLo;
    d.endorsement.vchFrom = Pub(s.seller);
    d.endorsement.vchTo = Pub(s.custody);
    d.endorsement.nAtHeight = (uint32_t)H;

    CMutableTransaction mtx;
    mtx.nVersion = TRANSACTION_BILL_VERSION;
    mtx.nBillOp = BILL_OP_DISCOUNT;
    mtx.vin.push_back(CTxIn(COutPoint(uint256S("0001"), 0)));   // the title coin
    mtx.vin.push_back(CTxIn(COutPoint(uint256S("0002"), 0)));   // plain funding
    mtx.vout.push_back(CTxOut(BILL_TITLE_VALUE, BillScriptForPubKey(Pub(s.custody))));
    mtx.vout.push_back(CTxOut(NOTE_DUST_VALUE, BillScriptForPubKey(Pub(s.seller))));

    if (pre)
        pre(d, mtx);

    // The stored link carries the CLASSIC endorse digest, so the chain stays
    // verifiable from CBill alone.
    BOOST_REQUIRE(s.seller.Sign(
            BillEndorseSigHash(s.bill.billID, d.endorsement.vchFrom, d.endorsement.vchTo, d.endorsement.nAtHeight,
                               (uint32_t)s.bill.vEndorsement.size()),
            d.endorsement.vchSig));

    // One shared digest carries both authorities: the quorum signs it, the seller signs it with the link.
    SetPayload(mtx, d);
    const uint256 sighash = BillDiscountSigHash(CTransaction(mtx), s.bill.billID, s.house.houseID);
    BOOST_REQUIRE(s.seller.Sign(BillDiscountSellerSigHash(sighash, d.endorsement), d.vchSellerSig));
    d.vApproverIndex.push_back(0);
    std::vector<unsigned char> vchApprover;
    BOOST_REQUIRE(s.partner.Sign(sighash, vchApprover));
    d.vApproverSig.push_back(vchApprover);
    SetPayload(mtx, d);

    dOut = d;
    return mtx;
}

struct Resolvers {
    std::function<bool(uint32_t, CBill&)> getBill;
    std::function<bool(const uint256&)> haveHash;
    std::function<bool(uint32_t, CHouse&)> getHouse;
    std::function<bool(const COutPoint&, Coin&)> getProofCoin;
    std::function<bool(uint32_t, uint256&)> getBlockHash;
};

static Resolvers MakeResolvers(const Scene& s)
{
    Resolvers r;
    r.getBill = [&s](uint32_t id, CBill& out) {
        if (id == s.bill.nBillID) { out = s.bill; return true; }
        return false;
    };
    r.haveHash = [](const uint256&) { return false; };
    r.getHouse = [&s](uint32_t id, CHouse& out) {
        if (id == s.house.nHouseID) { out = s.house; return true; }
        return false;
    };
    r.getProofCoin = [&s](const COutPoint& o, Coin& out) {
        if (o == s.outReserve) { out = s.coinReserve; return true; }
        return false;
    };
    r.getBlockHash = [](uint32_t nH, uint256& hash) { return SceneBlockHash(nH, hash); };
    return r;
}

static bool RunOp(const Scene& s, const CMutableTransaction& mtx, CValidationState& state,
                  CBill& billOut, CHouse& houseOut, bool& fChanged, CAmount nFee = 100000, int nHeight = H)
{
    const Resolvers r = MakeResolvers(s);
    return CheckBillOperation(CTransaction(mtx), state, nHeight, nFee, r.getBill, r.haveHash,
                              r.getHouse, r.getProofCoin, r.getBlockHash, billOut, houseOut, fChanged);
}

// ===========================================================================
// DISCOUNT (op 5)
// ===========================================================================

BOOST_AUTO_TEST_CASE(discount_happy_path)
{
    const Scene s = MakeScene();
    BillDiscount d;
    const CMutableTransaction mtx = MakeDiscount(s, d);

    CValidationState state;
    CBill billOut; CHouse houseOut; bool fChanged = false;
    BOOST_CHECK(RunOp(s, mtx, state, billOut, houseOut, fChanged));
    BOOST_CHECK_EQUAL(state.GetRejectReason(), "");

    // Bill effects: the link is appended, the title moves to custody, and the
    // bill is now HOUSE-HELD - which is what shuts ops 2/3/4 out of it.
    BOOST_CHECK_EQUAL(billOut.vEndorsement.size(), 1);
    BOOST_CHECK(billOut.vEndorsement[0].vchFrom == Pub(s.seller));
    BOOST_CHECK(billOut.vchHolderPubKey == Pub(s.custody));
    BOOST_CHECK_EQUAL(billOut.nOwnerHouseID, HOUSE_ID);
    BOOST_CHECK(billOut.outTitle == COutPoint(CTransaction(mtx).GetHash(), 0));
    BOOST_CHECK_EQUAL(billOut.status, BILL_STATUS_ACTIVE);

    // House effects: notes minted at the PRICE, book carried at FACE.
    BOOST_CHECK(fChanged);
    BOOST_CHECK_EQUAL(houseOut.nMintedUnits, (uint64_t)PRICE);
    BOOST_CHECK_EQUAL(houseOut.nLoanBookFace, (uint64_t)FACE);
    BOOST_CHECK(houseOut.LoanWtMaturity() ==
                (unsigned __int128)(uint64_t)FACE * (unsigned __int128)MATURITY);

    // The flagship flow is mint-funded, so the match-funding slice is 0 and the
    // rule is vacuously satisfied - a house never punishes itself for it.
    BOOST_CHECK(HouseMatchFundingOK(houseOut, H));
}

BOOST_AUTO_TEST_CASE(discount_bill_and_house_rejections)
{
    // Each vector perturbs exactly one thing and must reject with exactly its
    // code. The scene is rebuilt per vector because several mutate house or
    // bill STATE rather than the transaction.
    auto check = [](const std::function<void(Scene&)>& mutateScene,
                    const std::function<void(BillDiscount&, CMutableTransaction&)>& pre,
                    const std::string& reason, int nHeight = H, CAmount nFee = 100000) {
        Scene s = MakeScene();
        if (mutateScene)
            mutateScene(s);
        BillDiscount d;
        const CMutableTransaction mtx = MakeDiscount(s, d, pre);
        CValidationState state;
        CBill billOut; CHouse houseOut; bool fChanged = false;
        BOOST_CHECK(!RunOp(s, mtx, state, billOut, houseOut, fChanged, nFee, nHeight));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), reason);
        BOOST_CHECK(!fChanged);
    };
    const std::function<void(Scene&)> noScene;
    const std::function<void(BillDiscount&, CMutableTransaction&)> noPre;

    // -- 12: the bill ----------------------------------------------------
    check(noScene, [](BillDiscount& d, CMutableTransaction&) { d.nBillID = 99; },
          "bad-bill-unknown");
    check([](Scene& s) { s.bill.status = BILL_STATUS_RETIRED; }, noPre,
          "bad-bill-discount-inactive");
    // Already in someone's book: a second house cannot buy it out from under
    // the first, and the SAME house cannot double-book it.
    check([](Scene& s) { s.bill.nOwnerHouseID = 9; }, noPre,
          "bad-bill-discount-already-held");
    // At maturity exactly - a discount is credit against FUTURE payment.
    check(noScene, noPre, "bad-bill-discount-matured", (int)MATURITY);
    // The two facts every house delta is computed from, byte-exact.
    check(noScene, [](BillDiscount& d, CMutableTransaction&) { d.amountFace = FACE - 1; },
          "bad-bill-discount-bill-mismatch");
    check(noScene, [](BillDiscount& d, CMutableTransaction&) { d.nBillMaturityHeight = MATURITY + 1; },
          "bad-bill-discount-bill-mismatch");

    // -- 13/14: the house ------------------------------------------------
    check(noScene, [](BillDiscount& d, CMutableTransaction&) { d.nHouseID = 99; },
          "bad-bill-discount-no-house");
    // A house under the option clause, or one that has missed its cadence, is
    // not effectively Open, and may not expand its book while holders queue.
    // (Status is DERIVED - setting the stored char would prove nothing.)
    check([](Scene& s) { s.house.nDeferInvokedHeight = (uint32_t)H - 10; }, noPre,
          "bad-bill-discount-house-status");
    // Gram-notes release: a missed attestation no longer stresses a house (only an unpaid demand does), so the second
    // derived-status vector is a live protest.
    check([](Scene& s) { s.house.nProtestOpen = 1; s.house.nProtestHeight = (uint32_t)H - 5; }, noPre,
          "bad-bill-discount-house-status");
    // The title must land on the house's CONSENSUS-known custody key.
    check([](Scene& s) { s.house.vchRedemptionDestPK = Pub(s.stranger); }, noPre,
          "bad-bill-discount-custody-key");

    // -- 17: capital cap --------------------------------------------------
    check([](Scene& s) { s.house.vPartner[0].amountPledge = 1000; }, noPre,
          "bad-bill-discount-capital-cap");
    // Deposits share the one lambda ceiling, so live D shrinks discount room.
    check([](Scene& s) {
              s.house.nDepositUnits = (uint64_t)HouseCapitalCapUnits(s.house) - (uint64_t)PRICE + 1;
          }, noPre, "bad-bill-discount-capital-cap");

    // -- 18/19: the till floor ---------------------------------------------
    // Gram-notes release: the till is the house's gold till vault (the fixture's emulation maps it from the attested
    // figure); the reserve-proof liveness vectors went with the proofs.
    check([](Scene& s) { s.house.amountLastAttestReserves = 1000; }, noPre,
          "bad-bill-discount-reserve-cap");

    // -- 21: priors --------------------------------------------------------
    check(noScene, [](BillDiscount& d, CMutableTransaction&) { d.nPrevMintedUnits = 1; },
          "bad-bill-discount-priors");
    check(noScene, [](BillDiscount& d, CMutableTransaction&) { d.nPrevLoanBookFace = 1; },
          "bad-bill-discount-priors");
    check(noScene, [](BillDiscount& d, CMutableTransaction&) { d.nPrevLoanWtMatHi = 1; },
          "bad-bill-discount-priors");
    check(noScene, [](BillDiscount& d, CMutableTransaction&) { d.nPrevLoanWtMatLo = 1; },
          "bad-bill-discount-priors");

    // -- 23: expiry --------------------------------------------------------
    check(noScene, [](BillDiscount& d, CMutableTransaction&) { d.nExpiryHeight = (uint32_t)H - 1; },
          "bad-bill-discount-expired");
    check(noScene, [](BillDiscount& d, CMutableTransaction&) {
              d.nExpiryHeight = (uint32_t)H + BILL_DISCOUNT_MAX_EXPIRY_AHEAD + 1;
          }, "bad-bill-discount-expiry-far");

    // -- 24: the endorsement fee floor (a discount IS an endorsement) -------
    check([](Scene& s) {
              // Push the chain past the soft cap so a floor actually exists.
              BillEndorsement e;
              e.vchFrom = Pub(s.drawer);
              e.vchTo = Pub(s.seller);
              for (size_t j = 0; j < BILL_ENDORSE_SOFT_CAP + 1; j++)
                  s.bill.vEndorsement.push_back(e);
          }, noPre, "bad-bill-discount-fee", H, /*nFee=*/1);

    // -- 25: the link ------------------------------------------------------
    check(noScene, [](BillDiscount& d, CMutableTransaction&) { d.endorsement.vchFrom[1] ^= 0xff; },
          "bad-bill-discount-not-holder");
    check(noScene, [](BillDiscount& d, CMutableTransaction&) { d.endorsement.nAtHeight = (uint32_t)H + 1; },
          "bad-bill-discount-height");
    check(noScene, [](BillDiscount& d, CMutableTransaction&) {
              d.endorsement.nAtHeight = (uint32_t)H - BILL_ENDORSE_HEIGHT_SLACK - 1;
          }, "bad-bill-discount-height");
}

BOOST_AUTO_TEST_CASE(discount_signature_binding)
{
    // Both authorities sign ONE digest over every value field plus the
    // transaction's prevouts and outputs, so neither side can move a term after
    // the other has signed.
    const Scene s = MakeScene();

    // Seller signature over a different price.
    {
        BillDiscount d;
        CMutableTransaction mtx = MakeDiscount(s, d);
        d.amountPrice = PRICE - 1;
        d.vUnits[0] = (uint64_t)d.amountPrice;
        SetPayload(mtx, d);
        CValidationState state; CBill b; CHouse h; bool f = false;
        BOOST_CHECK(!RunOp(s, mtx, state, b, h, f));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-bill-discount-seller-sig");
    }
    // Moving an OUTPUT after signing breaks the same digest (hashOutputs).
    {
        BillDiscount d;
        CMutableTransaction mtx = MakeDiscount(s, d);
        mtx.vout.push_back(CTxOut(1234, CScript() << OP_TRUE));
        CValidationState state; CBill b; CHouse h; bool f = false;
        BOOST_CHECK(!RunOp(s, mtx, state, b, h, f));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-bill-discount-seller-sig");
    }
    // Moving an INPUT breaks it too (hashPrevouts) - a confirmed discount
    // cannot be replayed with fresh funding.
    {
        BillDiscount d;
        CMutableTransaction mtx = MakeDiscount(s, d);
        mtx.vin[1] = CTxIn(COutPoint(uint256S("beef"), 3));
        CValidationState state; CBill b; CHouse h; bool f = false;
        BOOST_CHECK(!RunOp(s, mtx, state, b, h, f));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-bill-discount-seller-sig");
    }
    // A stranger's approver signature is not the house's consent.
    {
        BillDiscount d;
        CMutableTransaction mtx = MakeDiscount(s, d);
        std::vector<unsigned char> sig;
        const uint256 sighash = BillDiscountSigHash(CTransaction(mtx), s.bill.billID, s.house.houseID);
        BOOST_REQUIRE(s.stranger.Sign(sighash, sig));
        d.vApproverSig[0] = sig;
        SetPayload(mtx, d);
        CValidationState state; CBill b; CHouse h; bool f = false;
        BOOST_CHECK(!RunOp(s, mtx, state, b, h, f));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-bill-discount-approvers");
    }
    // The stored LINK signature is checked independently of the shared digest.
    {
        BillDiscount d;
        CMutableTransaction mtx = MakeDiscount(s, d);
        d.endorsement.vchSig[10] ^= 0xff;
        SetPayload(mtx, d);
        CValidationState state; CBill b; CHouse h; bool f = false;
        BOOST_CHECK(!RunOp(s, mtx, state, b, h, f));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-bill-discount-link-sig");
    }
    // Born strict: a high-S seller signature verifies under plain ECDSA and is
    // refused anyway - there must be no second valid encoding of a confirmed op.
    {
        BillDiscount d;
        CMutableTransaction mtx = MakeDiscount(s, d);
        std::vector<unsigned char> sig = {0x30, 0x25, 0x02, 0x01, 0x01, 0x02, 0x20, 0x7f};
        sig.insert(sig.end(), 31, 0xff);
        d.vchSellerSig = sig;
        SetPayload(mtx, d);
        CValidationState state; CBill b; CHouse h; bool f = false;
        BOOST_CHECK(!RunOp(s, mtx, state, b, h, f));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-bill-discount-seller-sig");
    }
}

BOOST_AUTO_TEST_CASE(discount_payment_equality_and_side_payments)
{
    const Scene s = MakeScene();

    // A note output that pays someone OTHER than the seller leaves the seller
    // short of the price he signed for.
    {
        BillDiscount d;
        const CMutableTransaction mtx = MakeDiscount(s, d,
            [&s](BillDiscount&, CMutableTransaction& m) {
                m.vout[1].scriptPubKey = BillScriptForPubKey(Pub(s.stranger));
            });
        CValidationState state; CBill b; CHouse h; bool f = false;
        BOOST_CHECK(!RunOp(s, mtx, state, b, h, f));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-bill-discount-payment");
    }
    // Splitting the price across two note outputs, both to the seller, is fine.
    {
        BillDiscount d;
        const CMutableTransaction mtx = MakeDiscount(s, d,
            [&s](BillDiscount& x, CMutableTransaction& m) {
                x.nNoteOutputs = 2;
                x.vUnits.clear();
                x.vUnits.push_back((uint64_t)PRICE - 1000);
                x.vUnits.push_back(1000);
                m.vout.push_back(CTxOut(NOTE_DUST_VALUE, BillScriptForPubKey(Pub(s.seller))));
            });
        CValidationState state; CBill b; CHouse h; bool f = false;
        BOOST_CHECK(RunOp(s, mtx, state, b, h, f));
    }
    // But splitting so that one leg goes elsewhere is not.
    {
        BillDiscount d;
        const CMutableTransaction mtx = MakeDiscount(s, d,
            [&s](BillDiscount& x, CMutableTransaction& m) {
                x.nNoteOutputs = 2;
                x.vUnits.clear();
                x.vUnits.push_back((uint64_t)PRICE - 1000);
                x.vUnits.push_back(1000);
                m.vout.push_back(CTxOut(NOTE_DUST_VALUE, BillScriptForPubKey(Pub(s.stranger))));
            });
        CValidationState state; CBill b; CHouse h; bool f = false;
        BOOST_CHECK(!RunOp(s, mtx, state, b, h, f));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-bill-discount-payment");
    }
    // No side payment: a kickback to the seller past the priced note leg is a
    // way to pay above the signed price without either party admitting it.
    {
        BillDiscount d;
        const CMutableTransaction mtx = MakeDiscount(s, d,
            [&s](BillDiscount&, CMutableTransaction& m) {
                m.vout.push_back(CTxOut(500000, BillScriptForPubKey(Pub(s.seller))));
            });
        CValidationState state; CBill b; CHouse h; bool f = false;
        BOOST_CHECK(!RunOp(s, mtx, state, b, h, f));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-bill-discount-seller-side-payment");
    }
    // Change to anyone else is free.
    {
        BillDiscount d;
        const CMutableTransaction mtx = MakeDiscount(s, d,
            [&s](BillDiscount&, CMutableTransaction& m) {
                m.vout.push_back(CTxOut(500000, BillScriptForPubKey(Pub(s.stranger))));
            });
        CValidationState state; CBill b; CHouse h; bool f = false;
        BOOST_CHECK(RunOp(s, mtx, state, b, h, f));
    }
    // The vout[0] EXEMPTION: the mandatory title output pays the custody key,
    // and if the seller ever WERE the custody key the op is a self-purchase the
    // shape gate already refuses - so the exemption cannot launder a payment.
    {
        Scene sc = MakeScene();
        sc.bill.vchHolderPubKey = Pub(sc.custody);
        BillDiscount d;
        const CMutableTransaction mtx = MakeDiscount(sc, d);
        CValidationState state; CBill b; CHouse h; bool f = false;
        BOOST_CHECK(!RunOp(sc, mtx, state, b, h, f));
        // Rejected at the link, before the exemption could ever matter.
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-bill-discount-payment");
    }
}

BOOST_AUTO_TEST_CASE(discount_match_funding_post_state)
{
    // The rule bites only when the book outgrows the escrow: excess =
    // max(0, L - E), slice = min(excess, D). The flagship mint-funded flow has
    // L <= E, hence slice 0, hence vacuous - which is the whole point.
    {
        const Scene s = MakeScene();
        BillDiscount d;
        const CMutableTransaction mtx = MakeDiscount(s, d);
        CValidationState state; CBill b; CHouse h; bool f = false;
        BOOST_CHECK(RunOp(s, mtx, state, b, h, f));
        BOOST_CHECK_EQUAL(HouseLoanBookSlice(h, 1000), 0);
    }
    // Now give the house a book already well past its escrow, funded by SHORT
    // deposits: the post-state must fail the dollar-duration comparison. The
    // escrow has to be SMALL for the rule to be reachable at all - excess is
    // max(0, L - E), so a heavily over-escrowed house is vacuously fine.
    {
        Scene s = MakeScene();
        s.house.vPartner[0].amountPledge = 40000000;
        s.house.nLoanBookFace = 200000000;
        s.house.SetLoanWtMaturity((unsigned __int128)200000000 * (unsigned __int128)((uint32_t)H + 8640));
        s.house.nDepositUnits = 50000000;
        s.house.SetDepositWtMaturity((unsigned __int128)50000000 * (unsigned __int128)((uint32_t)H + 100));
        BillDiscount d;
        const CMutableTransaction mtx = MakeDiscount(s, d);
        CValidationState state; CBill b; CHouse h; bool f = false;
        BOOST_CHECK(!RunOp(s, mtx, state, b, h, f));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-bill-discount-match-funding");
    }
    // The same house with LONG deposits passes: the cure is real and is inside
    // the house's own control.
    {
        Scene s = MakeScene();
        s.house.vPartner[0].amountPledge = 40000000;
        s.house.nLoanBookFace = 200000000;
        s.house.SetLoanWtMaturity((unsigned __int128)200000000 * (unsigned __int128)((uint32_t)H + 8640));
        s.house.nDepositUnits = 50000000;
        s.house.SetDepositWtMaturity((unsigned __int128)50000000 * (unsigned __int128)((uint32_t)H + 20000));
        BillDiscount d;
        const CMutableTransaction mtx = MakeDiscount(s, d);
        CValidationState state; CBill b; CHouse h; bool f = false;
        BOOST_CHECK(RunOp(s, mtx, state, b, h, f));
    }
}

// ===========================================================================
// HRETIRE (7) / HCLAIM (8) - the house-held terminal events
// ===========================================================================

static Scene MakeHeldScene()
{
    Scene s = MakeScene();
    // The post-discount state: the house holds the title, the book carries it.
    s.bill.vchHolderPubKey = Pub(s.custody);
    s.bill.nOwnerHouseID = HOUSE_ID;
    BillEndorsement e;
    e.vchFrom = Pub(s.seller);
    e.vchTo = Pub(s.custody);
    e.nAtHeight = (uint32_t)H - 50;
    s.bill.vEndorsement.push_back(e);
    s.house.nMintedUnits = (uint64_t)PRICE;
    s.house.nLoanBookFace = (uint64_t)FACE;
    s.house.SetLoanWtMaturity((unsigned __int128)(uint64_t)FACE * (unsigned __int128)MATURITY);
    return s;
}

static CMutableTransaction MakeHRetire(const Scene& s,
        const std::function<void(BillHRetire&, CMutableTransaction&)>& pre =
            std::function<void(BillHRetire&, CMutableTransaction&)>())
{
    BillHRetire h;
    h.nBillID = BILL_ID;
    h.nOwnerHouseID = HOUSE_ID;
    h.amountFace = FACE;
    h.nBillMaturityHeight = MATURITY;
    h.nPrevLoanBookFace = s.house.nLoanBookFace;
    h.nPrevLoanWtMatHi = s.house.nLoanWtMatHi;
    h.nPrevLoanWtMatLo = s.house.nLoanWtMatLo;

    CMutableTransaction mtx;
    mtx.nVersion = TRANSACTION_BILL_VERSION;
    mtx.nBillOp = BILL_OP_HRETIRE;
    mtx.vin.push_back(CTxIn(COutPoint(uint256S("0003"), 1)));   // the escrow coin
    mtx.vout.push_back(CTxOut(FACE, BillScriptForPubKey(s.bill.vchHolderPubKey)));

    if (pre)
        pre(h, mtx);

    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << h;
    mtx.vchBillPayload = std::vector<unsigned char>(ss.begin(), ss.end());
    BOOST_REQUIRE(s.acceptor.Sign(BillRetireSigHash(CTransaction(mtx), s.bill.billID, true), h.vchAcceptorSig));   // Stage 0 C1
    CDataStream ss2(SER_NETWORK, PROTOCOL_VERSION);
    ss2 << h;
    mtx.vchBillPayload = std::vector<unsigned char>(ss2.begin(), ss2.end());
    return mtx;
}

BOOST_AUTO_TEST_CASE(hretire_happy_path_and_rejections)
{
    const Scene s = MakeHeldScene();
    {
        const CMutableTransaction mtx = MakeHRetire(s);
        CValidationState state; CBill b; CHouse h; bool f = false;
        BOOST_CHECK(RunOp(s, mtx, state, b, h, f));
        BOOST_CHECK_EQUAL(b.status, BILL_STATUS_RETIRED);
        // The bill LEAVES the book, in both the face and the weight accumulator.
        BOOST_CHECK_EQUAL(b.nOwnerHouseID, 0);
        BOOST_CHECK(f);
        BOOST_CHECK_EQUAL(h.nLoanBookFace, 0);
        BOOST_CHECK(h.LoanWtMaturity() == 0);
        // The minted notes are NOT retired by this: the house's liability to
        // its noteholders is unaffected by the drawee paying.
        BOOST_CHECK_EQUAL(h.nMintedUnits, (uint64_t)PRICE);
    }
    auto reject = [](const std::function<void(Scene&)>& mutateScene,
                     const std::function<void(BillHRetire&, CMutableTransaction&)>& pre,
                     const std::string& reason) {
        Scene s = MakeHeldScene();
        if (mutateScene)
            mutateScene(s);
        const CMutableTransaction mtx = MakeHRetire(s, pre);
        CValidationState state; CBill b; CHouse h; bool f = false;
        BOOST_CHECK(!RunOp(s, mtx, state, b, h, f));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), reason);
    };
    const std::function<void(Scene&)> noScene;
    const std::function<void(BillHRetire&, CMutableTransaction&)> noPre;

    // The ownership pin. A bill no house holds cannot be h-retired, and the
    // pinned face/maturity are what make the house delta payload-derivable.
    reject([](Scene& s) { s.bill.nOwnerHouseID = 0; }, noPre, "bad-bill-hretire-bill-mismatch");
    reject([](Scene& s) { s.bill.nOwnerHouseID = 9; }, noPre, "bad-bill-hretire-bill-mismatch");
    reject(noScene, [](BillHRetire& h, CMutableTransaction&) { h.amountFace = FACE - 1; },
           "bad-bill-hretire-bill-mismatch");
    reject(noScene, [](BillHRetire& h, CMutableTransaction&) { h.nBillMaturityHeight = MATURITY + 1; },
           "bad-bill-hretire-bill-mismatch");
    // Face must reach the holder - which the discount pinned to the custody key.
    reject(noScene, [](BillHRetire&, CMutableTransaction& m) { m.vout[0].nValue = FACE - 1; },
           "bad-bill-hretire-payment");
    // Paying SOMEONE ELSE the face is not discharging the bill: the destination
    // is the record's holder, which the discount pinned to the custody key.
    {
        Scene sc = MakeHeldScene();
        const CMutableTransaction mtx = MakeHRetire(sc,
            [&sc](BillHRetire&, CMutableTransaction& m) {
                m.vout[0].scriptPubKey = BillScriptForPubKey(Pub(sc.stranger));
            });
        CValidationState state; CBill b; CHouse h; bool f = false;
        BOOST_CHECK(!RunOp(sc, mtx, state, b, h, f));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-bill-hretire-payment");
    }
    reject(noScene, [](BillHRetire& h, CMutableTransaction&) { h.nPrevLoanBookFace = 1; },
           "bad-bill-hretire-priors");
    // The state invariant is ENFORCED, not assumed: a book that does not
    // contain this bill's face cannot have it removed.
    reject([](Scene& s) {
               s.house.nLoanBookFace = 1000;
               s.house.SetLoanWtMaturity(1000);
           }, [](BillHRetire& h, CMutableTransaction&) {
               h.nPrevLoanBookFace = 1000;
               h.nPrevLoanWtMatHi = 0;
               h.nPrevLoanWtMatLo = 1000;
           }, "bad-bill-hretire-book-underflow");
}

BOOST_AUTO_TEST_CASE(hretire_valid_while_open_or_stressed)
{
    // The drawee pays the custody key only while the house is Open or Stressed. v0.2.28 (FAILED_HOUSE_DESIGN.md A):
    // once it is Deferred or Insolvent, op 10 takes over and the money goes into its escrow - so op 7 refuses there.
    for (int i = 0; i < 4; i++) {
        Scene s = MakeHeldScene();
        if (i == 1) s.house.nLastAttestHeight = (uint32_t)H - 300;                   // derived-Stressed at H
        if (i == 2) { s.house.nDeferInvokedHeight = (uint32_t)H - 100; s.house.nLastAttestHeight = (uint32_t)H - 5; }
        if (i == 3) s.house.status = HOUSE_STATUS_INSOLVENT;
        const CMutableTransaction mtx = MakeHRetire(s);
        CValidationState state; CBill b; CHouse h; bool f = false;
        if (i < 2) {
            BOOST_CHECK(RunOp(s, mtx, state, b, h, f));
            BOOST_CHECK_EQUAL(b.status, BILL_STATUS_RETIRED);
        } else {
            BOOST_CHECK(!RunOp(s, mtx, state, b, h, f));
            BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-bill-hretire-house-failed");
        }
    }
}

// ===========================================================================
// HRETIRE_NOTES (9, v0.2.27) - repay in kind (REPAY_IN_KIND_DESIGN.md s2-s3)
// ===========================================================================

// The house has other notes out besides the discount's, so a full repayment in
// notes (FACE units) is within nMintedUnits.
static const uint64_t OTHER_NOTES = 10000000;

static Scene MakeKindScene()
{
    Scene s = MakeHeldScene();
    s.house.nMintedUnits = (uint64_t)PRICE + OTHER_NOTES;
    return s;
}

/** A valid op 9 burning nUnits; the sECX rest (if any) to the custody key.
 * vin[0] = the escrow, vin[1] = one note coin of nUnits, vin[2] = plain funding.
 * `pre` mutates before signing, as MakeHRetire's hook. */
static CMutableTransaction MakeHRetireNotes(const Scene& s, uint64_t nUnits,
        const std::function<void(BillHRetireNotes&, CMutableTransaction&)>& pre =
            std::function<void(BillHRetireNotes&, CMutableTransaction&)>(),
        bool fSignAsOp7 = false)
{
    BillHRetireNotes h;
    h.nBillID = BILL_ID;
    h.nOwnerHouseID = HOUSE_ID;
    h.amountFace = FACE;
    h.nBillMaturityHeight = MATURITY;
    h.nUnitsBurned = nUnits;
    h.nPrevMintedUnits = s.house.nMintedUnits;
    h.nPrevLoanBookFace = s.house.nLoanBookFace;
    h.nPrevLoanWtMatHi = s.house.nLoanWtMatHi;
    h.nPrevLoanWtMatLo = s.house.nLoanWtMatLo;

    CMutableTransaction mtx;
    mtx.nVersion = TRANSACTION_BILL_VERSION;
    mtx.nBillOp = BILL_OP_HRETIRE_NOTES;
    mtx.vin.push_back(CTxIn(COutPoint(uint256S("0003"), 1)));   // the escrow coin
    mtx.vin.push_back(CTxIn(COutPoint(uint256S("0004"), 0)));   // the note coin
    mtx.vin.push_back(CTxIn(COutPoint(uint256S("0005"), 0)));   // plain funding
    if ((CAmount)nUnits < FACE)
        mtx.vout.push_back(CTxOut(FACE - (CAmount)nUnits, BillScriptForPubKey(s.bill.vchHolderPubKey)));
    mtx.vout.push_back(CTxOut(ESCROW_BOND, GetScriptForDestination(s.acceptor.GetPubKey().GetID())));

    if (pre)
        pre(h, mtx);

    { CDataStream s0(SER_NETWORK, PROTOCOL_VERSION); s0 << h; mtx.vchBillPayload.assign(s0.begin(), s0.end()); }   // Stage 0 C1
    const uint256 sighash = fSignAsOp7
        ? BillRetireSigHash(CTransaction(mtx), s.bill.billID, true)   // another op's domain over the same tx
        : BillHRetireNotesSigHash(CTransaction(mtx), s.bill.billID);
    BOOST_REQUIRE(s.acceptor.Sign(sighash, h.vchAcceptorSig));
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << h;
    mtx.vchBillPayload = std::vector<unsigned char>(ss.begin(), ss.end());
    return mtx;
}

BOOST_AUTO_TEST_CASE(hretire_notes_part_and_whole)
{
    // Part: the discount's own notes (PRICE units) plus the rest in sECX.
    {
        const Scene s = MakeKindScene();
        const CMutableTransaction mtx = MakeHRetireNotes(s, (uint64_t)PRICE);
        CValidationState state; CBill b; CHouse h; bool f = false;
        BOOST_CHECK(RunOp(s, mtx, state, b, h, f));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "");
        BOOST_CHECK_EQUAL(b.status, BILL_STATUS_RETIRED);
        BOOST_CHECK_EQUAL(b.nOwnerHouseID, 0);
        BOOST_CHECK(f);
        // The book exits exactly as op 7...
        BOOST_CHECK_EQUAL(h.nLoanBookFace, 0);
        BOOST_CHECK(h.LoanWtMaturity() == 0);
        // ...and, unlike op 7, the notes came home: the liability falls by the burn.
        BOOST_CHECK_EQUAL(h.nMintedUnits, OTHER_NOTES);
    }
    // Whole: FACE units, no sECX output to the house at all.
    {
        const Scene s = MakeKindScene();
        const CMutableTransaction mtx = MakeHRetireNotes(s, (uint64_t)FACE);
        BOOST_CHECK_EQUAL(mtx.vout.size(), 1U);   // only the escrow back to the acceptor
        CValidationState state; CBill b; CHouse h; bool f = false;
        BOOST_CHECK(RunOp(s, mtx, state, b, h, f));
        BOOST_CHECK_EQUAL(b.status, BILL_STATUS_RETIRED);
        BOOST_CHECK_EQUAL(h.nMintedUnits, (uint64_t)PRICE + OTHER_NOTES - (uint64_t)FACE);
        BOOST_CHECK_EQUAL(h.nLoanBookFace, 0);
    }
}

static void RejectKind(const std::function<void(Scene&)>& mutateScene, uint64_t nUnits,
                       const std::function<void(BillHRetireNotes&, CMutableTransaction&)>& pre,
                       const std::string& reason, bool fSignAsOp7 = false)
{
    Scene s = MakeKindScene();
    if (mutateScene)
        mutateScene(s);
    const CMutableTransaction mtx = MakeHRetireNotes(s, nUnits, pre, fSignAsOp7);
    CValidationState state; CBill b; CHouse h; bool f = false;
    BOOST_CHECK(!RunOp(s, mtx, state, b, h, f));
    BOOST_CHECK_EQUAL(state.GetRejectReason(), reason);
}

BOOST_AUTO_TEST_CASE(hretire_notes_rejections)
{
    const std::function<void(Scene&)> noScene;
    const std::function<void(BillHRetireNotes&, CMutableTransaction&)> noPre;
    const uint64_t U = (uint64_t)PRICE;

    // Units: at least one, never more than face (also the shape gate's rule).
    RejectKind(noScene, U, [](BillHRetireNotes& h, CMutableTransaction&) { h.nUnitsBurned = 0; },
           "bad-bill-hretirenotes-units");
    RejectKind(noScene, U, [](BillHRetireNotes& h, CMutableTransaction&) { h.nUnitsBurned = (uint64_t)FACE + 1; },
           "bad-bill-hretirenotes-units");
    // The ownership pin and the bill's own state, as op 7.
    RejectKind([](Scene& s) { s.bill.nOwnerHouseID = 0; }, U, noPre, "bad-bill-hretirenotes-bill-mismatch");
    RejectKind([](Scene& s) { s.bill.nOwnerHouseID = 9; }, U, noPre, "bad-bill-hretirenotes-bill-mismatch");
    RejectKind(noScene, U, [](BillHRetireNotes& h, CMutableTransaction&) { h.amountFace = FACE - 1; },
           "bad-bill-hretirenotes-bill-mismatch");
    RejectKind(noScene, U, [](BillHRetireNotes& h, CMutableTransaction&) { h.nBillMaturityHeight = MATURITY + 1; },
           "bad-bill-hretirenotes-bill-mismatch");
    RejectKind([](Scene& s) { s.bill.status = BILL_STATUS_RETIRED; }, U, noPre, "bad-bill-hretirenotes-inactive");
    // Notes plus sECX must reach face: one sat short is refused...
    RejectKind(noScene, U, [](BillHRetireNotes&, CMutableTransaction& m) { m.vout[0].nValue -= 1; },
           "bad-bill-hretirenotes-payment");
    // ...and the sECX part must reach the custody key, not anyone else.
    {
        Scene sc = MakeKindScene();
        const CMutableTransaction mtx = MakeHRetireNotes(sc, U,
            [&sc](BillHRetireNotes&, CMutableTransaction& m) {
                m.vout[0].scriptPubKey = BillScriptForPubKey(Pub(sc.stranger));
            });
        CValidationState state; CBill b; CHouse h; bool f = false;
        BOOST_CHECK(!RunOp(sc, mtx, state, b, h, f));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-bill-hretirenotes-payment");
    }
    // The acceptor's own digest: an op 7 signature never verifies as op 9...
    RejectKind(noScene, U, noPre, "bad-bill-hretirenotes-sig", true /* fSignAsOp7 */);
    // ...and every term is bound: changing the units after signing breaks it.
    {
        const Scene s = MakeKindScene();
        CMutableTransaction mtx = MakeHRetireNotes(s, U);
        BillHRetireNotes h;
        BOOST_REQUIRE(DecodeBillPayload(mtx.vchBillPayload, h));
        h.nUnitsBurned = U - 1;
        CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
        ss << h;
        mtx.vchBillPayload = std::vector<unsigned char>(ss.begin(), ss.end());
        CValidationState state; CBill b; CHouse ho; bool f = false;
        BOOST_CHECK(!RunOp(s, mtx, state, b, ho, f));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-bill-hretirenotes-sig");
    }
    // Priors: the loan book and the note counter, byte-exact.
    RejectKind(noScene, U, [](BillHRetireNotes& h, CMutableTransaction&) { h.nPrevLoanBookFace = 1; },
           "bad-bill-hretirenotes-priors");
    RejectKind(noScene, U, [](BillHRetireNotes& h, CMutableTransaction&) { h.nPrevMintedUnits += 1; },
           "bad-bill-hretirenotes-priors");
    // The counter can never wrap, even where the input layer would have caught it.
    RejectKind([](Scene& s) { s.house.nMintedUnits = 5; }, U, noPre, "bad-bill-hretirenotes-units-exceed-minted");
    // The book invariant is enforced, as op 7.
    RejectKind([](Scene& s) {
               s.house.nLoanBookFace = 1000;
               s.house.SetLoanWtMaturity(1000);
           }, U, [](BillHRetireNotes& h, CMutableTransaction&) {
               h.nPrevLoanBookFace = 1000;
               h.nPrevLoanWtMatHi = 0;
               h.nPrevLoanWtMatLo = 1000;
           }, "bad-bill-hretirenotes-book-underflow");
}

BOOST_AUTO_TEST_CASE(hretire_notes_valid_while_open_or_stressed)
{
    // v0.2.27 had no status gate; v0.2.28 sends a Deferred/Insolvent house's money into escrow (op 10), so op 9 refuses
    // there and stays valid while the house is Open or Stressed.
    for (int i = 0; i < 4; i++) {
        Scene s = MakeKindScene();
        if (i == 1) s.house.nLastAttestHeight = (uint32_t)H - 300;                   // derived-Stressed at H
        if (i == 2) { s.house.nDeferInvokedHeight = (uint32_t)H - 100; s.house.nLastAttestHeight = (uint32_t)H - 5; }
        if (i == 3) s.house.status = HOUSE_STATUS_INSOLVENT;
        const CMutableTransaction mtx = MakeHRetireNotes(s, (uint64_t)PRICE);
        CValidationState state; CBill b; CHouse h; bool f = false;
        if (i < 2) {
            BOOST_CHECK(RunOp(s, mtx, state, b, h, f));
            BOOST_CHECK_EQUAL(h.nMintedUnits, OTHER_NOTES);
        } else {
            BOOST_CHECK(!RunOp(s, mtx, state, b, h, f));
            BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-bill-hretirenotes-house-failed");
        }
    }
}

// The input layer (consensus/tx_verify.cpp): op 9 is the fourth sanctioned
// spender of note coins, and only of plain notes of its house, summing exactly.
static void AddKindCoins(CCoinsViewCache& cache, const Scene& s, uint64_t nUnits)
{
    Coin escrow(CTxOut(ESCROW_BOND, BillEscrowScript(s.bill.billID)), H - 100, false, false, false, uint256());
    escrow.SetBill(true /* fEscrow */, BILL_ID);
    cache.AddCoin(COutPoint(uint256S("0003"), 1), std::move(escrow), false);
    Coin note(CTxOut(NOTE_DUST_VALUE, NoteScriptForPubKey(Pub(s.acceptor))), H - 50, false, false, false, uint256());
    note.SetNote(HOUSE_ID, nUnits);
    cache.AddCoin(COutPoint(uint256S("0004"), 0), std::move(note), false);
    Coin plain(CTxOut(FACE, GetScriptForDestination(s.acceptor.GetPubKey().GetID())), H - 50, false, false, false,
               uint256());
    cache.AddCoin(COutPoint(uint256S("0005"), 0), std::move(plain), false);
}

static std::string KindInputsReject(const CMutableTransaction& mtx, const CCoinsViewCache& cache)
{
    CValidationState state;
    CAmount fee = 0;
    if (Consensus::CheckTxInputs(CTransaction(mtx), state, cache, H, fee))
        return "OK";
    return state.GetRejectReason();
}

BOOST_AUTO_TEST_CASE(hretire_notes_input_layer)
{
    const Scene s = MakeKindScene();
    const uint64_t U = (uint64_t)PRICE;
    const CMutableTransaction good = MakeHRetireNotes(s, U);
    {
        CCoinsView base; CCoinsViewCache cache(&base);
        AddKindCoins(cache, s, U);
        BOOST_CHECK_EQUAL(KindInputsReject(good, cache), "OK");
    }
    auto withNote = [&](const std::function<void(Coin&)>& f) {
        CCoinsView base; CCoinsViewCache cache(&base);
        AddKindCoins(cache, s, U);
        Coin coin = cache.AccessCoin(COutPoint(uint256S("0004"), 0));
        f(coin);
        cache.SpendCoin(COutPoint(uint256S("0004"), 0));
        cache.AddCoin(COutPoint(uint256S("0004"), 0), std::move(coin), true);
        return KindInputsReject(good, cache);
    };
    // Another house's notes do not pay this house's bill.
    BOOST_CHECK_EQUAL(withNote([](Coin& c) { c.SetNote(HOUSE_ID + 1, (uint64_t)PRICE); }),
                      "bad-bill-hretirenotes-issuer");
    // Demanded (and so protested) notes are already in a demand.
    BOOST_CHECK_EQUAL(withNote([](Coin& c) { c.nDemandHeight = 50; }), "bad-bill-hretirenotes-demanded");
    // Pure notes only: never the pool's dual-tagged custody coin, never another tag.
    BOOST_CHECK_EQUAL(withNote([](Coin& c) { c.fPoolEscrow = true; }), "bad-bill-hretirenotes-tagged-input");
    BOOST_CHECK_EQUAL(withNote([](Coin& c) { c.fHouseEscrow = true; }), "bad-bill-hretirenotes-tagged-input");
    // The burn the payload declares is exactly the notes spent.
    BOOST_CHECK_EQUAL(withNote([](Coin& c) { c.nNoteUnits -= 1; }), "bad-bill-hretirenotes-burn-mismatch");
    // A payload with no note input at all is not op 9 (zero units is op 7).
    {
        CCoinsView base; CCoinsViewCache cache(&base);
        AddKindCoins(cache, s, U);
        Coin plainNote = cache.AccessCoin(COutPoint(uint256S("0004"), 0));
        plainNote.fNote = false; plainNote.nNoteUnits = 0; plainNote.nHouseID = 0;
        cache.SpendCoin(COutPoint(uint256S("0004"), 0));
        cache.AddCoin(COutPoint(uint256S("0004"), 0), std::move(plainNote), true);
        BOOST_CHECK_EQUAL(KindInputsReject(good, cache), "bad-bill-hretirenotes-burn-mismatch");
    }
    // Without the escrow it is no retirement.
    {
        CMutableTransaction m = good;
        m.vin.erase(m.vin.begin());
        CCoinsView base; CCoinsViewCache cache(&base);
        AddKindCoins(cache, s, U);
        BOOST_CHECK_EQUAL(KindInputsReject(m, cache), "bad-bill-hretirenotes-inputs");
    }
    // Fail-closed: an undecodable payload admits no note input at all.
    {
        CMutableTransaction m = good;
        m.vchBillPayload.resize(6);
        CCoinsView base; CCoinsViewCache cache(&base);
        AddKindCoins(cache, s, U);
        BOOST_CHECK_EQUAL(KindInputsReject(m, cache), "bad-txns-spend-note-coin");
    }
    // And op 7 still may not spend notes at all.
    {
        CMutableTransaction m = good;
        m.nBillOp = BILL_OP_HRETIRE;
        CCoinsView base; CCoinsViewCache cache(&base);
        AddKindCoins(cache, s, U);
        BOOST_CHECK_EQUAL(KindInputsReject(m, cache), "bad-txns-spend-note-coin");
    }
}

BOOST_AUTO_TEST_CASE(hretire_notes_shape)
{
    const Scene s = MakeKindScene();
    auto shape = [](const CMutableTransaction& m) {
        CValidationState state;
        if (CheckBillTransactionShape(CTransaction(m), state))
            return std::string("OK");
        return state.GetRejectReason();
    };
    BOOST_CHECK_EQUAL(shape(MakeHRetireNotes(s, (uint64_t)PRICE)), "OK");
    BOOST_CHECK_EQUAL(shape(MakeHRetireNotes(s, (uint64_t)PRICE,
        [](BillHRetireNotes& h, CMutableTransaction&) { h.nUnitsBurned = 0; })), "bad-bill-hretirenotes-units");
    BOOST_CHECK_EQUAL(shape(MakeHRetireNotes(s, (uint64_t)PRICE,
        [](BillHRetireNotes& h, CMutableTransaction&) { h.nUnitsBurned = (uint64_t)FACE + 1; })),
        "bad-bill-hretirenotes-units");
    BOOST_CHECK_EQUAL(shape(MakeHRetireNotes(s, (uint64_t)PRICE,
        [](BillHRetireNotes& h, CMutableTransaction&) { h.nOwnerHouseID = 0; })), "bad-bill-hretirenotes-fields");
    CMutableTransaction m = MakeHRetireNotes(s, (uint64_t)PRICE);
    m.nBillOp = BILL_OP_TITLE_RELEASE + 1;   // S1X-29: op 12 exists now
    BOOST_CHECK_EQUAL(shape(m), "bad-bill-op");
}

// ===========================================================================
// v0.2.28 ops 10/11 - a failed house's bill money goes into its escrow (FAILED_HOUSE_DESIGN.md A)
// ===========================================================================

static void MakeDeferred(Scene& s)
{
    s.house.nDeferInvokedHeight = (uint32_t)H - 100;
    s.house.nLastAttestHeight = (uint32_t)H - 5;
}

/** A valid op 10 at the scene's (failed) house: nUnits of notes, the rest into the house escrow at vout[0]. */
static CMutableTransaction MakeHRetireEscrow(const Scene& s, uint64_t nUnits,
        const std::function<void(BillHRetireNotes&, CMutableTransaction&)>& pre =
            std::function<void(BillHRetireNotes&, CMutableTransaction&)>(),
        bool fSignAsOp9 = false)
{
    BillHRetireNotes h;
    h.nBillID = BILL_ID;
    h.nOwnerHouseID = HOUSE_ID;
    h.amountFace = FACE;
    h.nBillMaturityHeight = MATURITY;
    h.nUnitsBurned = nUnits;
    h.nPrevMintedUnits = s.house.nMintedUnits;
    h.nPrevLoanBookFace = s.house.nLoanBookFace;
    h.nPrevLoanWtMatHi = s.house.nLoanWtMatHi;
    h.nPrevLoanWtMatLo = s.house.nLoanWtMatLo;

    CMutableTransaction mtx;
    mtx.nVersion = TRANSACTION_BILL_VERSION;
    mtx.nBillOp = BILL_OP_HRETIRE_ESCROW;
    mtx.vin.push_back(CTxIn(COutPoint(uint256S("0003"), 1)));   // the escrow coin
    if (nUnits > 0)
        mtx.vin.push_back(CTxIn(COutPoint(uint256S("0004"), 0)));   // the note coin
    mtx.vin.push_back(CTxIn(COutPoint(uint256S("0005"), 0)));   // plain funding
    mtx.vout.push_back(CTxOut(FACE - (CAmount)nUnits, HouseEscrowScript(s.house.houseID)));
    mtx.vout.push_back(CTxOut(ESCROW_BOND, GetScriptForDestination(s.acceptor.GetPubKey().GetID())));
    if (pre)
        pre(h, mtx);
    { CDataStream s0(SER_NETWORK, PROTOCOL_VERSION); s0 << h; mtx.vchBillPayload.assign(s0.begin(), s0.end()); }   // Stage 0 C1
    BOOST_REQUIRE(s.acceptor.Sign(fSignAsOp9 ? BillHRetireNotesSigHash(CTransaction(mtx), s.bill.billID)   // op 9's domain
                                             : BillHRetireEscrowSigHash(CTransaction(mtx), s.bill.billID),
                                  h.vchAcceptorSig));   // S1X-17: op 10 binds sequences and lock time too
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << h;
    mtx.vchBillPayload = std::vector<unsigned char>(ss.begin(), ss.end());
    return mtx;
}

BOOST_AUTO_TEST_CASE(hretire_escrow_pays_the_failed_house_escrow)
{
    // Deferred: valid, with or without notes. Insolvent: in sECX only (R5-1, D-2026-11-27-3: the house's notes are worth
    // less than par there). The money joins the locked till.
    for (int i = 0; i < 4; i++) {
        Scene s = MakeKindScene();
        if (i < 2) MakeDeferred(s); else s.house.status = HOUSE_STATUS_INSOLVENT;
        const uint64_t nUnits = (i % 2 == 0) ? 0 : (uint64_t)PRICE;
        const CMutableTransaction mtx = MakeHRetireEscrow(s, nUnits);
        CValidationState state; CBill b; CHouse h; bool f = false;
        if (i == 3) {
            BOOST_CHECK(!RunOp(s, mtx, state, b, h, f));
            BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-bill-hretireescrow-notes-insolvent");
            continue;
        }
        BOOST_CHECK(RunOp(s, mtx, state, b, h, f));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "");
        BOOST_CHECK_EQUAL(b.status, BILL_STATUS_RETIRED);
        BOOST_CHECK_EQUAL(b.nOwnerHouseID, 0);
        BOOST_CHECK_EQUAL(h.nLoanBookFace, 0);
        BOOST_CHECK_EQUAL(h.nMintedUnits, (uint64_t)PRICE + OTHER_NOTES - nUnits);
        BOOST_CHECK_EQUAL(h.EscrowListCount(HOUSE_ESCROW_LIST_RESERVE), 1U);   // CHECK, not REQUIRE: the refusals below must still run
        BOOST_CHECK(!(h.EscrowListCount(HOUSE_ESCROW_LIST_RESERVE) == 0) && h.EscrowListLoad(HOUSE_ESCROW_LIST_RESERVE)[0] == COutPoint(CTransaction(mtx).GetHash(), 0));
    }
    auto reject = [](const std::function<void(Scene&)>& scene, const std::function<void(BillHRetireNotes&,
                     CMutableTransaction&)>& pre, const std::string& reason, bool fSignAsOp9) {
        Scene s = MakeKindScene();
        MakeDeferred(s);
        if (scene) scene(s);
        const CMutableTransaction mtx = MakeHRetireEscrow(s, (uint64_t)PRICE, pre, fSignAsOp9);
        CValidationState state; CBill b; CHouse h; bool f = false;
        BOOST_CHECK(!RunOp(s, mtx, state, b, h, f));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), reason);
    };
    const std::function<void(BillHRetireNotes&, CMutableTransaction&)> noPre;
    // Only at a failed house: an Open house's drawee uses op 7 / op 9.
    reject([](Scene& s) { s.house.nDeferInvokedHeight = 0; }, noPre, "bad-bill-hretireescrow-house-not-failed", false);
    // The money must reach the house's escrow, in full - not the custody key, not short.
    reject(nullptr, [](BillHRetireNotes&, CMutableTransaction& m) {
               m.vout[0].scriptPubKey = BillScriptForPubKey(std::vector<unsigned char>(33, 0x02)); },
           "bad-bill-hretireescrow-payment", false);
    reject(nullptr, [](BillHRetireNotes&, CMutableTransaction& m) { m.vout[0].nValue -= 1; },
           "bad-bill-hretireescrow-payment", false);
    // A second escrow-shaped output would enter the UTXO set untagged.
    reject(nullptr, [](BillHRetireNotes&, CMutableTransaction& m) {
               m.vout.push_back(CTxOut(1000, m.vout[0].scriptPubKey)); },
           "bad-bill-hretireescrow-stray-escrow", false);
    // Its own digest: op 9's signature does not verify as op 10's.
    reject(nullptr, noPre, "bad-bill-hretireescrow-sig", true);
    reject(nullptr, [](BillHRetireNotes& h, CMutableTransaction&) { h.nPrevMintedUnits += 1; },
           "bad-bill-hretireescrow-priors", false);
    reject([](Scene& s) { s.bill.status = BILL_STATUS_RETIRED; }, noPre, "bad-bill-hretireescrow-inactive", false);
}

static CMutableTransaction MakeHClaimEscrow(const Scene& s,
        const std::function<void(BillHClaimEscrow&, CMutableTransaction&)>& pre =
            std::function<void(BillHClaimEscrow&, CMutableTransaction&)>())
{
    BillHClaimEscrow h;
    h.nBillID = BILL_ID;
    h.nOwnerHouseID = HOUSE_ID;
    h.amountFace = FACE;
    h.nBillMaturityHeight = MATURITY;
    h.nPrevLoanBookFace = s.house.nLoanBookFace;
    h.nPrevLoanWtMatHi = s.house.nLoanWtMatHi;
    h.nPrevLoanWtMatLo = s.house.nLoanWtMatLo;
    CMutableTransaction mtx;
    mtx.nVersion = TRANSACTION_BILL_VERSION;
    mtx.nBillOp = BILL_OP_HCLAIM_ESCROW;
    mtx.vin.push_back(CTxIn(COutPoint(uint256S("0003"), 1)));   // the bill escrow
    mtx.vin.push_back(CTxIn(COutPoint(uint256S("0005"), 0)));   // the submitter's fee coin
    mtx.vout.push_back(CTxOut(ESCROW_BOND, HouseEscrowScript(s.house.houseID)));
    if (pre)
        pre(h, mtx);
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << h;
    mtx.vchBillPayload = std::vector<unsigned char>(ss.begin(), ss.end());
    return mtx;
}

BOOST_AUTO_TEST_CASE(hclaim_escrow_anyone_after_default)
{
    const int nLate = (int)MATURITY + (int)GRACE + 1;
    {
        Scene s = MakeHeldScene();
        s.house.status = HOUSE_STATUS_INSOLVENT;
        const CMutableTransaction mtx = MakeHClaimEscrow(s);
        CValidationState state; CBill b; CHouse h; bool f = false;
        BOOST_CHECK(RunOp(s, mtx, state, b, h, f, 100000, nLate));
        BOOST_CHECK_EQUAL(b.status, BILL_STATUS_DEFAULTED);
        BOOST_CHECK_EQUAL(h.nLoanBookFace, 0);
        BOOST_CHECK_EQUAL(h.EscrowListCount(HOUSE_ESCROW_LIST_RESERVE), 1U);
    }
    auto reject = [](const std::function<void(Scene&)>& scene,
                     const std::function<void(BillHClaimEscrow&, CMutableTransaction&)>& pre,
                     int nHeight, const std::string& reason) {
        Scene s = MakeHeldScene();
        s.house.status = HOUSE_STATUS_INSOLVENT;
        if (scene) scene(s);
        const CMutableTransaction mtx = MakeHClaimEscrow(s, pre);
        CValidationState state; CBill b; CHouse h; bool f = false;
        BOOST_CHECK(!RunOp(s, mtx, state, b, h, f, 100000, nHeight));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), reason);
    };
    const std::function<void(BillHClaimEscrow&, CMutableTransaction&)> noPre;
    reject(nullptr, noPre, nLate - 1, "bad-bill-hclaimescrow-early");
    reject([nLate](Scene& s) { s.house.status = HOUSE_STATUS_OPEN; s.house.nLastAttestHeight = (uint32_t)nLate - 5; },
           noPre, nLate, "bad-bill-hclaimescrow-house-not-failed");
    reject(nullptr, [](BillHClaimEscrow&, CMutableTransaction& m) { m.vout[0].nValue -= 1; }, nLate,
           "bad-bill-hclaimescrow-payment");
    // Op 8 refuses at the same failed house: its bond no longer goes where the quorum says.
    {
        Scene s = MakeHeldScene();
        s.house.status = HOUSE_STATUS_INSOLVENT;
        BillHClaim hc;
        hc.nBillID = BILL_ID; hc.nOwnerHouseID = HOUSE_ID; hc.amountFace = FACE; hc.nBillMaturityHeight = MATURITY;
        CMutableTransaction mtx;
        mtx.nVersion = TRANSACTION_BILL_VERSION;
        mtx.nBillOp = BILL_OP_HCLAIM;
        mtx.vin.push_back(CTxIn(COutPoint(uint256S("0003"), 1)));
        mtx.vout.push_back(CTxOut(ESCROW_BOND - 1000, BillScriptForPubKey(Pub(s.custody))));
        CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
        ss << hc;
        mtx.vchBillPayload = std::vector<unsigned char>(ss.begin(), ss.end());
        CValidationState state; CBill b; CHouse h; bool f = false;
        BOOST_CHECK(!RunOp(s, mtx, state, b, h, f, 100000, nLate));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-bill-hclaim-house-failed");
    }
}

BOOST_AUTO_TEST_CASE(discount_tenor_capped_at_the_collection_window)
{
    // v0.2.28 B(i): maturity + grace may lie at most nCollectWindow blocks ahead.
    const uint32_t nWindow = Params().GetConsensus().nCollectWindow;
    {
        Scene s = MakeScene();
        s.bill.nMaturityHeight = (uint32_t)H + nWindow - GRACE + 1;
        BillDiscount d;
        const CMutableTransaction mtx = MakeDiscount(s, d, [&s](BillDiscount& dd, CMutableTransaction&) {
            dd.nBillMaturityHeight = s.bill.nMaturityHeight; });
        CValidationState state; CBill b; CHouse h; bool f = false;
        BOOST_CHECK(!RunOp(s, mtx, state, b, h, f));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-bill-discount-tenor");
    }
    {
        Scene s = MakeScene();
        s.bill.nMaturityHeight = (uint32_t)H + nWindow - GRACE;   // exactly at the window: allowed
        BillDiscount d;
        const CMutableTransaction mtx = MakeDiscount(s, d, [&s](BillDiscount& dd, CMutableTransaction&) {
            dd.nBillMaturityHeight = s.bill.nMaturityHeight; });
        CValidationState state; CBill b; CHouse h; bool f = false;
        RunOp(s, mtx, state, b, h, f);
        BOOST_CHECK(state.GetRejectReason() != "bad-bill-discount-tenor");
    }
}

// TG-2 (D-2026-11-27-1; security's liveness condition 11-27): payouts now wait for an empty book, so a book must always be
// able to empty before the backstop. DISCOUNT is the only way into a book, and its tenor cap keeps maturity + grace within
// nCollectWindow of the discount (discount_tenor_capped_at_the_collection_window), so op 11 (anyone, after maturity +
// grace) opens by E + nCollectWindow + 1 for every bill, even when the house fails in the discount's block. Op 11 takes
// the house slot, one per block, so a book of N bills at the cap clears by E + nCollectWindow + N: this clears a book of
// many, one per block from the first block op 11 opens, and payouts open only once the last has gone, before the backstop.
BOOST_AUTO_TEST_CASE(tg2_book_at_the_tenor_cap_clears_before_the_backstop)
{
    const Consensus::Params& c = Params().GetConsensus();
    const uint32_t nWindow = c.nCollectWindow;
    BOOST_REQUIRE(c.nCollectBackstop >= 2);
    const uint32_t nMaturityCap = (uint32_t)H + nWindow - GRACE;   // the latest maturity DISCOUNT takes at H
    const uint32_t nE = (uint32_t)H;                               // the house fails in the discount's block
    const int nBills = (int)std::min<uint32_t>(c.nCollectBackstop - 1, 40);
    Scene s = MakeHeldScene();
    s.bill.nMaturityHeight = nMaturityCap;
    s.house.status = HOUSE_STATUS_INSOLVENT;
    s.house.nInsolventHeight = nE;
    s.house.nLoanBookFace = (uint64_t)FACE * (uint64_t)nBills;
    s.house.SetLoanWtMaturity((unsigned __int128)(uint64_t)FACE * (unsigned __int128)nMaturityCap * (unsigned __int128)nBills);
    BOOST_CHECK(!HouseCollectionDone(s.house, (int)(nE + nWindow)));   // the window's end paid here before TG-2
    for (int i = 0; i < nBills; i++) {
        const int nHeight = (int)(nE + nWindow + 1) + i;   // one op 11 per block: the house slot
        BOOST_CHECK(!HouseCollectionDone(s.house, nHeight));
        const CMutableTransaction mtx = MakeHClaimEscrow(s, [&](BillHClaimEscrow& hc, CMutableTransaction&) {
            hc.nBillMaturityHeight = nMaturityCap; });
        CValidationState state; CBill b; CHouse h; bool f = false;
        BOOST_REQUIRE_MESSAGE(RunOp(s, mtx, state, b, h, f, 100000, nHeight), "op 11, bill " + std::to_string(i) + ": " +
                              state.GetRejectReason());
        s.house = h;   // the next bill's priors
    }
    BOOST_CHECK_EQUAL(s.house.nLoanBookFace, 0U);
    const uint32_t nLast = nE + nWindow + (uint32_t)nBills;
    BOOST_CHECK(nLast < nE + nWindow + c.nCollectBackstop);   // cleared before the backstop
    BOOST_CHECK(HouseCollectionDone(s.house, (int)nLast + 1));
}

// TG-2: on every network the backstop is positive and falls inside the claim window (the chainparams asserts too).
BOOST_AUTO_TEST_CASE(tg2_backstop_inside_the_claim_window_on_every_network)
{
    for (const std::string& strNet : {CBaseChainParams::MAIN, CBaseChainParams::BETA, CBaseChainParams::EASYNET,
                                      CBaseChainParams::REGTEST}) {
        const std::unique_ptr<CChainParams> p = CreateChainParams(strNet);
        const Consensus::Params& c = p->GetConsensus();
        BOOST_CHECK_MESSAGE(c.nCollectBackstop > 0, strNet);
        BOOST_CHECK_MESSAGE((uint64_t)c.nCollectWindow + c.nCollectBackstop < c.nInsolventClaimWindow, strNet);
    }
}

BOOST_AUTO_TEST_CASE(hclaim_quorum_replaces_the_holder_signature)
{
    Scene s = MakeHeldScene();
    const int nLate = (int)MATURITY + (int)GRACE + 1;
    // v0.2.28: op 8 runs only while the house is Open or Stressed, so keep it attesting up to the default.
    s.house.nLastAttestHeight = (uint32_t)nLate - 10;

    auto build = [&s](const std::function<void(BillHClaim&, CMutableTransaction&)>& pre) {
        BillHClaim h;
        h.nBillID = BILL_ID;
        h.nOwnerHouseID = HOUSE_ID;
        h.amountFace = FACE;
        h.nBillMaturityHeight = MATURITY;
        h.nPrevLoanBookFace = s.house.nLoanBookFace;
        h.nPrevLoanWtMatHi = s.house.nLoanWtMatHi;
        h.nPrevLoanWtMatLo = s.house.nLoanWtMatLo;

        CMutableTransaction mtx;
        mtx.nVersion = TRANSACTION_BILL_VERSION;
        mtx.nBillOp = BILL_OP_HCLAIM;
        mtx.vin.push_back(CTxIn(COutPoint(uint256S("0003"), 1)));
        mtx.vout.push_back(CTxOut(ESCROW_BOND, BillScriptForPubKey(Pub(s.custody))));
        if (pre)
            pre(h, mtx);
        h.vApproverIndex.push_back(0);
        { CDataStream s0(SER_NETWORK, PROTOCOL_VERSION); s0 << h; mtx.vchBillPayload.assign(s0.begin(), s0.end()); }   // Stage 0 C1
        std::vector<unsigned char> sig;
        BOOST_REQUIRE(s.partner.Sign(BillClaimSigHash(CTransaction(mtx), s.bill.billID, true, s.house.houseID), sig));
        h.vApproverSig.push_back(sig);
        CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
        ss << h;
        mtx.vchBillPayload = std::vector<unsigned char>(ss.begin(), ss.end());
        return mtx;
    };
    const std::function<void(BillHClaim&, CMutableTransaction&)> noPre;

    {
        const CMutableTransaction mtx = build(noPre);
        CValidationState state; CBill b; CHouse h; bool f = false;
        BOOST_CHECK(RunOp(s, mtx, state, b, h, f, 100000, nLate));
        BOOST_CHECK_EQUAL(b.status, BILL_STATUS_DEFAULTED);
        BOOST_CHECK_EQUAL(b.nOwnerHouseID, 0);
        BOOST_CHECK_EQUAL(h.nLoanBookFace, 0);
        BOOST_CHECK(b.hclaimHouseID == s.house.houseID);   // R5-2: op 8 records the holding house
    }
    // Not before maturity + grace.
    {
        const CMutableTransaction mtx = build(noPre);
        CValidationState state; CBill b; CHouse h; bool f = false;
        BOOST_CHECK(!RunOp(s, mtx, state, b, h, f, 100000, (int)MATURITY + (int)GRACE));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-bill-hclaim-early");
    }
    // The custody key ALONE is not authority - that is the whole reason op 8
    // exists rather than reusing op 4 on house-held paper.
    {
        CMutableTransaction mtx = build(noPre);
        BillHClaim h;
        BOOST_REQUIRE(DecodeBillPayload(mtx.vchBillPayload, h));
        std::vector<unsigned char> sig;
        BOOST_REQUIRE(s.custody.Sign(BillClaimSigHash(CTransaction(mtx), s.bill.billID, true, s.house.houseID), sig));   // S1X-17
        h.vApproverSig[0] = sig;
        CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
        ss << h;
        mtx.vchBillPayload = std::vector<unsigned char>(ss.begin(), ss.end());
        CValidationState state; CBill b; CHouse hh; bool f = false;
        BOOST_CHECK(!RunOp(s, mtx, state, b, hh, f, 100000, nLate));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-bill-hclaim-approvers");
    }
    // The quorum signs the exact output set, so a miner cannot redirect it.
    {
        CMutableTransaction mtx = build(noPre);
        mtx.vout[0].scriptPubKey = BillScriptForPubKey(Pub(s.stranger));
        CValidationState state; CBill b; CHouse hh; bool f = false;
        BOOST_CHECK(!RunOp(s, mtx, state, b, hh, f, 100000, nLate));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-bill-hclaim-approvers");
    }
}

BOOST_AUTO_TEST_CASE(hretire_of_the_shortest_bill_cannot_freeze_the_house)
{
    // The rev-1 book-WAM formulation RATCHETED: retiring below-average paper
    // RAISED the book's average maturity and could flip a compliant house into
    // violation - punishing the drawee for paying early. Dollar-duration does
    // not, and the invariant is asserted directly.
    Scene s = MakeScene();
    // Two bills in the book: a short one (this one) and a long one.
    const uint64_t nLongFace = 100000000;
    const uint32_t nLongMat = (uint32_t)H + 20000;
    s.bill.vchHolderPubKey = Pub(s.custody);
    s.bill.nOwnerHouseID = HOUSE_ID;
    s.bill.nMaturityHeight = (uint32_t)H + 500;      // the SHORTEST paper
    s.house.nLoanBookFace = (uint64_t)FACE + nLongFace;
    s.house.SetLoanWtMaturity(
            (unsigned __int128)(uint64_t)FACE * (unsigned __int128)s.bill.nMaturityHeight +
            (unsigned __int128)nLongFace * (unsigned __int128)nLongMat);
    s.house.nDepositUnits = 20000000;
    s.house.SetDepositWtMaturity((unsigned __int128)20000000 * (unsigned __int128)((uint32_t)H + 30000));

    BOOST_REQUIRE(HouseMatchFundingOK(s.house, H));

    const CMutableTransaction mtx = MakeHRetire(s,
        [&s](BillHRetire& h, CMutableTransaction& m) {
            h.nBillMaturityHeight = s.bill.nMaturityHeight;
            m.vout[0].scriptPubKey = BillScriptForPubKey(Pub(s.custody));
        });
    CValidationState state; CBill b; CHouse h; bool f = false;
    BOOST_CHECK(RunOp(s, mtx, state, b, h, f));
    // Still compliant AFTER the shortest bill leaves - no ratchet.
    BOOST_CHECK(HouseMatchFundingOK(h, H));
}

// ===========================================================================
// RECOURSE (6)
// ===========================================================================

static CMutableTransaction MakeRecourse(const Scene& s, const CKey& payer, CAmount nPay,
                                        const std::vector<unsigned char>* pPrevHolder = nullptr)
{
    BillRecourse r;
    r.nBillID = BILL_ID;
    r.vchPayerPubKey = Pub(payer);
    r.vchPrevHolderPubKey = pPrevHolder ? *pPrevHolder : s.bill.vchHolderPubKey;
    r.nPrevStatus = (uint8_t)s.bill.status;
    r.amountPrevEscrow = s.bill.amountEscrow;

    CMutableTransaction mtx;
    mtx.nVersion = TRANSACTION_BILL_VERSION;
    mtx.nBillOp = BILL_OP_RECOURSE;
    mtx.vin.push_back(CTxIn(COutPoint(uint256S("0004"), 0)));
    mtx.vout.push_back(CTxOut(nPay, BillScriptForPubKey(s.bill.vchHolderPubKey)));

    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << r;
    mtx.vchBillPayload = std::vector<unsigned char>(ss.begin(), ss.end());
    const uint256 sighash = BillRecourseSigHash(CTransaction(mtx), s.bill.billID);
    BOOST_REQUIRE(const_cast<CKey&>(payer).Sign(sighash, r.vchPayerSig));
    CDataStream ss2(SER_NETWORK, PROTOCOL_VERSION);
    ss2 << r;
    mtx.vchBillPayload = std::vector<unsigned char>(ss2.begin(), ss2.end());
    return mtx;
}

/** A bill past grace, held by `holder`, with an endorsement chain
 * drawer -> A -> holder. */
static Scene MakeRecourseScene(CKey& keyA)
{
    Scene s = MakeScene();
    keyA.MakeNewKey(true);
    BillEndorsement e1;
    e1.vchFrom = Pub(s.drawer);
    e1.vchTo = Pub(keyA);
    e1.nAtHeight = (uint32_t)H - 200;
    BillEndorsement e2;
    e2.vchFrom = Pub(keyA);
    e2.vchTo = Pub(s.seller);
    e2.nAtHeight = (uint32_t)H - 100;
    s.bill.vEndorsement.push_back(e1);
    s.bill.vEndorsement.push_back(e2);
    return s;
}

BOOST_AUTO_TEST_CASE(recourse_liable_set_and_floor)
{
    CKey keyA;
    Scene s = MakeRecourseScene(keyA);
    const int nLate = (int)MATURITY + (int)GRACE + 1;

    // The IMMEDIATE endorser - the one who delivered the bill - is liable. The
    // off-by-one that excluded them would have let a discount seller walk away
    // the moment the house took their paper.
    {
        const CMutableTransaction mtx = MakeRecourse(s, keyA, FACE);
        CValidationState state; CBill b; CHouse h; bool f = false;
        BOOST_CHECK(RunOp(s, mtx, state, b, h, f, 100000, nLate));
        BOOST_CHECK(b.vchHolderPubKey == Pub(keyA));
        // Subrogation and NOTHING else: no status change, no owner change, and
        // no house record touched - which is why no house slot is taken.
        BOOST_CHECK_EQUAL(b.status, BILL_STATUS_ACTIVE);
        BOOST_CHECK_EQUAL(b.nOwnerHouseID, 0);
        BOOST_CHECK(!f);
        BOOST_CHECK_EQUAL(b.vEndorsement.size(), 2);   // recourse appends no link
    }
    // The drawer is always liable.
    {
        const CMutableTransaction mtx = MakeRecourse(s, s.drawer, FACE);
        CValidationState state; CBill b; CHouse h; bool f = false;
        BOOST_CHECK(RunOp(s, mtx, state, b, h, f, 100000, nLate));
    }
    // The ACCEPTOR is not: its escrow bond already answers, and including it
    // enabled a default-then-self-recourse expropriation.
    {
        const CMutableTransaction mtx = MakeRecourse(s, s.acceptor, FACE);
        CValidationState state; CBill b; CHouse h; bool f = false;
        BOOST_CHECK(!RunOp(s, mtx, state, b, h, f, 100000, nLate));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-bill-recourse-not-liable");
    }
    // Nor is a stranger.
    {
        const CMutableTransaction mtx = MakeRecourse(s, s.stranger, FACE);
        CValidationState state; CBill b; CHouse h; bool f = false;
        BOOST_CHECK(!RunOp(s, mtx, state, b, h, f, 100000, nLate));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-bill-recourse-not-liable");
    }
    // The floor on an ACTIVE bill is max(face, escrow) - recourse must beat the
    // holder's alternative of simply claiming the bond.
    {
        const CMutableTransaction mtx = MakeRecourse(s, keyA, FACE - 1);
        CValidationState state; CBill b; CHouse h; bool f = false;
        BOOST_CHECK(!RunOp(s, mtx, state, b, h, f, 100000, nLate));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-bill-recourse-payment");
    }
    // An over-bonded bill: the escrow, not the face, is the alternative.
    {
        Scene sc = MakeRecourseScene(keyA);
        sc.bill.amountEscrow = FACE * 2;
        {
            const CMutableTransaction mtx = MakeRecourse(sc, keyA, FACE);
            CValidationState state; CBill b; CHouse h; bool f = false;
            BOOST_CHECK(!RunOp(sc, mtx, state, b, h, f, 100000, nLate));
            BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-bill-recourse-payment");
        }
        {
            const CMutableTransaction mtx = MakeRecourse(sc, keyA, FACE * 2);
            CValidationState state; CBill b; CHouse h; bool f = false;
            BOOST_CHECK(RunOp(sc, mtx, state, b, h, f, 100000, nLate));
        }
    }
    // Not before maturity + grace: recourse is a cure for non-payment.
    {
        const CMutableTransaction mtx = MakeRecourse(s, keyA, FACE);
        CValidationState state; CBill b; CHouse h; bool f = false;
        BOOST_CHECK(!RunOp(s, mtx, state, b, h, f, 100000, (int)MATURITY + (int)GRACE));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-bill-recourse-early");
    }
}

BOOST_AUTO_TEST_CASE(recourse_defaulted_path_and_deficiency)
{
    CKey keyA;
    Scene s = MakeRecourseScene(keyA);
    s.bill.status = BILL_STATUS_DEFAULTED;      // escrow already taken

    // On the 'd' path the floor is the DEFICIENCY, not the face: the holder has
    // already had the bond.
    {
        const CMutableTransaction mtx = MakeRecourse(s, keyA, FACE - ESCROW_BOND);
        CValidationState state; CBill b; CHouse h; bool f = false;
        BOOST_CHECK(RunOp(s, mtx, state, b, h, f, 100000, H));
        BOOST_CHECK(b.vchHolderPubKey == Pub(keyA));
        BOOST_CHECK_EQUAL(b.status, BILL_STATUS_DEFAULTED);   // status unchanged
    }
    {
        const CMutableTransaction mtx = MakeRecourse(s, keyA, FACE - ESCROW_BOND - 1);
        CValidationState state; CBill b; CHouse h; bool f = false;
        BOOST_CHECK(!RunOp(s, mtx, state, b, h, f, 100000, H));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-bill-recourse-payment");
    }
    // A fully-bonded default leaves no deficiency, so there is nothing to cure
    // and the position is not for sale at zero.
    {
        Scene sc = MakeRecourseScene(keyA);
        sc.bill.status = BILL_STATUS_DEFAULTED;
        sc.bill.amountEscrow = FACE;
        const CMutableTransaction mtx = MakeRecourse(sc, keyA, FACE);
        CValidationState state; CBill b; CHouse h; bool f = false;
        BOOST_CHECK(!RunOp(sc, mtx, state, b, h, f, 100000, H));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-bill-recourse-no-deficiency");
    }
    // A retired bill is nobody's problem.
    {
        Scene sc = MakeRecourseScene(keyA);
        sc.bill.status = BILL_STATUS_RETIRED;
        const CMutableTransaction mtx = MakeRecourse(sc, keyA, FACE);
        CValidationState state; CBill b; CHouse h; bool f = false;
        BOOST_CHECK(!RunOp(sc, mtx, state, b, h, f, 100000, H));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-bill-recourse-status");
    }
}

BOOST_AUTO_TEST_CASE(recourse_never_on_house_held_paper)
{
    // THE rev-1 CRITICAL. RECOURSE requires only the payer's signature, so if it
    // were legal on house-held paper one custody key could pay itself, take the
    // position, and strip the bill out of the loan book - bypassing HCLAIM's
    // quorum entirely, and leaving nLoanBookFace asserting an asset the house no
    // longer holds.
    CKey keyA;
    Scene s = MakeRecourseScene(keyA);
    s.bill.nOwnerHouseID = HOUSE_ID;
    s.bill.vchHolderPubKey = Pub(s.custody);
    const int nLate = (int)MATURITY + (int)GRACE + 1;

    for (int i = 0; i < 2; i++) {
        // Both the third-party payer and the custody key itself are refused,
        // and refused BEFORE any liable-set or floor reasoning happens.
        const CKey& payer = (i == 0) ? keyA : s.drawer;
        const CMutableTransaction mtx = MakeRecourse(s, payer, FACE * 3);
        CValidationState state; CBill b; CHouse h; bool f = false;
        BOOST_CHECK(!RunOp(s, mtx, state, b, h, f, 100000, nLate));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-bill-recourse-house-held");
    }
}

BOOST_AUTO_TEST_CASE(recourse_holder_who_arrived_by_recourse)
{
    // A holder who took the position by an earlier RECOURSE has no delivering
    // link (recourse appends none), so the WHOLE chain answers - the no-match
    // rule. Here the chain is drawer -> A -> B, but the holder is A again,
    // having recoursed. The last link TO A is index 0, so k = 0 and only the
    // drawer is liable... unless the no-match rule is misapplied.
    CKey keyA, keyB;
    Scene s = MakeScene();
    keyA.MakeNewKey(true);
    keyB.MakeNewKey(true);
    BillEndorsement e1; e1.vchFrom = Pub(s.drawer); e1.vchTo = Pub(keyA); e1.nAtHeight = (uint32_t)H - 300;
    BillEndorsement e2; e2.vchFrom = Pub(keyA);     e2.vchTo = Pub(keyB); e2.nAtHeight = (uint32_t)H - 200;
    s.bill.vEndorsement.push_back(e1);
    s.bill.vEndorsement.push_back(e2);
    s.bill.vchHolderPubKey = Pub(keyA);             // A recoursed against B's seller
    const int nLate = (int)MATURITY + (int)GRACE + 1;

    // Last link TO A is index 0, so the liable set is {drawer} u {vFrom[0]} =
    // {drawer} minus the holder. The drawer pays.
    {
        const CMutableTransaction mtx = MakeRecourse(s, s.drawer, FACE);
        CValidationState state; CBill b; CHouse h; bool f = false;
        BOOST_CHECK(RunOp(s, mtx, state, b, h, f, 100000, nLate));
    }
    // B is NOT liable to A: B came after A in the chain, so A cannot walk the
    // loss forward onto someone who took it from him.
    {
        const CMutableTransaction mtx = MakeRecourse(s, keyB, FACE);
        CValidationState state; CBill b; CHouse h; bool f = false;
        BOOST_CHECK(!RunOp(s, mtx, state, b, h, f, 100000, nLate));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-bill-recourse-not-liable");
    }
    // And the holder can never pay himself.
    {
        const CMutableTransaction mtx = MakeRecourse(s, keyA, FACE);
        CValidationState state; CBill b; CHouse h; bool f = false;
        BOOST_CHECK(!RunOp(s, mtx, state, b, h, f, 100000, nLate));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-bill-recourse-self");
    }
}

BOOST_AUTO_TEST_CASE(recourse_prior_pin_and_signature)
{
    CKey keyA;
    Scene s = MakeRecourseScene(keyA);
    const int nLate = (int)MATURITY + (int)GRACE + 1;

    // The declared prior holder must BE the record's holder: otherwise a stale
    // recourse, signed against an earlier holder, could still land.
    {
        const std::vector<unsigned char> wrong = Pub(s.stranger);
        const CMutableTransaction mtx = MakeRecourse(s, keyA, FACE, &wrong);
        CValidationState state; CBill b; CHouse h; bool f = false;
        BOOST_CHECK(!RunOp(s, mtx, state, b, h, f, 100000, nLate));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-bill-recourse-priors");
    }
    // The payer signature binds the outputs, so a miner cannot redirect the
    // payment away from the holder and keep the subrogation.
    {
        CMutableTransaction mtx = MakeRecourse(s, keyA, FACE);
        mtx.vout[0].scriptPubKey = BillScriptForPubKey(Pub(s.stranger));
        CValidationState state; CBill b; CHouse h; bool f = false;
        BOOST_CHECK(!RunOp(s, mtx, state, b, h, f, 100000, nLate));
        // Fails the floor first: the holder is no longer being paid at all.
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-bill-recourse-payment");
    }
    {
        CMutableTransaction mtx = MakeRecourse(s, keyA, FACE);
        mtx.vout.push_back(CTxOut(1, CScript() << OP_TRUE));   // outputs moved after signing
        CValidationState state; CBill b; CHouse h; bool f = false;
        BOOST_CHECK(!RunOp(s, mtx, state, b, h, f, 100000, nLate));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-bill-recourse-payer-sig");
    }
}

// ===========================================================================
// T-d6 GAP VECTORS. The five cases above already cover most of the T-d6 row -
// the acceptor, the stranger, both floors, the over-bonded 'a' case,
// deficiency = 0, early, retired, house-held, payer == holder, the prior pin,
// the signature, and the last-match rule - because T-d7b built them while
// shipping recourse. What follows is the remainder.
// ===========================================================================

//
// THE DISCOUNT SELLER: in the liable set by construction, and reachable
// through exactly ONE door.
//
// Spec §7(2) claimed the seller "is in the set the moment Dunlop's bank takes
// his paper". That names the one moment they are LEAST reachable, and it
// contradicts §7's own 'Ordering with the house book' paragraph. Set
// membership is check 32; check 30 refuses the whole operation two checks
// earlier. Traced:
//
//   house-held (post-DISCOUNT)  -> bad-bill-recourse-house-held
//   after HRETIRE  (status 'r') -> bad-bill-recourse-status, NEVER recoursable
//   after HCLAIM   (status 'd') -> available, DEFICIENCY arm only
//
// So the seller's covenant is only ever worth the deficiency - and on
// fully-bonded paper it is worth NOTHING, because the deficiency is zero and
// check 33 refuses. A house that discounts well-bonded paper has no recourse
// against its seller at all. That is the cascade working as designed (the
// house already took a full bond), but it is an economic property of the
// discount product, so it is pinned here rather than left to be rediscovered.
//
BOOST_AUTO_TEST_CASE(recourse_the_discount_seller_is_reachable_only_after_hclaim)
{
    // The chain as a discount leaves it: drawer -> seller, then the DISCOUNT's
    // own link seller -> custody. The seller is the delivering endorser, so the
    // last-match scan puts them squarely in the set.
    //
    // PREMISE, AND WHERE IT IS PINNED. This scene is hand-built rather than
    // produced by running a DISCOUNT, so on its own it proves nothing about
    // what a DISCOUNT actually appends - if op 5 stopped appending the link, or
    // appended it with a different vchFrom, everything below would still pass.
    // The premise is pinned by discount_happy_path, which asserts exactly
    // vEndorsement.size() == 1, vEndorsement[0].vchFrom == Pub(seller),
    // vchHolderPubKey == Pub(custody) and nOwnerHouseID == HOUSE_ID on a real
    // op-5 run. That is a CROSS-TEST COUPLING: weaken those four assertions and
    // this case silently starts testing a chain shape the chain no longer
    // produces. Named here so it is visible rather than discovered.
    auto sceneAfterDiscount = [](CBill& bill, const Scene& s) {
        BillEndorsement e1;
        e1.vchFrom = Pub(s.drawer);
        e1.vchTo = Pub(s.seller);
        e1.nAtHeight = (uint32_t)H - 200;
        BillEndorsement eDisc;                       // the DISCOUNT's real link
        eDisc.vchFrom = Pub(s.seller);
        eDisc.vchTo = Pub(s.custody);
        eDisc.nAtHeight = (uint32_t)H - 100;
        bill.vEndorsement.push_back(e1);
        bill.vEndorsement.push_back(eDisc);
        bill.vchHolderPubKey = Pub(s.custody);
    };

    // (1) While the house holds it, check 30 refuses before any liable-set
    // reasoning happens at all. This is the door §7(2) pointed at.
    {
        Scene s = MakeScene();
        sceneAfterDiscount(s.bill, s);
        s.bill.nOwnerHouseID = HOUSE_ID;
        const CMutableTransaction mtx = MakeRecourse(s, s.seller, FACE);
        CValidationState state; CBill b; CHouse h; bool f = false;
        BOOST_CHECK(!RunOp(s, mtx, state, b, h, f, 100000, (int)MATURITY + (int)GRACE + 1));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-bill-recourse-house-held");
    }
    // (2) HRETIRE clears the owner but writes status 'r' - the drawee paid, so
    // there is nothing to cure, forever.
    {
        Scene s = MakeScene();
        sceneAfterDiscount(s.bill, s);
        s.bill.nOwnerHouseID = 0;
        s.bill.status = BILL_STATUS_RETIRED;
        const CMutableTransaction mtx = MakeRecourse(s, s.seller, FACE);
        CValidationState state; CBill b; CHouse h; bool f = false;
        BOOST_CHECK(!RunOp(s, mtx, state, b, h, f, 100000, (int)MATURITY + (int)GRACE + 1));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-bill-recourse-status");
    }
    // (3) HCLAIM clears the owner and writes 'd'. NOW the seller is reachable -
    // and the floor is the deficiency, never the face.
    {
        Scene s = MakeScene();
        sceneAfterDiscount(s.bill, s);
        s.bill.nOwnerHouseID = 0;
        s.bill.status = BILL_STATUS_DEFAULTED;
        const CAmount nDeficiency = FACE - ESCROW_BOND;
        {   // one satoshi short of the deficiency is not a cure
            const CMutableTransaction mtx = MakeRecourse(s, s.seller, nDeficiency - 1);
            CValidationState state; CBill b; CHouse h; bool f = false;
            BOOST_CHECK(!RunOp(s, mtx, state, b, h, f, 100000, H));
            BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-bill-recourse-payment");
        }
        {   // exactly the deficiency is
            const CMutableTransaction mtx = MakeRecourse(s, s.seller, nDeficiency);
            CValidationState state; CBill b; CHouse h; bool f = false;
            BOOST_CHECK(RunOp(s, mtx, state, b, h, f, 100000, H));
            BOOST_CHECK(b.vchHolderPubKey == Pub(s.seller));   // subrogation
            BOOST_CHECK_EQUAL(b.status, BILL_STATUS_DEFAULTED);
            BOOST_CHECK(!f);
        }
    }
    // (4) THE ONE THAT MATTERS COMMERCIALLY: fully-bonded paper. Same door,
    // same seller, and the covenant is worth nothing - there is no deficiency
    // to buy, so the house eats the whole credit loss it thought it had laid
    // off onto its seller.
    {
        Scene s = MakeScene();
        sceneAfterDiscount(s.bill, s);
        s.bill.nOwnerHouseID = 0;
        s.bill.status = BILL_STATUS_DEFAULTED;
        s.bill.amountEscrow = FACE;                  // bond == face
        const CMutableTransaction mtx = MakeRecourse(s, s.seller, FACE);
        CValidationState state; CBill b; CHouse h; bool f = false;
        BOOST_CHECK(!RunOp(s, mtx, state, b, h, f, 100000, H));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-bill-recourse-no-deficiency");
    }
}

//
// THE TWO DEGENERATE ENDS OF THE LIABLE-SET SCAN.
//
// Rev 2's §4 check 32 expressed the no-match rule as "k = vEndorsement.size()
// - 1". On a never-endorsed bill that is -1 on the unsigned quantity the code
// actually uses - SIZE_MAX, an unbounded range. The implementation is a
// half-open end (nLiableEnd = vEndorsement.size()) and degrades correctly, but
// nothing pinned it, and a reimplementation from the spec sentence would have
// been wrong exactly here. The spec is corrected; this is the pin.
//
BOOST_AUTO_TEST_CASE(recourse_liable_set_degenerate_and_no_match_edges)
{
    const int nLate = (int)MATURITY + (int)GRACE + 1;

    // (a) A never-endorsed bill: the drawer is the whole liable set, and the
    // scan must not run off the end of an empty vector.
    {
        Scene s = MakeScene();                       // no endorsements at all
        BOOST_REQUIRE(s.bill.vEndorsement.empty());
        {
            const CMutableTransaction mtx = MakeRecourse(s, s.drawer, FACE);
            CValidationState state; CBill b; CHouse h; bool f = false;
            BOOST_CHECK(RunOp(s, mtx, state, b, h, f, 100000, nLate));
            BOOST_CHECK(b.vchHolderPubKey == Pub(s.drawer));
        }
        {
            const CMutableTransaction mtx = MakeRecourse(s, s.stranger, FACE);
            CValidationState state; CBill b; CHouse h; bool f = false;
            BOOST_CHECK(!RunOp(s, mtx, state, b, h, f, 100000, nLate));
            BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-bill-recourse-not-liable");
        }
    }

    // (b) A TRUE no-match: endorsements exist but NONE of them delivered to the
    // current holder, so the whole chain answers. Distinct from the existing
    // holder-arrived-by-recourse case, where the last link TO the holder is at
    // index 0 and the set therefore SHRINKS to the drawer alone. Here the
    // holder is a key that appears nowhere in the chain, which is what a
    // holder who arrived by recourse against the FIRST endorsee looks like.
    {
        Scene s = MakeScene();
        CKey keyA, keyB, keyC;
        keyA.MakeNewKey(true); keyB.MakeNewKey(true); keyC.MakeNewKey(true);
        BillEndorsement e1; e1.vchFrom = Pub(s.drawer); e1.vchTo = Pub(keyA); e1.nAtHeight = (uint32_t)H - 300;
        BillEndorsement e2; e2.vchFrom = Pub(keyA);     e2.vchTo = Pub(keyB); e2.nAtHeight = (uint32_t)H - 200;
        BillEndorsement e3; e3.vchFrom = Pub(keyB);     e3.vchTo = Pub(keyC); e3.nAtHeight = (uint32_t)H - 100;
        s.bill.vEndorsement.push_back(e1);
        s.bill.vEndorsement.push_back(e2);
        s.bill.vEndorsement.push_back(e3);
        s.bill.vchHolderPubKey = Pub(s.stranger);    // delivered to by NO link

        // Every vchFrom in the chain is liable, including the last one - if the
        // no-match rule were misread as "nobody", keyC's endorser keyB would
        // walk, and if it were misread as SIZE_MAX the scan would read past the
        // vector.
        for (const CKey* k : { &s.drawer, &keyA, &keyB }) {
            const CMutableTransaction mtx = MakeRecourse(s, *k, FACE);
            CValidationState state; CBill b; CHouse h; bool f = false;
            BOOST_CHECK(RunOp(s, mtx, state, b, h, f, 100000, nLate));
            BOOST_CHECK(b.vchHolderPubKey == Pub(*k));
        }
        // keyC only ever RECEIVED; it is nobody's endorser and is not liable.
        {
            const CMutableTransaction mtx = MakeRecourse(s, keyC, FACE);
            CValidationState state; CBill b; CHouse h; bool f = false;
            BOOST_CHECK(!RunOp(s, mtx, state, b, h, f, 100000, nLate));
            BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-bill-recourse-not-liable");
        }
    }
}

//
// THE FLOOR IS A MINIMUM, NOT AN EQUALITY - and BillValuePaidTo SUMS.
//
// Check 33 is `BillValuePaidTo(tx, holder) >= floor`, over EVERY output on the
// holder's script. The wallet can never produce either shape: RecourseBill
// hard-codes one output at exactly the floor and re-keys its change off the
// holder's script, so no RPC or integration path can reach these. Spec §3
// asserts both ("outputs must pay >= the floor"); nothing tested them.
//
BOOST_AUTO_TEST_CASE(recourse_floor_is_a_minimum_not_an_equality)
{
    CKey keyA;
    Scene s = MakeRecourseScene(keyA);
    const int nLate = (int)MATURITY + (int)GRACE + 1;
    const CAmount nFloor = std::max(FACE, ESCROW_BOND);

    // Overpaying is legal. A payer may want the position badly enough.
    {
        const CMutableTransaction mtx = MakeRecourse(s, keyA, nFloor + 1234567);
        CValidationState state; CBill b; CHouse h; bool f = false;
        BOOST_CHECK(RunOp(s, mtx, state, b, h, f, 100000, nLate));
        BOOST_CHECK(b.vchHolderPubKey == Pub(keyA));
    }
    // And the floor is met by the SUM across outputs, not by any single one.
    // Built here rather than through MakeRecourse because the digest binds
    // hashOutputs - the outputs must be final before the payer signs, so a
    // post-signing edit would fail as a signature error and look like the
    // wrong thing entirely.
    {
        BillRecourse r;
        r.nBillID = BILL_ID;
        r.vchPayerPubKey = Pub(keyA);
        r.vchPrevHolderPubKey = s.bill.vchHolderPubKey;
        r.nPrevStatus = (uint8_t)s.bill.status;
        r.amountPrevEscrow = s.bill.amountEscrow;

        CMutableTransaction mtx;
        mtx.nVersion = TRANSACTION_BILL_VERSION;
        mtx.nBillOp = BILL_OP_RECOURSE;
        mtx.vin.push_back(CTxIn(COutPoint(uint256S("0004"), 0)));
        const CScript scriptHolder = BillScriptForPubKey(s.bill.vchHolderPubKey);
        const CAmount nLeg = nFloor / 3;
        mtx.vout.push_back(CTxOut(nLeg, scriptHolder));
        mtx.vout.push_back(CTxOut(nLeg, scriptHolder));
        mtx.vout.push_back(CTxOut(nFloor - 2 * nLeg, scriptHolder));   // sums to exactly the floor
        // A leg to someone else must NOT count toward the holder's floor.
        mtx.vout.push_back(CTxOut(9 * COIN, BillScriptForPubKey(Pub(s.stranger))));

        CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
        ss << r;
        mtx.vchBillPayload = std::vector<unsigned char>(ss.begin(), ss.end());
        const uint256 sighash = BillRecourseSigHash(CTransaction(mtx), s.bill.billID);
        BOOST_REQUIRE(keyA.Sign(sighash, r.vchPayerSig));
        CDataStream ss2(SER_NETWORK, PROTOCOL_VERSION);
        ss2 << r;
        mtx.vchBillPayload = std::vector<unsigned char>(ss2.begin(), ss2.end());

        CValidationState state; CBill b; CHouse h; bool f = false;
        BOOST_CHECK(RunOp(s, mtx, state, b, h, f, 100000, nLate));
        BOOST_CHECK(b.vchHolderPubKey == Pub(keyA));
    }
}

//
// REPEATED RECOURSE UP THE CHAIN (the last T-d6 row item).
//
// After a cure the payer IS the holder, and the set minus them is still
// liable, so the next endorser up may cure in turn. Two things must hold and
// neither is obvious: the set must not have shrunk to nothing, and the party
// who just paid must not be able to pay again - they are now the holder, so
// check 31 catches them BEFORE check 32 and the reject is
// bad-bill-recourse-self, not -not-liable. Getting that string wrong is the
// easiest way to write this vector so it passes for the wrong reason.
//
// NOTE for whoever writes the integration half: the per-bill mempool guard
// (T-d5) means two RECOURSE ops on one bill can no longer co-pool, so the gate
// must mine between hops or the second is silently refused.
//
BOOST_AUTO_TEST_CASE(recourse_repeated_up_the_chain)
{
    Scene s = MakeScene();
    CKey keyA, keyB;
    keyA.MakeNewKey(true); keyB.MakeNewKey(true);
    BillEndorsement e1; e1.vchFrom = Pub(s.drawer); e1.vchTo = Pub(keyA);     e1.nAtHeight = (uint32_t)H - 300;
    BillEndorsement e2; e2.vchFrom = Pub(keyA);     e2.vchTo = Pub(keyB);     e2.nAtHeight = (uint32_t)H - 200;
    BillEndorsement e3; e3.vchFrom = Pub(keyB);     e3.vchTo = Pub(s.seller); e3.nAtHeight = (uint32_t)H - 100;
    s.bill.vEndorsement.push_back(e1);
    s.bill.vEndorsement.push_back(e2);
    s.bill.vEndorsement.push_back(e3);
    const int nLate = (int)MATURITY + (int)GRACE + 1;
    const CAmount nFloor = std::max(FACE, ESCROW_BOND);

    // Hop 1: B, the endorser who delivered to the holder, cures.
    {
        const CMutableTransaction mtx = MakeRecourse(s, keyB, nFloor);
        CValidationState state; CBill b; CHouse h; bool f = false;
        BOOST_CHECK(RunOp(s, mtx, state, b, h, f, 100000, nLate));
        BOOST_CHECK(b.vchHolderPubKey == Pub(keyB));
        s.bill = b;                                  // the chain moves on
    }
    // B is now the holder and cannot cure again. Check 31 fires first, so the
    // string is -self even though B is also still in the liable set.
    {
        const CMutableTransaction mtx = MakeRecourse(s, keyB, nFloor);
        CValidationState state; CBill b; CHouse h; bool f = false;
        BOOST_CHECK(!RunOp(s, mtx, state, b, h, f, 100000, nLate));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-bill-recourse-self");
    }
    // Hop 2: the set is recomputed against the NEW holder. The last link to B
    // is index 1, so liable = {drawer, A} - and A, who endorsed to B, may cure.
    {
        const CMutableTransaction mtx = MakeRecourse(s, keyA, nFloor);
        CValidationState state; CBill b; CHouse h; bool f = false;
        BOOST_CHECK(RunOp(s, mtx, state, b, h, f, 100000, nLate));
        BOOST_CHECK(b.vchHolderPubKey == Pub(keyA));
        s.bill = b;
    }
    // Hop 3: the drawer, the end of the line. The last link to A is index 0,
    // so liable = {drawer} alone - the set really does shrink as it walks up.
    {
        const CMutableTransaction mtx = MakeRecourse(s, keyB, nFloor);
        CValidationState state; CBill b; CHouse h; bool f = false;
        BOOST_CHECK(!RunOp(s, mtx, state, b, h, f, 100000, nLate));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-bill-recourse-not-liable");
    }
    {
        const CMutableTransaction mtx = MakeRecourse(s, s.drawer, nFloor);
        CValidationState state; CBill b; CHouse h; bool f = false;
        BOOST_CHECK(RunOp(s, mtx, state, b, h, f, 100000, nLate));
        BOOST_CHECK(b.vchHolderPubKey == Pub(s.drawer));
        BOOST_CHECK_EQUAL(b.vEndorsement.size(), 3);   // no link ever appended
    }
}

// ===========================================================================
// Check 27: the shipped ops are shut out of house-held paper, unconditionally
// ===========================================================================

BOOST_AUTO_TEST_CASE(shipped_ops_refuse_house_held_bills)
{
    const Scene s = MakeHeldScene();

    // ENDORSE. Without this conjunct, one custody key could endorse an entire
    // loan book to itself.
    {
        BillEndorse e;
        e.nBillID = BILL_ID;
        e.endorsement.vchFrom = Pub(s.custody);
        e.endorsement.vchTo = Pub(s.stranger);
        e.endorsement.nAtHeight = (uint32_t)H;
        BOOST_REQUIRE(const_cast<CKey&>(s.custody).Sign(
                BillEndorseSigHash(s.bill.billID, e.endorsement.vchFrom, e.endorsement.vchTo, e.endorsement.nAtHeight,
                                   (uint32_t)s.bill.vEndorsement.size()),
                e.endorsement.vchSig));
        CMutableTransaction mtx;
        mtx.nVersion = TRANSACTION_BILL_VERSION;
        mtx.nBillOp = BILL_OP_ENDORSE;
        mtx.vin.push_back(CTxIn(COutPoint(uint256S("0005"), 0)));
        mtx.vout.push_back(CTxOut(BILL_TITLE_VALUE, BillScriptForPubKey(e.endorsement.vchTo)));
        CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
        ss << e;
        mtx.vchBillPayload = std::vector<unsigned char>(ss.begin(), ss.end());
        CValidationState state; CBill b; CHouse h; bool f = false;
        BOOST_CHECK(!RunOp(s, mtx, state, b, h, f));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-bill-endorse-house-held");
    }
    // RETIRE: house-held paper discharges through op 7, which takes it out of
    // the book. Op 3 would pay the holder and leave nLoanBookFace overstated.
    {
        BillRetire r;
        r.nBillID = BILL_ID;
        CMutableTransaction mtx;
        mtx.nVersion = TRANSACTION_BILL_VERSION;
        mtx.nBillOp = BILL_OP_RETIRE;
        mtx.vin.push_back(CTxIn(COutPoint(uint256S("0006"), 1)));
        mtx.vout.push_back(CTxOut(FACE, BillScriptForPubKey(s.bill.vchHolderPubKey)));
        CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
        ss << r;
        mtx.vchBillPayload = std::vector<unsigned char>(ss.begin(), ss.end());
        BOOST_REQUIRE(const_cast<CKey&>(s.acceptor).Sign(
                BillRetireSigHash(CTransaction(mtx), s.bill.billID, false), r.vchAcceptorSig));   // UR1-6; S1X-17
        CDataStream ss2(SER_NETWORK, PROTOCOL_VERSION);
        ss2 << r;
        mtx.vchBillPayload = std::vector<unsigned char>(ss2.begin(), ss2.end());
        CValidationState state; CBill b; CHouse h; bool f = false;
        BOOST_CHECK(!RunOp(s, mtx, state, b, h, f));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-bill-retire-house-held");
    }
    // CLAIM: the escrow on house-held paper needs the quorum (op 8), never the
    // custody key's lone signature.
    {
        BillClaim c;
        c.nBillID = BILL_ID;
        CMutableTransaction mtx;
        mtx.nVersion = TRANSACTION_BILL_VERSION;
        mtx.nBillOp = BILL_OP_CLAIM;
        mtx.vin.push_back(CTxIn(COutPoint(uint256S("0007"), 1)));
        mtx.vout.push_back(CTxOut(ESCROW_BOND, BillScriptForPubKey(Pub(s.custody))));
        CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
        ss << c;
        mtx.vchBillPayload = std::vector<unsigned char>(ss.begin(), ss.end());
        BOOST_REQUIRE(const_cast<CKey&>(s.custody).Sign(
                BillClaimSigHash(CTransaction(mtx), s.bill.billID, false),
                c.vchHolderSig));   // S1X-17
        CDataStream ss2(SER_NETWORK, PROTOCOL_VERSION);
        ss2 << c;
        mtx.vchBillPayload = std::vector<unsigned char>(ss2.begin(), ss2.end());
        CValidationState state; CBill b; CHouse h; bool f = false;
        BOOST_CHECK(!RunOp(s, mtx, state, b, h, f, 100000, (int)MATURITY + (int)GRACE + 1));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-bill-claim-house-held");
    }
}

// ===========================================================================
// T-d7: the shared payload-pure output tagger
// ===========================================================================

BOOST_AUTO_TEST_CASE(bill_coin_tagger_is_the_one_decision_point)
{
    // Four places have to agree on WHICH v11 outputs are consensus-tagged:
    // AddCoins, the mempool view, the wallet's funding skip and the wallet's
    // note collector. Enumerating that four times is how a discount's minted
    // notes end up offered as fee coins - the fifth recurrence of a class this
    // codebase has been bitten by four times already. One tagger, pinned here.
    const Scene s = MakeScene();
    BillDiscount d;
    const CMutableTransaction mtx = MakeDiscount(s, d);
    const CTransaction tx(mtx);

    // vout[0]: the title, tagged fBill, id deliberately 0 (it does not exist
    // until the issuing tx connects - callers that have it stamp it on).
    Coin c0;
    ApplyBillCoinTags(tx, 0, c0);
    BOOST_CHECK(c0.fBill);
    BOOST_CHECK(!c0.fBillEscrow);
    BOOST_CHECK(!c0.fNote);
    BOOST_CHECK_EQUAL(c0.nBillID, 0u);

    // vout[1]: the minted note leg - the seller's actual payment. It must carry
    // the REAL house id and unit face, or the wallet's note machinery cannot
    // see it and the units are unspendable.
    Coin c1;
    ApplyBillCoinTags(tx, 1, c1);
    BOOST_CHECK(c1.fNote);
    BOOST_CHECK(!c1.fBill);
    BOOST_CHECK_EQUAL(c1.nHouseID, HOUSE_ID);
    BOOST_CHECK_EQUAL(c1.nNoteUnits, (uint64_t)PRICE);
    BOOST_CHECK_EQUAL(c1.nDemandHeight, 0u);

    // Anything past the note leg is free change and must stay spendable, or the
    // house cannot pay its own fees.
    Coin c2;
    ApplyBillCoinTags(tx, 2, c2);
    BOOST_CHECK(!c2.fBill && !c2.fBillEscrow && !c2.fNote);

    // The tagger must agree with AddCoins for EVERY index - that agreement is
    // the property that stops the four call sites drifting apart.
    {
        CCoinsView base; CCoinsViewCache cache(&base);
        AddCoins(cache, tx, 100, AssetTags(), /*nBillID=*/BILL_ID, 0);
        for (unsigned int i = 0; i < tx.vout.size(); i++) {
            Coin probe;
            ApplyBillCoinTags(tx, i, probe);
            const Coin& real = cache.AccessCoin(COutPoint(tx.GetHash(), i));
            BOOST_CHECK_EQUAL(real.fBill, probe.fBill);
            BOOST_CHECK_EQUAL(real.fBillEscrow, probe.fBillEscrow);
            BOOST_CHECK_EQUAL(real.fNote, probe.fNote);
            if (probe.fNote) {
                BOOST_CHECK_EQUAL(real.nHouseID, probe.nHouseID);
                BOOST_CHECK_EQUAL(real.nNoteUnits, probe.nNoteUnits);
            }
            // AddCoins stamps the threaded dense id onto the title; the
            // payload-pure tagger cannot know it and leaves 0.
            if (probe.fBill)
                BOOST_CHECK_EQUAL(real.nBillID, BILL_ID);
        }
    }

    // Ops 6/7/8 create no tagged output at all: recourse pays in plain value,
    // and the two terminal events pay out of the escrow.
    CKeyID dummy;
    for (uint8_t op : {BILL_OP_RECOURSE, BILL_OP_HRETIRE, BILL_OP_HCLAIM}) {
        CMutableTransaction m2 = mtx;
        m2.nBillOp = op;
        const CTransaction tx2(m2);
        for (unsigned int i = 0; i < tx2.vout.size(); i++) {
            Coin probe;
            ApplyBillCoinTags(tx2, i, probe);
            BOOST_CHECK(!probe.fBill && !probe.fBillEscrow && !probe.fNote);
        }
    }

    // A truncated / undecodable payload must tag NOTHING rather than guess.
    {
        CMutableTransaction m3 = mtx;
        m3.vchBillPayload.resize(4, 0x00);
        const CTransaction tx3(m3);
        Coin probe;
        ApplyBillCoinTags(tx3, 1, probe);
        BOOST_CHECK(!probe.fNote);
    }
}

// ===========================================================================
// T-d4: BillDB's undo-side primitive
// ===========================================================================

BOOST_AUTO_TEST_CASE(billdb_block_effects_atomic_undo)
{
    // The undo side needs what the connect side had plus removals, so that the
    // reverted records, the dense-id rollback and the marker step-back all land
    // in ONE batch. Before this the records were written individually and the
    // marker moved afterwards: a crash in between restarted with the marker
    // still on the disconnected block, the undo re-ran, and every
    // non-idempotent inverse applied twice (R-3 / F-B1b).
    BillDB db(1 << 20, true, true);   // in-memory

    CBill bill;
    bill.nBillID = 1;
    bill.billID = uint256S("aaaa");
    bill.amount = FACE;
    bill.status = BILL_STATUS_ACTIVE;
    CBill bill2;
    bill2.nBillID = 2;
    bill2.billID = uint256S("bbbb");
    bill2.amount = FACE;
    bill2.status = BILL_STATUS_ACTIVE;

    const uint256 hashBlock = uint256S("1111");
    const uint32_t nLast = 2;
    BOOST_CHECK(SideDBTestAccess::WriteBlockEffects(db, {bill, bill2}, {}, &nLast, hashBlock));

    uint256 hashBest;
    BOOST_CHECK(db.GetBestBlock(hashBest));
    BOOST_CHECK(hashBest == hashBlock);
    uint32_t nGot = 0;
    BOOST_CHECK(db.GetLastBillID(nGot));
    BOOST_CHECK_EQUAL(nGot, 2u);
    BOOST_CHECK(db.HaveBillHash(uint256S("bbbb")));

    // Disconnecting a block that ISSUEd bill 2 and mutated bill 1: one batch
    // carries the reverted record, the removal, the id rollback and the marker.
    CBill reverted = bill;
    reverted.status = BILL_STATUS_RETIRED;
    const uint256 hashPrev = uint256S("2222");
    const uint32_t nLastPrev = 1;
    BOOST_CHECK(SideDBTestAccess::WriteBlockEffects(db, {reverted}, {2}, &nLastPrev, hashPrev));

    CBill got;
    BOOST_CHECK(db.GetBill(1, got));
    BOOST_CHECK_EQUAL(got.status, BILL_STATUS_RETIRED);
    BOOST_CHECK(!db.GetBill(2, got));
    // The hash-index row must go with the record, or a re-ISSUE of the same
    // body would collide with a bill that no longer exists.
    BOOST_CHECK(!db.HaveBillHash(uint256S("bbbb")));
    BOOST_CHECK(db.HaveBillHash(uint256S("aaaa")));
    BOOST_CHECK(db.GetLastBillID(nGot));
    BOOST_CHECK_EQUAL(nGot, 1u);
    BOOST_CHECK(db.GetBestBlock(hashBest));
    BOOST_CHECK(hashBest == hashPrev);
    BOOST_CHECK_EQUAL(db.GetBills().size(), 1u);

    // Replaying the same undo batch is a no-op, not an error: removing an
    // already-removed bill must not abort a restart.
    BOOST_CHECK(SideDBTestAccess::WriteBlockEffects(db, {reverted}, {2}, &nLastPrev, hashPrev));
    BOOST_CHECK(!db.GetBill(2, got));
    BOOST_CHECK_EQUAL(db.GetBills().size(), 1u);
}

// ===========================================================================
// The property the three-message ceremony rests on (T-d7)
// ===========================================================================

/** The discount digest must be INVARIANT to exactly the fields the ceremony
 * fills in after it is computed, and SENSITIVE to every term either party
 * relies on.
 *
 * This is not a restatement of BillDiscountSigHash - it is the constraint that
 * makes signdiscount/completediscount possible at all. The house signs the
 * digest in round 2 with the seller's slots empty; the seller then writes its
 * endorsement (height AND signature) and its own signature into the payload in
 * round 3. If any of those ever entered the digest, every discount would fail
 * bad-bill-discount-approvers with no diagnostic, and the failure would look
 * like a wallet bug rather than a digest-definition change. The inclusion half
 * is the other edge: a term that fell OUT of the digest could be altered by the
 * other side after signing, which is the whole attack the shared digest exists
 * to prevent. */
BOOST_AUTO_TEST_CASE(discount_digest_is_the_ceremony_contract)
{
    const Scene s = MakeScene();
    BillDiscount d;
    const CMutableTransaction mtx = MakeDiscount(s, d);
    const uint256 hashPrev = BillHashPrevouts(CTransaction(mtx));
    const uint256 hashOut = BillHashOutputs(CTransaction(mtx));
    const uint256 base = BillDiscountSigHash(C1BillTx(BILL_OP_DISCOUNT, d, hashPrev, hashOut), s.bill.billID, s.house.houseID);

    // --- EXCLUDED: everything a later round writes ------------------------
    {   // the seller's own signature (written in round 3, after the house signed)
        BillDiscount x = d;
        x.vchSellerSig.assign(70, 0x11);
        BOOST_CHECK(BillDiscountSigHash(C1BillTx(BILL_OP_DISCOUNT, x, hashPrev, hashOut), s.bill.billID, s.house.houseID) == base);
    }
    {   // the house quorum's slots (written in round 2, before the seller signs)
        BillDiscount x = d;
        x.vApproverIndex.clear();
        x.vApproverSig.clear();
        BOOST_CHECK(BillDiscountSigHash(C1BillTx(BILL_OP_DISCOUNT, x, hashPrev, hashOut), s.bill.billID, s.house.houseID) == base);
    }
    {   // the WHOLE endorsement link - height and signature both, since round 3
        // sets nAtHeight as late as it can to keep the slack window fresh
        BillDiscount x = d;
        x.endorsement.nAtHeight = d.endorsement.nAtHeight + 33;
        x.endorsement.vchSig.assign(71, 0x22);
        BOOST_CHECK(BillDiscountSigHash(C1BillTx(BILL_OP_DISCOUNT, x, hashPrev, hashOut), s.bill.billID, s.house.houseID) == base);
    }
    {   // the reserve proofs' own per-coin challenge signatures (Stage 0 C1: the proofs themselves - which coins, which
        // keys - are bound now; the wallet sets them before the house's approvers sign and never after)
        BillDiscount x = d;
        for (AttestProof& p : x.vReserveProofs)
            p.vchSig.assign(70, 0x44);
        BOOST_CHECK(BillDiscountSigHash(C1BillTx(BILL_OP_DISCOUNT, x, hashPrev, hashOut), s.bill.billID, s.house.houseID) == base);
        BillDiscount y = d;
        y.vReserveProofs.clear();
        if (!d.vReserveProofs.empty())
            BOOST_CHECK(BillDiscountSigHash(C1BillTx(BILL_OP_DISCOUNT, y, hashPrev, hashOut), s.bill.billID, s.house.houseID) != base);
    }

    // --- INCLUDED: every term either side relies on -----------------------
    const std::vector<std::function<void(BillDiscount&)>> vMutate = {
        [](BillDiscount& x) { x.nBillID += 1; },
        [](BillDiscount& x) { x.nHouseID += 1; },
        [](BillDiscount& x) { x.amountPrice -= 1; },
        [](BillDiscount& x) { x.amountFace -= 1; },
        [](BillDiscount& x) { x.nBillMaturityHeight += 1; },
        [](BillDiscount& x) { x.nNoteOutputs += 1; },
        [](BillDiscount& x) { x.vUnits[0] -= 1; },
        [](BillDiscount& x) { x.vchCustodyPubKey[1] ^= 0x01; },
        [](BillDiscount& x) { x.nExpiryHeight += 1; },
        [](BillDiscount& x) { x.nAsOfHeight -= 1; },
        [](BillDiscount& x) { x.nPrevMintedUnits += 1; },
        [](BillDiscount& x) { x.nPrevLoanBookFace += 1; },
        [](BillDiscount& x) { x.nPrevLoanWtMatHi += 1; },
        [](BillDiscount& x) { x.nPrevLoanWtMatLo += 1; },
    };
    for (size_t i = 0; i < vMutate.size(); i++) {
        BillDiscount x = d;
        vMutate[i](x);
        BOOST_CHECK_MESSAGE(BillDiscountSigHash(C1BillTx(BILL_OP_DISCOUNT, x, hashPrev, hashOut), s.bill.billID, s.house.houseID) != base,
                            "digest ignored value field #" << i << " - it could be altered after signing");
    }
    // ...and the canonical bill identity, the input set and the output set.
    BOOST_CHECK(BillDiscountSigHash(C1BillTx(BILL_OP_DISCOUNT, d, hashPrev, hashOut), uint256S("b112"), s.house.houseID) != base);
    BOOST_CHECK(BillDiscountSigHash(C1BillTx(BILL_OP_DISCOUNT, d, uint256S("aaaa"), hashOut), s.bill.billID, s.house.houseID) != base);
    BOOST_CHECK(BillDiscountSigHash(C1BillTx(BILL_OP_DISCOUNT, d, hashPrev, uint256S("bbbb")), s.bill.billID, s.house.houseID) != base);

    // --- The seller's digest: the shared one plus the link (BL2-4) ---------
    // The seller signs in round 3 after setting the link, so its digest covers the link's height and signature, which
    // the shared digest (the quorum's, signed in round 2) leaves out.
    const uint256 seller = BillDiscountSellerSigHash(base, d.endorsement);
    BOOST_CHECK(seller != base);
    {
        BillEndorsement x = d.endorsement;
        x.nAtHeight += 1;
        BOOST_CHECK(BillDiscountSellerSigHash(base, x) != seller);
    }
    {
        BillEndorsement x = d.endorsement;
        x.vchSig[10] ^= 0x01;
        BOOST_CHECK(BillDiscountSellerSigHash(base, x) != seller);
    }
    BOOST_CHECK(BillDiscountSellerSigHash(uint256S("abcd"), d.endorsement) != seller);   // and every term above
}

/** The same contract for RECOURSE. One party, but still assemble-then-sign:
 * the payer's signature is written into the payload the digest is taken over. */
BOOST_AUTO_TEST_CASE(recourse_digest_excludes_the_payer_signature)
{
    const Scene s = MakeScene();
    BillRecourse r;
    r.nBillID = BILL_ID;
    r.vchPayerPubKey = Pub(s.drawer);
    r.vchPrevHolderPubKey = Pub(s.seller);

    const uint256 hashPrev = uint256S("1111");
    const uint256 hashOut = uint256S("2222");
    const uint256 base = BillRecourseSigHash(C1BillTx(BILL_OP_RECOURSE, r, hashPrev, hashOut), s.bill.billID);

    BillRecourse x = r;
    x.vchPayerSig.assign(70, 0x33);
    BOOST_CHECK(BillRecourseSigHash(C1BillTx(BILL_OP_RECOURSE, x, hashPrev, hashOut), s.bill.billID) == base);

    x = r; x.nBillID += 1;
    BOOST_CHECK(BillRecourseSigHash(C1BillTx(BILL_OP_RECOURSE, x, hashPrev, hashOut), s.bill.billID) != base);
    x = r; x.vchPayerPubKey[1] ^= 0x01;
    BOOST_CHECK(BillRecourseSigHash(C1BillTx(BILL_OP_RECOURSE, x, hashPrev, hashOut), s.bill.billID) != base);
    x = r; x.vchPrevHolderPubKey[1] ^= 0x01;
    BOOST_CHECK(BillRecourseSigHash(C1BillTx(BILL_OP_RECOURSE, x, hashPrev, hashOut), s.bill.billID) != base);
    x = r; x.nPrevStatus ^= 0x01;   // BL2-1's priors
    BOOST_CHECK(BillRecourseSigHash(C1BillTx(BILL_OP_RECOURSE, x, hashPrev, hashOut), s.bill.billID) != base);
    x = r; x.amountPrevEscrow += 1;
    BOOST_CHECK(BillRecourseSigHash(C1BillTx(BILL_OP_RECOURSE, x, hashPrev, hashOut), s.bill.billID) != base);
    BOOST_CHECK(BillRecourseSigHash(C1BillTx(BILL_OP_RECOURSE, r, uint256S("3333"), hashOut), s.bill.billID) != base);
    BOOST_CHECK(BillRecourseSigHash(C1BillTx(BILL_OP_RECOURSE, r, hashPrev, uint256S("4444")), s.bill.billID) != base);
}

/** The round-1 blob is a wallet message, never a consensus object - but it is
 * parsed from hex handed over out-of-band, so it must reject anything it does
 * not fully understand rather than silently ignore a tail. */
BOOST_AUTO_TEST_CASE(discount_proposal_blob_roundtrip)
{
    DiscountProposalV1 p;
    p.nBillID = BILL_ID;
    p.nHouseID = HOUSE_ID;
    p.amountPrice = PRICE;
    p.vchSellerPubKey = std::vector<unsigned char>(33, 0x02);
    p.outTitle = COutPoint(uint256S("0001"), 3);
    p.nExpiryHeight = (uint32_t)H + 100;

    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << p;
    const std::string strHex = HexStr(ss.begin(), ss.end());

    DiscountProposalV1 got;
    {
        std::vector<unsigned char> vch = ParseHex(strHex);
        CDataStream in(vch, SER_NETWORK, PROTOCOL_VERSION);
        in >> got;
        BOOST_CHECK(in.empty());
    }
    BOOST_CHECK_EQUAL(got.nVersion, 1);
    BOOST_CHECK_EQUAL(got.nBillID, p.nBillID);
    BOOST_CHECK_EQUAL(got.nHouseID, p.nHouseID);
    BOOST_CHECK_EQUAL(got.amountPrice, p.amountPrice);
    BOOST_CHECK(got.vchSellerPubKey == p.vchSellerPubKey);
    BOOST_CHECK(got.outTitle == p.outTitle);
    BOOST_CHECK_EQUAL(got.nExpiryHeight, p.nExpiryHeight);

    // A trailing byte must be visible to the caller (SignDiscount rejects on
    // !ss.empty(), the SettleProposalV1 precedent).
    {
        std::vector<unsigned char> vch = ParseHex(strHex);
        vch.push_back(0x00);
        CDataStream in(vch, SER_NETWORK, PROTOCOL_VERSION);
        DiscountProposalV1 tail;
        in >> tail;
        BOOST_CHECK(!in.empty());
    }
}

// ===========================================================================
// testing (2026-11-10): UR-ext-11 (GPT-6.1, external s3 round 2; Michael signed off item 8 2026-11-10, freebank
// docs-local/CONSENSUS_SIGNOFF_2026-11-10.md). A failed house's snapshot denominator is
// min(minted + pending swaps + shortfalls, MAX_MONEY) (MaterializeInsolvency), but MINT and DISCOUNT bound only
// minted + deposits by MAX_MONEY: pending swaps are subtracted from the capital and till CAPS, not from that ceiling.
// Where the caps exceed MAX_MONEY (a house quoting ~1 sat per gram), minted + pending passes MAX_MONEY, the snapshot
// clamps, and early claimants are paid more than their share. The fix counts pending swaps in the issuing ceiling.
// Each case below runs the op twice with caps far above MAX_MONEY and minted + the new issue = MAX_MONEY - 1000: with
// no pending swaps (control: not refused at the ceiling) and with 2,000 pending (minted + issue + pending =
// MAX_MONEY + 1000: must be refused at the ceiling). FAILS on master a00fb05; passes once the fix lands.
// ===========================================================================
namespace {
// Caps far above MAX_MONEY (as at ~1 sat per gram), and for one scope: nPending units pending in swaps at nHouseID, and
// a live failed-swap shortfall of nShortfallMg recorded the block before nHeight (unit tests' clock is the height).
struct URX11Scope {
    std::function<void(const CHouse&, int, CHouseCapital&)> fnPrev;
    CUnitsView units;
    std::unique_ptr<UnitsCheckScope> pScope;
    URX11Scope(uint32_t nHouseID, uint64_t nPending, uint64_t nShortfallMg = 0, int nHeight = 0)
        : fnPrev(g_fnCapitalForChecksTestOverride), units(nullptr)
    {
        g_fnCapitalForChecksTestOverride = [](const CHouse&, int, CHouseCapital& cap) {
            cap.nEscrowMg = cap.nTillMg = cap.nCapacityMg = 2 * (uint64_t)MAX_MONEY;
        };
        if (nPending)
            units.Put(SwapPendingKey(nHouseID), nPending);
        if (nShortfallMg) {
            CShortfallLedger led;
            led.vEntry.push_back(std::make_pair(ClockAtHeight(nHeight - 1), nShortfallMg));
            units.Put(ShortfallLedgerKey(nHouseID), led);
        }
        pScope.reset(new UnitsCheckScope(&units));
    }
    ~URX11Scope()
    {
        pScope.reset();
        g_fnCapitalForChecksTestOverride = fnPrev;
    }
};
const uint64_t URX11_PENDING = 2000;
} // namespace

// The three runs each case makes: the control, 2,000 pending in swaps, and (freebankd 2026-11-10: the ceiling bounds the
// snapshot's shortfall term too) a live shortfall of 2,000 mg with nothing pending.
struct URX11Run { const char* name; uint64_t nPending; uint64_t nShortfall; };
const URX11Run URX11_RUNS[] = {{"control", 0, 0}, {"pending swaps", URX11_PENDING, 0},
                               {"live shortfall", 0, URX11_PENDING}};

BOOST_AUTO_TEST_CASE(ur_ext_11_discount_ceiling_counts_pending_swaps)
{
    for (const URX11Run& run : URX11_RUNS) {
        Scene s = MakeScene();
        s.house.nMintedUnits = (uint64_t)MAX_MONEY - (uint64_t)PRICE - 1000;   // + PRICE = MAX_MONEY - 1000
        s.house.amountLastAttestReserves = MAX_MONEY;
        URX11Scope scope(HOUSE_ID, run.nPending, run.nShortfall, H);
        BOOST_REQUIRE_EQUAL(HousePendingSwapUnitsForChecks(HOUSE_ID), run.nPending);
        BOOST_REQUIRE_EQUAL(HouseLiveShortfallMgForChecks(HOUSE_ID, ClockAtHeight(H), 1), run.nShortfall);

        BillDiscount d;
        const CMutableTransaction mtx = MakeDiscount(s, d);
        CValidationState state;
        CBill billOut; CHouse houseOut; bool fChanged = false;
        const bool fOk = RunOp(s, mtx, state, billOut, houseOut, fChanged);
        if (run.nPending == 0 && run.nShortfall == 0) {
            BOOST_CHECK_MESSAGE(fOk, "UR-ext-11 control: a DISCOUNT to MAX_MONEY - 1000 minted, nothing pending, was "
                                     "refused: " + state.GetRejectReason());
        } else {
            BOOST_CHECK_MESSAGE(!fOk, std::string("UR-ext-11 (") + run.name + "): a DISCOUNT was accepted with minted + "
                                      "price + " + run.name + " = MAX_MONEY + 1000 (the failure snapshot would clamp)");
        }
    }
}

BOOST_AUTO_TEST_CASE(ur_ext_11_mint_ceiling_counts_pending_swaps)
{
    CKey keyHolder;
    keyHolder.MakeNewKey(true);
    const CPubKey pubHolder = keyHolder.GetPubKey();
    const uint64_t nMint = 100;

    for (const URX11Run& run : URX11_RUNS) {
        CHouse house;
        house.nHouseID = 5;
        house.houseID = uint256S("f00d");
        house.nTier = HOUSE_TIER_MULTI_PARTNER;
        house.nThresholdM = 1;
        house.status = HOUSE_STATUS_OPEN;
        house.nRegisteredHeight = 1000;
        house.nLastAttestHeight = 1000;
        house.amountLastAttestReserves = MAX_MONEY;
        house.nMintedUnits = (uint64_t)MAX_MONEY - nMint - 1000;   // + nMint = MAX_MONEY - 1000
        CKey keyApprover;
        keyApprover.MakeNewKey(true);
        HousePartner p;
        const CPubKey pubApprover = keyApprover.GetPubKey();
        p.vchPubKey = std::vector<unsigned char>(pubApprover.begin(), pubApprover.end());
        p.amountPledge = 100 * COIN;
        p.status = HOUSE_PARTNER_ACTIVE;
        house.vPartner.push_back(p);
        house.nThresholdM = 1;
        URX11Scope scope(5, run.nPending, run.nShortfall, 1000);

        NoteMint mint;
        mint.nHouseID = 5;
        mint.vUnits.push_back(nMint);
        CMutableTransaction mtx;
        mtx.nVersion = TRANSACTION_NOTE_VERSION;
        mtx.nNoteOp = NOTE_OP_MINT;
        mtx.vin.push_back(CTxIn(COutPoint(uint256S("11"), 0)));
        mtx.vout.push_back(CTxOut(NOTE_DUST_VALUE,
                                  NoteScriptForPubKey(std::vector<unsigned char>(pubHolder.begin(), pubHolder.end()))));
        // Stage 0 rule A: the approvers are checked before the caps, so the MINT is signed (C1: the whole tx).
        {
            CDataStream ss0(SER_NETWORK, PROTOCOL_VERSION);
            ss0 << mint;
            mtx.vchNotePayload.assign(ss0.begin(), ss0.end());
            std::vector<unsigned char> vchSig;
            BOOST_REQUIRE(keyApprover.Sign(NoteMintSigHash(CTransaction(mtx), uint256S("f00d")), vchSig));
            mint.vApproverIndex.push_back(0);
            mint.vApproverSig.push_back(vchSig);
        }
        CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
        ss << mint;
        mtx.vchNotePayload.assign(ss.begin(), ss.end());

        auto fnGetHouse = [&house](uint32_t id, CHouse& out) { if (id != 5) return false; out = house; return true; };
        auto fnNoCoin = [](const COutPoint&, Coin&) { return false; };
        auto fnBlock = [](uint32_t, uint256& h) { h = uint256S("beef"); return true; };
        CValidationState state; CHouse houseOut; bool fChanged = false;
        CheckNoteOperation(CTransaction(mtx), state, 1000, 0, fnGetHouse, fnNoCoin, fnNoCoin, fnBlock, houseOut, fChanged);
        const std::string strReason = state.GetRejectReason();
        if (run.nPending == 0 && run.nShortfall == 0) {
            BOOST_CHECK_MESSAGE(strReason != "bad-note-mint-over-cap", "UR-ext-11 control: a MINT to MAX_MONEY - 1000 "
                                "minted, nothing pending, was refused at the ceiling");
        } else {
            BOOST_CHECK_MESSAGE(strReason == "bad-note-mint-over-cap",
                                std::string("UR-ext-11 (") + run.name + "): a MINT with minted + units + " + run.name +
                                " = MAX_MONEY + 1000 got past the issuing ceiling (it went on to: " +
                                (strReason.empty() ? std::string("accepted") : strReason) + ")");
        }
    }
}

// S1X-9 (testing 2026-11-23, s1 measuring run round 3; security: Medium):
// HouseLoanBookExcess subtracts ActiveEscrow() - sats - from nLoanBookFace - mg since gram notes (bill.amount, bill.h) -
// so wherever a gram costs more than 1,000 sats the escrow "covers" any book and match funding never binds. The unit
// tests' house rate (1,000 sats per gram = 1 sat per mg) hid it: there the two units are the same number. This case
// prices the gram at 1,000,000 sats (1,000 sats per mg) and uses the REAL capital count (no
// g_fnCapitalForChecksTestOverride; security's condition): the escrow of 1,000 COIN is 100,000,000 mg, the book after
// the discount 240,000,000 mg, the deposit-funded slice the whole 50,000,000 mg of deposits, and those deposits mature
// in 100 blocks against a book of ~8,640. The DISCOUNT must be refused for match funding, and HouseMatchFundingOK -
// which the RPC's matchfundingok (rpc/misc.cpp, at tip + 1) and the wallet's pre-check read - must say false.
namespace {
struct S1X9Scope {
    std::function<void(const CHouse&, int, CHouseCapital&)> fnPrev;
    uint64_t nRatePrev;
    explicit S1X9Scope(uint64_t nSatsPerGram)
        : fnPrev(g_fnCapitalForChecksTestOverride), nRatePrev(g_nHouseRateTestOverride)
    {
        g_nHouseRateTestOverride = nSatsPerGram;
        g_fnCapitalForChecksTestOverride = nullptr;   // the real count: escrow sats -> mg at the house's ask
    }
    ~S1X9Scope()
    {
        g_fnCapitalForChecksTestOverride = fnPrev;
        g_nHouseRateTestOverride = nRatePrev;
    }
};
} // namespace

BOOST_AUTO_TEST_CASE(s1x_9_match_funding_values_the_escrow_in_mg)
{
    const uint64_t RATE = 1000000;                           // sats per gram = 1,000 sats per mg
    const CAmount PLEDGE = 1000 * COIN;                      // 100,000,000 mg at RATE
    const uint64_t BOOK = 200000000, DEP = 50000000;         // mg
    struct Run { const char* name; uint32_t nDepositMaturity; bool fExpectOk; };
    const Run runs[] = {{"long deposits (control)", (uint32_t)H + 20000, true},
                        {"short deposits", (uint32_t)H + 100, false}};
    for (const Run& run : runs) {
        Scene s = MakeScene();
        s.house.vPartner[0].amountPledge = PLEDGE;
        s.house.nLoanBookFace = BOOK;
        s.house.SetLoanWtMaturity((unsigned __int128)BOOK * (unsigned __int128)MATURITY);
        s.house.nDepositUnits = DEP;
        s.house.SetDepositWtMaturity((unsigned __int128)DEP * (unsigned __int128)run.nDepositMaturity);
        S1X9Scope scope(RATE);
        {
            CHouseCapital cap;
            BOOST_REQUIRE(HouseCapitalForChecks(s.house, H, 0, cap));
            BOOST_REQUIRE_EQUAL(cap.nEscrowMg, (uint64_t)PLEDGE / (RATE / 1000));   // 100,000,000 mg: not 1 sat per mg
        }

        // The consensus path: DISCOUNT (post-state match funding, validation.cpp's step 22).
        BillDiscount d;
        const CMutableTransaction mtx = MakeDiscount(s, d);
        CValidationState state; CBill billOut; CHouse houseOut; bool fChanged = false;
        const bool fOk = RunOp(s, mtx, state, billOut, houseOut, fChanged);
        if (run.fExpectOk) {
            BOOST_CHECK_MESSAGE(fOk, std::string("S1X-9 ") + run.name + ": refused: " + state.GetRejectReason());
        } else {
            BOOST_CHECK_MESSAGE(!fOk, std::string("S1X-9 ") + run.name + ": a DISCOUNT taking the book to 240,000,000 mg "
                                      "over a 100,000,000 mg escrow, funded by 50,000,000 mg of 100-block deposits, was "
                                      "accepted (match funding compared mg with sats)");
            BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-bill-discount-match-funding");
        }

        // The read the RPC's matchfundingok and the wallet's pre-check make, on the post-discount house.
        CHouse post = s.house;
        post.nLoanBookFace += (uint64_t)FACE;
        post.SetLoanWtMaturity(post.LoanWtMaturity() + (unsigned __int128)(uint64_t)FACE * (unsigned __int128)MATURITY);
        BOOST_CHECK_MESSAGE(HouseMatchFundingOK(post, H) == run.fExpectOk,
                            std::string("S1X-9 ") + run.name + ": HouseMatchFundingOK (the RPC's matchfundingok) said " +
                            (run.fExpectOk ? "false" : "true"));
    }
}


// S1X-25 (testing 2026-11-25; Claude /code-review max run 3 #17; security 11-25: Medium). FAILED_HOUSE_DESIGN A
// (bill.h:58-60): once the owning house is Deferred or Insolvent, a house-held bill's money goes into the house's
// ESCROW, "never to the operator's custody key". Op 11 (HCLAIM_ESCROW) moves the bond there, but it leaves the bill
// DEFAULTED with owner 0 and the custody key still the holder, and RECOURSE refuses only house-held paper (owner != 0)
// and pays the holder key. So the discount seller's recourse, the deficiency, goes to the operator's key, outside the
// noteholders' pot. Fix-agnostic: whether the fix refuses this RECOURSE or routes it to the escrow, a RECOURSE paying
// the custody key after op 11 must not pass.
BOOST_AUTO_TEST_CASE(s1x_25_recourse_after_op_11_never_pays_the_custody_key)
{
    const int nLate = (int)MATURITY + (int)GRACE + 1;
    Scene s = MakeHeldScene();
    BillEndorsement e1;                              // the chain a DISCOUNT leaves: drawer -> seller -> custody
    e1.vchFrom = Pub(s.drawer);
    e1.vchTo = Pub(s.seller);
    e1.nAtHeight = (uint32_t)H - 200;
    s.bill.vEndorsement.insert(s.bill.vEndorsement.begin(), e1);
    s.house.status = HOUSE_STATUS_INSOLVENT;

    {   // op 11 at the failed house: anyone moves the bond into its escrow
        const CMutableTransaction mtx = MakeHClaimEscrow(s);
        CValidationState state; CBill b; CHouse h; bool f = false;
        BOOST_REQUIRE_MESSAGE(RunOp(s, mtx, state, b, h, f, 100000, nLate), "op 11: " + state.GetRejectReason());
        BOOST_REQUIRE_EQUAL(b.status, BILL_STATUS_DEFAULTED);
        BOOST_CHECK_EQUAL(b.nOwnerHouseID, 0U);
        BOOST_CHECK(b.vchHolderPubKey == Pub(s.custody));   // the premise: the operator's custody key is still the holder
        s.bill = b;
        if (f) s.house = h;
    }

    // The discount seller cures the deficiency by RECOURSE. MakeRecourse pays the holder of record: the custody key.
    const CMutableTransaction mtx = MakeRecourse(s, s.seller, FACE - ESCROW_BOND);
    CValidationState state; CBill b; CHouse h; bool f = false;
    const bool fOk = RunOp(s, mtx, state, b, h, f, 100000, nLate);
    BOOST_CHECK_MESSAGE(!fOk, "S1X-25: after op 11 at a failed house, a RECOURSE of the deficiency paying the operator's "
                              "custody key was accepted; the money leaves the noteholders' escrow (FAILED_HOUSE_DESIGN A)");
}

// ===========================================================================
// testing (2026-11-29): S1X-65's master-merge condition (security 11-29): freebankd reuses one HouseCapitalForChecks
// result for both caps at MINT and DISCOUNT. The caps must not move by a single mg. A boundary test that doesn't depend on
// how the code computes them: on 40 random houses on a real clock (stalls and jumps before the bill's life; mixed tranche
// starts across up to three partners, one tail; a merged tranche at the weighted start; a paid protest or suspension end;
// pending swaps and sometimes a live shortfall, so owed > 0; deposits; a reserve-proof till), each cap from an
// independent model:
//   capacity = the ramp (each active partner's tranches in order while within its pledge, the rest from registration;
//              floor(sats x 1000 / A30) mg each, times 2^(clock periods since max(start, protest, suspension end)) up to
//              10000 / nCapitalMinBps);
//   capital cap: N + new + D <= max(capacity - owed, 0);   till cap: N + new <= max(till_mg x 10000 / nTillMinBps - owed, 0).
// N is set so the binding cap leaves exactly P (a valid price) of room; half the houses bind on the till, half on the
// capital. A MINT and a DISCOUNT of exactly P are accepted; P + 1 is refused with the binding cap's reason
// (bad-note-mint-over-cap / -under-reserved; bad-bill-discount-capital-cap / -reserve-cap; the capital check comes first,
// so a tie reads as the capital's). Passes on 99ba92c9 and must pass after the reuse.
// ===========================================================================
BOOST_AUTO_TEST_CASE(s1x65_mint_and_discount_bind_at_the_model_caps)
{
    const auto fnCapPrev = g_fnCapitalForChecksTestOverride;
    const uint64_t nRatePrev = g_nHouseRateTestOverride;
    const bool fClockPrev = g_fClockIsHeightForTests;
    const bool fParamsClockPrev = Params().GetConsensus().fClockIsHeight;
    g_fnCapitalForChecksTestOverride = nullptr;
    g_fClockIsHeightForTests = false;
    UpdateClockIsHeight(false);

    FastRandomContext rng(uint256S("51650003"));
    // The clock: stalls and jumps before the bill's life, exactly one clock block a block over it (H - 300 on), so the
    // bill's tenor and maturity read as the scene's.
    std::vector<int64_t> vActive(H + 1, 0);
    {
        int64_t t = 3000000;
        for (int h = 1; h <= H; h++) {
            const uint32_t r = rng.randrange(100);
            t += h >= H - 300 ? 600 : r < 10 ? 0 : r < 20 ? 300 : r < 80 ? 600 : r < 95 ? 1800 : 600 * (int64_t)(10 + rng.randrange(400));
            vActive[h] = t;
        }
    }
    auto clk = [&](int64_t h) -> int64_t { return h <= 1 ? 0 : vActive[h - 1] / 600; };
    const Consensus::GramParams& gp = Params().GetConsensus().GramAt(H);
    const uint64_t nMaxMultiple = std::max<uint64_t>(1, 10000 / std::max<uint32_t>(1, gp.nCapitalMinBps));
    const int64_t nLapse = (int64_t)gp.nShortfallLapseSecs / 600;
    int nTillBound = 0, nCapitalBound = 0, nDraws = 0;
    for (int k = 0; k < 40; k++) {
        BOOST_REQUIRE_MESSAGE(++nDraws < 2000, "S1X-65 caps: too many redraws (no house with room)");
        Scene sc = MakeScene();
        const uint64_t nAsk = 50000 + rng.randrange(150000);
        g_nHouseRateTestOverride = nAsk;
        CHouse& house = sc.house;
        house.nRegisteredHeight = 1 + (uint32_t)rng.randrange(3000);
        house.nProtestHeight = rng.randrange(3) == 0 ? house.nRegisteredHeight + (uint32_t)rng.randrange(H - 400 - house.nRegisteredHeight) : 0;
        house.nDeferEndedHeight = rng.randrange(4) == 0 ? house.nRegisteredHeight + (uint32_t)rng.randrange(H - 400 - house.nRegisteredHeight) : 0;
        house.vPartner.clear();
        house.vEscrowTranche.clear();
        const int nPartners = 1 + (int)rng.randrange(3);
        for (int i = 0; i < nPartners; i++) {
            HousePartner p;
            if (i == 0) p.vchPubKey = Pub(sc.partner);   // the approver MakeDiscount signs as (index 0)
            else { CKey kk; kk.MakeNewKey(true); p.vchPubKey = Pub(kk); }
            p.status = (i == 2 && rng.randrange(2)) ? HOUSE_PARTNER_TAIL : HOUSE_PARTNER_ACTIVE;
            CAmount sum = 0;
            const int nTr = 1 + (int)rng.randrange(4);
            for (int t = 0; t < nTr; t++) {
                const CAmount a = HOUSE_MIN_PLEDGE + (CAmount)rng.randrange(20 * COIN);
                house.vEscrowTranche.emplace_back((uint32_t)i, a, house.nRegisteredHeight + (uint32_t)rng.randrange(H - 1 - house.nRegisteredHeight));
                sum += a;
            }
            if (i == 0) {   // a merged tranche: two parts under a period apart, at the weighted start rounded up
                const CAmount a1 = HOUSE_MIN_PLEDGE + (CAmount)rng.randrange(10 * COIN), a2 = HOUSE_MIN_PLEDGE + (CAmount)rng.randrange(10 * COIN);
                const uint32_t s1 = house.nRegisteredHeight + (uint32_t)rng.randrange(H - 600 - house.nRegisteredHeight);
                uint32_t s2 = s1 + 1 + (uint32_t)rng.randrange(400);
                while (s2 > s1 + 1 && clk(s2) - clk(s1) >= (int64_t)gp.nRampPeriodBlocks) s2--;
                const unsigned __int128 num = (unsigned __int128)(uint64_t)a1 * s1 + (unsigned __int128)(uint64_t)a2 * s2;
                const unsigned __int128 den = (unsigned __int128)(uint64_t)(a1 + a2);
                house.vEscrowTranche.emplace_back(0u, a1 + a2, (uint32_t)((num + den - 1) / den));
                sum += a1 + a2;
            }
            p.amountPledge = sum + (rng.randrange(2) ? (CAmount)rng.randrange(5 * COIN) : 0);
            house.vPartner.push_back(p);
        }
        for (size_t t = house.vEscrowTranche.size(); t > 1; t--)
            std::swap(house.vEscrowTranche[t - 1], house.vEscrowTranche[rng.randrange(t)]);
        const uint64_t D = rng.randrange(2) ? rng.randrange(10000000) : 0;
        const uint64_t nPending = 1 + rng.randrange(5000000);
        const uint64_t nShortfall = rng.randrange(2) ? 1 + rng.randrange(5000000) : 0;

        // The model's capacity, owed and capital room.
        auto fnMg = [&](CAmount sats) -> uint64_t {
            if (sats <= 0) return 0;
            const unsigned __int128 v = (unsigned __int128)(uint64_t)sats * 1000 / nAsk;
            return v > (unsigned __int128)MAX_MONEY ? (uint64_t)MAX_MONEY : (uint64_t)v;
        };
        auto fnM = [&](uint32_t nStart) -> uint64_t {
            const int64_t c = std::max<int64_t>(nStart, std::max<int64_t>(house.nProtestHeight, house.nDeferEndedHeight));
            const int64_t nSince = H > c ? std::max<int64_t>(0, clk(H) - clk(c)) : 0;
            const int64_t p = gp.nRampPeriodBlocks ? nSince / gp.nRampPeriodBlocks : 63;
            uint64_t m = 1;
            for (int64_t j = 0; j < p && m < nMaxMultiple; j++) m *= 2;
            return std::min(m, nMaxMultiple);
        };
        unsigned __int128 nCap = 0;
        for (size_t i = 0; i < house.vPartner.size(); i++) {
            if (house.vPartner[i].status != HOUSE_PARTNER_ACTIVE) continue;
            CAmount counted = 0;
            for (const CEscrowTranche& tr : house.vEscrowTranche) {
                if (tr.nPartner != i || counted + tr.amount > house.vPartner[i].amountPledge) continue;
                counted += tr.amount;
                nCap += (unsigned __int128)fnMg(tr.amount) * fnM(tr.nStartHeight);
            }
            if (house.vPartner[i].amountPledge > counted)
                nCap += (unsigned __int128)fnMg(house.vPartner[i].amountPledge - counted) * fnM(house.nRegisteredHeight);
        }
        const unsigned __int128 nOwed = (unsigned __int128)nPending + nShortfall;
        const unsigned __int128 nCapRoomAll = nCap > nOwed ? nCap - nOwed : 0;   // N + new + D may reach this
        if (nCapRoomAll <= (unsigned __int128)D + 2) { k--; continue; }   // no room: draw again
        const uint64_t Lc = (uint64_t)(nCapRoomAll - D);                      // N + new may reach this (capital)
        // The till: below the capital's room (till binds) or well above it (capital binds).
        const bool fTillBinds = (k % 2) == 0;
        const uint64_t nTargetLt = fTillBinds ? Lc - 1 - rng.randrange(Lc / 2) : Lc + 1000000 + rng.randrange(Lc);
        const unsigned __int128 nTillMgWant = ((unsigned __int128)nTargetLt + nOwed) * gp.nTillMinBps / 10000 + 1;
        const CAmount nTillSats = (CAmount)std::min<unsigned __int128>(nTillMgWant * nAsk / 1000 + nAsk, (unsigned __int128)MAX_MONEY / 2);
        const unsigned __int128 nTillCapAll = (unsigned __int128)fnMg(nTillSats) * 10000 / gp.nTillMinBps;
        const uint64_t Lt = (uint64_t)(nTillCapAll > nOwed ? nTillCapAll - nOwed : 0);   // N + new may reach this (till)
        const uint64_t L = std::min(Lc, Lt);
        if (L < 2) { k--; continue; }
        const bool fCapitalReason = Lc <= Lt;
        (fCapitalReason ? nCapitalBound : nTillBound)++;
        const uint64_t P = 1 + rng.randrange(std::min<uint64_t>(L, (uint64_t)FACE - 1));
        house.nMintedUnits = L - P;
        house.nDepositUnits = D;
        if (D)   // long deposits (maturing far ahead on the clock the weights use, S1X-63), so the DISCOUNT's post-state
                 // match funding never binds here
            house.SetDepositWtMaturity((unsigned __int128)D * (uint64_t)(clk(H) + 100000));
        sc.coinReserve = Coin(CTxOut(nTillSats, GetScriptForDestination(sc.reserve.GetPubKey().GetID())), H - 500, false, false,
                              false, uint256());
        BOOST_REQUIRE_EQUAL(HouseEffectiveStatus(house, H), HOUSE_STATUS_OPEN);

        CUnitsView units(nullptr);
        for (int h = 1; h <= H; h++) {
            CClockAt at;
            at.nActive = at.nMono = vActive[h];
            units.Put(ClockAtKey((uint32_t)h), at);
        }
        CChainClock clock;
        clock.nHeight = (uint32_t)(H - 1);
        clock.nMonoTime = clock.nActiveTime = vActive[H - 1];
        units.Put(ChainClockKey(), clock);
        units.Put(SwapPendingKey(house.nHouseID), nPending);
        if (nShortfall) {
            CShortfallLedger led;
            led.vEntry.push_back(std::make_pair(clk(H) - 1 - (int64_t)rng.randrange(std::min<int64_t>(100, nLapse / 2)), nShortfall));
            units.Put(ShortfallLedgerKey(house.nHouseID), led);
        }
        UnitsCheckScope scope(&units);
        BOOST_REQUIRE_EQUAL((uint64_t)HouseOwedOutsideNotesMg(house, H), (uint64_t)nOwed);   // the case is what it says

        // DISCOUNT
        auto fnDiscount = [&](uint64_t nPrice) {
            BillDiscount d;
            const CMutableTransaction mtx = MakeDiscount(sc, d, [&](BillDiscount& dd, CMutableTransaction&) {
                dd.amountPrice = (CAmount)nPrice;
                dd.vUnits.assign(1, nPrice);
            });
            CValidationState state; CBill billOut; CHouse houseOut; bool fChanged = false;
            return RunOp(sc, mtx, state, billOut, houseOut, fChanged) ? std::string() : state.GetRejectReason();
        };
        // MINT
        const Resolvers r = MakeResolvers(sc);
        auto fnMint = [&](uint64_t nTotal) {
            NoteMint mint;
            mint.nHouseID = HOUSE_ID;
            mint.vUnits.assign(1, nTotal);
            mint.nAsOfHeight = ASOF;
            mint.vReserveProofs.push_back(MakeReserveProof(sc));
            CMutableTransaction mtx;
            mtx.nVersion = TRANSACTION_NOTE_VERSION;
            mtx.nNoteOp = NOTE_OP_MINT;
            mtx.vin.push_back(CTxIn(COutPoint(GetRandHash(), 0)));
            mtx.vout.push_back(CTxOut(NOTE_DUST_VALUE, NoteScriptForPubKey(Pub(sc.seller))));
            { CDataStream s0(SER_NETWORK, PROTOCOL_VERSION); s0 << mint; mtx.vchNotePayload.assign(s0.begin(), s0.end()); }   // Stage 0 C1
            std::vector<unsigned char> vchSig;
            BOOST_REQUIRE(sc.partner.Sign(NoteMintSigHash(CTransaction(mtx), house.houseID), vchSig));
            mint.vApproverIndex.push_back(0);
            mint.vApproverSig.push_back(vchSig);
            { CDataStream s1(SER_NETWORK, PROTOCOL_VERSION); s1 << mint; mtx.vchNotePayload.assign(s1.begin(), s1.end()); }
            auto fnNoCoin = [](const COutPoint&, Coin&) { return false; };
            CValidationState state; CHouse houseOut; bool fChanged = false;
            return CheckNoteOperation(CTransaction(mtx), state, H, 0, r.getHouse, fnNoCoin, r.getProofCoin, r.getBlockHash,
                                      houseOut, fChanged) ? std::string() : state.GetRejectReason();
        };
        const std::string strCase = strprintf("house %d (%s binds; room %u mg: capital %u, till %u; owed %u; N %u, D %u; A30 %u)",
                                              k, fCapitalReason ? "capital" : "till", P, Lc, Lt, (uint64_t)nOwed,
                                              house.nMintedUnits, D, nAsk);
        std::string got = fnDiscount(P);
        BOOST_CHECK_MESSAGE(got.empty(), "S1X-65 caps: a DISCOUNT exactly at the model's cap was refused " + got + ": " + strCase);
        got = fnDiscount(P + 1);
        BOOST_CHECK_MESSAGE(got == (fCapitalReason ? "bad-bill-discount-capital-cap" : "bad-bill-discount-reserve-cap"),
                            "S1X-65 caps: a DISCOUNT one mg over the model's cap got '" + got + "': " + strCase);
        got = fnMint(P);
        BOOST_CHECK_MESSAGE(got.empty(), "S1X-65 caps: a MINT exactly at the model's cap was refused " + got + ": " + strCase);
        got = fnMint(P + 1);
        BOOST_CHECK_MESSAGE(got == (fCapitalReason ? "bad-note-mint-over-cap" : "bad-note-mint-under-reserved"),
                            "S1X-65 caps: a MINT one mg over the model's cap got '" + got + "': " + strCase);
    }
    BOOST_TEST_MESSAGE(strprintf("S1X-65 caps: 40 houses at the model's caps, %d bound by the till, %d by the capital",
                                 nTillBound, nCapitalBound));
    BOOST_CHECK(nTillBound >= 10 && nCapitalBound >= 10);

    g_fnCapitalForChecksTestOverride = fnCapPrev;
    g_nHouseRateTestOverride = nRatePrev;
    g_fClockIsHeightForTests = fClockPrev;
    UpdateClockIsHeight(fParamsClockPrev);
}

// ===========================================================================
// testing (2026-12-02): FB-13 (testing's row: the unit tests' shared setup emulates the old caps, so no unit test checks
// a mint/discount boundary against Gold B's capital rule at the 30-day highest ask). The spec (README "Capital in sECX",
// GOLD_B §5): "A house's escrow (its partners' pledges) and its till (sECX it proves it controls, by attestation) count
// in grams at its 30-day highest ask." Here the house's rate history is real (ApplyHouseRatePost into the check view, no
// rate override): ask 150,000 sats per gram posted 3,000 blocks (~21 days) before H, cut to 100,000 at H - 2,000 and
// re-posted at H - 10 (fresh). So the 30-day highest ask is 150,000 and the ask in effect 100,000. Capital and clock
// are real too (no capital override; a clock record a block, one clock block each; registration 5,000 blocks back, so
// the ramp is 1x). Two houses:
//   capital binds: escrow 300 COIN = 200,000,000 mg at 150,000 (300,000,000 at the ask in effect); a huge till;
//   till binds:    till 6 COIN = 4,000,000 mg at 150,000, x 10000 / nTillMinBps = 200,000,000 (300,000,000 at the ask
//                  in effect); a huge escrow.
// N is set so the binding cap leaves exactly the DISCOUNT's price of room. A DISCOUNT and a MINT of exactly that are
// accepted; one mg more is refused with the binding cap's reason. A cap valued at the ask in effect would leave
// 100,000,000 mg more room and accept the second. Passes on master 8ae5976e; with the capital helpers' 30-day window
// set to 0 days (the ask in effect; a local mutation, 12-02) all four one-mg-over cases are accepted.
// ===========================================================================
namespace {
// The real rate history, capital count and clock (the unit tests' shared setup pins all three).
struct FB13Scope {
    std::function<void(const CHouse&, int, CHouseCapital&)> fnCapPrev;
    uint64_t nRatePrev;
    bool fClockPrev, fParamsClockPrev;
    FB13Scope()
        : fnCapPrev(g_fnCapitalForChecksTestOverride), nRatePrev(g_nHouseRateTestOverride),
          fClockPrev(g_fClockIsHeightForTests), fParamsClockPrev(Params().GetConsensus().fClockIsHeight)
    {
        g_fnCapitalForChecksTestOverride = nullptr;
        g_nHouseRateTestOverride = 0;
        g_fClockIsHeightForTests = false;
        UpdateClockIsHeight(false);
    }
    ~FB13Scope()
    {
        g_fnCapitalForChecksTestOverride = fnCapPrev;
        g_nHouseRateTestOverride = nRatePrev;
        g_fClockIsHeightForTests = fClockPrev;
        UpdateClockIsHeight(fParamsClockPrev);
    }
};
} // namespace

BOOST_AUTO_TEST_CASE(fb13_caps_count_escrow_and_till_at_the_30_day_highest_ask)
{
    const uint64_t ASK_HIGH = 150000, ASK_NOW = 100000;   // sats per gram
    const uint64_t P = (uint64_t)PRICE;                    // the room left, in mg
    struct Case { const char* name; CAmount nPledge; CAmount nTill; uint64_t nCapMg; bool fCapital; };
    const Case cases[] = {
        {"capital binds", 300 * COIN, 1000 * COIN, 200000000, true},
        {"till binds", 3000 * COIN, 6 * COIN, 200000000, false}};
    for (const Case& c : cases) {
        FB13Scope scope;
        const Consensus::GramParams& gp = Params().GetConsensus().GramAt(H);
        // The case's numbers, from the spec's rule, independent of the code's helpers.
        const uint64_t nEscrowHigh = (uint64_t)c.nPledge * 1000 / ASK_HIGH, nEscrowNow = (uint64_t)c.nPledge * 1000 / ASK_NOW;
        const uint64_t nTillCapHigh = (uint64_t)c.nTill * 1000 / ASK_HIGH * 10000 / gp.nTillMinBps;
        const uint64_t nTillCapNow = (uint64_t)c.nTill * 1000 / ASK_NOW * 10000 / gp.nTillMinBps;
        BOOST_REQUIRE_EQUAL(c.fCapital ? nEscrowHigh : nTillCapHigh, c.nCapMg);
        BOOST_REQUIRE((c.fCapital ? nTillCapHigh : nEscrowHigh) > c.nCapMg + 100000000);   // the other cap is far away
        BOOST_REQUIRE((c.fCapital ? nEscrowNow : nTillCapNow) >= c.nCapMg + 100000000);    // at the ask in effect: more room

        std::vector<int64_t> vActive(H + 1, 0);
        for (int h = 1; h <= H; h++)
            vActive[h] = 3000000 + 600 * (int64_t)h;
        CUnitsView units(nullptr);
        for (int h = 1; h <= H; h++) {
            CClockAt at;
            at.nActive = at.nMono = vActive[h];
            units.Put(ClockAtKey((uint32_t)h), at);
        }
        // The rate history: each post at its block's parent's clock, as ConnectBlock gives it.
        const std::pair<int, std::pair<uint64_t, uint64_t>> posts[] = {
            {H - 3000, {147100, ASK_HIGH}}, {H - 2000, {ASK_NOW, ASK_NOW}}, {H - 10, {ASK_NOW, ASK_NOW}}};
        for (const auto& post : posts) {
            const int h = post.first;
            CChainClock at;
            at.nHeight = (uint32_t)(h - 1);
            at.nMonoTime = at.nActiveTime = vActive[h - 1];
            units.Put(ChainClockKey(), at);
            std::string strReject;
            BOOST_REQUIRE_MESSAGE(ApplyHouseRatePost(units, HOUSE_ID, post.second.first, post.second.second, (uint32_t)h,
                                                     vActive[h - 1], gp, strReject, vActive[h - 1]),
                                  "FB-13: the rate post at " << h << " was refused: " << strReject);
        }
        CChainClock clock;
        clock.nHeight = (uint32_t)(H - 1);
        clock.nMonoTime = clock.nActiveTime = vActive[H - 1];
        units.Put(ChainClockKey(), clock);
        UnitsCheckScope check(&units);
        {
            uint64_t nBid = 0, nAsk = 0, nBidMax = 0, nAskMax = 0;
            BOOST_REQUIRE(HouseRateForChecks(HOUSE_ID, H, nBid, nAsk));
            BOOST_REQUIRE(HouseRateMaxForChecks(HOUSE_ID, H, 30, nBidMax, nAskMax));
            BOOST_REQUIRE_EQUAL(nAsk, ASK_NOW);
            BOOST_REQUIRE_EQUAL(nAskMax, ASK_HIGH);
        }

        Scene sc = MakeScene();
        CHouse& house = sc.house;
        house.vPartner[0].amountPledge = c.nPledge;
        house.nMintedUnits = c.nCapMg - P;
        sc.coinReserve = Coin(CTxOut(c.nTill, GetScriptForDestination(sc.reserve.GetPubKey().GetID())), H - 500, false,
                              false, false, uint256());
        BOOST_REQUIRE_EQUAL(HouseEffectiveStatus(house, H), HOUSE_STATUS_OPEN);

        auto fnDiscount = [&](uint64_t nPrice) {
            BillDiscount d;
            const CMutableTransaction mtx = MakeDiscount(sc, d, [&](BillDiscount& dd, CMutableTransaction&) {
                dd.amountPrice = (CAmount)nPrice;
                dd.vUnits.assign(1, nPrice);
            });
            CValidationState state; CBill billOut; CHouse houseOut; bool fChanged = false;
            return RunOp(sc, mtx, state, billOut, houseOut, fChanged) ? std::string() : state.GetRejectReason();
        };
        const Resolvers r = MakeResolvers(sc);
        auto fnMint = [&](uint64_t nTotal) {
            NoteMint mint;
            mint.nHouseID = HOUSE_ID;
            mint.vUnits.assign(1, nTotal);
            mint.nAsOfHeight = ASOF;
            mint.vReserveProofs.push_back(MakeReserveProof(sc));
            CMutableTransaction mtx;
            mtx.nVersion = TRANSACTION_NOTE_VERSION;
            mtx.nNoteOp = NOTE_OP_MINT;
            mtx.vin.push_back(CTxIn(COutPoint(GetRandHash(), 0)));
            mtx.vout.push_back(CTxOut(NOTE_DUST_VALUE, NoteScriptForPubKey(Pub(sc.seller))));
            { CDataStream s0(SER_NETWORK, PROTOCOL_VERSION); s0 << mint; mtx.vchNotePayload.assign(s0.begin(), s0.end()); }
            std::vector<unsigned char> vchSig;
            BOOST_REQUIRE(sc.partner.Sign(NoteMintSigHash(CTransaction(mtx), house.houseID), vchSig));
            mint.vApproverIndex.push_back(0);
            mint.vApproverSig.push_back(vchSig);
            { CDataStream s1(SER_NETWORK, PROTOCOL_VERSION); s1 << mint; mtx.vchNotePayload.assign(s1.begin(), s1.end()); }
            auto fnNoCoin = [](const COutPoint&, Coin&) { return false; };
            CValidationState state; CHouse houseOut; bool fChanged = false;
            return CheckNoteOperation(CTransaction(mtx), state, H, 0, r.getHouse, fnNoCoin, r.getProofCoin, r.getBlockHash,
                                      houseOut, fChanged) ? std::string() : state.GetRejectReason();
        };
        std::string got = fnDiscount(P);
        BOOST_CHECK_MESSAGE(got.empty(), "FB-13 " << c.name << ": a DISCOUNT exactly at the cap (at the 30-day highest ask) "
                                         "was refused: " << got);
        got = fnDiscount(P + 1);
        BOOST_CHECK_MESSAGE(got == (c.fCapital ? "bad-bill-discount-capital-cap" : "bad-bill-discount-reserve-cap"),
                            "FB-13 " << c.name << ": a DISCOUNT one mg over the cap at the 30-day highest ask got '" << got
                                     << "' (accepted = the cap valued at the ask in effect)");
        got = fnMint(P);
        BOOST_CHECK_MESSAGE(got.empty(), "FB-13 " << c.name << ": a MINT exactly at the cap was refused: " << got);
        got = fnMint(P + 1);
        BOOST_CHECK_MESSAGE(got == (c.fCapital ? "bad-note-mint-over-cap" : "bad-note-mint-under-reserved"),
                            "FB-13 " << c.name << ": a MINT one mg over the cap at the 30-day highest ask got '" << got << "'");
    }
}


// S1X-62: MINT and DISCOUNT prove their till with reserve proofs as of a height, and nothing bounded how old that height
// could be, though ATTEST's is bounded (HOUSE_ATTEST_STALENESS). VerifyReserveProofs is the one place every caller's
// proofs pass, so the bound is checked there: as of at most HOUSE_ATTEST_STALENESS blocks back. No proofs and any coin
// read are needed to reach it (the bound comes before the block-hash and coin reads).
BOOST_AUTO_TEST_CASE(s1x_62_reserve_proofs_refuse_an_as_of_older_than_the_staleness_bound)
{
    const int nHeight = 1000;
    const std::function<bool(const COutPoint&, Coin&)> fnNoCoin = [](const COutPoint&, Coin&) { return false; };
    const std::function<bool(uint32_t, uint256&)> fnHash = [&](uint32_t h, uint256& hash) {
        if (h >= (uint32_t)nHeight) return false;
        hash = uint256S(strprintf("%064x", h + 1));
        return true;
    };
    const std::vector<AttestProof> vNone;
    const std::vector<CTxIn> vin;
    for (const std::string prefix : {std::string("bad-note-mint-reserve"), std::string("bad-bill-discount-reserve")}) {
        for (const bool fMempool : {true, false}) {
            CAmount amount = -1;
            CValidationState ok;
            BOOST_CHECK_MESSAGE(VerifyReserveProofs(uint256(), (uint32_t)(nHeight - HOUSE_ATTEST_STALENESS), vNone, vin,
                                                    nHeight, fnNoCoin, fnHash, amount, ok, prefix, fMempool),
                                prefix << ": as of exactly the bound must pass, got " << ok.GetRejectReason());
            BOOST_CHECK_EQUAL(amount, 0);
            CValidationState stale;
            BOOST_CHECK(!VerifyReserveProofs(uint256(), (uint32_t)(nHeight - HOUSE_ATTEST_STALENESS - 1), vNone, vin,
                                             nHeight, fnNoCoin, fnHash, amount, stale, prefix, fMempool));
            BOOST_CHECK_EQUAL(stale.GetRejectReason(), prefix + "-stale");
            int nDoS = -1;
            stale.IsInvalid(nDoS);
            BOOST_CHECK_EQUAL(nDoS, fMempool ? 0 : 100);   // a timing reject, as ATTEST's
            CValidationState future;   // a future as-of stays the block-hash reject
            BOOST_CHECK(!VerifyReserveProofs(uint256(), (uint32_t)nHeight, vNone, vin, nHeight, fnNoCoin, fnHash, amount,
                                             future, prefix, fMempool));
            BOOST_CHECK_EQUAL(future.GetRejectReason(), prefix + "-asof-unknown");
        }
    }
}

// ===========================================================================
// testing (2026-12-02): S1X-63 (GPT harness run on v1.2.8, G2; security 11-28: Low, upper end, B, live). Match funding (the DISCOUNT's post-state rule) measures what is left of each deposit's and each bill's term
// in BLOCKS (nominal maturity height minus the height now), while deposits and bills mature on the CLOCK
// (TermDeadlineHeight: the term runs in clock blocks from the start). When heights and the clock part, the rule reads
// the wrong remaining term: on a sparse chain a deposit the depositor may already withdraw counts as long funding; on a
// fast chain a deposit with more clock time to run than the bill counts as too short. The fix (OPEN.md, security's
// wording): weighted sums in clock units, sum of p x (ClockAt(start) + term), remaining = sum - P x clock now;
// consensus, so Michael's yes before it is built.
// Fix-agnostic: the deposit is made by a real ORIGINATE at H0 and the book by the real DISCOUNT at H, so both
// accumulators hold whatever units the code keeps. The clock (a non-height clock, as the S1X-65 test installs it):
// one hour a block over heights 50..4500 (the escrow ramp's x2: 26,400 clock blocks), then one clock block a block, and
// over H0..H-300 the case's pace (one, six or a fifth of a clock block a block); one a block over the bill's life.
// The house: escrow 30,000,000 mg (300 COIN at 1,000 sats per mg), deposits 10,000,000 mg, the DISCOUNT's book
// 40,000,000 mg maturing 8,640 clock blocks after H. The slice is 10,000,000 mg, so the DISCOUNT passes match funding
// iff the deposit has at least 8,640 clock blocks left. Each case checks its premise with TermDeadlineHeight, the rule
// the deposit's own WITHDRAW uses. The control passes on master 8ae5976e; "sparse" (master accepts) and "fast" (master
// refuses) FAIL.
// ===========================================================================
namespace {
struct S1X63Scope {
    std::function<void(const CHouse&, int, CHouseCapital&)> fnCapPrev;
    uint64_t nRatePrev;
    bool fClockPrev, fParamsClockPrev;
    explicit S1X63Scope(uint64_t nSatsPerGram)
        : fnCapPrev(g_fnCapitalForChecksTestOverride), nRatePrev(g_nHouseRateTestOverride),
          fClockPrev(g_fClockIsHeightForTests), fParamsClockPrev(Params().GetConsensus().fClockIsHeight)
    {
        g_fnCapitalForChecksTestOverride = nullptr;   // the real capital count
        g_nHouseRateTestOverride = nSatsPerGram;
        g_fClockIsHeightForTests = false;              // the clock records below, not heights
        UpdateClockIsHeight(false);
    }
    ~S1X63Scope()
    {
        g_fnCapitalForChecksTestOverride = fnCapPrev;
        g_nHouseRateTestOverride = nRatePrev;
        g_fClockIsHeightForTests = fClockPrev;
        UpdateClockIsHeight(fParamsClockPrev);
    }
};
} // namespace

BOOST_AUTO_TEST_CASE(s1x_63_match_funding_counts_terms_on_the_clock)
{
    const uint64_t RATE = 1000000;                 // sats per gram = 1,000 sats per mg
    const CAmount PLEDGE = 300 * COIN;             // 30,000,000 mg of escrow at RATE
    const uint64_t DEP = 10000000;                 // mg of deposits
    const int H0 = H - 2500;                       // the ORIGINATE's height
    const int64_t BILL_LEFT = (int64_t)MATURITY - H;   // 8,640: one clock block a block over the bill's life
    struct Case { const char* name; int64_t nPaceSecs; uint32_t nMaturity; bool fWant; };
    const Case cases[] = {
        {"control: one clock block a block, 10,000 left", 600, (uint32_t)H + 10000, true},
        {"sparse: six clock blocks a block; nominally 10,000 left, withdrawable on the clock", 3600, (uint32_t)H + 10000, false},
        {"fast: a fifth of a clock block a block; nominally 8,000 left, 9,760 on the clock", 120, (uint32_t)H + 8000, true}};
    for (const Case& c : cases) {
        S1X63Scope scope(RATE);
        std::vector<int64_t> vActive(H + 1, 0);
        int64_t t = 600;
        for (int h = 1; h <= H; h++) {
            t += h >= 50 && h < 4500 ? 3600 : h > H0 && h < H - 300 ? c.nPaceSecs : 600;
            vActive[h] = t;
        }
        CUnitsView units(nullptr);
        for (int h = 1; h <= H; h++) {
            CClockAt at;
            at.nActive = at.nMono = vActive[h];
            units.Put(ClockAtKey((uint32_t)h), at);
        }
        CChainClock clock;
        clock.nHeight = (uint32_t)(H - 1);
        clock.nMonoTime = clock.nActiveTime = vActive[H - 1];
        units.Put(ChainClockKey(), clock);
        UnitsCheckScope check(&units);

        // The premises, read with the rule each term's own op uses.
        const uint32_t nDepDeadline = TermDeadlineHeight((uint32_t)H0, c.nMaturity, 0, H);
        const uint32_t nBillDeadline = TermDeadlineHeight((uint32_t)H - 100, MATURITY, 0, H);
        BOOST_REQUIRE_EQUAL((int64_t)nBillDeadline - H, BILL_LEFT);
        if (c.fWant)
            BOOST_REQUIRE_MESSAGE((int64_t)nDepDeadline - H >= BILL_LEFT, c.name << ": deposit deadline " << nDepDeadline);
        else
            BOOST_REQUIRE_MESSAGE(nDepDeadline <= (uint32_t)H, c.name << ": the deposit isn't withdrawable at H (" << nDepDeadline << ")");

        // The house: registered at 50 (the ramp's x2 by H0), attested 10 blocks before each op.
        Scene s = MakeScene();
        s.house.vPartner[0].amountPledge = PLEDGE;
        s.house.nRegisteredHeight = 50;
        s.house.nLastAttestHeight = (uint32_t)H0 - 10;
        s.coinReserve = Coin(CTxOut(1000 * COIN, GetScriptForDestination(s.reserve.GetPubKey().GetID())), H - 500, false,
                             false, false, uint256());

        // ORIGINATE at H0: DEP mg maturing at the case's nominal height.
        DepositOriginate org;
        org.nHouseID = HOUSE_ID;
        org.vPrincipal = {DEP};
        org.vRateBps = {500};
        org.vMaturityHeight = {c.nMaturity};
        org.vApproverIndex = {0};
        CMutableTransaction mo;
        mo.nVersion = TRANSACTION_DEPOSIT_VERSION;
        mo.nDepositOp = DEPOSIT_OP_ORIGINATE;
        mo.vin.push_back(CTxIn(COutPoint(uint256S("6301"), 0)));
        mo.vout.push_back(CTxOut(DEPOSIT_DUST_VALUE, DepositScriptForPubKey(Pub(s.stranger))));
        {
            CDataStream s0(SER_NETWORK, PROTOCOL_VERSION);
            s0 << org;
            mo.vchDepositPayload.assign(s0.begin(), s0.end());   // the approvers sign the finished tx (Stage 0 C1)
            std::vector<unsigned char> vchSig;
            BOOST_REQUIRE(s.partner.Sign(DepositOriginateSigHash(CTransaction(mo), s.house.houseID), vchSig));
            org.vApproverSig = {vchSig};
            CDataStream s1(SER_NETWORK, PROTOCOL_VERSION);
            s1 << org;
            mo.vchDepositPayload.assign(s1.begin(), s1.end());
        }
        const CHouse houseBefore = s.house;
        auto fnGetHouse = [&](uint32_t id, CHouse& out) { if (id != HOUSE_ID) return false; out = houseBefore; return true; };
        auto fnNoCoin = [](const COutPoint&, Coin&) { return false; };
        CValidationState stOrg; CHouse houseAfter; bool fOrgChanged = false;
        BOOST_REQUIRE_MESSAGE(CheckDepositOperation(CTransaction(mo), stOrg, H0, fnGetHouse, fnNoCoin, houseAfter, fOrgChanged, false),
                              c.name << ": the ORIGINATE was refused: " << stOrg.GetRejectReason());
        BOOST_REQUIRE(fOrgChanged);
        BOOST_REQUIRE_EQUAL(houseAfter.nDepositUnits, DEP);

        // An ATTEST since (10 blocks before H); then the DISCOUNT at H takes the book to 40,000,000 mg.
        s.house = houseAfter;
        s.house.nLastAttestHeight = (uint32_t)H - 10;
        BOOST_REQUIRE_EQUAL(s.house.nLoanBookFace, 0u);
        BillDiscount d;
        const CMutableTransaction mtx = MakeDiscount(s, d);
        CValidationState state; CBill billOut; CHouse houseOut; bool fChanged = false;
        const bool fOk = RunOp(s, mtx, state, billOut, houseOut, fChanged);
        if (c.fWant) {
            BOOST_CHECK_MESSAGE(fOk, "S1X-63 " << c.name << ": the DISCOUNT was refused (" << state.GetRejectReason()
                                     << "); the deposit has at least the bill's " << BILL_LEFT << " clock blocks to run");
        } else {
            BOOST_CHECK_MESSAGE(!fOk, "S1X-63 " << c.name << ": the DISCOUNT was accepted, funded by a deposit its holder "
                                      "may already withdraw");
            BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-bill-discount-match-funding");
        }
    }
}


// BL2-4 (bills pass 2 #4, Low; Michael 2026-12-21 in the testing session: "yes , fix bl2-4 and 16", before switch-on
// like NT2-3; quoted in gateway docs/testing/ultra/claude-max-bills-run2-triage-2026-12-20.md, last section). The
// binding strips the DISCOUNT link's height and signature (creditbind.cpp Strip(BillDiscount)), and the seller's and
// the quorum's shared digest is taken over the binding (BillDiscountSigHash = CreditTxSigHash), so neither covers them.
// A seller who published one attempt and then rebuilt the DISCOUNT with a new link height (a fee bump) leaves the first
// attempt's (height, signature) pair public. While it is inside BILL_ENDORSE_HEIGHT_SLACK, anyone can paste it into the
// rebuilt one: a new txid made with no key, the same effects, the house's and the seller's unconfirmed children broken,
// and the bill records the old link height.
// The rule this case tests: a pasted link pair must not leave a valid transaction. It failed on master 05304d27 (2
// checks). The fix takes security's shape (12-20): the seller's signature also covers the link's height and signature
// (BillDiscountSellerSigHash), and the binding keeps its strip. So the binding is unchanged and the pasted DISCOUNT is
// refused as bad-bill-discount-seller-sig on both paths.
BOOST_AUTO_TEST_CASE(bl2_4_a_published_link_pasted_into_a_rebuilt_discount_breaks_it)
{
    const Scene s = MakeScene();
    const uint32_t hFirst = (uint32_t)H - 2;   // the first attempt's link height, inside the slack at H

    // The seller's first attempt: link at H - 2. It was published (it reached the pool) and never confirmed.
    BillDiscount dFirst;
    const CMutableTransaction mtxFirst = MakeDiscount(s, dFirst, [&](BillDiscount& d, CMutableTransaction&) {
        d.endorsement.nAtHeight = hFirst;
    });
    // The rebuilt one: a fee bump (another funding coin) and a new link at H; the seller and the house sign it again.
    BillDiscount dRebuilt;
    const CMutableTransaction mtxRebuilt = MakeDiscount(s, dRebuilt, [](BillDiscount& d, CMutableTransaction& mtx) {
        d.endorsement.nAtHeight = (uint32_t)H;
        mtx.vin[1] = CTxIn(COutPoint(uint256S("0003"), 0));
    });
    BOOST_REQUIRE(dFirst.endorsement.vchSig != dRebuilt.endorsement.vchSig);

    // Controls: each is a valid DISCOUNT at H.
    for (const CMutableTransaction* p : {&mtxFirst, &mtxRebuilt}) {
        CValidationState state;
        CBill billOut; CHouse houseOut; bool fChanged = false;
        BOOST_REQUIRE_MESSAGE(RunOp(s, *p, state, billOut, houseOut, fChanged), state.GetRejectReason());
    }

    // A third party, holding no key, pastes the first attempt's published (height, signature) into the rebuilt one.
    BillDiscount dPasted = dRebuilt;
    dPasted.endorsement.nAtHeight = dFirst.endorsement.nAtHeight;
    dPasted.endorsement.vchSig = dFirst.endorsement.vchSig;
    CMutableTransaction mtxPasted = mtxRebuilt;
    SetPayload(mtxPasted, dPasted);
    const CTransaction txRebuilt(mtxRebuilt), txPasted(mtxPasted);
    BOOST_REQUIRE(txPasted.GetHash() != txRebuilt.GetHash());

    // The strip stays, so the binding (and the house's funding signatures over it) doesn't move.
    BOOST_CHECK(CreditBindingHashUncached(txPasted) == CreditBindingHashUncached(txRebuilt));
    const Resolvers r = MakeResolvers(s);
    for (bool fMempool : {false, true}) {
        CValidationState state;
        CBill billOut; CHouse houseOut; bool fChanged = false;
        const bool fAccepted = CheckBillOperation(txPasted, state, H, 100000, r.getBill, r.haveHash, r.getHouse,
                                                  r.getProofCoin, r.getBlockHash, billOut, houseOut, fChanged, fMempool);
        const uint32_t nRecorded = (fAccepted && !billOut.vEndorsement.empty()) ? billOut.vEndorsement.back().nAtHeight : 0;
        BOOST_CHECK_MESSAGE(!fAccepted,
            std::string("BL2-4 (") + (fMempool ? "mempool path" : "block path") + "): the rebuilt DISCOUNT with the "
            "first attempt's link pasted in (no key used) is ACCEPTED under a new txid; the bill records link height " +
            std::to_string(nRecorded) + " (the rebuilt DISCOUNT named " + std::to_string(H) + ")");
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-bill-discount-seller-sig");
    }
}

BOOST_AUTO_TEST_SUITE_END()
