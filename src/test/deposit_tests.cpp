// Copyright (c) 2016 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <deposit.h>
#include <houserate.h>       // RateKeyKey
#include <issued.h>   // CreditHashOutputs
#include <units.h>          // CUnitsView

#include <bill.h>           // BillHashOutputs
#include <coins.h>
#include <house.h>          // BLOCKS_PER_YEAR
#include <note.h>           // v0.2.29: the B3 custody script and demand tag bits
#include <chainparams.h>
#include <consensus/validation.h>
#include <consensus/tx_verify.h>
#include <consensus_ops.h>   // OpStageLast (RULE-A S5)
#include <key.h>
#include <script/standard.h>
#include <streams.h>
#include <test/family_rule_scope.h>
#include <test/test_bitcoin.h>
#include <undo.h>
#include <utilstrencodings.h>
#include <version.h>

#include <functional>

#include <boost/test/unit_test.hpp>
#include <houserate.h>   // CChainClock, CSwapRecord, SwapOpen, SwapSettle (S1X-5)
#include <units.h>       // CUnitsView (S1X-5)
#include <policy/policy.h>   // S1X-15 deposit case

// Contextual deposit-op validator (validation.cpp, external linkage; not in a
// public header). Forward-declared so the ORIGINATE gate can be exercised
// directly, asserting exact reject reasons.
bool CheckDepositOperation(const CTransaction& tx, CValidationState& state, int nHeight,
                           const std::function<bool(uint32_t, CHouse&)>& fnGetHouse,
                           const std::function<bool(const COutPoint&, Coin&)>& fnGetCoin,
                           CHouse& houseOut, bool& fHouseChanged, OpPath path);
// mg -> sats at a price, rounded up (validation_credit.cpp; its header clashes here). BL1-9.
CAmount MgToSats(uint64_t nMg, uint64_t nSatsPerGram);

BOOST_FIXTURE_TEST_SUITE(deposit_tests, CsMainTestingSetup)

// UF4-1 (security 11-23: pin the deposit cases on both paths): a refusal that reads chain state (house status, height,
// the receipt's term) keeps its reason in a block and on the mempool path, scores 100 in a block, and bans no peer on the
// mempool path (a node one block apart sees the house or the clock differently).
static void CheckDepositRefusalScores(const CMutableTransaction& mtx, int nHeight,
                                      const std::function<bool(uint32_t, CHouse&)>& fnGetHouse,
                                      const std::function<bool(const COutPoint&, Coin&)>& fnGetCoin,
                                      const std::string& strReason)
{
    for (const bool fMempool : {false, true}) {
        CValidationState state; CHouse houseOut; bool fChanged = false;
        BOOST_CHECK(!CheckDepositOperation(CTransaction(mtx), state, nHeight, fnGetHouse, fnGetCoin, houseOut, fChanged, fMempool ? OpPath::ATMP : OpPath::BLOCK));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), strReason);
        int nDoS = -1;
        BOOST_CHECK(state.IsInvalid(nDoS));
        BOOST_CHECK_MESSAGE(nDoS == (fMempool ? 0 : 100), strReason << (fMempool ? " on the mempool path" : " in a block")
                                                                 << " scores " << nDoS << " (UF4-1)");
    }
}

static std::vector<unsigned char> FreshPubKey()
{
    CKey key;
    key.MakeNewKey(true);
    CPubKey pub = key.GetPubKey();
    return std::vector<unsigned char>(pub.begin(), pub.end());
}

// A shape-valid ORIGINATE tx: `n` receipts of the given principals.
static CMutableTransaction MakeOriginateTx(uint32_t nHouseID, const std::vector<uint64_t>& vP)
{
    DepositOriginate org;
    org.nHouseID = nHouseID;
    org.vPrincipal = vP;
    for (size_t i = 0; i < vP.size(); i++) {
        org.vRateBps.push_back(500);
        org.vMaturityHeight.push_back(100000 + i);
    }
    org.vApproverIndex.push_back(0);
    org.vApproverSig.push_back(std::vector<unsigned char>(70, 0x30));

    CMutableTransaction mtx;
    mtx.nVersion = TRANSACTION_DEPOSIT_VERSION;
    mtx.nDepositOp = DEPOSIT_OP_ORIGINATE;
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << org;
    mtx.vchDepositPayload = std::vector<unsigned char>(ss.begin(), ss.end());
    mtx.vin.push_back(CTxIn(COutPoint(uint256S("01"), 0)));
    for (size_t i = 0; i < vP.size(); i++)
        mtx.vout.push_back(CTxOut(DEPOSIT_DUST_VALUE, DepositScriptForPubKey(FreshPubKey())));
    return mtx;
}

// An ORIGINATE signed by key as its house's one approver (RULE-A S5: the approvers come before the house's status, so a
// case that reaches the status signs).
static CMutableTransaction SignOriginateAs(CMutableTransaction mtx, const CKey& key, const uint256& houseID)
{
    DepositOriginate org;
    BOOST_REQUIRE(DecodeDepositPayload(mtx.vchDepositPayload, org));
    org.vApproverSig.clear();
    CDataStream s0(SER_NETWORK, PROTOCOL_VERSION);
    s0 << org;
    mtx.vchDepositPayload.assign(s0.begin(), s0.end());   // Stage 0 C1: sign the finished tx
    std::vector<unsigned char> vchSig;
    BOOST_REQUIRE(key.Sign(DepositOriginateSigHash(CTransaction(mtx), houseID), vchSig));
    org.vApproverSig.push_back(vchSig);
    CDataStream s1(SER_NETWORK, PROTOCOL_VERSION);
    s1 << org;
    mtx.vchDepositPayload.assign(s1.begin(), s1.end());
    return mtx;
}

BOOST_AUTO_TEST_CASE(deposit_payload_roundtrip)
{
    DepositOriginate org;
    org.nHouseID = 7;
    org.vPrincipal = {100000, 250000};
    org.vRateBps = {450, 600};
    org.vMaturityHeight = {120000, 130000};
    org.vApproverIndex = {0, 2};
    org.vApproverSig = {std::vector<unsigned char>(70, 0x30), std::vector<unsigned char>(71, 0x31)};
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << org;
    DepositOriginate o2;
    BOOST_CHECK(DecodeDepositPayload(std::vector<unsigned char>(ss.begin(), ss.end()), o2));
    BOOST_CHECK_EQUAL(o2.nHouseID, 7);
    BOOST_CHECK_EQUAL(o2.vPrincipal.size(), 2);
    BOOST_CHECK_EQUAL(o2.vPrincipal[1], 250000);
    BOOST_CHECK_EQUAL(o2.vMaturityHeight[0], 120000);

    DepositTransfer xf;
    xf.nHouseID = 7; xf.nPrincipal = 100000; xf.nRateBps = 450;
    xf.nMaturityHeight = 120000; xf.nOriginationHeight = 5000;
    xf.vchSenderPubKey = FreshPubKey(); xf.vchSenderSig = std::vector<unsigned char>(70, 0x30);
    CDataStream ss2(SER_NETWORK, PROTOCOL_VERSION); ss2 << xf;
    DepositTransfer x2;
    BOOST_CHECK(DecodeDepositPayload(std::vector<unsigned char>(ss2.begin(), ss2.end()), x2));
    BOOST_CHECK_EQUAL(x2.nOriginationHeight, 5000);
    BOOST_CHECK_EQUAL(x2.nMaturityHeight, 120000);

    // Trailing bytes are rejected (canonical encoding).
    std::vector<unsigned char> vbad(ss2.begin(), ss2.end());
    vbad.push_back(0xff);
    DepositTransfer x3;
    BOOST_CHECK(!DecodeDepositPayload(vbad, x3));
}

BOOST_AUTO_TEST_CASE(deposit_sighash_domain_separation)
{
    // Stage 0 C1: the tx-class deposit digests take the whole transaction; each op keeps its own domain.
    CMutableTransaction t;
    t.nVersion = TRANSACTION_DEPOSIT_VERSION;
    t.nDepositOp = DEPOSIT_OP_TRANSFER;
    t.vin.push_back(CTxIn(COutPoint(uint256S("11"), 0)));
    t.vout.push_back(CTxOut(DEPOSIT_DUST_VALUE, CScript() << OP_TRUE));
    const CTransaction tx(t);
    std::vector<uint256> v;
    v.push_back(DepositOriginateSigHash(tx, uint256S("f00d")));
    v.push_back(DepositTransferSigHash(tx));
    v.push_back(DepositWithdrawSigHash(tx));
    v.push_back(DepositClaimSigHash(tx));
    v.push_back(DepositProtestSigHash(tx));
    for (size_t i = 0; i < v.size(); i++)
        for (size_t j = i + 1; j < v.size(); j++)
            BOOST_CHECK(v[i] != v[j]);
    // Sensitive to the inputs and outputs (and, through the binding form, every payload field)
    CMutableTransaction t2 = t;
    t2.vin[0].prevout = COutPoint(uint256S("33"), 0);
    BOOST_CHECK(DepositOriginateSigHash(CTransaction(t2), uint256S("f00d")) != DepositOriginateSigHash(tx, uint256S("f00d")));
    t2 = t;
    t2.vout[0].nValue++;
    BOOST_CHECK(DepositTransferSigHash(CTransaction(t2)) != DepositTransferSigHash(tx));
}

BOOST_AUTO_TEST_CASE(deposit_maturity_interest_math)
{
    // 5% of 1e8 held exactly one year = 5,000,000 (rate = the receipt's own bps).
    BOOST_CHECK_EQUAL(DepositMaturityInterest(100000000ULL, BLOCKS_PER_YEAR, 500), 5000000);
    // Zero principal/blocks/rate -> 0.
    BOOST_CHECK_EQUAL(DepositMaturityInterest(0, BLOCKS_PER_YEAR, 500), 0);
    BOOST_CHECK_EQUAL(DepositMaturityInterest(100000000ULL, 0, 500), 0);
    BOOST_CHECK_EQUAL(DepositMaturityInterest(100000000ULL, BLOCKS_PER_YEAR, 0), 0);
    // Half a year at 5% = 2.5%.
    BOOST_CHECK_EQUAL(DepositMaturityInterest(100000000ULL, BLOCKS_PER_YEAR / 2, 500), 2500000);
    // Pathological huge product is capped at MAX_MONEY (no wrap).
    BOOST_CHECK_EQUAL(DepositMaturityInterest((uint64_t)MAX_MONEY, 4000000000U, 10000), MAX_MONEY);
}

BOOST_AUTO_TEST_CASE(deposit_shape_valid)
{
    CValidationState state;
    BOOST_CHECK(CheckDepositTransactionShape(CTransaction(MakeOriginateTx(1, {100000})), state));
    BOOST_CHECK(CheckDepositTransactionShape(CTransaction(MakeOriginateTx(1, {50000, 150000, 300000})), state));
}

BOOST_AUTO_TEST_CASE(deposit_shape_rejections)
{
    CValidationState state;
    // Unknown op
    {
        CMutableTransaction mtx = MakeOriginateTx(1, {100000});
        mtx.nDepositOp = 9;
        BOOST_CHECK(!CheckDepositTransactionShape(CTransaction(mtx), state));
    }
    // Parallel-array mismatch (rate vector short)
    {
        DepositOriginate org; org.nHouseID = 1;
        org.vPrincipal = {100000, 200000}; org.vRateBps = {500}; org.vMaturityHeight = {120000, 120001};
        org.vApproverIndex = {0}; org.vApproverSig = {std::vector<unsigned char>(70, 0x30)};
        CMutableTransaction mtx; mtx.nVersion = TRANSACTION_DEPOSIT_VERSION; mtx.nDepositOp = DEPOSIT_OP_ORIGINATE;
        CDataStream ss(SER_NETWORK, PROTOCOL_VERSION); ss << org;
        mtx.vchDepositPayload = std::vector<unsigned char>(ss.begin(), ss.end());
        mtx.vin.push_back(CTxIn(COutPoint(uint256S("01"), 0)));
        mtx.vout.push_back(CTxOut(DEPOSIT_DUST_VALUE, DepositScriptForPubKey(FreshPubKey())));
        mtx.vout.push_back(CTxOut(DEPOSIT_DUST_VALUE, DepositScriptForPubKey(FreshPubKey())));
        BOOST_CHECK(!CheckDepositTransactionShape(CTransaction(mtx), state));
    }
    // Zero principal
    {
        CMutableTransaction mtx = MakeOriginateTx(1, {100000});
        DepositOriginate org; org.nHouseID = 1; org.vPrincipal = {0}; org.vRateBps = {500}; org.vMaturityHeight = {120000};
        org.vApproverIndex = {0}; org.vApproverSig = {std::vector<unsigned char>(70, 0x30)};
        CDataStream ss(SER_NETWORK, PROTOCOL_VERSION); ss << org;
        mtx.vchDepositPayload = std::vector<unsigned char>(ss.begin(), ss.end());
        BOOST_CHECK(!CheckDepositTransactionShape(CTransaction(mtx), state));
    }
    // Wrong receipt output value (not dust)
    {
        CMutableTransaction mtx = MakeOriginateTx(1, {100000});
        mtx.vout[0] = CTxOut(DEPOSIT_DUST_VALUE + 1, DepositScriptForPubKey(FreshPubKey()));
        BOOST_CHECK(!CheckDepositTransactionShape(CTransaction(mtx), state));
    }
    // Oversized payload
    {
        CMutableTransaction mtx = MakeOriginateTx(1, {100000});
        mtx.vchDepositPayload = std::vector<unsigned char>(40000, 0x00);
        BOOST_CHECK(!CheckDepositTransactionShape(CTransaction(mtx), state));
    }
}

BOOST_AUTO_TEST_CASE(deposit_coin_tag_roundtrip)
{
    // A receipt coin's fDeposit tag + terms survive coin serialization AND the
    // undo-record serialization (or a reorg-restored receipt loses its terms).
    Coin coin(CTxOut(DEPOSIT_DUST_VALUE, DepositScriptForPubKey(FreshPubKey())), 500, false, false, false, uint256());
    coin.SetDeposit(7, 250000, 450, 120000, 480);

    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << coin;
    Coin c2;
    ss >> c2;
    BOOST_CHECK(c2.fDeposit);
    BOOST_CHECK_EQUAL(c2.nHouseID, 7);
    BOOST_CHECK_EQUAL(c2.nDepositPrincipal, 250000);
    BOOST_CHECK_EQUAL(c2.nDepositRateBps, 450);
    BOOST_CHECK_EQUAL(c2.nDepositMaturityHeight, 120000);
    BOOST_CHECK_EQUAL(c2.nDepositOriginationHeight, 480);

    // Undo-record round-trip (TxInUndoSerializer / Deserializer).
    CTxUndo undo;
    undo.vprevout.push_back(coin);
    CDataStream ssu(SER_NETWORK, PROTOCOL_VERSION);
    ssu << undo;
    CTxUndo u2;
    ssu >> u2;
    BOOST_REQUIRE_EQUAL(u2.vprevout.size(), 1);
    BOOST_CHECK(u2.vprevout[0].fDeposit);
    BOOST_CHECK_EQUAL(u2.vprevout[0].nDepositPrincipal, 250000);
    BOOST_CHECK_EQUAL(u2.vprevout[0].nDepositMaturityHeight, 120000);
    BOOST_CHECK_EQUAL(u2.vprevout[0].nDepositOriginationHeight, 480);
}

BOOST_AUTO_TEST_CASE(deposit_addcoins_self_tags_receipts)
{
    // AddCoins DECODES the v14 payload and tags the receipt outputs from it -
    // no threaded dense id (the note self-tagging model, so connect ==
    // rollforward). ORIGINATE stamps origination = the connect height.
    CMutableTransaction mtx = MakeOriginateTx(9, {100000, 250000});
    const int nHeight = 777;
    CTransaction tx(mtx);

    CCoinsView base;
    CCoinsViewCache cache(&base);
    AddCoins(cache, tx, nHeight);

    const Coin& c0 = cache.AccessCoin(COutPoint(tx.GetHash(), 0));
    const Coin& c1 = cache.AccessCoin(COutPoint(tx.GetHash(), 1));
    BOOST_CHECK(c0.fDeposit);
    BOOST_CHECK_EQUAL(c0.nHouseID, 9);
    BOOST_CHECK_EQUAL(c0.nDepositPrincipal, 100000);
    BOOST_CHECK_EQUAL(c0.nDepositRateBps, 500);
    BOOST_CHECK_EQUAL(c0.nDepositMaturityHeight, 100000);
    BOOST_CHECK_EQUAL(c0.nDepositOriginationHeight, (uint32_t)nHeight);
    BOOST_CHECK(c1.fDeposit);
    BOOST_CHECK_EQUAL(c1.nDepositPrincipal, 250000);
    BOOST_CHECK_EQUAL(c1.nDepositMaturityHeight, 100001);
    // Not a note / escrow.
    BOOST_CHECK(!c0.fNote);
    BOOST_CHECK(!c0.fHouseEscrow);
}

// Add a receipt coin (P2PKH to `holderPub`, house `h`) to the cache and return
// its outpoint.
static COutPoint AddReceipt(CCoinsViewCache& cache, uint32_t h, const std::vector<unsigned char>& holderPub,
                           uint64_t principal, const uint256& txid, uint32_t n = 0)
{
    Coin coin(CTxOut(DEPOSIT_DUST_VALUE, DepositScriptForPubKey(holderPub)), 100, false, false, false, uint256());
    coin.SetDeposit(h, principal, 500, 120000, 50);
    COutPoint op(txid, n);
    cache.AddCoin(op, std::move(coin), false);
    return op;
}

BOOST_AUTO_TEST_CASE(deposit_spend_guard)
{
    CKey keyHolder; keyHolder.MakeNewKey(true);
    const CPubKey pubHolder = keyHolder.GetPubKey();
    std::vector<unsigned char> holderPub(pubHolder.begin(), pubHolder.end());

    // A plain (non-v14) tx cannot spend a receipt coin (drain protection).
    {
        CCoinsView base; CCoinsViewCache cache(&base);
        COutPoint r = AddReceipt(cache, 5, holderPub, 100000, uint256S("aa"));
        CMutableTransaction mtx;
        mtx.vin.push_back(CTxIn(r));
        mtx.vout.push_back(CTxOut(500, DepositScriptForPubKey(FreshPubKey())));
        CValidationState state; CAmount fee = 0;
        BOOST_CHECK(!Consensus::CheckTxInputs(CTransaction(mtx), state, cache, 200, fee));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-txns-spend-deposit-coin");
    }
    // An ORIGINATE (which must spend NO receipt) spending a receipt is rejected.
    {
        CCoinsView base; CCoinsViewCache cache(&base);
        COutPoint r = AddReceipt(cache, 5, holderPub, 100000, uint256S("bb"));
        CMutableTransaction mtx = MakeOriginateTx(5, {100000});
        mtx.vin.clear();
        mtx.vin.push_back(CTxIn(r));
        CValidationState state; CAmount fee = 0;
        BOOST_CHECK(!Consensus::CheckTxInputs(CTransaction(mtx), state, cache, 200, fee));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-txns-spend-deposit-coin");
    }
    // Two receipts of DIFFERENT houses cannot mix in one TRANSFER.
    {
        CCoinsView base; CCoinsViewCache cache(&base);
        COutPoint r1 = AddReceipt(cache, 5, holderPub, 100000, uint256S("cc"), 0);
        COutPoint r2 = AddReceipt(cache, 6, holderPub, 100000, uint256S("dd"), 0);
        DepositTransfer x; x.nHouseID = 5; x.nPrincipal = 100000; x.nRateBps = 500;
        x.nMaturityHeight = 120000; x.nOriginationHeight = 50;
        x.vchSenderPubKey = holderPub; x.vchSenderSig = std::vector<unsigned char>(70, 0x30);
        CMutableTransaction mtx; mtx.nVersion = TRANSACTION_DEPOSIT_VERSION; mtx.nDepositOp = DEPOSIT_OP_TRANSFER;
        CDataStream ss(SER_NETWORK, PROTOCOL_VERSION); ss << x;
        mtx.vchDepositPayload = std::vector<unsigned char>(ss.begin(), ss.end());
        mtx.vin.push_back(CTxIn(r1)); mtx.vin.push_back(CTxIn(r2));
        mtx.vout.push_back(CTxOut(DEPOSIT_DUST_VALUE, DepositScriptForPubKey(FreshPubKey())));
        CValidationState state; CAmount fee = 0;
        BOOST_CHECK(!Consensus::CheckTxInputs(CTransaction(mtx), state, cache, 200, fee));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-deposit-inputs-mixed-house");
    }
    // A receipt spent by a TRANSFER whose declared sender is NOT the holder.
    {
        CCoinsView base; CCoinsViewCache cache(&base);
        COutPoint r = AddReceipt(cache, 5, holderPub, 100000, uint256S("ee"));
        DepositTransfer x; x.nHouseID = 5; x.nPrincipal = 100000; x.nRateBps = 500;
        x.nMaturityHeight = 120000; x.nOriginationHeight = 50;
        x.vchSenderPubKey = FreshPubKey();   // a DIFFERENT key
        x.vchSenderSig = std::vector<unsigned char>(70, 0x30);
        CMutableTransaction mtx; mtx.nVersion = TRANSACTION_DEPOSIT_VERSION; mtx.nDepositOp = DEPOSIT_OP_TRANSFER;
        CDataStream ss(SER_NETWORK, PROTOCOL_VERSION); ss << x;
        mtx.vchDepositPayload = std::vector<unsigned char>(ss.begin(), ss.end());
        mtx.vin.push_back(CTxIn(r));
        mtx.vout.push_back(CTxOut(DEPOSIT_DUST_VALUE, DepositScriptForPubKey(FreshPubKey())));
        CValidationState state; CAmount fee = 0;
        BOOST_CHECK(!Consensus::CheckTxInputs(CTransaction(mtx), state, cache, 200, fee));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-deposit-input-not-holder");
    }
}

// An effectively-Open multi-partner house with ample capital cap.
static CHouse MakeOpenDepositHouse(uint32_t nHouseID)
{
    CHouse house;
    house.nHouseID = nHouseID;
    house.houseID = uint256S("f00d");
    house.nTier = HOUSE_TIER_MULTI_PARTNER;      // lambda = 3.0
    house.nThresholdM = 1;
    house.status = HOUSE_STATUS_OPEN;
    house.nRegisteredHeight = 1000;
    house.nLastAttestHeight = 1000;
    HousePartner p;
    p.vchPubKey = std::vector<unsigned char>(33, 0x02);
    p.amountPledge = 100 * COIN;                 // capital cap = 3 * 100 COIN
    p.status = HOUSE_PARTNER_ACTIVE;
    house.vPartner.Add(p);
    return house;
}

BOOST_AUTO_TEST_CASE(deposit_originate_gate)
{
    auto fnNoCoin = [](const COutPoint&, Coin&) { return false; };

    // Not effectively Open -> refused (a stressed house cannot take deposits).
    {
        CHouse house = MakeOpenDepositHouse(3);
        house.nLastAttestHeight = 2000; house.nStressSinceHeight = 2000;   // Stressed
        CKey keyPartner;
        keyPartner.MakeNewKey(true);
        const CPubKey pubPartner = keyPartner.GetPubKey();
        house.vPartner.Edit(0).vchPubKey.assign(pubPartner.begin(), pubPartner.end());
        auto fnGetHouse = [&](uint32_t id, CHouse& out) { if (id == 3) { out = house; return true; } return false; };
        CMutableTransaction mtx = SignOriginateAs(MakeOriginateTx(3, {100000}), keyPartner, house.houseID);
        CValidationState state; CHouse houseOut; bool fChanged = false;
        BOOST_CHECK(!CheckDepositOperation(CTransaction(mtx), state, 2000, fnGetHouse, fnNoCoin, houseOut, fChanged, OpPath::BLOCK));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-deposit-originate-house-not-open");
        CheckDepositRefusalScores(mtx, 2000, fnGetHouse, fnNoCoin, "bad-deposit-originate-house-not-open");
    }
    // Maturity in the past -> refused (term must be > 0).
    {
        CHouse house = MakeOpenDepositHouse(3);
        auto fnGetHouse = [&](uint32_t id, CHouse& out) { if (id == 3) { out = house; return true; } return false; };
        DepositOriginate org; org.nHouseID = 3; org.vPrincipal = {100000};
        org.vRateBps = {500}; org.vMaturityHeight = {900};   // 900 <= nHeight 1000
        org.vApproverIndex = {0}; org.vApproverSig = {std::vector<unsigned char>(70, 0x30)};
        CMutableTransaction mtx; mtx.nVersion = TRANSACTION_DEPOSIT_VERSION; mtx.nDepositOp = DEPOSIT_OP_ORIGINATE;
        CDataStream ss(SER_NETWORK, PROTOCOL_VERSION); ss << org;
        mtx.vchDepositPayload = std::vector<unsigned char>(ss.begin(), ss.end());
        mtx.vout.push_back(CTxOut(DEPOSIT_DUST_VALUE, DepositScriptForPubKey(FreshPubKey())));
        CValidationState state; CHouse houseOut; bool fChanged = false;
        BOOST_CHECK(!CheckDepositOperation(CTransaction(mtx), state, 1000, fnGetHouse, fnNoCoin, houseOut, fChanged, OpPath::BLOCK));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-deposit-originate-not-future");
        CheckDepositRefusalScores(mtx, 1000, fnGetHouse, fnNoCoin, "bad-deposit-originate-not-future");
    }
    // Over the shared capital cap (N + D + batch > lambda*E) -> refused. The
    // house already has notes + deposits near the cap.
    {
        CHouse house = MakeOpenDepositHouse(3);
        // capital cap = 3 * 100 COIN = 30,000,000,000 units. Fill most of it.
        house.nMintedUnits = 29000000000ULL;
        house.nDepositUnits = 900000000ULL;
        // R5-8: the approvers are checked before the cap, so the batch carries a real approver signature.
        CKey keyPartner;
        keyPartner.MakeNewKey(true);
        const CPubKey pubPartner = keyPartner.GetPubKey();
        house.vPartner.Edit(0).vchPubKey = std::vector<unsigned char>(pubPartner.begin(), pubPartner.end());
        auto fnGetHouse = [&](uint32_t id, CHouse& out) { if (id == 3) { out = house; return true; } return false; };
        // would exceed
        CMutableTransaction mtx = SignOriginateAs(MakeOriginateTx(3, {200000000}), keyPartner, house.houseID);
        CValidationState state; CHouse houseOut; bool fChanged = false;
        BOOST_CHECK(!CheckDepositOperation(CTransaction(mtx), state, 1000, fnGetHouse, fnNoCoin, houseOut, fChanged, OpPath::BLOCK));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-deposit-originate-over-cap");
    }
}

// testing 2026-11-27, R5-8 (s1 Claude max run 5 #8; security 11-27: Medium, family A). Rule A: the fee floor, then
// signatures, then reads that grow with the payload or the house. ORIGINATE runs HouseCapitalForChecks (partners x
// tranches, a clock read per matched tranche: ~8K uncached reads at a 64-partner house) before VerifyHouseApprovers, so
// an ORIGINATE with junk approver signatures makes every node do the capital work for free (refused at DoS 0 in the
// mempool). An ORIGINATE that is both over the cap and badly signed must be refused for its signatures. FAILS while
// the cap is checked first ("bad-deposit-originate-over-cap"). deposit_originate_gate's over-cap case carries the
// same junk signatures and asserts over-cap; it changes with the fix.
BOOST_AUTO_TEST_CASE(r5_8_originate_checks_approvers_before_capital)
{
    auto fnNoCoin = [](const COutPoint&, Coin&) { return false; };
    CHouse house = MakeOpenDepositHouse(3);
    house.nMintedUnits = 29000000000ULL;   // near the capital cap (3 * 100 COIN)
    house.nDepositUnits = 900000000ULL;
    auto fnGetHouse = [&](uint32_t id, CHouse& out) { if (id == 3) { out = house; return true; } return false; };
    CMutableTransaction mtx = MakeOriginateTx(3, {200000000});   // over the cap, junk approver signature
    CValidationState state; CHouse houseOut; bool fChanged = false;
    BOOST_CHECK(!CheckDepositOperation(CTransaction(mtx), state, 1000, fnGetHouse, fnNoCoin, houseOut, fChanged, OpPath::BLOCK));
    BOOST_CHECK_MESSAGE(state.GetRejectReason().find("bad-deposit-originate-approver") == 0,
        "R5-8: an over-cap ORIGINATE with a junk approver signature was refused for '" + state.GetRejectReason() +
        "', so the capital check (the costly read) ran before the signatures (rule A)");
}

BOOST_AUTO_TEST_CASE(deposit_transfer_gate)
{
    CKey keySender; keySender.MakeNewKey(true);
    const CPubKey pubSender = keySender.GetPubKey();   // named - begin()/end() must be ONE object
    std::vector<unsigned char> senderPub(pubSender.begin(), pubSender.end());
    const uint32_t H = 5; const uint64_t P = 100000; const uint32_t R = 500, M = 120000, O = 50;
    const std::vector<unsigned char> destPub = FreshPubKey();   // FIXED, so hashOutputs is stable

    auto build = [&](uint64_t pPayload, uint32_t mPayload, const std::vector<unsigned char>& sig) {
        DepositTransfer x; x.nHouseID = H; x.nPrincipal = pPayload; x.nRateBps = R;
        x.nMaturityHeight = mPayload; x.nOriginationHeight = O;
        x.vchSenderPubKey = senderPub; x.vchSenderSig = sig;
        CMutableTransaction mtx; mtx.nVersion = TRANSACTION_DEPOSIT_VERSION; mtx.nDepositOp = DEPOSIT_OP_TRANSFER;
        CDataStream ss(SER_NETWORK, PROTOCOL_VERSION); ss << x;
        mtx.vchDepositPayload = std::vector<unsigned char>(ss.begin(), ss.end());
        mtx.vin.push_back(CTxIn(COutPoint(uint256S("de"), 0)));
        mtx.vout.push_back(CTxOut(DEPOSIT_DUST_VALUE, DepositScriptForPubKey(destPub)));
        return mtx;
    };

    // The receipt being transferred carries the REAL terms.
    Coin receipt(CTxOut(DEPOSIT_DUST_VALUE, DepositScriptForPubKey(senderPub)), 100, false, false, false, uint256());
    receipt.SetDeposit(H, P, R, M, O);
    auto fnGetCoin = [&](const COutPoint& o, Coin& c) {
        if (o == COutPoint(uint256S("de"), 0)) { c = receipt; return true; } return false;
    };
    auto fnNoHouse = [](uint32_t, CHouse&) { return false; };
    // v0.2.19: a TRANSFER needs its (open) house, for the members-only rule; it fails closed without one
    auto fnOpenHouse = [&](uint32_t id, CHouse& h) { if (id != H) return false; h = CHouse(); h.nHouseID = H; return true; };

    // hashOutputs is over vout only (stable across payload/sig), so sign once.
    CMutableTransaction tmp = build(P, M, std::vector<unsigned char>(70, 0x30));
    const uint256 sighash = DepositTransferSigHash(CTransaction(tmp))   /* Stage 0 C1: sig fields stripped */;
    std::vector<unsigned char> sig; BOOST_REQUIRE(keySender.Sign(sighash, sig));

    // Positive: matching terms + valid sender sig -> accepted, NO house change.
    {
        CMutableTransaction mtx = build(P, M, sig);
        CValidationState state; CHouse houseOut; bool fChanged = true;
        BOOST_CHECK(CheckDepositOperation(CTransaction(mtx), state, 1000, fnOpenHouse, fnGetCoin, houseOut, fChanged, OpPath::BLOCK));
        BOOST_CHECK(!fChanged);   // TRANSFER changes no house state
        // ...and without its house it fails closed (review F3)
        CValidationState state2;
        BOOST_CHECK(!CheckDepositOperation(CTransaction(mtx), state2, 1000, fnNoHouse, fnGetCoin, houseOut, fChanged, OpPath::BLOCK));
        BOOST_CHECK_EQUAL(state2.GetRejectReason(), "bad-deposit-unknown-house");
    }
    // Terms mismatch (payload principal != the receipt's) -> rejected before sig.
    {
        CMutableTransaction mtx = build(P + 1, M, std::vector<unsigned char>(70, 0x30));
        CValidationState state; CHouse houseOut; bool fChanged = false;
        BOOST_CHECK(!CheckDepositOperation(CTransaction(mtx), state, 1000, fnNoHouse, fnGetCoin, houseOut, fChanged, OpPath::BLOCK));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-deposit-transfer-terms-mismatch");
    }
    // Right terms but a bad signature (a different key signed) -> rejected.
    {
        CKey other; other.MakeNewKey(true);
        std::vector<unsigned char> badsig; other.Sign(sighash, badsig);
        CMutableTransaction mtx = build(P, M, badsig);
        CValidationState state; CHouse houseOut; bool fChanged = false;
        BOOST_CHECK(!CheckDepositOperation(CTransaction(mtx), state, 1000, fnNoHouse, fnGetCoin, houseOut, fChanged, OpPath::BLOCK));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-deposit-transfer-sig");
    }
}

BOOST_AUTO_TEST_CASE(deposit_withdraw_gate)
{
    CKey keyHolder; keyHolder.MakeNewKey(true);
    const CPubKey pubH = keyHolder.GetPubKey();
    std::vector<unsigned char> holderPub(pubH.begin(), pubH.end());
    const uint32_t H = 5; const uint64_t P = 100000; const uint32_t R = 500, MAT = 1000, ORIG = 50;

    // The matured receipt being withdrawn.
    Coin receipt(CTxOut(DEPOSIT_DUST_VALUE, DepositScriptForPubKey(holderPub)), 60, false, false, false, uint256());
    receipt.SetDeposit(H, P, R, MAT, ORIG);
    auto fnGetCoin = [&](const COutPoint& o, Coin& c) {
        if (o == COutPoint(uint256S("wd"), 0)) { c = receipt; return true; } return false;
    };

    // A WITHDRAW tx paying `payout` to the holder; signed if `sign`.
    auto build = [&](CAmount payout, const std::vector<unsigned char>& sig) {
        DepositWithdraw wd; wd.nHouseID = H; wd.vchHolderPubKey = holderPub; wd.vchHolderSig = sig;
        CMutableTransaction mtx; mtx.nVersion = TRANSACTION_DEPOSIT_VERSION; mtx.nDepositOp = DEPOSIT_OP_WITHDRAW;
        CDataStream ss(SER_NETWORK, PROTOCOL_VERSION); ss << wd;
        mtx.vchDepositPayload = std::vector<unsigned char>(ss.begin(), ss.end());
        mtx.vin.push_back(CTxIn(COutPoint(uint256S("wd"), 0)));
        mtx.vout.push_back(CTxOut(payout, DepositScriptForPubKey(holderPub)));
        return mtx;
    };

    const int nHeight = 2000;   // matured (>= MAT 1000)
    const uint32_t nBlocks = (uint32_t)nHeight - ORIG;
    const CAmount interest = DepositMaturityInterest(P, nBlocks, R);
    const CAmount due = (CAmount)P + interest;

    // Sign over the exact payout (>= floor).
    CMutableTransaction tmp = build(due, std::vector<unsigned char>(70, 0x30));
    const uint256 sighash = DepositWithdrawSigHash(CTransaction(tmp))   /* Stage 0 C1 */;
    std::vector<unsigned char> sig; BOOST_REQUIRE(keyHolder.Sign(sighash, sig));

    // Positive: Open, matured, paid the floor, valid sig -> accepted, D decremented.
    {
        CHouse house = MakeOpenDepositHouse(H);
        house.nLastAttestHeight = nHeight - 100;   // fresh -> effectively Open at nHeight
        house.nDepositUnits = P;
        house.SetDepositWtMaturity((unsigned __int128)P * MAT);
        auto fnGetHouse = [&](uint32_t id, CHouse& out) { if (id == H) { out = house; return true; } return false; };
        CMutableTransaction mtx = build(due, sig);
        CValidationState state; CHouse houseOut; bool fChanged = false;
        BOOST_CHECK(CheckDepositOperation(CTransaction(mtx), state, nHeight, fnGetHouse, fnGetCoin, houseOut, fChanged, OpPath::BLOCK));
        BOOST_CHECK(fChanged);
        BOOST_CHECK_EQUAL(houseOut.nDepositUnits, 0);
        BOOST_CHECK(houseOut.DepositWtMaturity() == (unsigned __int128)0);
    }
    // Not matured (nHeight < maturity) -> refused.
    {
        CHouse house = MakeOpenDepositHouse(H); house.nDepositUnits = P;
        auto fnGetHouse = [&](uint32_t id, CHouse& out) { if (id == H) { out = house; return true; } return false; };
        CMutableTransaction mtx = build(due, sig);
        CValidationState state; CHouse houseOut; bool fChanged = false;
        BOOST_CHECK(!CheckDepositOperation(CTransaction(mtx), state, 900, fnGetHouse, fnGetCoin, houseOut, fChanged, OpPath::BLOCK));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-deposit-not-matured");
        int nDoS = -1;
        BOOST_CHECK(state.IsInvalid(nDoS) && nDoS == 100);
        // UF4-1: on the mempool path (a saver withdrawing at the first legal block, seen by a node one block behind)
        // the same refusal bans no peer.
        CValidationState statePool;
        BOOST_CHECK(!CheckDepositOperation(CTransaction(mtx), statePool, 900, fnGetHouse, fnGetCoin, houseOut, fChanged, OpPath::ATMP));
        BOOST_CHECK_EQUAL(statePool.GetRejectReason(), "bad-deposit-not-matured");
        nDoS = -1;
        BOOST_CHECK(statePool.IsInvalid(nDoS) && nDoS == 0);
    }
    // House not Open (Stressed) -> refused (junior; queues behind notes).
    {
        CHouse house = MakeOpenDepositHouse(H); house.nDepositUnits = P;
        house.nLastAttestHeight = nHeight; house.nStressSinceHeight = nHeight;   // Stressed
        auto fnGetHouse = [&](uint32_t id, CHouse& out) { if (id == H) { out = house; return true; } return false; };
        CMutableTransaction mtx = build(due, sig);
        CValidationState state; CHouse houseOut; bool fChanged = false;
        BOOST_CHECK(!CheckDepositOperation(CTransaction(mtx), state, nHeight, fnGetHouse, fnGetCoin, houseOut, fChanged, OpPath::BLOCK));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-deposit-withdraw-house-not-open");
        CheckDepositRefusalScores(mtx, nHeight, fnGetHouse, fnGetCoin, "bad-deposit-withdraw-house-not-open");
    }
    // Underpaid (payout below principal + accrued) -> refused (interest is a FLOOR).
    {
        CHouse house = MakeOpenDepositHouse(H); house.nDepositUnits = P;
        house.nLastAttestHeight = nHeight - 100;   // effectively Open
        auto fnGetHouse = [&](uint32_t id, CHouse& out) { if (id == H) { out = house; return true; } return false; };
        // One sat short, signed as paid (RULE-A S5: the holder's signature, over the outputs, comes before the floor).
        const CMutableTransaction mtxShort = build(due - 1, std::vector<unsigned char>(70, 0x30));
        const uint256 sighashShort = DepositWithdrawSigHash(CTransaction(mtxShort));
        std::vector<unsigned char> sigShort;
        BOOST_REQUIRE(keyHolder.Sign(sighashShort, sigShort));
        CMutableTransaction mtx = build(due - 1, sigShort);
        CValidationState state; CHouse houseOut; bool fChanged = false;
        BOOST_CHECK(!CheckDepositOperation(CTransaction(mtx), state, nHeight, fnGetHouse, fnGetCoin, houseOut, fChanged, OpPath::BLOCK));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-deposit-withdraw-underpaid");
    }
}

BOOST_AUTO_TEST_CASE(deposit_claim_gate)
{
    CKey keyHolder; keyHolder.MakeNewKey(true);
    const CPubKey pubH = keyHolder.GetPubKey();
    std::vector<unsigned char> holderPub(pubH.begin(), pubH.end());
    const uint32_t H = 5; const uint64_t P = 100000; const uint32_t R = 500, MAT = 1000, ORIG = 50;
    const uint256 houseID = uint256S("f00d");

    // The receipt being claimed, and an escrow-pot coin to pay from.
    Coin receipt(CTxOut(DEPOSIT_DUST_VALUE, DepositScriptForPubKey(holderPub)), 60, false, false, false, uint256());
    receipt.SetDeposit(H, P, R, MAT, ORIG);
    const COutPoint rOut(uint256S("cl"), 0);
    const COutPoint eOut(uint256S("es"), 0);
    auto makeEscrow = [&](CAmount v) {
        Coin c(CTxOut(v, HouseEscrowScript(houseID)), 40, false, false, false, uint256());
        c.SetHouseEscrow(H);
        return c;
    };

    // CLAIM tx: burn the receipt + spend `escrowVal` of escrow, pay it to holder.
    auto build = [&](CAmount escrowVal, const std::vector<unsigned char>& sig) {
        DepositClaim clm; clm.nHouseID = H; clm.fEscrowChange = 0;
        clm.vchHolderPubKey = holderPub; clm.vchHolderSig = sig;
        CMutableTransaction mtx; mtx.nVersion = TRANSACTION_DEPOSIT_VERSION; mtx.nDepositOp = DEPOSIT_OP_CLAIM;
        CDataStream ss(SER_NETWORK, PROTOCOL_VERSION); ss << clm;
        mtx.vchDepositPayload = std::vector<unsigned char>(ss.begin(), ss.end());
        mtx.vin.push_back(CTxIn(rOut));
        mtx.vin.push_back(CTxIn(eOut));
        mtx.vout.push_back(CTxOut(escrowVal, DepositScriptForPubKey(holderPub)));
        return mtx;
    };

    // An INSOLVENT house with a frozen snapshot: no notes, pot 1e6, one deposit.
    auto insolventHouse = [&]() {
        CHouse h = MakeOpenDepositHouse(H);
        h.houseID = houseID;
        h.status = HOUSE_STATUS_INSOLVENT;      // stored terminal -> effective Insolvent
        h.nInsolventHeight = 900;               // v0.2.28: E for the collect-then-pay gate (the book is empty: open)
        h.nMintedUnits = 0; h.nInsolventUnits = 0;
        h.amountInsolventPot = 1000000;
        h.nInsolventSatsPerGram = 1000;         // gram-notes release: the snapshot's price (1 mg = 1 sat)
        h.nDepositUnits = P; h.nInsolventDepositPrincipal = P;
        h.SetDepositWtMaturity((unsigned __int128)P * MAT);
        return h;
    };

    // Sign over a payout == entitlement (par = principal here, since pot >> par).
    CMutableTransaction tmp = build((CAmount)P, std::vector<unsigned char>(70, 0x30));
    const uint256 sighash = DepositClaimSigHash(CTransaction(tmp))   /* Stage 0 C1 */;
    std::vector<unsigned char> sig; BOOST_REQUIRE(keyHolder.Sign(sighash, sig));

    // Not insolvent -> refused (the subordinated waterfall is only at insolvency).
    {
        CHouse h = MakeOpenDepositHouse(H); h.houseID = houseID; h.nDepositUnits = P;
        auto fnGetHouse = [&](uint32_t id, CHouse& out) { if (id == H) { out = h; return true; } return false; };
        auto fnGetCoin = [&](const COutPoint& o, Coin& c) {
            if (o == rOut) { c = receipt; return true; } if (o == eOut) { c = makeEscrow(P); return true; } return false; };
        CMutableTransaction mtx = build((CAmount)P, sig);
        CValidationState state; CHouse houseOut; bool fChanged = false;
        BOOST_CHECK(!CheckDepositOperation(CTransaction(mtx), state, 1000, fnGetHouse, fnGetCoin, houseOut, fChanged, OpPath::BLOCK));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-deposit-claim-not-insolvent");
        CheckDepositRefusalScores(mtx, 1000, fnGetHouse, fnGetCoin, "bad-deposit-claim-not-insolvent");
    }
    // Positive: insolvent, escrow taken == entitlement, valid sig -> accepted, D-=P.
    {
        CHouse h = insolventHouse();
        auto fnGetHouse = [&](uint32_t id, CHouse& out) { if (id == H) { out = h; return true; } return false; };
        auto fnGetCoin = [&](const COutPoint& o, Coin& c) {
            if (o == rOut) { c = receipt; return true; } if (o == eOut) { c = makeEscrow(P); return true; } return false; };
        CMutableTransaction mtx = build((CAmount)P, sig);
        CValidationState state; CHouse houseOut; bool fChanged = false;
        BOOST_CHECK(CheckDepositOperation(CTransaction(mtx), state, 1000, fnGetHouse, fnGetCoin, houseOut, fChanged, OpPath::BLOCK));
        BOOST_CHECK(fChanged);
        BOOST_CHECK_EQUAL(houseOut.nDepositUnits, 0);
    }
    // Over-entitlement: escrow taken (2*P) exceeds the capped entitlement (P) -> refused.
    {
        CHouse h = insolventHouse();
        auto fnGetHouse = [&](uint32_t id, CHouse& out) { if (id == H) { out = h; return true; } return false; };
        auto fnGetCoin = [&](const COutPoint& o, Coin& c) {
            if (o == rOut) { c = receipt; return true; } if (o == eOut) { c = makeEscrow(2 * (CAmount)P); return true; } return false; };
        // Sign over the larger payout so the sig passes and the entitlement check fires.
        CMutableTransaction t2 = build(2 * (CAmount)P, std::vector<unsigned char>(70, 0x30));
        const uint256 sh2 = DepositClaimSigHash(CTransaction(t2))   /* Stage 0 C1 */;
        std::vector<unsigned char> s2; BOOST_REQUIRE(keyHolder.Sign(sh2, s2));
        CMutableTransaction mtx = build(2 * (CAmount)P, s2);
        CValidationState state; CHouse houseOut; bool fChanged = false;
        BOOST_CHECK(!CheckDepositOperation(CTransaction(mtx), state, 1000, fnGetHouse, fnGetCoin, houseOut, fChanged, OpPath::BLOCK));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-deposit-claim-over-entitlement");
    }
    // v0.2.28 (FAILED_HOUSE_DESIGN.md B, E): collect, then pay - a claim waits while the book has not run off, and
    // none is taken once the house is CLOSEd.
    {
        CHouse h = insolventHouse();
        h.nLoanBookFace = 1000;                 // a bill still in the book; 1000 < E (900) + nCollectWindow
        auto fnGetHouse = [&](uint32_t id, CHouse& out) { if (id == H) { out = h; return true; } return false; };
        auto fnGetCoin = [&](const COutPoint& o, Coin& c) {
            if (o == rOut) { c = receipt; return true; } if (o == eOut) { c = makeEscrow(P); return true; } return false; };
        CMutableTransaction mtx = build((CAmount)P, sig);
        CValidationState state; CHouse houseOut; bool fChanged = false;
        BOOST_CHECK(!CheckDepositOperation(CTransaction(mtx), state, 1000, fnGetHouse, fnGetCoin, houseOut, fChanged, OpPath::BLOCK));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-deposit-claim-collecting");
    }
    {
        CHouse h = insolventHouse();
        if (h.vPartner.empty()) h.vPartner.Add(HousePartner());
        for (size_t i = 0; i < h.vPartner.size(); i++) h.vPartner.Edit(i).status = HOUSE_PARTNER_SETTLED;
        auto fnGetHouse = [&](uint32_t id, CHouse& out) { if (id == H) { out = h; return true; } return false; };
        auto fnGetCoin = [&](const COutPoint& o, Coin& c) {
            if (o == rOut) { c = receipt; return true; } if (o == eOut) { c = makeEscrow(P); return true; } return false; };
        CMutableTransaction mtx = build((CAmount)P, sig);
        CValidationState state; CHouse houseOut; bool fChanged = false;
        BOOST_CHECK(!CheckDepositOperation(CTransaction(mtx), state, 1000, fnGetHouse, fnGetCoin, houseOut, fChanged, OpPath::BLOCK));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-deposit-claim-house-closed");
    }
}

BOOST_AUTO_TEST_CASE(deposit_match_funding_helpers)
{
    CHouse house;
    // No deposits -> WAM 0, match-funding trivially OK.
    BOOST_CHECK_EQUAL(HouseDepositWAM(house, 1000), 0);
    BOOST_CHECK(HouseMatchFundingOK(house, 1000));

    // Two deposits: 100000 @ maturity 5000, 100000 @ maturity 9000.
    // WtMaturity = 100000*5000 + 100000*9000 = 1.4e9; units = 200000;
    // WAM height = 1.4e9 / 200000 = 7000. At h=1000 -> remaining 6000.
    house.nDepositUnits = 200000;
    house.SetDepositWtMaturity((unsigned __int128)100000 * 5000 + (unsigned __int128)100000 * 9000);
    BOOST_CHECK_EQUAL(HouseDepositWAM(house, 1000), 6000);
    BOOST_CHECK_EQUAL(HouseDepositWAM(house, 7000), 0);      // at the average maturity
    BOOST_CHECK_EQUAL(HouseDepositWAM(house, 8000), 0);      // past it -> clamped 0
    // With an EMPTY loan book the slice is 0, so match-funding is satisfied no
    // matter what the deposits look like (B1: D>0 alone never binds).
    BOOST_CHECK_EQUAL(HouseLoanBookSlice(house, 1000), 0);
    BOOST_CHECK(HouseMatchFundingOK(house, 1000));
    BOOST_CHECK(HouseMatchFundingOK(house, 8000));           // even when all matured
}

// ===========================================================================
// v0.2.29 deposit DEMAND / PROTEST / DISCHARGE (FAILED_HOUSE_DESIGN.md D)
// ===========================================================================
namespace {
struct DemandScene {
    CKey key;
    std::vector<unsigned char> pub;
    uint32_t H = 5;
    uint64_t P = 100000;
    uint32_t R = 500, MAT = 1000, ORIG = 50;
    std::vector<unsigned char> payout;
    DemandScene() {
        key.MakeNewKey(true);
        const CPubKey pk = key.GetPubKey();
        pub = std::vector<unsigned char>(pk.begin(), pk.end());
        const CScript sp = DepositScriptForPubKey(pub);
        payout = std::vector<unsigned char>(sp.begin(), sp.end());
    }
    // S1X-53 (Stage 0 C3): the demand id (the receipt "rc":0, the terms, the payout) the custody script carries and
    // the pre-auth signs.
    uint256 DemandId(const std::vector<unsigned char>& vchPayout) const {
        DepositDemand d;
        d.nHouseID = H; d.nPrincipal = P; d.nRateBps = R; d.nMaturityHeight = MAT; d.nOriginationHeight = ORIG;
        d.vchPayoutScript = vchPayout;
        return DepositDemandId(COutPoint(uint256S("rc"), 0), d);
    }
    CScript Custody() const { return NoteDemandCustodyScript(pub, DemandId(payout)); }
    std::vector<unsigned char> PreAuth(const std::vector<unsigned char>& vchPayout) const {
        std::vector<unsigned char> sig;
        BOOST_REQUIRE(key.Sign(DepositPreAuthSigHash(H, P, R, MAT, ORIG, vchPayout, DemandId(vchPayout)), sig));
        return sig;
    }
    Coin Receipt(uint32_t nTag) const {
        Coin c(CTxOut(DEPOSIT_DUST_VALUE, nTag ? Custody() : DepositScriptForPubKey(pub)), 60, false,
               false, false, uint256());
        c.SetDeposit(H, P, R, MAT, ORIG);
        c.nDemandHeight = nTag;
        return c;
    }
};

static std::string RunDeposit(const CMutableTransaction& mtx, int nHeight, const CHouse& house, const Coin& receipt,
                              CHouse* pOut = nullptr, bool* pfChanged = nullptr)
{
    const COutPoint rOut(uint256S("rc"), 0);
    auto fnGetHouse = [&](uint32_t id, CHouse& out) { if (id == house.nHouseID) { out = house; return true; } return false; };
    auto fnGetCoin = [&](const COutPoint& o, Coin& c) { if (o == rOut) { c = receipt; return true; } return false; };
    CValidationState state; CHouse houseOut; bool fChanged = false;
    const bool f = CheckDepositOperation(CTransaction(mtx), state, nHeight, fnGetHouse, fnGetCoin, houseOut, fChanged, OpPath::BLOCK);
    if (pOut) *pOut = houseOut;
    if (pfChanged) *pfChanged = fChanged;
    return f ? std::string("OK") : state.GetRejectReason();
}

/** What a DISCHARGE's output carries on top of its floor at nHeight: from the family rules' switch the receipt's own
 *  sats (R6-G part 2), below it nothing. The floors these tests name are what the entry counts toward its floor. */
static CAmount ReceiptSatsAt(int nHeight, const Coin& receipt)
{
    return Params().GetConsensus().FamilyRulesOn(nHeight) ? receipt.out.nValue : 0;
}

static CMutableTransaction MakeDemandTx(const DemandScene& sc, const std::vector<unsigned char>& vchPayout,
                                        const std::vector<unsigned char>& vchPreAuth, const CScript& scriptOut)
{
    DepositDemand d;
    d.nHouseID = sc.H; d.nPrincipal = sc.P; d.nRateBps = sc.R; d.nMaturityHeight = sc.MAT; d.nOriginationHeight = sc.ORIG;
    d.vchHolderPubKey = sc.pub; d.vchPayoutScript = vchPayout; d.vchPreAuthSig = vchPreAuth;
    CMutableTransaction mtx; mtx.nVersion = TRANSACTION_DEPOSIT_VERSION; mtx.nDepositOp = DEPOSIT_OP_DEMAND;
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION); ss << d;
    mtx.vchDepositPayload = std::vector<unsigned char>(ss.begin(), ss.end());
    mtx.vin.push_back(CTxIn(COutPoint(uint256S("rc"), 0)));
    mtx.vout.push_back(CTxOut(DEPOSIT_DUST_VALUE, scriptOut));
    return mtx;
}

static CMutableTransaction MakeProtestTx(const DemandScene& sc, uint32_t nTag, const CHouse& h,
                                        const std::vector<unsigned char>& vchPreAuth,
                                        const std::vector<unsigned char>& vchPayout = {},
                                        const CScript& scriptCustody = CScript())
{
    DepositProtest pr;
    pr.nHouseID = sc.H; pr.nPrincipal = sc.P; pr.nRateBps = sc.R; pr.nMaturityHeight = sc.MAT;
    pr.nOriginationHeight = sc.ORIG; pr.nDemandTag = nTag; pr.vchHolderPubKey = sc.pub;
    pr.nPrevProtestOpen = h.nProtestOpen; pr.nPrevProtestHeight = h.nProtestHeight;
    pr.nPrevProtestDemandHeight = h.nProtestDemandHeight;
    pr.vchPayoutScript = vchPayout.empty() ? sc.payout : vchPayout; pr.vchPreAuthSig = vchPreAuth;
    CMutableTransaction mtx; mtx.nVersion = TRANSACTION_DEPOSIT_VERSION; mtx.nDepositOp = DEPOSIT_OP_PROTEST;
    mtx.vin.push_back(CTxIn(COutPoint(uint256S("rc"), 0)));
    mtx.vout.push_back(CTxOut(DEPOSIT_DUST_VALUE, scriptCustody.empty() ? sc.Custody() : scriptCustody));
    { CDataStream s0(SER_NETWORK, PROTOCOL_VERSION); s0 << pr; mtx.vchDepositPayload.assign(s0.begin(), s0.end()); }
    BOOST_REQUIRE(sc.key.Sign(DepositProtestSigHash(CTransaction(mtx)), pr.vchHolderSig));   // Stage 0 C1
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION); ss << pr;
    mtx.vchDepositPayload = std::vector<unsigned char>(ss.begin(), ss.end());
    return mtx;
}

static CMutableTransaction MakeDischargeTx(const DemandScene& sc, const CHouse& h, CAmount amount,
                                          const std::vector<unsigned char>& vchPreAuth, const CScript& scriptPay,
                                          const std::vector<unsigned char>& vchPayout = {})
{
    DepositDischarge dc;
    dc.nHouseID = sc.H;
    DepositDischargeEntry e;
    e.vchHolderPubKey = sc.pub; e.vchPayoutScript = vchPayout.empty() ? sc.payout : vchPayout;
    e.vchPreAuthSig = vchPreAuth;
    dc.vEntries.push_back(e);
    dc.nPrevProtestOpen = h.nProtestOpen;
    CMutableTransaction mtx; mtx.nVersion = TRANSACTION_DEPOSIT_VERSION; mtx.nDepositOp = DEPOSIT_OP_DISCHARGE;
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION); ss << dc;
    mtx.vchDepositPayload = std::vector<unsigned char>(ss.begin(), ss.end());
    mtx.vin.push_back(CTxIn(COutPoint(uint256S("rc"), 0)));
    mtx.vin.push_back(CTxIn(COutPoint(uint256S("ff"), 0)));   // the payer's funding
    mtx.vout.push_back(CTxOut(amount, scriptPay));
    return mtx;
}
} // namespace

BOOST_AUTO_TEST_CASE(deposit_demand_gate)
{
    const DemandScene sc;
    CHouse house = MakeOpenDepositHouse(sc.H);
    house.nDepositUnits = sc.P;
    const Coin plain = sc.Receipt(0);
    const CScript custody = sc.Custody();
    const std::vector<unsigned char> preauth = sc.PreAuth(sc.payout);
    CHouse out;
    bool fChanged = true;
    BOOST_CHECK_EQUAL(RunDeposit(MakeDemandTx(sc, sc.payout, preauth, custody), 1100, house, plain, &out, &fChanged), "OK");
    BOOST_CHECK(!fChanged);   // no house state, no house slot: the demand lives on the coin
    BOOST_CHECK_EQUAL(RunDeposit(MakeDemandTx(sc, sc.payout, preauth, custody), 999, house, plain), "bad-deposit-demand-early");
    CHouse hDeferred = house;
    hDeferred.nDeferInvokedHeight = 1050; hDeferred.nLastAttestHeight = 1090;
    BOOST_CHECK_EQUAL(RunDeposit(MakeDemandTx(sc, sc.payout, preauth, custody), 1100, hDeferred, plain),
                      "bad-deposit-demand-house-status");
    const CScript escrow = HouseEscrowScript(house.houseID);
    const std::vector<unsigned char> vEscrow(escrow.begin(), escrow.end());
    BOOST_CHECK_EQUAL(RunDeposit(MakeDemandTx(sc, vEscrow, sc.PreAuth(vEscrow), custody), 1100, house, plain),
                      "bad-deposit-demand-payout-script");
    BOOST_CHECK_EQUAL(RunDeposit(MakeDemandTx(sc, sc.payout, preauth, NoteDemandCustodyScript(FreshPubKey(), sc.DemandId(sc.payout))), 1100, house, plain),
                      "bad-deposit-demand-custody-script");
    const CScript other = DepositScriptForPubKey(FreshPubKey());
    BOOST_CHECK_EQUAL(RunDeposit(MakeDemandTx(sc, sc.payout, sc.PreAuth(std::vector<unsigned char>(other.begin(), other.end())),
                      custody), 1100, house, plain), "bad-deposit-demand-preauth-sig");
}

BOOST_AUTO_TEST_CASE(deposit_protest_gate)
{
    const DemandScene sc;
    CHouse house = MakeOpenDepositHouse(sc.H);
    house.nDepositUnits = sc.P;
    const uint32_t nTag = 1100 | NOTE_DEMAND_PREAUTH_BIT;
    const Coin demanded = sc.Receipt(nTag);
    const std::vector<unsigned char> preauth = sc.PreAuth(sc.payout);
    const int nAt = 1100 + (int)Params().GetConsensus().nDemandWindow;
    house.nLastAttestHeight = (uint32_t)nAt - 5;   // Open at the protest
    CHouse out;
    BOOST_CHECK_EQUAL(RunDeposit(MakeProtestTx(sc, nTag, house, preauth), nAt, house, demanded, &out), "OK");
    BOOST_CHECK_EQUAL(out.nProtestOpen, 1U);
    BOOST_CHECK_EQUAL(out.nProtestHeight, (uint32_t)nAt);
    BOOST_CHECK_EQUAL(out.nProtestDemandHeight, 1100U);
    BOOST_CHECK(HouseEffectiveStatus(out, nAt) == HOUSE_STATUS_STRESSED);   // the protest stresses the house
    BOOST_CHECK_EQUAL(RunDeposit(MakeProtestTx(sc, nTag, house, preauth), nAt - 1, house, demanded),
                      "bad-deposit-protest-early");
    CHouse hStale = house; hStale.nProtestOpen = 3;
    BOOST_CHECK_EQUAL(RunDeposit(MakeProtestTx(sc, nTag, house, preauth), nAt, hStale, demanded), "bad-deposit-protest-prior");
    const CScript other = DepositScriptForPubKey(FreshPubKey());
    BOOST_CHECK_EQUAL(RunDeposit(MakeProtestTx(sc, nTag, house, sc.PreAuth(std::vector<unsigned char>(other.begin(), other.end()))),
                      nAt, house, demanded), "bad-deposit-protest-preauth-sig");
    CHouse hDeferred = house; hDeferred.nDeferInvokedHeight = (uint32_t)nAt - 50;
    BOOST_CHECK_EQUAL(RunDeposit(MakeProtestTx(sc, nTag, hDeferred, preauth), nAt, hDeferred, demanded),
                      "bad-deposit-protest-house-status");
    // A demand tag with no height (the mempool view's) can never be protested.
    BOOST_CHECK_EQUAL(RunDeposit(MakeProtestTx(sc, NOTE_DEMAND_PREAUTH_BIT, house, preauth), nAt, house,
                      sc.Receipt(NOTE_DEMAND_PREAUTH_BIT)), "bad-deposit-protest-no-demand-height");
}

// freebankd (2026-12-19), NT3-1's deposit form. A house whose last protest episode began at P0 and ended at E (every
// protest paid): a receipt whose week ran out by E is a claim of that episode, so its protest continues it (no no-cure,
// the cure still from P0); one whose week ran out after E starts a fresh episode, which inside the cure spacing finds no
// cure. Once the first cure has run, the owed one takes the fresh-episode rule (no cure inside the spacing, dated from
// its next block; past the spacing a fresh cure), as before the fix.
BOOST_AUTO_TEST_CASE(nt3_1_deposit_protest_continues_the_episode_its_lapse_belongs_to)
{
    const DemandScene sc;
    const uint32_t W = Params().GetConsensus().nDemandWindow;
    const uint32_t D = 1100, P0 = D + W + 2, E = P0 + 3;
    const std::vector<unsigned char> preauth = sc.PreAuth(sc.payout);
    CHouse house = MakeOpenDepositHouse(sc.H);
    house.nDepositUnits = sc.P;
    house.nProtestHeight = P0;
    house.nProtestDemandHeight = D;
    house.nEpisodeEndHeight = E;
    const int nAt = (int)E + 2;
    house.nLastAttestHeight = (uint32_t)nAt - 5;   // Open at the protest
    BOOST_REQUIRE(HouseEffectiveStatus(house, nAt) == HOUSE_STATUS_OPEN);

    const uint32_t nTagOwed = D | NOTE_DEMAND_PREAUTH_BIT;   // its week ran out at D + W <= E
    CHouse out;
    BOOST_REQUIRE_EQUAL(RunDeposit(MakeProtestTx(sc, nTagOwed, house, preauth), nAt, house, sc.Receipt(nTagOwed), &out), "OK");
    BOOST_CHECK_EQUAL(out.nNoCureHeight, 0U);
    BOOST_CHECK_EQUAL(out.nProtestOpen, 1U);
    BOOST_CHECK_EQUAL(out.nProtestHeight, P0);
    BOOST_CHECK(HouseEffectiveStatus(out, nAt + 1) == HOUSE_STATUS_STRESSED);
    const uint32_t nCureEnd = P0 + HOUSE_STRESSED_WINDOW;   // unpaid, insolvent at the cure's end, after the protest
    BOOST_CHECK_EQUAL(HouseInsolventSince(out, (int)nCureEnd + 1), nCureEnd);
    BOOST_CHECK_GT(nCureEnd, (uint32_t)nAt);

    // The same receipt protested once that cure has run: the fresh-episode rule (no cure inside the spacing), dated
    // from the protest's next block, not back to the cure's end.
    {
        CHouse houseRun = house;
        houseRun.nLastAttestHeight = nCureEnd - 5;
        CHouse outRun;
        BOOST_REQUIRE_EQUAL(RunDeposit(MakeProtestTx(sc, nTagOwed, houseRun, preauth), (int)nCureEnd, houseRun,
                                       sc.Receipt(nTagOwed), &outRun), "OK");
        BOOST_CHECK_EQUAL(outRun.nNoCureHeight, nCureEnd + 1);
        BOOST_CHECK_EQUAL(HouseInsolventSince(outRun, (int)nCureEnd + 1), nCureEnd + 1);
    }

    const uint32_t D2 = E - W + 1;                            // its week ran out at E + 1: after the end
    const uint32_t nTagLate = D2 | NOTE_DEMAND_PREAUTH_BIT;
    CHouse outLate;
    BOOST_REQUIRE_EQUAL(RunDeposit(MakeProtestTx(sc, nTagLate, house, preauth), nAt, house, sc.Receipt(nTagLate), &outLate),
                        "OK");
    BOOST_CHECK_EQUAL(outLate.nNoCureHeight, (uint32_t)nAt + 1);
    BOOST_CHECK_EQUAL(outLate.nProtestHeight, (uint32_t)nAt);
    BOOST_CHECK(HouseEffectiveStatus(outLate, nAt + 1) == HOUSE_STATUS_INSOLVENT);

    // The owed receipt protested past the cure spacing: a fresh episode with its own cure, as before the fix.
    const int nFar = (int)E + (int)HOUSE_CURE_SPACING_BLOCKS;
    CHouse houseFar = house;
    houseFar.nLastAttestHeight = (uint32_t)nFar - 5;
    CHouse outFar;
    BOOST_REQUIRE_EQUAL(RunDeposit(MakeProtestTx(sc, nTagOwed, houseFar, preauth), nFar, houseFar, sc.Receipt(nTagOwed),
                                   &outFar), "OK");
    BOOST_CHECK_EQUAL(outFar.nNoCureHeight, 0U);
    BOOST_CHECK_EQUAL(outFar.nProtestHeight, (uint32_t)nFar);
    BOOST_CHECK(HouseEffectiveStatus(outFar, nFar + 1) == HOUSE_STATUS_STRESSED);
}

// freebankd (2026-12-19), NT3-2's fix, the deposit form: a receipt discharge carrying the house's authorisation must
// name the house's rate key as of the block's start and carry its signature over the whole transaction.
BOOST_AUTO_TEST_CASE(nt3_2_a_deposit_discharges_house_authorisation_is_the_rate_key)
{
    const DemandScene sc;
    CHouse house = MakeOpenDepositHouse(sc.H);
    house.nDepositUnits = sc.P;
    house.SetDepositWtMaturity((unsigned __int128)sc.P * sc.MAT);
    const std::vector<unsigned char> preauth = sc.PreAuth(sc.payout);
    const CScript scriptPay(sc.payout.begin(), sc.payout.end());
    const int nAt = 1100;
    const CAmount due = (CAmount)sc.P + DepositMaturityInterest(sc.P, (uint32_t)nAt - sc.ORIG, sc.R);
    const Coin demanded = sc.Receipt(1000 | NOTE_DEMAND_PREAUTH_BIT);
    CKey keyRate, keyOther;
    keyRate.MakeNewKey(true);
    keyOther.MakeNewKey(true);
    const CPubKey pubRate = keyRate.GetPubKey(), pubOther = keyOther.GetPubKey();
    const std::vector<unsigned char> vchRate(pubRate.begin(), pubRate.end()), vchOther(pubOther.begin(), pubOther.end());
    const CMutableTransaction base = MakeDischargeTx(sc, house, due, preauth, scriptPay);
    auto authed = [&](const std::vector<unsigned char>& vchNamed, const CKey& keySigns, bool fSignOther) {
        DepositDischarge dc;
        BOOST_REQUIRE(DecodeDepositPayload(base.vchDepositPayload, dc));
        dc.vchHousePubKey = vchNamed;
        CMutableTransaction m = base;
        { CDataStream ss(SER_NETWORK, PROTOCOL_VERSION); ss << dc; m.vchDepositPayload.assign(ss.begin(), ss.end()); }
        CMutableTransaction mSigned = m;
        if (fSignOther)
            mSigned.nLockTime = 7;
        BOOST_REQUIRE(keySigns.Sign(DepositDischargeHouseSigHash(CTransaction(mSigned), house.houseID), dc.vchHouseSig));
        { CDataStream ss(SER_NETWORK, PROTOCOL_VERSION); ss << dc; m.vchDepositPayload.assign(ss.begin(), ss.end()); }
        return m;
    };
    auto run = [&](const CMutableTransaction& m, bool fHouseHasKey) {
        CUnitsView units(nullptr);
        if (fHouseHasKey)
            units.Put(RateKeyKey(sc.H), vchRate);
        ReadViewScope scope(&units);
        return RunDeposit(m, nAt, house, demanded);
    };
    BOOST_CHECK_EQUAL(run(base, true), "OK");
    BOOST_CHECK_EQUAL(run(authed(vchRate, keyRate, false), true), "OK");
    BOOST_CHECK_EQUAL(run(authed(vchOther, keyOther, false), true), "bad-deposit-discharge-house-key");
    BOOST_CHECK_EQUAL(run(authed(vchRate, keyOther, false), true), "bad-deposit-discharge-house-auth");
    BOOST_CHECK_EQUAL(run(authed(vchRate, keyRate, true), true), "bad-deposit-discharge-house-auth");
    BOOST_CHECK_EQUAL(run(authed(vchRate, keyRate, false), false), "bad-deposit-discharge-house-key");
}

BOOST_AUTO_TEST_CASE(deposit_discharge_gate)
{
    const DemandScene sc;
    CHouse house = MakeOpenDepositHouse(sc.H);
    house.nDepositUnits = sc.P;
    house.SetDepositWtMaturity((unsigned __int128)sc.P * sc.MAT);
    const std::vector<unsigned char> preauth = sc.PreAuth(sc.payout);
    const CScript scriptPay(sc.payout.begin(), sc.payout.end());
    const int nAt = 1100;
    const CAmount due = (CAmount)sc.P + DepositMaturityInterest(sc.P, (uint32_t)nAt - sc.ORIG, sc.R);
    {
        CHouse out;
        BOOST_CHECK_EQUAL(RunDeposit(MakeDischargeTx(sc, house, due, preauth, scriptPay), nAt, house,
                          sc.Receipt(1000 | NOTE_DEMAND_PREAUTH_BIT), &out), "OK");
        BOOST_CHECK_EQUAL(out.nDepositUnits, 0U);
        BOOST_CHECK(out.DepositWtMaturity() == 0);
    }
    // A protested receipt paid: one fewer open protest.
    {
        CHouse h = house; h.nProtestOpen = 1; h.nProtestHeight = 1090;
        CHouse out;
        BOOST_CHECK_EQUAL(RunDeposit(MakeDischargeTx(sc, h, due, preauth, scriptPay), nAt, h,
                          sc.Receipt(1000 | NOTE_DEMAND_PREAUTH_BIT | NOTE_DEMAND_PROTESTED_BIT), &out), "OK");
        BOOST_CHECK_EQUAL(out.nProtestOpen, 0U);
    }
    const Coin demanded = sc.Receipt(1000 | NOTE_DEMAND_PREAUTH_BIT);
    BOOST_CHECK_EQUAL(RunDeposit(MakeDischargeTx(sc, house, due - 1, preauth, scriptPay), nAt, house, demanded),
                      "bad-deposit-discharge-underpaid");
    BOOST_CHECK_EQUAL(RunDeposit(MakeDischargeTx(sc, house, due, preauth, DepositScriptForPubKey(FreshPubKey())), nAt, house,
                      demanded), "bad-deposit-discharge-underpaid");
    const CScript other = DepositScriptForPubKey(FreshPubKey());
    BOOST_CHECK_EQUAL(RunDeposit(MakeDischargeTx(sc, house, due, sc.PreAuth(std::vector<unsigned char>(other.begin(), other.end())),
                      scriptPay), nAt, house, demanded), "bad-deposit-discharge-preauth-sig");
    CHouse hStale = house; hStale.nProtestOpen = 2;
    BOOST_CHECK_EQUAL(RunDeposit(MakeDischargeTx(sc, house, due, preauth, scriptPay), nAt, hStale, demanded),
                      "bad-deposit-discharge-prior");
    // Suspended: deposits stay junior to the noteholders it has stopped paying.
    CHouse hDeferred = house; hDeferred.nDeferInvokedHeight = 1050; hDeferred.nLastAttestHeight = 1090;
    BOOST_CHECK_EQUAL(RunDeposit(MakeDischargeTx(sc, hDeferred, due, preauth, scriptPay), nAt, hDeferred, demanded),
                      "bad-deposit-discharge-house-status");
    BOOST_CHECK_EQUAL(RunDeposit(MakeDischargeTx(sc, house, due, preauth, scriptPay), nAt, house, sc.Receipt(0)),
                      "bad-deposit-discharge-no-receipt");
}

BOOST_AUTO_TEST_CASE(deposit_demand_input_layer)
{
    const DemandScene sc;
    auto inputs = [&](const CMutableTransaction& mtx, const Coin& receipt) {
        CCoinsView base; CCoinsViewCache cache(&base);
        cache.AddCoin(COutPoint(uint256S("rc"), 0), Coin(receipt), false);
        cache.AddCoin(COutPoint(uint256S("ff"), 0),
                      Coin(CTxOut(10 * COIN, DepositScriptForPubKey(FreshPubKey())), 60, false, false, false, uint256()), false);
        CValidationState state; CAmount fee = 0;
        if (Consensus::CheckTxInputs(CTransaction(mtx), state, cache, 2000, fee))
            return std::string("OK");
        return state.GetRejectReason();
    };
    const uint32_t nTag = 1100 | NOTE_DEMAND_PREAUTH_BIT;
    const std::vector<unsigned char> preauth = sc.PreAuth(sc.payout);
    CHouse house = MakeOpenDepositHouse(sc.H);
    // A demanded receipt leaves only by PROTEST / DISCHARGE / CLAIM; a plain one never by those first two.
    {
        DepositTransfer x; x.nHouseID = sc.H; x.nPrincipal = sc.P; x.nRateBps = sc.R; x.nMaturityHeight = sc.MAT;
        x.nOriginationHeight = sc.ORIG; x.vchSenderPubKey = sc.pub; x.vchSenderSig = std::vector<unsigned char>(70, 0x30);
        CMutableTransaction mtx; mtx.nVersion = TRANSACTION_DEPOSIT_VERSION; mtx.nDepositOp = DEPOSIT_OP_TRANSFER;
        CDataStream ss(SER_NETWORK, PROTOCOL_VERSION); ss << x;
        mtx.vchDepositPayload = std::vector<unsigned char>(ss.begin(), ss.end());
        mtx.vin.push_back(CTxIn(COutPoint(uint256S("rc"), 0)));
        mtx.vout.push_back(CTxOut(DEPOSIT_DUST_VALUE, DepositScriptForPubKey(FreshPubKey())));
        BOOST_CHECK_EQUAL(inputs(mtx, sc.Receipt(nTag)), "bad-deposit-demanded");
    }
    BOOST_CHECK_EQUAL(inputs(MakeDemandTx(sc, sc.payout, preauth, sc.Custody()), sc.Receipt(nTag)),
                      "bad-deposit-demanded");
    BOOST_CHECK_EQUAL(inputs(MakeProtestTx(sc, nTag, house, preauth), sc.Receipt(0)), "bad-deposit-not-demanded");
    BOOST_CHECK_EQUAL(inputs(MakeDischargeTx(sc, house, 200000, preauth, DepositScriptForPubKey(sc.pub)), sc.Receipt(0)),
                      "bad-deposit-not-demanded");
    // The payload's terms are what AddCoins re-tags from: pinned to the spent receipt.
    {
        Coin r = sc.Receipt(0); r.nDepositPrincipal = sc.P + 1;
        BOOST_CHECK_EQUAL(inputs(MakeDemandTx(sc, sc.payout, preauth, sc.Custody()), r),
                          "bad-deposit-demand-terms-mismatch");
    }
    {
        BOOST_CHECK_EQUAL(inputs(MakeProtestTx(sc, nTag, house, preauth), sc.Receipt(nTag + 1)),
                          "bad-deposit-protest-terms-mismatch");
    }
    // The custody pin: a demanded receipt of ANOTHER key cannot be discharged under this payload's key.
    {
        Coin r = sc.Receipt(nTag);
        r.out.scriptPubKey = NoteDemandCustodyScript(FreshPubKey(), sc.DemandId(sc.payout));
        BOOST_CHECK_EQUAL(inputs(MakeDischargeTx(sc, house, 200000, preauth, DepositScriptForPubKey(sc.pub)), r),
                          "bad-deposit-input-not-holder");
    }
    // An insolvency CLAIM of a demanded receipt is pinned to the custody script of the payload's key.
    {
        DepositClaim c; c.nHouseID = sc.H; c.vchHolderPubKey = sc.pub; c.vchHolderSig = std::vector<unsigned char>(70, 0x30);
        CMutableTransaction mtx; mtx.nVersion = TRANSACTION_DEPOSIT_VERSION; mtx.nDepositOp = DEPOSIT_OP_CLAIM;
        CDataStream ss(SER_NETWORK, PROTOCOL_VERSION); ss << c;
        mtx.vchDepositPayload = std::vector<unsigned char>(ss.begin(), ss.end());
        mtx.vin.push_back(CTxIn(COutPoint(uint256S("rc"), 0)));
        mtx.vin.push_back(CTxIn(COutPoint(uint256S("ff"), 0)));
        mtx.vout.push_back(CTxOut(1000, DepositScriptForPubKey(sc.pub)));
        BOOST_CHECK_EQUAL(inputs(mtx, sc.Receipt(nTag)), "OK");
        Coin r = sc.Receipt(nTag);
        r.out.scriptPubKey = NoteDemandCustodyScript(FreshPubKey(), sc.DemandId(sc.payout));
        BOOST_CHECK_EQUAL(inputs(mtx, r), "bad-deposit-input-not-holder");
    }
    // A plain DEMAND of a plain receipt passes the input layer.
    BOOST_CHECK_EQUAL(inputs(MakeDemandTx(sc, sc.payout, preauth, sc.Custody()), sc.Receipt(0)), "OK");
}

namespace {
// Decode a deposit payload, change it, encode it back (the tx's other fields untouched).
template <typename T>
CMutableTransaction Repack(CMutableTransaction mtx, const std::function<void(T&)>& f)
{
    T p;
    BOOST_REQUIRE(DecodeDepositPayload(mtx.vchDepositPayload, p));
    f(p);
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION); ss << p;
    mtx.vchDepositPayload = std::vector<unsigned char>(ss.begin(), ss.end());
    return mtx;
}

CMutableTransaction Garbled(CMutableTransaction mtx)
{
    mtx.vchDepositPayload = {0x01};
    return mtx;
}
} // namespace

// v0.2.29 mutation follow-up: the DEMAND / PROTEST / DISCHARGE shape refusals (CheckDepositTransactionShape), each
// pinned by its reason.
BOOST_AUTO_TEST_CASE(deposit_demand_shape)
{
    const DemandScene sc;
    const CScript custody = sc.Custody();
    const std::vector<unsigned char> preauth = sc.PreAuth(sc.payout);
    const CHouse house = MakeOpenDepositHouse(sc.H);
    const uint32_t nTag = 1100 | NOTE_DEMAND_PREAUTH_BIT;
    auto shape = [](const CMutableTransaction& mtx) {
        CValidationState state;
        return CheckDepositTransactionShape(CTransaction(mtx), state) ? std::string("OK") : state.GetRejectReason();
    };

    const CMutableTransaction demand = MakeDemandTx(sc, sc.payout, preauth, custody);
    BOOST_CHECK_EQUAL(shape(demand), "OK");
    BOOST_CHECK_EQUAL(shape(Garbled(demand)), "bad-deposit-demand-payload");
    BOOST_CHECK_EQUAL(shape(Repack<DepositDemand>(demand, [](DepositDemand& d) { d.nPrincipal = 0; })),
                      "bad-deposit-demand-fields");
    BOOST_CHECK_EQUAL(shape(Repack<DepositDemand>(demand, [](DepositDemand& d) { d.nPrincipal = (uint64_t)MAX_MONEY + 1; })),
                      "bad-deposit-demand-fields");
    BOOST_CHECK_EQUAL(shape(Repack<DepositDemand>(demand, [](DepositDemand& d) { d.vchPayoutScript.clear(); })),
                      "bad-deposit-demand-fields");
    BOOST_CHECK_EQUAL(shape(Repack<DepositDemand>(demand, [](DepositDemand& d) { d.vchPayoutScript.assign(129, 0x51); })),
                      "bad-deposit-demand-fields");
    BOOST_CHECK_EQUAL(shape(Repack<DepositDemand>(demand, [](DepositDemand& d) { d.vchHolderPubKey = {0x02}; })),
                      "bad-deposit-demand-sig-shape");
    BOOST_CHECK_EQUAL(shape(Repack<DepositDemand>(demand, [](DepositDemand& d) { d.vchPreAuthSig.clear(); })),
                      "bad-deposit-demand-sig-shape");
    BOOST_CHECK_EQUAL(shape(Repack<DepositDemand>(demand, [](DepositDemand& d) { d.vchPreAuthSig.assign(81, 0x30); })),
                      "bad-deposit-demand-sig-shape");
    {
        CMutableTransaction m = demand; m.vout.clear();
        BOOST_CHECK_EQUAL(shape(m), "bad-deposit-demand-vout");
        m = demand; m.vout[0].nValue = DEPOSIT_DUST_VALUE + 1;
        BOOST_CHECK_EQUAL(shape(m), "bad-deposit-demand-vout");
        m = demand; m.vout[0].scriptPubKey = DepositScriptForPubKey(sc.pub);
        BOOST_CHECK_EQUAL(shape(m), "bad-deposit-demand-vout");
    }

    const CMutableTransaction protest = MakeProtestTx(sc, nTag, house, preauth);
    BOOST_CHECK_EQUAL(shape(protest), "OK");
    BOOST_CHECK_EQUAL(shape(Garbled(protest)), "bad-deposit-protest-payload");
    BOOST_CHECK_EQUAL(shape(Repack<DepositProtest>(protest, [](DepositProtest& p) { p.nPrincipal = 0; })),
                      "bad-deposit-protest-fields");
    BOOST_CHECK_EQUAL(shape(Repack<DepositProtest>(protest, [](DepositProtest& p) { p.nDemandTag = 1100; })),
                      "bad-deposit-protest-fields");   // not a pre-authorized demand
    BOOST_CHECK_EQUAL(shape(Repack<DepositProtest>(protest, [](DepositProtest& p) { p.nDemandTag |= NOTE_DEMAND_PROTESTED_BIT; })),
                      "bad-deposit-protest-fields");   // already protested
    BOOST_CHECK_EQUAL(shape(Repack<DepositProtest>(protest, [](DepositProtest& p) { p.vchHolderSig.clear(); })),
                      "bad-deposit-demand-sig-shape");
    {
        CMutableTransaction m = protest; m.vout[0].scriptPubKey = DepositScriptForPubKey(sc.pub);
        BOOST_CHECK_EQUAL(shape(m), "bad-deposit-demand-vout");
    }

    const CMutableTransaction discharge = MakeDischargeTx(sc, house, 200000, preauth, DepositScriptForPubKey(sc.pub));
    BOOST_CHECK_EQUAL(shape(discharge), "OK");
    BOOST_CHECK_EQUAL(shape(Garbled(discharge)), "bad-deposit-discharge-payload");
    BOOST_CHECK_EQUAL(shape(Repack<DepositDischarge>(discharge, [](DepositDischarge& d) { d.vEntries[0].vchHolderPubKey = {0x02}; })),
                      "bad-deposit-discharge-fields");
    BOOST_CHECK_EQUAL(shape(Repack<DepositDischarge>(discharge, [](DepositDischarge& d) { d.vEntries[0].vchPayoutScript.clear(); })),
                      "bad-deposit-discharge-fields");
    BOOST_CHECK_EQUAL(shape(Repack<DepositDischarge>(discharge, [](DepositDischarge& d) { d.vEntries[0].vchPayoutScript.assign(129, 0x51); })),
                      "bad-deposit-discharge-fields");
    BOOST_CHECK_EQUAL(shape(Repack<DepositDischarge>(discharge, [](DepositDischarge& d) { d.vEntries[0].vchPreAuthSig.clear(); })),
                      "bad-deposit-discharge-fields");
    // The house's authorisation: both fields or neither, a key's shape, a signature's bound (checked at connect).
    BOOST_CHECK_EQUAL(shape(Repack<DepositDischarge>(discharge, [&](DepositDischarge& d) { d.vchHousePubKey = sc.pub; })),
                      "bad-deposit-discharge-house-auth");
    BOOST_CHECK_EQUAL(shape(Repack<DepositDischarge>(discharge, [](DepositDischarge& d) { d.vchHouseSig.assign(70, 0x30); })),
                      "bad-deposit-discharge-house-auth");
    BOOST_CHECK_EQUAL(shape(Repack<DepositDischarge>(discharge, [](DepositDischarge& d) {
                          d.vchHousePubKey = {0x02}; d.vchHouseSig.assign(70, 0x30); })), "bad-deposit-discharge-house-auth");
    BOOST_CHECK_EQUAL(shape(Repack<DepositDischarge>(discharge, [&](DepositDischarge& d) {
                          d.vchHousePubKey = sc.pub; d.vchHouseSig.assign(81, 0x30); })), "bad-deposit-discharge-house-auth");
    BOOST_CHECK_EQUAL(shape(Repack<DepositDischarge>(discharge, [&](DepositDischarge& d) {
                          d.vchHousePubKey = sc.pub; d.vchHouseSig.assign(70, 0x30); })), "OK");
    {
        CMutableTransaction m = discharge; m.vout.clear();
        BOOST_CHECK_EQUAL(shape(m), "bad-deposit-discharge-vout");
    }
    // D-2026-12-18-1: a batch of receipts. Bounded before anything is read; one output per entry.
    BOOST_CHECK_EQUAL(shape(Repack<DepositDischarge>(discharge, [](DepositDischarge& d) { d.vEntries.clear(); })),
                      "bad-deposit-discharge-count");
    BOOST_CHECK_EQUAL(shape(Repack<DepositDischarge>(discharge, [](DepositDischarge& d) {
                          const DepositDischargeEntry e = d.vEntries[0];   // a copy: assign(n, t) may not take t from the vector
                          d.vEntries.assign(MAX_DEPOSIT_DISCHARGE_ENTRIES + 1, e); })),
                      "bad-deposit-discharge-count");
    {
        CMutableTransaction m = Repack<DepositDischarge>(discharge, [](DepositDischarge& d) { d.vEntries.push_back(d.vEntries[0]); });
        BOOST_CHECK_EQUAL(shape(m), "bad-deposit-discharge-vout");   // two entries, one output
        m.vout.push_back(m.vout[0]);
        BOOST_CHECK_EQUAL(shape(m), "OK");
        BOOST_CHECK_EQUAL(shape(Repack<DepositDischarge>(m, [](DepositDischarge& d) { d.vEntries[1].vchPreAuthSig.clear(); })),
                          "bad-deposit-discharge-fields");
    }
}

// v0.2.29 mutation follow-up: the contextual refusals the gates above leave out - the payloads, the protest's own
// signature, the payout families at PROTEST / DISCHARGE, the protest's custody, and the discharge's accounting.
BOOST_AUTO_TEST_CASE(deposit_demand_context_more)
{
    const DemandScene sc;
    const std::vector<unsigned char> preauth = sc.PreAuth(sc.payout);
    CHouse house = MakeOpenDepositHouse(sc.H);
    house.nDepositUnits = sc.P;
    house.SetDepositWtMaturity((unsigned __int128)sc.P * sc.MAT);
    const CScript escrow = HouseEscrowScript(house.houseID);
    const std::vector<unsigned char> vEscrow(escrow.begin(), escrow.end());

    BOOST_CHECK_EQUAL(RunDeposit(Garbled(MakeDemandTx(sc, sc.payout, preauth, sc.Custody())), 1100, house,
                      sc.Receipt(0)), "bad-deposit-demand-payload");

    // PROTEST, as in deposit_protest_gate.
    {
        const uint32_t nTag = 1100 | NOTE_DEMAND_PREAUTH_BIT;
        const Coin demanded = sc.Receipt(nTag);
        const int nAt = 1100 + (int)Params().GetConsensus().nDemandWindow;
        CHouse h = house; h.nLastAttestHeight = (uint32_t)nAt - 5;
        BOOST_CHECK_EQUAL(RunDeposit(MakeProtestTx(sc, nTag, h, preauth), nAt, h, demanded), "OK");
        BOOST_CHECK_EQUAL(RunDeposit(Garbled(MakeProtestTx(sc, nTag, h, preauth)), nAt, h, demanded),
                          "bad-deposit-protest-payload");
        CMutableTransaction m = MakeProtestTx(sc, nTag, h, preauth);
        m.vout.push_back(CTxOut(1000, DepositScriptForPubKey(FreshPubKey())));   // outputs changed after signing
        BOOST_CHECK_EQUAL(RunDeposit(m, nAt, h, demanded), "bad-deposit-protest-sig");
        BOOST_CHECK_EQUAL(RunDeposit(MakeProtestTx(sc, nTag, h, sc.PreAuth(vEscrow), vEscrow), nAt, h, demanded),
                          "bad-deposit-protest-payout-script");
        BOOST_CHECK_EQUAL(RunDeposit(MakeProtestTx(sc, nTag, h, preauth, {}, NoteDemandCustodyScript(FreshPubKey(), sc.DemandId(sc.payout))), nAt, h,
                          demanded), "bad-deposit-protest-custody-script");
    }

    // DISCHARGE, as in deposit_discharge_gate.
    {
        const Coin demanded = sc.Receipt(1000 | NOTE_DEMAND_PREAUTH_BIT);
        const CScript scriptPay(sc.payout.begin(), sc.payout.end());
        const int nAt = 1100;
        const CAmount due = (CAmount)sc.P + DepositMaturityInterest(sc.P, (uint32_t)nAt - sc.ORIG, sc.R);
        BOOST_CHECK_EQUAL(RunDeposit(MakeDischargeTx(sc, house, due, preauth, scriptPay), nAt, house, demanded), "OK");
        BOOST_CHECK_EQUAL(RunDeposit(Garbled(MakeDischargeTx(sc, house, due, preauth, scriptPay)), nAt, house, demanded),
                          "bad-deposit-discharge-payload");
        BOOST_CHECK_EQUAL(RunDeposit(MakeDischargeTx(sc, house, due, sc.PreAuth(vEscrow), escrow, vEscrow), nAt, house,
                          demanded), "bad-deposit-discharge-payout-script");
        CHouse hShort = house; hShort.nDepositUnits = sc.P - 1;   // the liability can never go below zero
        BOOST_CHECK_EQUAL(RunDeposit(MakeDischargeTx(sc, hShort, due, preauth, scriptPay), nAt, hShort, demanded),
                          "bad-deposit-discharge-accounting");
    }
}

// v0.2.29: AddCoins re-issues the receipt with its demand tag - DEMAND stamps the connect height and the pre-auth bit,
// PROTEST adds the protested bit to the payload's tag - and the tag survives coin and undo serialization.
BOOST_AUTO_TEST_CASE(deposit_demand_addcoins_tags)
{
    const DemandScene sc;
    const CHouse house = MakeOpenDepositHouse(sc.H);
    const std::vector<unsigned char> preauth = sc.PreAuth(sc.payout);
    CCoinsView base;
    CCoinsViewCache cache(&base);

    const CTransaction demand(MakeDemandTx(sc, sc.payout, preauth, sc.Custody()));
    AddCoins(cache, demand, 1100);
    const Coin& cd = cache.AccessCoin(COutPoint(demand.GetHash(), 0));
    BOOST_CHECK(cd.fDeposit);
    BOOST_CHECK_EQUAL(cd.nHouseID, sc.H);
    BOOST_CHECK_EQUAL(cd.nDepositPrincipal, sc.P);
    BOOST_CHECK_EQUAL(cd.nDepositOriginationHeight, sc.ORIG);   // the receipt's own clock, not the demand's height
    BOOST_CHECK_EQUAL(cd.nDemandHeight, 1100U | NOTE_DEMAND_PREAUTH_BIT);

    const uint32_t nTag = 1100 | NOTE_DEMAND_PREAUTH_BIT;
    const CTransaction protest(MakeProtestTx(sc, nTag, house, preauth));
    AddCoins(cache, protest, 1120);
    const Coin& cp = cache.AccessCoin(COutPoint(protest.GetHash(), 0));
    BOOST_CHECK(cp.fDeposit);
    BOOST_CHECK_EQUAL(cp.nDemandHeight, nTag | NOTE_DEMAND_PROTESTED_BIT);   // the demand's height kept, not 1120

    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << cp;
    Coin c2;
    ss >> c2;
    BOOST_CHECK_EQUAL(c2.nDemandHeight, nTag | NOTE_DEMAND_PROTESTED_BIT);
    CTxUndo undo;
    undo.vprevout.push_back(cp);
    CDataStream ssu(SER_NETWORK, PROTOCOL_VERSION);
    ssu << undo;
    CTxUndo u2;
    ssu >> u2;
    BOOST_REQUIRE_EQUAL(u2.vprevout.size(), 1U);
    BOOST_CHECK_EQUAL(u2.vprevout[0].nDemandHeight, nTag | NOTE_DEMAND_PROTESTED_BIT);
}

// v0.2.29 mutation follow-up: the input layer's one-receipt and house pins for the three ops.
BOOST_AUTO_TEST_CASE(deposit_demand_input_pins)
{
    const DemandScene sc;
    const COutPoint rc(uint256S("rc"), 0), r2(uint256S("b2"), 0), ff(uint256S("ff"), 0);
    auto inputs = [&](const CMutableTransaction& mtx, const Coin& receipt, const Coin* pSecond = nullptr) {
        CCoinsView base; CCoinsViewCache cache(&base);
        cache.AddCoin(rc, Coin(receipt), false);
        if (pSecond) cache.AddCoin(r2, Coin(*pSecond), false);
        cache.AddCoin(ff, Coin(CTxOut(10 * COIN, DepositScriptForPubKey(FreshPubKey())), 60, false, false, false, uint256()),
                      false);
        CValidationState state; CAmount fee = 0;
        if (Consensus::CheckTxInputs(CTransaction(mtx), state, cache, 2000, fee))
            return std::string("OK");
        return state.GetRejectReason();
    };
    const uint32_t nTag = 1100 | NOTE_DEMAND_PREAUTH_BIT;
    const std::vector<unsigned char> preauth = sc.PreAuth(sc.payout);
    const CHouse house = MakeOpenDepositHouse(sc.H);
    const CMutableTransaction discharge = MakeDischargeTx(sc, house, 200000, preauth, DepositScriptForPubKey(sc.pub));
    BOOST_CHECK_EQUAL(inputs(discharge, sc.Receipt(nTag)), "OK");

    // Exactly one receipt: none, or two.
    {
        CMutableTransaction m = MakeDemandTx(sc, sc.payout, preauth, sc.Custody());
        m.vin[0] = CTxIn(ff);   // a plain coin, not a receipt
        BOOST_CHECK_EQUAL(inputs(m, sc.Receipt(0)), "bad-deposit-demand-inputs");
    }
    {
        CMutableTransaction m = discharge; m.vin.push_back(CTxIn(r2));
        const Coin second = sc.Receipt(nTag);
        BOOST_CHECK_EQUAL(inputs(m, sc.Receipt(nTag), &second), "bad-deposit-demand-inputs");
    }
    // The payload's house is the receipt's (DISCHARGE has no terms pin before it).
    {
        Coin r = sc.Receipt(nTag); r.nHouseID = sc.H + 1;
        BOOST_CHECK_EQUAL(inputs(discharge, r), "bad-deposit-input-house-mismatch");
    }
    // An unreadable DISCHARGE payload names no house.
    BOOST_CHECK_EQUAL(inputs(Garbled(discharge), sc.Receipt(nTag)), "bad-deposit-payload");
    // House escrow never feeds these ops: the escrow guard refuses it first (so the op-spends-escrow check after it is
    // a second line, not reachable on its own).
    {
        Coin esc(CTxOut(1000, HouseEscrowScript(house.houseID)), 60, false, false, false, uint256());
        esc.fHouseEscrow = true; esc.nHouseID = sc.H;
        CMutableTransaction m = discharge; m.vin.push_back(CTxIn(r2));
        BOOST_CHECK_EQUAL(inputs(m, sc.Receipt(nTag), &esc), "bad-txns-spend-house-coin");
    }
}

// ===========================================================================
// testing (2026-11-20): S2X-2 (external review of s2 at v1.2.2, Qwen-3.8-flash and GLM-5.3; security: Low, fix with
// switch-on). vRateBps is bounded nowhere: DepositMaturityInterest saturates at MAX_MONEY, and
// WITHDRAW and DISCHARGE must pay principal + interest, so a receipt with a huge rate can never be repaid. The ceiling's
// figure is design's; these cases use rates no sane ceiling allows (100,000% a year, and the field's maximum) and a 5%
// control. The rate may be refused by the shape check or contextually. Contextually, the over-ceiling ORIGINATE must be
// refused for a different reason than the otherwise identical 5% one (both carry placeholder approver signatures, so
// the 5% one fails later, at the approvers); if the fix checks the rate after the approvers, give these real ones.
// FAILS on master 457a538; passes once the ceiling lands.
// ===========================================================================
static CMutableTransaction S2X2Originate(uint32_t nRateBps)
{
    CMutableTransaction mtx = MakeOriginateTx(3, {100000});
    DepositOriginate org;
    CDataStream in(mtx.vchDepositPayload, SER_NETWORK, PROTOCOL_VERSION);
    in >> org;
    org.vRateBps = {nRateBps};
    CDataStream out(SER_NETWORK, PROTOCOL_VERSION);
    out << org;
    mtx.vchDepositPayload = std::vector<unsigned char>(out.begin(), out.end());
    return mtx;
}
// "" if the shape check refuses, else the contextual reject reason (or "ACCEPTED").
static std::string S2X2Reason(uint32_t nRateBps, bool& fShapeRefused)
{
    auto fnNoCoin = [](const COutPoint&, Coin&) { return false; };
    CHouse house = MakeOpenDepositHouse(3);
    auto fnGetHouse = [&](uint32_t id, CHouse& out) { if (id == 3) { out = house; return true; } return false; };
    const CMutableTransaction mtx = S2X2Originate(nRateBps);
    CValidationState stShape;
    fShapeRefused = !CheckDepositTransactionShape(CTransaction(mtx), stShape);
    if (fShapeRefused)
        return stShape.GetRejectReason();
    CValidationState state; CHouse houseOut; bool fChanged = false;
    if (CheckDepositOperation(CTransaction(mtx), state, 1000, fnGetHouse, fnNoCoin, houseOut, fChanged, OpPath::BLOCK))
        return "ACCEPTED";
    return state.GetRejectReason();
}

BOOST_AUTO_TEST_CASE(s2x_2_deposit_rate_has_a_ceiling)
{
    bool fShapeCtl = false;
    const std::string strCtl = S2X2Reason(500, fShapeCtl);
    BOOST_REQUIRE_MESSAGE(!fShapeCtl, "S2X-2 control: a 5% receipt failed the shape check: " + strCtl);
    for (const uint32_t nRate : {10000000u, 4294967295u}) {
        bool fShape = false;
        const std::string strHigh = S2X2Reason(nRate, fShape);
        BOOST_CHECK_MESSAGE(fShape || (strHigh != "ACCEPTED" && strHigh != strCtl),
                            "S2X-2: an ORIGINATE at " + std::to_string(nRate) + " bps (" +
                            std::to_string(nRate / 100) + "% a year) got no further refusal than the 5% control (both: " +
                            strHigh + ") - the rate is bounded nowhere, and its interest saturates at MAX_MONEY");
    }
}

// #include lines to add at the top of deposit_tests.cpp:
//   #include <houserate.h>   // CChainClock, CSwapRecord, SwapOpen, SwapSettle (S1X-5)
//   #include <units.h>       // CUnitsView (S1X-5)
// (issued.h, for ReadViewScope and CreditHashOutputs, is already included.)

// ---------------------------------------------------------------------------
// S1X-5, deposit CLAIM (security 2026-11-23: Medium). The note_tests case explains the gate and
// the three checks; this is the same at the deposit waterfall's snapshot site (validation.cpp ~7048): a house that
// failed by the stress path and was never materialized, one depositor's correctly signed CLAIM (the sig check precedes
// the snapshot) with a stray escrow output at vout[0], and another holder's swap opened at E - 10.
// (1) FAILS on master 71b3558.
// ---------------------------------------------------------------------------
namespace {
bool S1X5DepEndsPending(const std::string& s)
{
    static const std::string suffix = "-swaps-pending";
    return s.size() > suffix.size() && s.compare(s.size() - suffix.size(), suffix.size(), suffix) == 0;
}
} // namespace

BOOST_AUTO_TEST_CASE(s1x_5_deposit_claim_waits_for_swaps_pending_at_the_failure)
{
    BOOST_REQUIRE(g_fClockIsHeightForTests);
    const uint32_t H = 5;
    const uint64_t P = 100000;
    const uint32_t R = 500, MAT = 1000, ORIG = 50;
    CKey keyHolder; keyHolder.MakeNewKey(true);
    const CPubKey pubH = keyHolder.GetPubKey();
    const std::vector<unsigned char> holderPub(pubH.begin(), pubH.end());

    // The stress-path failure (token_tests' FailedHouse), never materialized, holding one deposit.
    CHouse house = MakeOpenDepositHouse(H);
    house.nRegisteredHeight = 100;
    house.nLastAttestHeight = 200;
    house.nStressSinceHeight = 200 + HOUSE_ATTEST_MISS_N * HOUSE_ATTEST_CADENCE + 1;
    house.amountLastAttestReserves = 100 * COIN;
    house.nMintedUnits = 100000;
    house.nDepositUnits = P;
    house.SetDepositWtMaturity((unsigned __int128)P * MAT);
    const uint32_t E = HouseInsolventSince(house, 1000000);
    BOOST_REQUIRE(E > 20);
    BOOST_REQUIRE_EQUAL(house.status, HOUSE_STATUS_OPEN);

    const uint32_t D = Params().GetConsensus().GramAt((int)E).nSwapDeadlineSecs;
    const uint32_t O = E - 10;
    const int64_t nDeadline = (int64_t)O * 600 + D + 234;
    const uint32_t h1 = (uint32_t)((nDeadline - 1) / 600);
    const uint32_t h2 = E + (D + 599) / 600 + 1;
    BOOST_REQUIRE(h1 >= E && (int64_t)h1 * 600 < nDeadline);
    BOOST_REQUIRE_EQUAL(HouseEffectiveStatus(house, (int)h1), HOUSE_STATUS_INSOLVENT);

    Coin receipt(CTxOut(DEPOSIT_DUST_VALUE, DepositScriptForPubKey(holderPub)), 60, false, false, false, uint256());
    receipt.SetDeposit(H, P, R, MAT, ORIG);
    const COutPoint rOut(uint256S("cl"), 0);
    DepositClaim clm;
    clm.nHouseID = H;
    clm.fEscrowChange = 0;
    clm.vchHolderPubKey = holderPub;
    CMutableTransaction mtx;
    mtx.nVersion = TRANSACTION_DEPOSIT_VERSION;
    mtx.nDepositOp = DEPOSIT_OP_CLAIM;
    mtx.vin.push_back(CTxIn(rOut));
    mtx.vout.push_back(CTxOut((CAmount)P, HouseEscrowScript(house.houseID)));   // stray: refused past the snapshot
    { CDataStream sC1(SER_NETWORK, PROTOCOL_VERSION); sC1 << clm; mtx.vchDepositPayload.assign(sC1.begin(), sC1.end()); }   // Stage 0 C1
    BOOST_REQUIRE(keyHolder.Sign(DepositClaimSigHash(CTransaction(mtx)), clm.vchHolderSig));
    { CDataStream ss(SER_NETWORK, PROTOCOL_VERSION); ss << clm; mtx.vchDepositPayload.assign(ss.begin(), ss.end()); }

    auto verdict = [&](int h, int nSwap, int& nDoS) {
        CUnitsView units(nullptr);
        CChainClock clock;
        clock.nHeight = (uint32_t)(h - 1);
        clock.nMonoTime = clock.nActiveTime = (int64_t)h * 600;
        units.Put(ChainClockKey(), clock);
        if (nSwap) {
            const uint256 hashLock = uint256S("5150");
            CSwapRecord rec;
            rec.nHouseID = H;
            rec.nUnits = 20000;
            rec.nBid0 = 1000;
            rec.nDemandHeight = O;
            rec.nDeadlineActive = nDeadline;
            rec.vchPayoutScript = ParseHex("76a914aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa88ac");
            SwapOpen(units, hashLock, rec);
            if (nSwap == 2)
                SwapSettle(units, hashLock, SWAP_DONE, 0, (int64_t)h * 600, h, 12960);
        }
        ReadViewScope scope(&units);
        auto fnGetHouse = [&](uint32_t id, CHouse& out) { if (id == H) { out = house; return true; } return false; };
        auto fnGetCoin = [&](const COutPoint& o, Coin& c) { if (o == rOut) { c = receipt; return true; } return false; };
        CValidationState state; CHouse houseOut; bool fChanged = false;
        CheckDepositOperation(CTransaction(mtx), state, h, fnGetHouse, fnGetCoin, houseOut, fChanged, OpPath::BLOCK);
        nDoS = 0;
        state.IsInvalid(nDoS);
        return state.GetRejectReason();
    };
    int nDoS = 0, nUnused = 0;
    const std::string strControl1 = verdict((int)h1, 0, nUnused), strControl2 = verdict((int)h2, 0, nUnused);
    BOOST_REQUIRE_MESSAGE(!S1X5DepEndsPending(strControl1) && !S1X5DepEndsPending(strControl2),
                          "S1X-5 setup: with no swap the deposit CLAIM was held: " + strControl1 + " / " + strControl2);
    BOOST_REQUIRE_MESSAGE(strControl1.find("-sig") == std::string::npos && strControl1.find("no-receipt") == std::string::npos,
                          "S1X-5 setup: the deposit CLAIM stopped before the snapshot site: " + strControl1);
    const std::string strHeld = verdict((int)h1, 1, nDoS);
    BOOST_CHECK_MESSAGE(S1X5DepEndsPending(strHeld), "S1X-5 deposit CLAIM: the first waterfall claim passed the snapshot "
                        "while a swap opened before the failure could still be DONE: got '" + strHeld + "'");
    if (S1X5DepEndsPending(strHeld))
        BOOST_CHECK_MESSAGE(nDoS == 0, "S1X-5 deposit CLAIM: the hold scores " << nDoS << ", want 0");
    BOOST_CHECK_EQUAL(verdict((int)h2, 1, nUnused), strControl2);
    BOOST_CHECK_EQUAL(verdict((int)h1, 2, nUnused), strControl1);
}

// S1X-15, the deposit sites (security 2026-11-24: High; freebankd's fix eb8086a whitelists them too). A deposit DEMAND's
// payout, and the payout a deposit PROTEST restates, are scripts the house must pay (DISCHARGE) or be protested into
// insolvency, so each must be one every stock node relays a payment to: exactly P2PKH, P2SH, P2WPKH or P2WSH. A
// witness-v2 output and a bare OP_TRUE are consensus-valid but non-standard. Controls: the holder's P2PKH passes both.
// FAILS on 71b3558 (IsLockedScriptFamily alone let them in); passes on 3a9206d.
BOOST_AUTO_TEST_CASE(s1x_15_deposit_payouts_the_house_cannot_pay_are_refused)
{
    const DemandScene sc;
    CHouse house = MakeOpenDepositHouse(sc.H);
    house.nDepositUnits = sc.P;
    house.SetDepositWtMaturity((unsigned __int128)sc.P * sc.MAT);
    const std::vector<unsigned char> vchWitV2 =
        ParseHex("5220" "1111111111111111111111111111111111111111111111111111111111111111");   // OP_2 <32 bytes>
    const std::vector<unsigned char> vchBareTrue = {0x51};                                     // OP_TRUE
    {
        txnouttype t;
        BOOST_REQUIRE(::IsStandard(CScript(sc.payout.begin(), sc.payout.end()), t, true));
        BOOST_REQUIRE(!::IsStandard(CScript(vchWitV2.begin(), vchWitV2.end()), t, true));
        BOOST_REQUIRE(!::IsStandard(CScript(vchBareTrue.begin(), vchBareTrue.end()), t, true));
    }
    const CScript custody = sc.Custody();

    // DEMAND.
    BOOST_REQUIRE_EQUAL(RunDeposit(MakeDemandTx(sc, sc.payout, sc.PreAuth(sc.payout), custody), 1100, house,
                                   sc.Receipt(0)), "OK");
    for (const auto& bad : {vchWitV2, vchBareTrue}) {
        const std::string r = RunDeposit(MakeDemandTx(sc, bad, sc.PreAuth(bad), custody), 1100, house, sc.Receipt(0));
        BOOST_CHECK_MESSAGE(r != "OK", "S1X-15 deposit DEMAND: the payout " + HexStr(bad) + " was accepted; no "
                            "DISCHARGE to it can be relayed, so the house can only be protested");
    }

    // PROTEST (as deposit_protest_gate): the restated payout.
    const uint32_t nTag = 1100 | NOTE_DEMAND_PREAUTH_BIT;
    const Coin demanded = sc.Receipt(nTag);
    const int nAt = 1100 + (int)Params().GetConsensus().nDemandWindow;
    CHouse h = house;
    h.nLastAttestHeight = (uint32_t)nAt - 5;
    BOOST_REQUIRE_EQUAL(RunDeposit(MakeProtestTx(sc, nTag, h, sc.PreAuth(sc.payout)), nAt, h, demanded), "OK");
    for (const auto& bad : {vchWitV2, vchBareTrue}) {
        const std::string r = RunDeposit(MakeProtestTx(sc, nTag, h, sc.PreAuth(bad), bad), nAt, h, demanded);
        BOOST_CHECK_MESSAGE(r != "OK", "S1X-15 deposit PROTEST: the restated payout " + HexStr(bad) + " was accepted");
    }
}


// ===========================================================================
// testing (2026-11-26): Stage 0 family C (D-2026-11-26-1), found by testing's digest enumeration on master b281fef.
// Deposits never got S1X-14's and S1X-21's fixes: a demanded receipt sits on NotePreAuthScript(holder), which carries no
// demand id, and DepositPreAuthSigHash / DepositProtestSigHash bind the receipt's TERMS (house, principal, rate,
// maturity, origination), not the receipt. Two receipts of one holder with identical terms are easy (one ORIGINATE batch
// with equal entries: deposit.cpp's ORIGINATE has no uniqueness rule), and then one receipt's signatures work on the
// other. Security's S1X-14 finding assumed "deposits already bind theirs". Written against master's digests; the fix
// changes them, so these cases are adapted with it.
// ===========================================================================

// S1X-53 (proposed id; testing: the S1X-14 class, rating to security): K demands R1 paying S1 and R2 paying S2. A
// DISCHARGE of R2 carrying R1's pre-auth (payout S1) is accepted, so the payer (the house, or anyone) chooses which of
// K's payouts R2's money goes to. If S1 was an exchange or one-time address K no longer controls, R2's payment is lost.
// FAILS on master (the cross discharge is "OK").
BOOST_AUTO_TEST_CASE(s1x_53_a_deposit_preauth_pays_only_its_own_demand)
{
    const DemandScene sc;
    CHouse house = MakeOpenDepositHouse(sc.H);
    house.nDepositUnits = 2 * sc.P;
    house.SetDepositWtMaturity((unsigned __int128)2 * sc.P * sc.MAT);
    const CScript s1 = DepositScriptForPubKey(FreshPubKey()), s2 = DepositScriptForPubKey(FreshPubKey());
    const std::vector<unsigned char> v1(s1.begin(), s1.end()), v2(s2.begin(), s2.end());
    const std::vector<unsigned char> sig1 = sc.PreAuth(v1), sig2 = sc.PreAuth(v2);
    // Both demands are valid as K made them (R1 at 1000 paying S1, R2 at 1010 paying S2; identical terms).
    // Stage 0 C3: each demand's custody carries its own demand id (DepositDemandId: the receipt, terms and payout).
    BOOST_REQUIRE_EQUAL(RunDeposit(MakeDemandTx(sc, v1, sig1, NoteDemandCustodyScript(sc.pub, sc.DemandId(v1))), 1000, house, sc.Receipt(0)), "OK");
    BOOST_REQUIRE_EQUAL(RunDeposit(MakeDemandTx(sc, v2, sig2, NoteDemandCustodyScript(sc.pub, sc.DemandId(v2))), 1010, house, sc.Receipt(0)), "OK");
    Coin r2 = sc.Receipt(1010 | NOTE_DEMAND_PREAUTH_BIT);
    r2.out.scriptPubKey = NoteDemandCustodyScript(sc.pub, sc.DemandId(v2));
    const int nAt = 1100;
    const CAmount due = (CAmount)sc.P + DepositMaturityInterest(sc.P, (uint32_t)nAt - sc.ORIG, sc.R);
    // Control: R2's own authorisation pays R2 to S2.
    BOOST_CHECK_EQUAL(RunDeposit(MakeDischargeTx(sc, house, due, sig2, s2, v2), nAt, house, r2), "OK");
    // The cross discharge: R2 paid to S1 with R1's pre-auth.
    const std::string r = RunDeposit(MakeDischargeTx(sc, house, due, sig1, s1, v1), nAt, house, r2);
    BOOST_CHECK_MESSAGE(r != "OK", "S1X-53: a DISCHARGE of receipt R2 (demanded to pay S2) carrying R1's pre-auth "
                                   "was accepted and paid S1: the payer picks which of the holder's payouts gets R2");
}

// S1X-54 (proposed id; testing: the S1X-21 class, Low): K protests R1. The protest signature binds (house, principal,
// origination, demand tag, outputs), not the receipt it spends, so the same signed payload re-funded on R2 (identical
// terms, demanded in the same block) is a valid protest K never made: anyone can start a protest episode on K's behalf at
// a time of their choosing (just after the house cleared the last one, a fresh episode within the 180-day spacing makes
// it insolvent at once). FAILS on master (the replay is "OK").
BOOST_AUTO_TEST_CASE(s1x_54_a_deposit_protest_signature_protests_only_its_own_receipt)
{
    const DemandScene sc;
    CHouse house = MakeOpenDepositHouse(sc.H);
    house.nDepositUnits = 2 * sc.P;
    house.SetDepositWtMaturity((unsigned __int128)2 * sc.P * sc.MAT);
    const uint32_t nTag = 1100 | NOTE_DEMAND_PREAUTH_BIT;
    const int nAt = 1100 + (int)Params().GetConsensus().nDemandWindow;   // the window has lapsed (deposit_protest_gate)
    house.nLastAttestHeight = (uint32_t)nAt - 5;                          // Open at the protest
    const std::vector<unsigned char> preauth = sc.PreAuth(sc.payout);
    const CMutableTransaction mtxR1 = MakeProtestTx(sc, nTag, house, preauth);   // K's protest, spending R1 at "rc"
    // The same payload and outputs, on R2 (another outpoint, identical terms and tag), funded by someone else.
    CMutableTransaction mtxR2 = mtxR1;
    mtxR2.vin[0] = CTxIn(COutPoint(uint256S("r2"), 0));
    mtxR2.vin.push_back(CTxIn(COutPoint(uint256S("f2"), 0)));
    const Coin receipt = sc.Receipt(nTag);
    auto fnGetHouse = [&](uint32_t id, CHouse& out) { if (id == house.nHouseID) { out = house; return true; } return false; };
    auto fnGetCoin = [&](const COutPoint& o, Coin& c) {
        if (o == COutPoint(uint256S("rc"), 0) || o == COutPoint(uint256S("r2"), 0)) { c = receipt; return true; }
        return false;
    };
    auto run = [&](const CMutableTransaction& m) {
        CValidationState state; CHouse out; bool fChanged = false;
        return CheckDepositOperation(CTransaction(m), state, nAt, fnGetHouse, fnGetCoin, out, fChanged, OpPath::BLOCK)
                   ? std::string("OK") : state.GetRejectReason();
    };
    BOOST_REQUIRE_EQUAL(run(mtxR1), "OK");   // control: K's own protest of R1
    const std::string r = run(mtxR2);
    BOOST_CHECK_MESSAGE(r != "OK", "S1X-54: K's protest signature for receipt R1, re-funded on R2 (same terms and tag), "
                                   "was accepted: a protest K never made");
}

// D-2026-12-18-1: one DISCHARGE pays several demanded receipts (a house can change its state once a block, while savers
// can demand any number at once). Entry i is the i-th receipt input and is paid at vout[i], to its own holder's payout,
// at its own floor; each protested receipt takes one off the count. The input layer pins each receipt to its entry's key.
namespace {
struct BatchReceipt {
    const DemandScene& sc;
    COutPoint out;
    uint256 id;
    BatchReceipt(const DemandScene& scIn, const COutPoint& o) : sc(scIn), out(o)
    {
        DepositDemand d;
        d.nHouseID = sc.H; d.nPrincipal = sc.P; d.nRateBps = sc.R; d.nMaturityHeight = sc.MAT; d.nOriginationHeight = sc.ORIG;
        d.vchPayoutScript = sc.payout;
        id = DepositDemandId(out, d);
    }
    DepositDischargeEntry Entry() const
    {
        DepositDischargeEntry e;
        e.vchHolderPubKey = sc.pub;
        e.vchPayoutScript = sc.payout;
        BOOST_REQUIRE(sc.key.Sign(DepositPreAuthSigHash(sc.H, sc.P, sc.R, sc.MAT, sc.ORIG, sc.payout, id), e.vchPreAuthSig));
        return e;
    }
    Coin Receipt(uint32_t nTag) const
    {
        Coin c(CTxOut(DEPOSIT_DUST_VALUE, NoteDemandCustodyScript(sc.pub, id)), 60, false, false, false, uint256());
        c.SetDeposit(sc.H, sc.P, sc.R, sc.MAT, sc.ORIG);
        c.nDemandHeight = nTag;
        return c;
    }
};
CMutableTransaction MakeBatchDischargeTx(const std::vector<DepositDischargeEntry>& vEntries, const std::vector<COutPoint>& vIn,
                                         const std::vector<CTxOut>& vOut, uint32_t nHouseID, uint32_t nPrevProtestOpen)
{
    DepositDischarge dc;
    dc.nHouseID = nHouseID;
    dc.vEntries = vEntries;
    dc.nPrevProtestOpen = nPrevProtestOpen;
    CMutableTransaction mtx; mtx.nVersion = TRANSACTION_DEPOSIT_VERSION; mtx.nDepositOp = DEPOSIT_OP_DISCHARGE;
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION); ss << dc;
    mtx.vchDepositPayload = std::vector<unsigned char>(ss.begin(), ss.end());
    for (const COutPoint& o : vIn) mtx.vin.push_back(CTxIn(o));
    mtx.vin.push_back(CTxIn(COutPoint(uint256S("ff"), 0)));   // the payer's funding
    mtx.vout = vOut;
    return mtx;
}
} // namespace

BOOST_AUTO_TEST_CASE(nt1_1_deposit_discharge_pays_a_batch_each_at_its_own_output)
{
    const DemandScene sa, sb;   // two savers (two keys), the same terms
    const BatchReceipt a(sa, COutPoint(uint256S("bc01"), 0)), b(sb, COutPoint(uint256S("bc02"), 0));
    const uint32_t nTag = 1000 | NOTE_DEMAND_PREAUTH_BIT;
    const Coin rA = a.Receipt(nTag), rB = b.Receipt(nTag | NOTE_DEMAND_PROTESTED_BIT);   // b's is protested
    CHouse house = MakeOpenDepositHouse(sa.H);
    house.nDepositUnits = 2 * sa.P;
    house.SetDepositWtMaturity((unsigned __int128)2 * sa.P * sa.MAT);
    house.nProtestOpen = 1; house.nProtestHeight = 1090;
    const int nAt = 1100;
    const CAmount due = (CAmount)sa.P + DepositMaturityInterest(sa.P, (uint32_t)nAt - sa.ORIG, sa.R);
    const CScript payA(sa.payout.begin(), sa.payout.end()), payB(sb.payout.begin(), sb.payout.end());
    auto run = [&](const CMutableTransaction& mtx, CHouse* pOut = nullptr) {
        auto fnGetHouse = [&](uint32_t id, CHouse& out) { if (id == house.nHouseID) { out = house; return true; } return false; };
        auto fnGetCoin = [&](const COutPoint& o, Coin& c) {
            if (o == a.out) { c = rA; return true; }
            if (o == b.out) { c = rB; return true; }
            return false;
        };
        CValidationState state; CHouse houseOut; bool fChanged = false;
        const bool f = CheckDepositOperation(CTransaction(mtx), state, nAt, fnGetHouse, fnGetCoin, houseOut, fChanged, OpPath::BLOCK);
        if (pOut) *pOut = houseOut;
        return f ? std::string("OK") : state.GetRejectReason();
    };
    const std::vector<DepositDischargeEntry> vAB{a.Entry(), b.Entry()};
    {
        CHouse out;
        BOOST_CHECK_EQUAL(run(MakeBatchDischargeTx(vAB, {a.out, b.out}, {CTxOut(due, payA), CTxOut(due, payB)}, sa.H, 1), &out),
                          "OK");
        BOOST_CHECK_EQUAL(out.nDepositUnits, 0U);
        BOOST_CHECK(out.DepositWtMaturity() == 0);
        BOOST_CHECK_EQUAL(out.nProtestOpen, 0U);   // the protested one paid
    }
    // One short and the other far over: no output meets another entry's floor.
    BOOST_CHECK_EQUAL(run(MakeBatchDischargeTx(vAB, {a.out, b.out}, {CTxOut(due + 1000000, payA), CTxOut(due - 1, payB)}, sa.H, 1)),
                      "bad-deposit-discharge-underpaid");
    // The outputs in the other order: each entry is paid at its own position.
    BOOST_CHECK_EQUAL(run(MakeBatchDischargeTx(vAB, {a.out, b.out}, {CTxOut(due, payB), CTxOut(due, payA)}, sa.H, 1)),
                      "bad-deposit-discharge-underpaid");
    // The entries in the other order from the receipts: each is checked against its own position's receipt.
    BOOST_CHECK_EQUAL(run(MakeBatchDischargeTx({b.Entry(), a.Entry()}, {a.out, b.out}, {CTxOut(due, payB), CTxOut(due, payA)},
                                               sa.H, 1)),
                      "bad-deposit-discharge-preauth-sig");
    // One receipt per entry, no more and no fewer.
    BOOST_CHECK_EQUAL(run(MakeBatchDischargeTx(vAB, {a.out}, {CTxOut(due, payA), CTxOut(due, payB)}, sa.H, 1)),
                      "bad-deposit-discharge-no-receipt");

    // The input layer: entry i's key pins the i-th receipt.
    auto inputs = [&](const CMutableTransaction& mtx) {
        CCoinsView base; CCoinsViewCache cache(&base);
        cache.AddCoin(a.out, Coin(rA), false);
        cache.AddCoin(b.out, Coin(rB), false);
        cache.AddCoin(COutPoint(uint256S("ff"), 0),
                      Coin(CTxOut(10 * COIN, DepositScriptForPubKey(FreshPubKey())), 60, false, false, false, uint256()), false);
        CValidationState state; CAmount fee = 0;
        if (Consensus::CheckTxInputs(CTransaction(mtx), state, cache, 2000, fee))
            return std::string("OK");
        return state.GetRejectReason();
    };
    BOOST_CHECK_EQUAL(inputs(MakeBatchDischargeTx(vAB, {a.out, b.out}, {CTxOut(due, payA), CTxOut(due, payB)}, sa.H, 1)), "OK");
    BOOST_CHECK_EQUAL(inputs(MakeBatchDischargeTx(vAB, {b.out, a.out}, {CTxOut(due, payA), CTxOut(due, payB)}, sa.H, 1)),
                      "bad-deposit-input-not-holder");
    BOOST_CHECK_EQUAL(inputs(MakeBatchDischargeTx(vAB, {a.out}, {CTxOut(due, payA), CTxOut(due, payB)}, sa.H, 1)),
                      "bad-deposit-demand-inputs");
    BOOST_CHECK_EQUAL(inputs(MakeBatchDischargeTx({a.Entry()}, {a.out, b.out}, {CTxOut(due, payA)}, sa.H, 1)),
                      "bad-deposit-demand-inputs");
}

// NT2-4 (notes pass 2 #4; fixed 12-18): the deposit DISCHARGE's twin of the note case. CheckTransaction runs the
// shape check on up to MAX_DEPOSIT_DISCHARGE_ENTRIES entry keys before any input, fee or signature, so they are bytes only
// there; the contextual check still verifies each entry's signature against its key, which refuses an off-curve key.
// Fails before the fix: deposit.cpp's entry loop runs IsValidDepositPubKey (IsFullyValid) at shape.
BOOST_AUTO_TEST_CASE(nt2_4_deposit_discharge_entry_keys_are_bytes_only_at_shape)
{
    std::vector<unsigned char> vchOffCurve(CPubKey::COMPRESSED_PUBLIC_KEY_SIZE, 0);   // 0x02 || 5: no point has x = 5
    vchOffCurve[0] = 0x02;
    vchOffCurve.back() = 0x05;
    BOOST_REQUIRE(!CPubKey(vchOffCurve).IsFullyValid());

    auto shape = [](const CMutableTransaction& mtx) {
        CValidationState state;
        return CheckDepositTransactionShape(CTransaction(mtx), state) ? std::string("OK") : state.GetRejectReason();
    };
    const DemandScene sa, sb;
    const BatchReceipt a(sa, COutPoint(uint256S("bc11"), 0)), b(sb, COutPoint(uint256S("bc12"), 0));
    const uint32_t nTag = 1000 | NOTE_DEMAND_PREAUTH_BIT;
    const Coin rA = a.Receipt(nTag), rB = b.Receipt(nTag | NOTE_DEMAND_PROTESTED_BIT);
    CHouse house = MakeOpenDepositHouse(sa.H);
    house.nDepositUnits = 2 * sa.P;
    house.SetDepositWtMaturity((unsigned __int128)2 * sa.P * sa.MAT);
    house.nProtestOpen = 1; house.nProtestHeight = 1090;
    const int nAt = 1100;
    const CAmount due = (CAmount)sa.P + DepositMaturityInterest(sa.P, (uint32_t)nAt - sa.ORIG, sa.R);
    const CScript payA(sa.payout.begin(), sa.payout.end()), payB(sb.payout.begin(), sb.payout.end());
    auto ctx = [&](const CMutableTransaction& mtx) {
        auto fnGetHouse = [&](uint32_t id, CHouse& out) { if (id == house.nHouseID) { out = house; return true; } return false; };
        auto fnGetCoin = [&](const COutPoint& o, Coin& c) {
            if (o == a.out) { c = rA; return true; }
            if (o == b.out) { c = rB; return true; }
            return false;
        };
        CValidationState state; CHouse houseOut; bool fChanged = false;
        return CheckDepositOperation(CTransaction(mtx), state, nAt, fnGetHouse, fnGetCoin, houseOut, fChanged, OpPath::BLOCK)
            ? std::string("OK") : state.GetRejectReason();
    };
    const std::vector<DepositDischargeEntry> vAB{a.Entry(), b.Entry()};
    const std::vector<CTxOut> vOut{CTxOut(due, payA), CTxOut(due, payB)};
    const CMutableTransaction good = MakeBatchDischargeTx(vAB, {a.out, b.out}, vOut, sa.H, 1);
    BOOST_REQUIRE_EQUAL(shape(good), "OK");
    BOOST_REQUIRE_EQUAL(ctx(good), "OK");

    std::vector<DepositDischargeEntry> vBad = vAB;
    vBad[0].vchHolderPubKey = vchOffCurve;
    const CMutableTransaction bad = MakeBatchDischargeTx(vBad, {a.out, b.out}, vOut, sa.H, 1);
    // Shape: bytes only.
    BOOST_CHECK_EQUAL(shape(bad), "OK");
    // Still refused at shape: not 33 bytes, or not a compressed prefix.
    {
        std::vector<DepositDischargeEntry> v = vAB;
        v[0].vchHolderPubKey.resize(CPubKey::COMPRESSED_PUBLIC_KEY_SIZE - 1);
        BOOST_CHECK_EQUAL(shape(MakeBatchDischargeTx(v, {a.out, b.out}, vOut, sa.H, 1)), "bad-deposit-discharge-fields");
        v = vAB;
        v[0].vchHolderPubKey[0] = 0x04;
        BOOST_CHECK_EQUAL(shape(MakeBatchDischargeTx(v, {a.out, b.out}, vOut, sa.H, 1)), "bad-deposit-discharge-fields");
    }
    // Contextual: refused at the entry's signature, the check that parses the point.
    BOOST_CHECK_EQUAL(ctx(bad), "bad-deposit-discharge-preauth-sig");
}


// NT2-4 (testing's suggestion 12-18): the deposit twin of the full-batch check. MAX_DEPOSIT_DISCHARGE_ENTRIES entries, each
// naming an off-curve key, pass CheckTransaction: no context-free step parses an entry key. Prints the median time.
BOOST_AUTO_TEST_CASE(nt2_4_deposit_full_batch_of_off_curve_keys_passes_checktransaction)
{
    std::vector<unsigned char> vchOffCurve(CPubKey::COMPRESSED_PUBLIC_KEY_SIZE, 0);   // 0x02 || 5: no point has x = 5
    vchOffCurve[0] = 0x02;
    vchOffCurve.back() = 0x05;
    BOOST_REQUIRE(!CPubKey(vchOffCurve).IsFullyValid());
    const CScript payout = GetScriptForDestination(CKeyID(uint160(std::vector<unsigned char>(20, 0x11))));
    std::vector<DepositDischargeEntry> vEntries;
    std::vector<CTxOut> vOut;
    for (size_t i = 0; i < MAX_DEPOSIT_DISCHARGE_ENTRIES; i++) {
        DepositDischargeEntry e;
        e.vchHolderPubKey = vchOffCurve;
        e.vchPayoutScript.assign(payout.begin(), payout.end());
        e.vchPreAuthSig.assign(71, 0x30);
        vEntries.push_back(e);
        vOut.push_back(CTxOut(1000, payout));
    }
    const CTransaction tx(MakeBatchDischargeTx(vEntries, {}, vOut, 1, 0));
    std::vector<int64_t> vT;
    std::string strReason;
    for (int i = 0; i < 9; i++) {
        CValidationState state;
        const int64_t t0 = GetTimeMicros();
        const bool fOk = CheckTransaction(tx, state);
        vT.push_back(GetTimeMicros() - t0);
        strReason = fOk ? "passes" : state.GetRejectReason();
    }
    std::sort(vT.begin(), vT.end());
    BOOST_TEST_MESSAGE(strprintf("NT2-4 deposit discharge: CheckTransaction on %u off-curve entry keys (%u bytes, %s): median %d us",
                                 (unsigned)MAX_DEPOSIT_DISCHARGE_ENTRIES,
                                 (unsigned)::GetSerializeSize(tx, SER_NETWORK, PROTOCOL_VERSION), strReason, vT[vT.size() / 2]));
    BOOST_CHECK_EQUAL(strReason, "passes");
}

// ===========================================================================
// testing (2026-12-20): BL1-9 (bills pass 1 #9; security 12-19: Medium; fixed 12-20). Michael 12-20, testing
// session, "yes" to security's question "Should a Stressed house's deposit payouts pay the same spread into the pot as
// its note payouts?" (gateway docs/testing/ultra/claude-max-bills-run1-triage-2026-12-19.md, last section). The rule as
// security drafted it 12-20: at an effectively Stressed house each DEPOSIT_OP_DISCHARGE entry owes the note curve
// (GoldBrassageAmounts) on its principal plus interest, at its own price; the sum goes into the house's escrow, and each
// holder's floor falls by its own entry's spread. Today the discharge checks only principal plus interest
// (validation_deposit.cpp:455-463), so a Stressed house below the till floor pays a matured receipt out whole while its
// noteholders pay up to 4% (S1X-31's harm by another op).
// The layout and the reasons are freebankd's plan of 12-20 (security's review pending), mirroring the note discharge: a
// uint8_t fBrassage after nRateNamed; with it, the escrow at vout[1], entry 0 at vout[0] and entry k >= 1 at vout[k+1]
// (NoteDischargePayoutVout); entry floor MgToSats(P + I - S, price); the escrow at least the sum of MgToSats(S, price).
//  - Stressed, thin till: the holder paid in full, no spread: bad-deposit-discharge-brassage-missing. FAILS on master
//    f6cd6275 (accepted), as does the batch of two.
//  - Stressed, thin till: the holder paid its floor less the spread, the escrow paid the spread: accepted, and the same
//    for a batch of two with the sum. FAIL on master, which reads the flag's byte as a house key (-house-key).
//  - The pot a sat short: -brassage-short; the holder a sat short: -underpaid; the flag where nothing is owed:
//    -brassage-unexpected. On master all three are -house-key, as above.
//  - Controls, before and after the fix: the same full payment is accepted at Open, and at a Stressed house whose till
//    is at or above the 2% floor (no spread owed; refusing every Stressed discharge is no fix: a protested receipt could
//    then never be cured). A house with no notes out owes no spread either (GoldBrassageAmounts), so the Stressed cases
//    in deposit_discharge_gate and nt1_1 keep their full payments.
// ===========================================================================
namespace {
// The thin-till house of S1X-65 (note_tests), with deposits: 10 M mg of notes out against a 1,000-sat till.
CHouse MakeBl19House(uint32_t nHouseID, uint64_t nDepositUnits, unsigned __int128 nWtMaturity, bool fStressed,
                     CAmount amountTill)
{
    CHouse h = MakeOpenDepositHouse(nHouseID);
    h.nDenomMgGold = 1000;
    h.nMintedUnits = 10000000;
    h.nLastAttestHeight = 1090;
    h.amountLastAttestReserves = amountTill;
    h.nDepositUnits = nDepositUnits;
    h.SetDepositWtMaturity(nWtMaturity);
    if (fStressed) {   // an unpaid protest a few blocks ago: Stressed, its cure running
        h.nProtestOpen = 1;
        h.nProtestHeight = 1095;
        h.nProtestDemandHeight = 1050;
    }
    return h;
}
// DepositDischarge::fBrassage (uint8_t, serialized after nRateNamed, before vchHousePubKey and vchHouseSig), set.
void WithBrassageFlag(CMutableTransaction& mtx)
{
    DepositDischarge dc;
    BOOST_REQUIRE(DecodeDepositPayload(mtx.vchDepositPayload, dc));
    dc.fBrassage = 1;
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << dc;
    mtx.vchDepositPayload.assign(ss.begin(), ss.end());
}
// The spread to the house's escrow at vout[1] (the entries after the first move up one), flagged.
void SpreadOut(CMutableTransaction& mtx, const CHouse& h, CAmount amountSpread)
{
    mtx.vout.insert(mtx.vout.begin() + 1, CTxOut(amountSpread, HouseEscrowScript(h.houseID)));
    WithBrassageFlag(mtx);
}
} // namespace

BOOST_AUTO_TEST_CASE(bl1_9_deposit_discharge_at_a_stressed_house_pays_the_note_spread)
{
    // At 1000 sats per gram (the unit tests' rate) a mg is a sat, so no rounding choice changes the amounts below.
    BOOST_REQUIRE_EQUAL(g_nHouseRateTestOverride, 1000U);
    const DemandScene sc;
    const int nAt = 1100;
    const uint64_t nDueMg = sc.P + DepositMaturityInterest(sc.P, (uint32_t)nAt - sc.ORIG, sc.R);
    const CAmount due = (CAmount)nDueMg;
    const std::vector<unsigned char> preauth = sc.PreAuth(sc.payout);
    const CScript scriptPay(sc.payout.begin(), sc.payout.end());
    const Coin demanded = sc.Receipt(1000 | NOTE_DEMAND_PREAUTH_BIT);   // demanded, not protested
    const unsigned __int128 nWt = (unsigned __int128)sc.P * sc.MAT;

    const CHouse hOpen = MakeBl19House(sc.H, sc.P, nWt, false, 1000);
    const CHouse hStressed = MakeBl19House(sc.H, sc.P, nWt, true, 1000);
    const CHouse hStressedRich = MakeBl19House(sc.H, sc.P, nWt, true, 10000000);   // till 100% of the notes
    BOOST_REQUIRE_EQUAL(HouseEffectiveStatus(hOpen, nAt), HOUSE_STATUS_OPEN);
    BOOST_REQUIRE_EQUAL(HouseEffectiveStatus(hStressed, nAt), HOUSE_STATUS_STRESSED);
    BOOST_REQUIRE_EQUAL(HouseEffectiveStatus(hStressedRich, nAt), HOUSE_STATUS_STRESSED);
    const CAmount spread = GoldBrassageAmount(hStressed, nAt, nDueMg);
    BOOST_REQUIRE_MESSAGE(spread > 1, "BL1-9 setup: the Stressed thin-till house owes no spread");
    BOOST_REQUIRE_MESSAGE(spread < due, "BL1-9 setup: the spread is not below the payout");
    BOOST_REQUIRE_EQUAL(GoldBrassageAmount(hStressedRich, nAt, nDueMg), 0);
    BOOST_REQUIRE_EQUAL(GoldBrassageAmount(hOpen, nAt, nDueMg), 0);

    // Controls: in full at Open, and at Stressed with the till at or above the floor.
    BOOST_CHECK_EQUAL(RunDeposit(MakeDischargeTx(sc, hOpen, due, preauth, scriptPay), nAt, hOpen, demanded), "OK");
    BOOST_CHECK_EQUAL(RunDeposit(MakeDischargeTx(sc, hStressedRich, due, preauth, scriptPay), nAt, hStressedRich, demanded),
                      "OK");

    // The holder paid in full at the Stressed thin-till house, nothing to the pot: the spread waived.
    BOOST_CHECK_EQUAL(RunDeposit(MakeDischargeTx(sc, hStressed, due, preauth, scriptPay), nAt, hStressed, demanded),
                      "bad-deposit-discharge-brassage-missing");
    // The holder bears the spread, and the pot gets it.
    {
        CMutableTransaction m = MakeDischargeTx(sc, hStressed, due - spread, preauth, scriptPay);
        SpreadOut(m, hStressed, spread);
        CHouse out;
        BOOST_CHECK_EQUAL(RunDeposit(m, nAt, hStressed, demanded, &out), "OK");
        BOOST_CHECK_EQUAL(out.nDepositUnits, 0U);
    }
    // Not a sat less to either.
    {
        CMutableTransaction m = MakeDischargeTx(sc, hStressed, due - spread, preauth, scriptPay);
        SpreadOut(m, hStressed, spread - 1);
        BOOST_CHECK_EQUAL(RunDeposit(m, nAt, hStressed, demanded), "bad-deposit-discharge-brassage-short");
    }
    {
        CMutableTransaction m = MakeDischargeTx(sc, hStressed, due - spread - 1, preauth, scriptPay);
        SpreadOut(m, hStressed, spread);
        BOOST_CHECK_EQUAL(RunDeposit(m, nAt, hStressed, demanded), "bad-deposit-discharge-underpaid");
    }
    // Where nothing is owed, no spread is taken: the flag and an escrow output are refused at Open and at the rich house.
    for (const CHouse* ph : {&hOpen, &hStressedRich}) {
        CMutableTransaction m = MakeDischargeTx(sc, *ph, due, preauth, scriptPay);
        SpreadOut(m, *ph, spread);
        BOOST_CHECK_EQUAL(RunDeposit(m, nAt, *ph, demanded), "bad-deposit-discharge-brassage-unexpected");
    }

    // A batch of two (D-2026-12-18-1): each entry bears its own spread, the pot carries the sum.
    {
        const DemandScene sb;   // a second saver, the same terms
        const BatchReceipt a(sc, COutPoint(uint256S("b19a"), 0)), b(sb, COutPoint(uint256S("b19b"), 0));
        const Coin rA = a.Receipt(1000 | NOTE_DEMAND_PREAUTH_BIT), rB = b.Receipt(1000 | NOTE_DEMAND_PREAUTH_BIT);
        const CHouse h2 = MakeBl19House(sc.H, 2 * sc.P, 2 * nWt, true, 1000);
        BOOST_REQUIRE_EQUAL(HouseEffectiveStatus(h2, nAt), HOUSE_STATUS_STRESSED);
        std::vector<CAmount> vSpread;
        GoldBrassageAmounts(h2, nAt, std::vector<uint64_t>{nDueMg, nDueMg}, vSpread);
        BOOST_REQUIRE(vSpread.size() == 2 && vSpread[0] > 0 && vSpread[1] > 0);
        const CScript payA(sc.payout.begin(), sc.payout.end()), payB(sb.payout.begin(), sb.payout.end());
        auto run = [&](const CMutableTransaction& mtx) {
            auto fnGetHouse = [&](uint32_t id, CHouse& out) { if (id == h2.nHouseID) { out = h2; return true; } return false; };
            auto fnGetCoin = [&](const COutPoint& o, Coin& c) {
                if (o == a.out) { c = rA; return true; }
                if (o == b.out) { c = rB; return true; }
                return false;
            };
            CValidationState state; CHouse houseOut; bool fChanged = false;
            const bool f = CheckDepositOperation(CTransaction(mtx), state, nAt, fnGetHouse, fnGetCoin, houseOut, fChanged, OpPath::BLOCK);
            return f ? std::string("OK") : state.GetRejectReason();
        };
        const std::vector<DepositDischargeEntry> vAB{a.Entry(), b.Entry()};
        BOOST_CHECK_EQUAL(run(MakeBatchDischargeTx(vAB, {a.out, b.out}, {CTxOut(due, payA), CTxOut(due, payB)}, sc.H, 1)),
                          "bad-deposit-discharge-brassage-missing");
        auto batch = [&](CAmount amountPot) {
            CMutableTransaction m = MakeBatchDischargeTx(vAB, {a.out, b.out},
                                                         {CTxOut(due - vSpread[0], payA), CTxOut(due - vSpread[1], payB)}, sc.H, 1);
            SpreadOut(m, h2, amountPot);   // vout = {A, the pot, B}
            return m;
        };
        BOOST_CHECK_EQUAL(run(batch(vSpread[0] + vSpread[1])), "OK");
        BOOST_CHECK_EQUAL(run(batch(vSpread[0] + vSpread[1] - 1)), "bad-deposit-discharge-brassage-short");
    }
}

// BL1-9, the rounding (security 12-20). Below 1,000 sats per gram, a 1-mg spread is worth less than a sat. The payer's
// side rounds up (MgToSats), so the pot still gets a sat, and a 0-sat pot is refused as the note's is (an escrow output
// carries value: D-2026-12-02-1/-2). At 500 sats per gram, a 20-mg receipt at the thin-till Stressed house owes 1 mg (4%,
// rounded up). The holder gets MgToSats(due - 1 mg).
//  - The pot at 0 sats: refused (on master too: -house-key, as above).
//  - The pot at 1 sat: accepted. FAILS on master (-house-key).
namespace {
struct Bl19RateOverride {
    const uint64_t nPrev;
    explicit Bl19RateOverride(uint64_t n) : nPrev(g_nHouseRateTestOverride) { g_nHouseRateTestOverride = n; }
    ~Bl19RateOverride() { g_nHouseRateTestOverride = nPrev; }
};
} // namespace

BOOST_AUTO_TEST_CASE(bl1_9_a_spread_under_a_sat_still_pays_the_pot_a_sat)
{
    BOOST_REQUIRE_EQUAL(g_nHouseRateTestOverride, 1000U);
    const Bl19RateOverride rate(500);   // restored on any exit
    DemandScene sc;
    sc.P = 20;
    const int nAt = 1100;
    const uint64_t nDueMg = sc.P + DepositMaturityInterest(sc.P, (uint32_t)nAt - sc.ORIG, sc.R);
    const CHouse h = MakeBl19House(sc.H, sc.P, (unsigned __int128)sc.P * sc.MAT, true, 1000);
    BOOST_REQUIRE_EQUAL(HouseEffectiveStatus(h, nAt), HOUSE_STATUS_STRESSED);
    BOOST_REQUIRE_EQUAL(GoldBrassageAmount(h, nAt, nDueMg), 1);
    const CAmount amountHolder = MgToSats(nDueMg - 1, 500);
    const std::vector<unsigned char> preauth = sc.PreAuth(sc.payout);
    const CScript scriptPay(sc.payout.begin(), sc.payout.end());
    const Coin demanded = sc.Receipt(1000 | NOTE_DEMAND_PREAUTH_BIT);
    {
        CMutableTransaction m = MakeDischargeTx(sc, h, amountHolder, preauth, scriptPay);
        SpreadOut(m, h, 0);
        BOOST_CHECK_MESSAGE(RunDeposit(m, nAt, h, demanded) != "OK",
                            "BL1-9: a 1-mg spread at 500 sats per gram went to the pot as a 0-sat output and was accepted");
    }
    {
        CMutableTransaction m = MakeDischargeTx(sc, h, amountHolder, preauth, scriptPay);
        SpreadOut(m, h, 1);
        BOOST_CHECK_EQUAL(RunDeposit(m, nAt, h, demanded), "OK");
    }
}

// The spread's layout around the BL1-9 rule (D-2026-12-20-1; fbd, with security's review points): the tagger marks
// vout[1] as escrow only when the payload says the spread is there, so without the flag a batch's vout[1] (entry 1's
// payout) stays the holder's coin; the flag is one encoding and needs its output; vout[1] must be the house's escrow
// script; and no other output may carry it.
BOOST_AUTO_TEST_CASE(bl1_9_spread_layout_tags_and_refusals)
{
    BOOST_REQUIRE_EQUAL(g_nHouseRateTestOverride, 1000U);
    const DemandScene sc, sb;
    const int nAt = 1100;
    const uint64_t nDueMg = sc.P + DepositMaturityInterest(sc.P, (uint32_t)nAt - sc.ORIG, sc.R);
    const CAmount due = (CAmount)nDueMg;
    const unsigned __int128 nWt = (unsigned __int128)sc.P * sc.MAT;
    const BatchReceipt a(sc, COutPoint(uint256S("b19c"), 0)), b(sb, COutPoint(uint256S("b19d"), 0));
    const std::vector<DepositDischargeEntry> vAB{a.Entry(), b.Entry()};
    const CScript payA(sc.payout.begin(), sc.payout.end()), payB(sb.payout.begin(), sb.payout.end());

    // Tags. Unflagged, two entries: vout[1] is B's payout, untagged (connected and in the mempool).
    {
        const std::vector<CTxOut> vOut{CTxOut(due, payA), CTxOut(due, payB)};
        const CTransaction tx(MakeBatchDischargeTx(vAB, {a.out, b.out}, vOut, sc.H, 0));
        for (uint32_t n = 0; n < tx.vout.size(); n++) {
            for (bool fConnected : {true, false}) {
                Coin c(tx.vout[n], nAt, false, false, false, uint256());
                ApplyDepositCoinTags(tx, n, c, fConnected, nAt);
                BOOST_CHECK_MESSAGE(!c.fHouseEscrow && !c.fDeposit, strprintf("unflagged vout[%u] tagged", n));
            }
        }
    }
    // Flagged: vout[1] is the escrow (the house's id once connected), the payouts at vout[0] and vout[2] untagged.
    const CHouse h2 = MakeBl19House(sc.H, 2 * sc.P, 2 * nWt, true, 1000);
    {
        const std::vector<CTxOut> vOut{CTxOut(due, payA), CTxOut(due, payB)};
        CMutableTransaction m = MakeBatchDischargeTx(vAB, {a.out, b.out}, vOut, sc.H, 1);
        SpreadOut(m, h2, 500);
        const CTransaction tx(m);
        BOOST_REQUIRE(tx.vout.size() == 3 && tx.vout[1].scriptPubKey == HouseEscrowScript(h2.houseID));
        for (uint32_t n = 0; n < tx.vout.size(); n++) {
            Coin cConn(tx.vout[n], nAt, false, false, false, uint256()), cPool = cConn;
            ApplyDepositCoinTags(tx, n, cConn, true, nAt);
            ApplyDepositCoinTags(tx, n, cPool, false, 0);
            BOOST_CHECK_EQUAL(cConn.fHouseEscrow, n == 1);
            BOOST_CHECK_EQUAL(cPool.fHouseEscrow, n == 1);
            BOOST_CHECK(!cConn.fDeposit && !cPool.fDeposit);
            if (n == 1)
                BOOST_CHECK_EQUAL(cConn.nHouseID, sc.H);
        }
        BOOST_CHECK_EQUAL(DepositDischargePayoutVout(0, true), 0U);
        BOOST_CHECK_EQUAL(DepositDischargePayoutVout(1, true), 2U);
        BOOST_CHECK_EQUAL(DepositDischargePayoutVout(1, false), 1U);
    }

    // Shape: the flag is 0 or 1, and with it the escrow output is one more than the entries.
    {
        CValidationState state;
        const std::vector<CTxOut> vOut{CTxOut(due, payA), CTxOut(due, payB)};
        CMutableTransaction m = MakeBatchDischargeTx(vAB, {a.out, b.out}, vOut, sc.H, 1);
        BOOST_CHECK(CheckDepositTransactionShape(CTransaction(m), state));
        WithBrassageFlag(m);   // flagged, two outputs for two entries and the escrow
        BOOST_CHECK(!CheckDepositTransactionShape(CTransaction(m), state));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-deposit-discharge-vout");
        DepositDischarge dc;
        BOOST_REQUIRE(DecodeDepositPayload(m.vchDepositPayload, dc));
        dc.fBrassage = 2;
        CDataStream ss(SER_NETWORK, PROTOCOL_VERSION); ss << dc;
        m.vchDepositPayload.assign(ss.begin(), ss.end());
        m.vout.push_back(CTxOut(500, HouseEscrowScript(h2.houseID)));
        CValidationState state2;
        BOOST_CHECK(!CheckDepositTransactionShape(CTransaction(m), state2));
        BOOST_CHECK_EQUAL(state2.GetRejectReason(), "bad-deposit-discharge-brassage-flag");
    }

    // The single-receipt scene for the contextual refusals.
    const std::vector<unsigned char> preauth = sc.PreAuth(sc.payout);
    const CScript scriptPay(sc.payout.begin(), sc.payout.end());
    const Coin demanded = sc.Receipt(1000 | NOTE_DEMAND_PREAUTH_BIT);
    const CHouse hOpen = MakeBl19House(sc.H, sc.P, nWt, false, 1000);
    const CHouse hStressed = MakeBl19House(sc.H, sc.P, nWt, true, 1000);
    const CAmount spread = GoldBrassageAmount(hStressed, nAt, nDueMg);
    BOOST_REQUIRE(spread > 0 && spread < due);
    // Flagged, but vout[1] pays somewhere else: refused, whatever it carries.
    {
        CMutableTransaction m = MakeDischargeTx(sc, hStressed, due - spread, preauth, scriptPay);
        SpreadOut(m, hStressed, spread);
        m.vout[1].scriptPubKey = scriptPay;
        BOOST_CHECK_EQUAL(RunDeposit(m, nAt, hStressed, demanded), "bad-deposit-discharge-brassage-script");
    }
    // A second escrow-script output beside the spread: refused (only vout[1] is tagged).
    {
        CMutableTransaction m = MakeDischargeTx(sc, hStressed, due - spread, preauth, scriptPay);
        SpreadOut(m, hStressed, spread);
        m.vout.push_back(CTxOut(1000, HouseEscrowScript(hStressed.houseID)));
        BOOST_CHECK_EQUAL(RunDeposit(m, nAt, hStressed, demanded), "bad-deposit-discharge-stray-escrow");
    }
    // At an Open house, unflagged, an escrow-script output anywhere: refused.
    {
        CMutableTransaction m = MakeDischargeTx(sc, hOpen, due, preauth, scriptPay);
        m.vout.push_back(CTxOut(1000, HouseEscrowScript(hOpen.houseID)));
        BOOST_CHECK_EQUAL(RunDeposit(m, nAt, hOpen, demanded), "bad-deposit-discharge-stray-escrow");
    }
    // A 0-sat pot: an owed spread is at least a sat (MgToSats rounds up), so it is short.
    {
        CMutableTransaction m = MakeDischargeTx(sc, hStressed, due - spread, preauth, scriptPay);
        SpreadOut(m, hStressed, 0);
        BOOST_CHECK_EQUAL(RunDeposit(m, nAt, hStressed, demanded), "bad-deposit-discharge-brassage-short");
    }
    // The spread joins the pot: the escrow output is listed on the house.
    {
        CMutableTransaction m = MakeDischargeTx(sc, hStressed, due - spread, preauth, scriptPay);
        SpreadOut(m, hStressed, spread);
        CHouse out;
        BOOST_REQUIRE_EQUAL(RunDeposit(m, nAt, hStressed, demanded, &out), "OK");
        BOOST_CHECK(out.EscrowListed(HOUSE_ESCROW_LIST_CHANGE, COutPoint(CTransaction(m).GetHash(), 1)));
    }
}

// BL1-9 (security's review point): a full batch still relays with the spread. MAX_DEPOSIT_DISCHARGE_ENTRIES typical
// entries (a 33-byte key, a P2PKH payout, a 72-byte pre-auth), each custody input empty-scripted, the escrow output at
// vout[1], the house's authorisation, one funding input and a change output stay within MAX_STANDARD_TX_WEIGHT.
BOOST_AUTO_TEST_CASE(bl1_9_full_deposit_batch_with_the_spread_fits_standard_weight)
{
    const CScript payout = GetScriptForDestination(CKeyID(uint160(std::vector<unsigned char>(20, 0x11))));
    std::vector<DepositDischargeEntry> vEntries;
    std::vector<COutPoint> vIn;
    std::vector<CTxOut> vOut;
    for (size_t i = 0; i < MAX_DEPOSIT_DISCHARGE_ENTRIES; i++) {
        DepositDischargeEntry e;
        e.vchHolderPubKey.assign(CPubKey::COMPRESSED_PUBLIC_KEY_SIZE, 0x02);
        e.vchPayoutScript.assign(payout.begin(), payout.end());
        e.vchPreAuthSig.assign(72, 0x30);
        vEntries.push_back(e);
        vIn.push_back(COutPoint(uint256S(strprintf("%x", i + 1)), 0));
        vOut.push_back(CTxOut(1000000, payout));
    }
    const CHouse h = MakeOpenDepositHouse(1);
    CMutableTransaction m = MakeBatchDischargeTx(vEntries, vIn, vOut, 1, 0);
    DepositDischarge dc;
    BOOST_REQUIRE(DecodeDepositPayload(m.vchDepositPayload, dc));
    dc.fBrassage = 1;
    dc.nRateNamed = 1000;
    dc.vchHousePubKey.assign(CPubKey::COMPRESSED_PUBLIC_KEY_SIZE, 0x02);
    dc.vchHouseSig.assign(72, 0x30);
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION); ss << dc;
    m.vchDepositPayload.assign(ss.begin(), ss.end());
    m.vout.insert(m.vout.begin() + 1, CTxOut(40000, HouseEscrowScript(h.houseID)));
    m.vin.back().scriptSig = CScript() << std::vector<unsigned char>(72, 0x30) << std::vector<unsigned char>(33, 0x02);
    m.vout.push_back(CTxOut(COIN, payout));   // change
    const CTransaction tx(m);
    CValidationState state;
    BOOST_REQUIRE_MESSAGE(CheckDepositTransactionShape(tx, state), state.GetRejectReason());
    const int64_t nWeight = GetTransactionWeight(tx);
    BOOST_TEST_MESSAGE(strprintf("BL1-9: a full deposit discharge with the spread weighs %d WU (standard %u)", nWeight,
                                 MAX_STANDARD_TX_WEIGHT));
    BOOST_CHECK_LE(nWeight, (int64_t)MAX_STANDARD_TX_WEIGHT);
}

// ===========================================================================
// GU-1 (D-2026-12-23-3), design draft 4 A: a deposit DEMAND may name the token (gold or USD) and the native charter
// tokens the saver accepts, as an optional trailer; its PROTEST and DISCHARGE restate it. From the gold and USD switch.
// ===========================================================================
namespace {
struct GuDepSwitch {
    const int nBefore;
    explicit GuDepSwitch(int nHeight) : nBefore(Params().GetConsensus().nNativeTokenHeight) { UpdateNativeTokenHeight(nHeight); }
    ~GuDepSwitch() { UpdateNativeTokenHeight(nBefore); }
};
const uint256 GUD_GOLD = uint256S("901d"), GUD_USD = uint256S("05d0"), GUD_GOLD2 = uint256S("901e");
const int64_t GUD_DAY = 86400;
const int64_t GUD_ADDED = 1000 * GUD_DAY;

// House nHouse's native charter (gold and USD added at GUD_ADDED), the token records, the chain clock at nNow.
void GuDepUnits(CUnitsView& units, uint32_t nHouse, int nHeight, int64_t nNow)
{
    CHouseCharter charter;
    for (const uint256& id : {GUD_GOLD, GUD_USD}) {
        CCharterToken t;
        t.nChainID = CHARTER_CHAIN_NATIVE;
        t.vchContract.assign(id.begin(), id.end());
        t.nAddedTime = GUD_ADDED;
        charter.vToken.push_back(t);
    }
    units.Put(HouseCharterKey(nHouse), charter);
    const std::vector<std::pair<uint256, uint8_t>> vTok = {{GUD_GOLD, ISSUED_KIND_GOLD_MG}, {GUD_USD, ISSUED_KIND_USD_CENTS},
                                                           {GUD_GOLD2, ISSUED_KIND_GOLD_MG}};
    for (const auto& k : vTok) {
        CIssuedToken t;
        t.tokenID = k.first;
        t.nKind = k.second;
        units.Put(IssuedTokenKey(k.first), t);
    }
    CChainClock clock;
    clock.nHeight = (uint32_t)(nHeight - 1);
    clock.nMonoTime = clock.nActiveTime = nNow;
    units.Put(ChainClockKey(), clock);
}

void GuDepUsdRate(CUnitsView& units, uint32_t nHouse, uint32_t nPostHeight, uint64_t nCentsPerGram)
{
    Consensus::GramParams gp;
    std::string strReject;
    BOOST_REQUIRE_MESSAGE(ApplyHouseRatePost(units, nHouse, nCentsPerGram, nCentsPerGram, nPostHeight, GUD_ADDED, gp,
                                             strReject, -1, RATE_SERIES_USD), strReject);
}

DemandTokenChoice GuDepChoice(uint8_t nKind, std::vector<uint256> vID)
{
    std::sort(vID.begin(), vID.end());
    DemandTokenChoice c;
    c.nKind = nKind;
    c.vTokenID = vID;
    return c;
}

// The scene's demand with a choice: its id, its custody, the pre-auth over (id, choice).
uint256 GuDepDemandId(const DemandScene& sc, const DemandTokenChoice& c, uint32_t nBidHeight = 0)
{
    DepositDemand d;
    d.nHouseID = sc.H; d.nPrincipal = sc.P; d.nRateBps = sc.R; d.nMaturityHeight = sc.MAT; d.nOriginationHeight = sc.ORIG;
    d.vchPayoutScript = sc.payout;
    d.choice = c;
    d.nBidHeight = nBidHeight;
    return DepositDemandId(COutPoint(uint256S("rc"), 0), d);
}
std::vector<unsigned char> GuDepPreAuth(const DemandScene& sc, const DemandTokenChoice& cId, const DemandTokenChoice& cSigned,
                                        uint32_t nBidHeight = 0)
{
    std::vector<unsigned char> sig;
    BOOST_REQUIRE(sc.key.Sign(DepositPreAuthSigHash(sc.H, sc.P, sc.R, sc.MAT, sc.ORIG, sc.payout,
                                                    GuDepDemandId(sc, cId, nBidHeight), cSigned), sig));
    return sig;
}
// nBidHeight: S (D-2026-12-23-9), needed from the switch
CMutableTransaction GuDepDemandTx(const DemandScene& sc, const DemandTokenChoice& c, uint32_t nBidHeight = 0)
{
    return Repack<DepositDemand>(MakeDemandTx(sc, sc.payout, GuDepPreAuth(sc, c, c, nBidHeight),
                                              NoteDemandCustodyScript(sc.pub, GuDepDemandId(sc, c, nBidHeight))),
                                 [&](DepositDemand& d) { d.choice = c; d.nBidHeight = nBidHeight; });
}
Coin GuDepReceipt(const DemandScene& sc, uint32_t nTag, const DemandTokenChoice& c)
{
    Coin r = sc.Receipt(nTag);
    r.out.scriptPubKey = NoteDemandCustodyScript(sc.pub, GuDepDemandId(sc, c));
    return r;
}
std::string GuDepShape(const CMutableTransaction& mtx)
{
    CValidationState state;
    return CheckDepositTransactionShape(CTransaction(mtx), state) ? std::string("OK") : state.GetRejectReason();
}
} // namespace

// Old forms keep their bytes, ids and digests; a trailer that reads as no choice doesn't decode (one encoding).
BOOST_AUTO_TEST_CASE(gu_deposit_choice_binding_and_trailers)
{
    const DemandScene sc;
    const DemandTokenChoice gold = GuDepChoice(ISSUED_KIND_GOLD_MG, {GUD_GOLD});
    // The old preimages, written out.
    CHashWriter hid(SER_GETHASH, 0);
    hid << std::string("FreeBankDeposit/demandid") << COutPoint(uint256S("rc"), 0) << sc.H << sc.P << sc.R << sc.MAT
        << sc.ORIG << sc.payout;
    const uint256 idOld = hid.GetHash();
    BOOST_CHECK(sc.DemandId(sc.payout) == idOld);
    CHashWriter hpa(SER_GETHASH, 0);
    hpa << std::string("FreeBankDeposit/preauth");
    HashNetworkTag(hpa);
    hpa << sc.H << sc.P << sc.R << sc.MAT << sc.ORIG << sc.payout << idOld;
    BOOST_CHECK(DepositPreAuthSigHash(sc.H, sc.P, sc.R, sc.MAT, sc.ORIG, sc.payout, idOld) == hpa.GetHash());
    const uint256 idGold = GuDepDemandId(sc, gold);
    BOOST_CHECK(idGold != idOld);
    BOOST_CHECK(GuDepDemandId(sc, GuDepChoice(ISSUED_KIND_GOLD_MG, {GUD_GOLD, GUD_GOLD2})) != idGold);
    BOOST_CHECK(GuDepDemandId(sc, GuDepChoice(ISSUED_KIND_USD_CENTS, {GUD_GOLD})) != idGold);
    BOOST_CHECK(DepositPreAuthSigHash(sc.H, sc.P, sc.R, sc.MAT, sc.ORIG, sc.payout, idGold, gold) !=
                DepositPreAuthSigHash(sc.H, sc.P, sc.R, sc.MAT, sc.ORIG, sc.payout, idGold));

    // No choice: the old bytes. A choice: a trailer, which reads back.
    const CMutableTransaction plain = MakeDemandTx(sc, sc.payout, sc.PreAuth(sc.payout), sc.Custody());
    DepositDemand d;
    BOOST_REQUIRE(DecodeDepositPayload(plain.vchDepositPayload, d));
    CDataStream sOld(SER_NETWORK, PROTOCOL_VERSION);
    sOld << d.nHouseID << d.nPrincipal << d.nRateBps << d.nMaturityHeight << d.nOriginationHeight << d.vchHolderPubKey
         << d.vchPayoutScript << d.vchPreAuthSig;
    BOOST_CHECK(plain.vchDepositPayload == std::vector<unsigned char>(sOld.begin(), sOld.end()));
    const CMutableTransaction withChoice = GuDepDemandTx(sc, gold);
    DepositDemand dc;
    BOOST_REQUIRE(DecodeDepositPayload(withChoice.vchDepositPayload, dc));
    BOOST_CHECK(dc.choice == gold);
    // A trailer of kind 0, or an empty choice list on a DISCHARGE, is another encoding of no trailer: refused.
    {
        std::vector<unsigned char> v = plain.vchDepositPayload;
        CDataStream sT(SER_NETWORK, PROTOCOL_VERSION);
        sT << DemandTokenChoice();
        v.insert(v.end(), sT.begin(), sT.end());
        DepositDemand x;
        BOOST_CHECK(!DecodeDepositPayload(v, x));
        const CMutableTransaction dis = MakeDischargeTx(sc, CHouse(), 1, sc.PreAuth(sc.payout), sc.Custody());
        std::vector<unsigned char> w = dis.vchDepositPayload;
        w.push_back(0x00);   // an empty vector
        DepositDischarge y;
        BOOST_CHECK(!DecodeDepositPayload(w, y));
        DepositDischarge z;
        BOOST_CHECK(DecodeDepositPayload(dis.vchDepositPayload, z));
        BOOST_CHECK(z.vChoice.empty());
    }
}

BOOST_AUTO_TEST_CASE(gu_deposit_choice_shape)
{
    DemandScene sc;
    const DemandTokenChoice gold = GuDepChoice(ISSUED_KIND_GOLD_MG, {GUD_GOLD});
    BOOST_CHECK_EQUAL(GuDepShape(GuDepDemandTx(sc, gold)), "OK");
    BOOST_CHECK_EQUAL(GuDepShape(GuDepDemandTx(sc, GuDepChoice(ISSUED_KIND_GENERAL, {GUD_GOLD}))), "bad-deposit-demand-choice");
    BOOST_CHECK_EQUAL(GuDepShape(GuDepDemandTx(sc, GuDepChoice(ISSUED_KIND_GOLD_MG, {}))), "bad-deposit-demand-choice");
    BOOST_CHECK_EQUAL(GuDepShape(GuDepDemandTx(sc, GuDepChoice(ISSUED_KIND_GOLD_MG, {GUD_GOLD, GUD_GOLD}))),
                      "bad-deposit-demand-choice");
    // The 10 g minimum on the principal.
    sc.P = NOTE_SWAP_MIN_MG;
    BOOST_CHECK_EQUAL(GuDepShape(GuDepDemandTx(sc, gold)), "OK");
    BOOST_CHECK_EQUAL(GuDepShape(GuDepDemandTx(sc, GuDepChoice(ISSUED_KIND_USD_CENTS, {GUD_USD}))), "OK");
    sc.P = NOTE_SWAP_MIN_MG - 1;
    BOOST_CHECK_EQUAL(GuDepShape(GuDepDemandTx(sc, gold)), "bad-deposit-demand-choice-small");
    BOOST_CHECK_EQUAL(GuDepShape(GuDepDemandTx(sc, GuDepChoice(ISSUED_KIND_USD_CENTS, {GUD_USD}))),
                      "bad-deposit-demand-choice-small");
    BOOST_CHECK_EQUAL(GuDepShape(MakeDemandTx(sc, sc.payout, sc.PreAuth(sc.payout), sc.Custody())), "OK");   // no choice
    sc.P = 100000;
    // The protest's restated choice, and the discharge's list: one per entry, each none or well formed, one set.
    const CHouse house = MakeOpenDepositHouse(sc.H);
    const CMutableTransaction protest = MakeProtestTx(sc, 1100 | NOTE_DEMAND_PREAUTH_BIT, house, sc.PreAuth(sc.payout));
    BOOST_CHECK_EQUAL(GuDepShape(Repack<DepositProtest>(protest, [&](DepositProtest& p) { p.choice = gold; })), "OK");
    BOOST_CHECK_EQUAL(GuDepShape(Repack<DepositProtest>(protest, [](DepositProtest& p) {
                          p.choice = GuDepChoice(ISSUED_KIND_POOL_LP, {GUD_GOLD}); })), "bad-deposit-protest-choice");
    const CMutableTransaction dis = MakeDischargeTx(sc, house, 200000, sc.PreAuth(sc.payout), DepositScriptForPubKey(sc.pub));
    BOOST_CHECK_EQUAL(GuDepShape(Repack<DepositDischarge>(dis, [&](DepositDischarge& d) { d.vChoice = {gold}; })), "OK");
    BOOST_CHECK_EQUAL(GuDepShape(Repack<DepositDischarge>(dis, [&](DepositDischarge& d) { d.vChoice = {gold, gold}; })),
                      "bad-deposit-discharge-choice");
    BOOST_CHECK_EQUAL(GuDepShape(Repack<DepositDischarge>(dis, [&](DepositDischarge& d) { d.vChoice = {DemandTokenChoice()}; })),
                      "bad-deposit-discharge-choice");
    BOOST_CHECK_EQUAL(GuDepShape(Repack<DepositDischarge>(dis, [&](DepositDischarge& d) {
                          d.vChoice = {gold}; d.vChoice[0].nKind = 0; })), "bad-deposit-discharge-choice");
    BOOST_CHECK_EQUAL(GuDepShape(Repack<DepositDischarge>(dis, [&](DepositDischarge& d) {
                          d.vChoice = {GuDepChoice(ISSUED_KIND_GOLD_MG, {uint256()})}; })), "bad-deposit-discharge-choice");
}

// Before the switch every new form is refused; after it, the tokens named are aged native charter entries of the kind,
// a USD choice needs a USD bid, and the protest and the discharge must restate the choice the pre-auth signed.
BOOST_AUTO_TEST_CASE(gu_deposit_choice_context)
{
    const DemandScene sc;
    CHouse house = MakeOpenDepositHouse(sc.H);
    house.nDepositUnits = sc.P;
    house.SetDepositWtMaturity((unsigned __int128)sc.P * sc.MAT);
    const int nAt = 1100;
    const DemandTokenChoice gold = GuDepChoice(ISSUED_KIND_GOLD_MG, {GUD_GOLD});
    const DemandTokenChoice usd = GuDepChoice(ISSUED_KIND_USD_CENTS, {GUD_USD});
    const Coin plain = sc.Receipt(0);
    CUnitsView units(nullptr);
    GuDepUnits(units, sc.H, nAt, GUD_ADDED + 31 * GUD_DAY);
    ReadViewScope scope(&units);
    const uint32_t nTag = 1000 | NOTE_DEMAND_PREAUTH_BIT;
    const CScript scriptPay(sc.payout.begin(), sc.payout.end());
    const CAmount due = (CAmount)sc.P + DepositMaturityInterest(sc.P, (uint32_t)nAt - sc.ORIG, sc.R);
    const auto dischargeTx = [&](const DemandTokenChoice& cSigned, const std::vector<DemandTokenChoice>& vRestated) {
        return Repack<DepositDischarge>(MakeDischargeTx(sc, house, due, GuDepPreAuth(sc, gold, cSigned), scriptPay),
                                        [&](DepositDischarge& d) { d.vChoice = vRestated; });
    };
    {
        GuDepSwitch sw(nAt + 1);
        BOOST_CHECK_EQUAL(RunDeposit(GuDepDemandTx(sc, gold), nAt, house, plain), "bad-deposit-demand-choice-not-yet");
        BOOST_CHECK_EQUAL(RunDeposit(dischargeTx(gold, {gold}), nAt, house, GuDepReceipt(sc, nTag, gold)),
                          "bad-deposit-discharge-choice-not-yet");
        const CMutableTransaction pr = Repack<DepositProtest>(MakeProtestTx(sc, nTag, house, GuDepPreAuth(sc, gold, gold), {},
                                                                            NoteDemandCustodyScript(sc.pub, GuDepDemandId(sc, gold))),
                                                              [&](DepositProtest& p) { p.choice = gold; });
        BOOST_CHECK_EQUAL(RunDeposit(pr, nAt, house, GuDepReceipt(sc, nTag, gold)), "bad-deposit-protest-choice-not-yet");
        BOOST_CHECK_EQUAL(RunDeposit(MakeDemandTx(sc, sc.payout, sc.PreAuth(sc.payout), sc.Custody()), nAt, house, plain), "OK");
    }
    GuDepSwitch sw(0);
    const uint32_t S = nAt;   // the demand's bid height (D-2026-12-23-9)
    BOOST_CHECK_EQUAL(RunDeposit(GuDepDemandTx(sc, gold, S), nAt, house, plain), "OK");
    BOOST_CHECK_EQUAL(RunDeposit(GuDepDemandTx(sc, GuDepChoice(ISSUED_KIND_GOLD_MG, {GUD_GOLD2}), S), nAt, house, plain),
                      "bad-deposit-demand-choice-token");
    BOOST_CHECK_EQUAL(RunDeposit(GuDepDemandTx(sc, usd, S), nAt, house, plain), "bad-deposit-demand-choice-no-usd-rate");
    {
        CUnitsView young(nullptr);
        GuDepUnits(young, sc.H, nAt, GUD_ADDED + 30 * GUD_DAY - 3600);
        ReadViewScope s2(&young);
        BOOST_CHECK_EQUAL(RunDeposit(GuDepDemandTx(sc, gold, S), nAt, house, plain), "bad-deposit-demand-choice-young");
        GuDepUnits(young, sc.H, nAt, GUD_ADDED + 30 * GUD_DAY);
        BOOST_CHECK_EQUAL(RunDeposit(GuDepDemandTx(sc, gold, S), nAt, house, plain), "OK");
    }
    GuDepUsdRate(units, sc.H, nAt - 1, 7500);
    BOOST_CHECK_EQUAL(RunDeposit(GuDepDemandTx(sc, usd, S), nAt, house, plain), "OK");
    // The scene's discharge restates the choice its pre-auth signed; dropping it or relabelling fails the pre-auth.
    const Coin demanded = GuDepReceipt(sc, nTag, gold);
    BOOST_CHECK_EQUAL(RunDeposit(dischargeTx(gold, {gold}), nAt, house, demanded), "OK");
    BOOST_CHECK_EQUAL(RunDeposit(dischargeTx(gold, {}), nAt, house, demanded), "bad-deposit-discharge-preauth-sig");
    BOOST_CHECK_EQUAL(RunDeposit(dischargeTx(gold, {usd}), nAt, house, demanded), "bad-deposit-discharge-preauth-sig");
    BOOST_CHECK_EQUAL(RunDeposit(dischargeTx(gold, {GuDepChoice(ISSUED_KIND_GOLD_MG, {GUD_GOLD, GUD_GOLD2})}), nAt, house,
                                 demanded), "bad-deposit-discharge-preauth-sig");
    // The protest restates it too (it re-verifies the pre-auth for whoever later pays).
    {
        const int nPro = 1000 + (int)Params().GetConsensus().nDemandWindow;
        CHouse h = house;
        h.nLastAttestHeight = (uint32_t)nPro - 5;
        const CScript custody = NoteDemandCustodyScript(sc.pub, GuDepDemandId(sc, gold));
        const CMutableTransaction pr = MakeProtestTx(sc, nTag, h, GuDepPreAuth(sc, gold, gold), {}, custody);
        BOOST_CHECK_EQUAL(RunDeposit(pr, nPro, h, demanded), "bad-deposit-protest-preauth-sig");
        // Repack re-encodes: re-sign the protest over the payload with the choice.
        DepositProtest p;
        BOOST_REQUIRE(DecodeDepositPayload(pr.vchDepositPayload, p));
        p.choice = gold;
        CMutableTransaction m(pr);
        { CDataStream s0(SER_NETWORK, PROTOCOL_VERSION); s0 << p; m.vchDepositPayload.assign(s0.begin(), s0.end()); }
        BOOST_REQUIRE(sc.key.Sign(DepositProtestSigHash(CTransaction(m)), p.vchHolderSig));
        { CDataStream s1(SER_NETWORK, PROTOCOL_VERSION); s1 << p; m.vchDepositPayload.assign(s1.begin(), s1.end()); }
        BOOST_CHECK_EQUAL(RunDeposit(m, nPro, h, demanded), "OK");
    }
}

// GU-1 draft 4 A, B, G and H on deposits: a DISCHARGE with choices may deliver the saver's named tokens at each entry's
// payout output; they count at their grams, the output's sECX makes up the rest, within 6 clock blocks of the demand.
namespace {
const COutPoint GUD_TOKEN_IN(uint256S("70c0"), 0);
Coin GuDepTokenCoin(const uint256& token, uint64_t nUnits, uint64_t nFrozen = 0)
{
    Coin c(CTxOut(ISSUED_COIN_VALUE, CScript() << OP_TRUE), 100, false, false, false, uint256());
    c.SetIssued(token, nUnits, nFrozen);
    return c;
}
std::string RunDepositTok(const CMutableTransaction& mtx, int nHeight, const CHouse& house, const Coin& receipt,
                          const Coin& tokenCoin, CHouse* pOut = nullptr)
{
    auto fnGetHouse = [&](uint32_t id, CHouse& out) { if (id == house.nHouseID) { out = house; return true; } return false; };
    auto fnGetCoin = [&](const COutPoint& o, Coin& c) {
        if (o == COutPoint(uint256S("rc"), 0)) { c = receipt; return true; }
        if (o == GUD_TOKEN_IN) { c = tokenCoin; return true; }
        return false;
    };
    CValidationState state; CHouse houseOut; bool fChanged = false;
    const bool f = CheckDepositOperation(CTransaction(mtx), state, nHeight, fnGetHouse, fnGetCoin, houseOut, fChanged, OpPath::BLOCK);
    if (pOut) *pOut = houseOut;
    return f ? std::string("OK") : state.GetRejectReason();
}
} // namespace

BOOST_AUTO_TEST_CASE(gu_deposit_token_discharge)
{
    const DemandScene sc;
    CHouse house = MakeOpenDepositHouse(sc.H);
    house.nDepositUnits = sc.P;
    house.SetDepositWtMaturity((unsigned __int128)sc.P * sc.MAT);
    const int nAt = 1100;
    const DemandTokenChoice gold = GuDepChoice(ISSUED_KIND_GOLD_MG, {GUD_GOLD});
    const DemandTokenChoice usd = GuDepChoice(ISSUED_KIND_USD_CENTS, {GUD_USD});
    const CScript scriptPay(sc.payout.begin(), sc.payout.end());
    const uint64_t due = sc.P + (uint64_t)DepositMaturityInterest(sc.P, (uint32_t)nAt - sc.ORIG, sc.R);   // mg = sats here
    // A discharge of the demand made with c at D, paying amount sats, delivering nUnits of token (0: none).
    const auto tx = [&](const DemandTokenChoice& c, CAmount amount, const uint256& token, uint64_t nUnits,
                        bool fChoices = true) {
        CMutableTransaction m = Repack<DepositDischarge>(MakeDischargeTx(sc, house, amount, GuDepPreAuth(sc, c, c), scriptPay),
                                                         [&](DepositDischarge& d) { if (fChoices) d.vChoice = {c}; });
        if (nUnits) {
            m.vin.push_back(CTxIn(GUD_TOKEN_IN));
            CIssuedOut o;
            o.tokenID = token;
            o.nUnits = nUnits;
            m.vIssuedOut.push_back(o);
        }
        return m;
    };
    const auto receipt = [&](const DemandTokenChoice& c, uint32_t D) { return GuDepReceipt(sc, D | NOTE_DEMAND_PREAUTH_BIT, c); };
    const Coin tok = GuDepTokenCoin(GUD_GOLD, due);

    // The annex: on a DISCHARGE with choices only; its token coin passes the coloured-input guard there only.
    {
        std::string str;
        BOOST_CHECK(CheckIssuedShape(CTransaction(tx(gold, 0, GUD_GOLD, due)), str));
        BOOST_CHECK(!CheckIssuedShape(CTransaction(tx(gold, 0, GUD_GOLD, due, false)), str));
        BOOST_CHECK_EQUAL(str, "bad-issued-annex-op");
        const auto inputs = [&](const CMutableTransaction& m) {
            CCoinsView base; CCoinsViewCache cache(&base);
            cache.AddCoin(COutPoint(uint256S("rc"), 0), receipt(gold, nAt - 3), false);
            cache.AddCoin(COutPoint(uint256S("ff"), 0),
                          Coin(CTxOut(10 * COIN, DepositScriptForPubKey(FreshPubKey())), 60, false, false, false, uint256()), false);
            cache.AddCoin(GUD_TOKEN_IN, Coin(tok), false);
            CValidationState state; CAmount fee = 0;
            return Consensus::CheckTxInputs(CTransaction(m), state, cache, nAt, fee) ? std::string("OK") : state.GetRejectReason();
        };
        BOOST_CHECK_EQUAL(inputs(tx(gold, 0, GUD_GOLD, due)), "OK");
        CMutableTransaction m = tx(gold, 0, GUD_GOLD, due, false);
        m.vIssuedOut.clear();
        BOOST_CHECK_EQUAL(inputs(m), "bad-deposit-colored-input");
    }

    CUnitsView units(nullptr);
    GuDepUnits(units, sc.H, nAt, GUD_ADDED + 31 * GUD_DAY);
    ReadViewScope scope(&units);
    {
        GuDepSwitch before(nAt + 1);
        BOOST_CHECK_EQUAL(RunDepositTok(tx(gold, 0, GUD_GOLD, due), nAt, house, receipt(gold, nAt - 3), tok),
                          "bad-deposit-discharge-choice-not-yet");
    }
    GuDepSwitch sw(0);
    const uint32_t D = nAt - 3;
    // Gold at its units; with sECX on the same output; sECX alone as before.
    BOOST_CHECK_EQUAL(RunDepositTok(tx(gold, 0, GUD_GOLD, due), nAt, house, receipt(gold, D), tok), "OK");
    BOOST_CHECK_EQUAL(RunDepositTok(tx(gold, 0, GUD_GOLD, due - 1), nAt, house, receipt(gold, D), tok),
                      "bad-deposit-discharge-underpaid");
    BOOST_CHECK_EQUAL(RunDepositTok(tx(gold, 500, GUD_GOLD, due - 500), nAt, house, receipt(gold, D), tok), "OK");
    BOOST_CHECK_EQUAL(RunDepositTok(tx(gold, 499, GUD_GOLD, due - 500), nAt, house, receipt(gold, D), tok),
                      "bad-deposit-discharge-underpaid");
    BOOST_CHECK_EQUAL(RunDepositTok(tx(gold, (CAmount)due, uint256(), 0), nAt, house, receipt(gold, D), tok), "OK");
    BOOST_CHECK_EQUAL(RunDepositTok(tx(gold, (CAmount)due - 1, uint256(), 0), nAt, house, receipt(gold, D), tok),
                      "bad-deposit-discharge-underpaid");
    // USD at the bid recorded at the demand (8,000 cents a gram): due mg is due x 8 cents.
    const Coin tokUsd = GuDepTokenCoin(GUD_USD, due * 8);
    BOOST_CHECK_EQUAL(RunDepositTok(tx(usd, 0, GUD_USD, due * 8), nAt, house, receipt(usd, D), tokUsd),
                      "bad-deposit-discharge-underpaid");   // none recorded: the tokens count 0
    units.Put(DemandUsdBidKey(sc.H, D), (uint64_t)8000);
    BOOST_CHECK_EQUAL(RunDepositTok(tx(usd, 0, GUD_USD, due * 8), nAt, house, receipt(usd, D), tokUsd), "OK");
    BOOST_CHECK_EQUAL(RunDepositTok(tx(usd, 0, GUD_USD, due * 8 - 1), nAt, house, receipt(usd, D), tokUsd),
                      "bad-deposit-discharge-underpaid");
    BOOST_CHECK_EQUAL(RunDepositTok(tx(usd, 1, GUD_USD, due * 8 - 1), nAt, house, receipt(usd, D), tokUsd), "OK");
    // The window: 6 clock blocks, then sECX only.
    BOOST_CHECK_EQUAL(RunDepositTok(tx(gold, 0, GUD_GOLD, due), nAt, house, receipt(gold, nAt - 6), tok), "OK");
    BOOST_CHECK_EQUAL(RunDepositTok(tx(gold, 0, GUD_GOLD, due), nAt, house, receipt(gold, nAt - 7), tok),
                      "bad-deposit-discharge-token-late");
    BOOST_CHECK_EQUAL(RunDepositTok(tx(gold, (CAmount)due, uint256(), 0), nAt, house, receipt(gold, nAt - 7), tok), "OK");
    // The token named, of the kind named, not the house's own, unfrozen at the parent.
    BOOST_CHECK_EQUAL(RunDepositTok(tx(gold, 0, GUD_GOLD2, due), nAt, house, receipt(gold, D), GuDepTokenCoin(GUD_GOLD2, due)),
                      "bad-deposit-discharge-token-not-chosen");
    BOOST_CHECK_EQUAL(RunDepositTok(tx(gold, 0, GUD_GOLD, due), nAt, house, receipt(gold, D), GuDepTokenCoin(GUD_GOLD, due, 1)),
                      "bad-deposit-discharge-token-frozen");
    {
        CUnitsView own(nullptr);
        GuDepUnits(own, sc.H, nAt, GUD_ADDED + 31 * GUD_DAY);
        CIssuedToken t;
        BOOST_REQUIRE(own.Get(IssuedTokenKey(GUD_GOLD), t));
        t.nIssuerHouseID = sc.H;
        own.Put(IssuedTokenKey(GUD_GOLD), t);
        ReadViewScope s2(&own);
        BOOST_CHECK_EQUAL(RunDepositTok(tx(gold, 0, GUD_GOLD, due), nAt, house, receipt(gold, D), tok),
                          "bad-deposit-discharge-token-own");
    }
    {
        CUnitsView start(nullptr);
        GuDepUnits(start, sc.H, nAt, GUD_ADDED + 31 * GUD_DAY);
        start.Put(IssuedFrozenKey(GUD_TOKEN_IN.hash, GUD_TOKEN_IN.n), (uint64_t)1);
        ReadViewScope s2(&units, &start);
        BOOST_CHECK_EQUAL(RunDepositTok(tx(gold, 0, GUD_GOLD, due), nAt, house, receipt(gold, D), tok),
                          "bad-deposit-discharge-token-frozen");
    }
    // Draft 4 B: the public count per kind, for each entry paid short of its amount in the named tokens.
    const auto counts = [&](const CMutableTransaction& m, const Coin& r, const Coin& coinTok) {
        CHouse out;
        BOOST_REQUIRE_EQUAL(RunDepositTok(m, nAt, house, r, coinTok, &out), "OK");
        return std::make_pair(out.nGoldChoicePaidShort, out.nUsdChoicePaidShort);
    };
    const std::pair<uint32_t, uint32_t> none(0, 0), oneGold(1, 0), oneUsd(0, 1);
    BOOST_CHECK(counts(tx(gold, 0, GUD_GOLD, due), receipt(gold, D), tok) == none);
    BOOST_CHECK(counts(tx(gold, 500, GUD_GOLD, due - 500), receipt(gold, D), tok) == oneGold);
    BOOST_CHECK(counts(tx(gold, (CAmount)due, uint256(), 0), receipt(gold, nAt - 7), tok) == oneGold);
    BOOST_CHECK(counts(tx(usd, 0, GUD_USD, due * 8), receipt(usd, D), tokUsd) == none);
    BOOST_CHECK(counts(tx(usd, (CAmount)due, uint256(), 0), receipt(usd, D), tokUsd) == oneUsd);
    {
        CHouse out;
        BOOST_CHECK_EQUAL(RunDeposit(MakeDischargeTx(sc, house, (CAmount)due, sc.PreAuth(sc.payout), scriptPay), nAt, house,
                                     sc.Receipt(D | NOTE_DEMAND_PREAUTH_BIT), &out), "OK");   // no choice: no count
        BOOST_CHECK(std::make_pair(out.nGoldChoicePaidShort, out.nUsdChoicePaidShort) == none);
    }
}

// ===========================================================================
// D-2026-12-23-9 (the expiry half) on deposits: from the gold and USD switch a deposit DEMAND carries S, the height whose
// bid its holder saw, in its trailer after the choice slot, and confirms only at S <= h <= S + 11. Only its own
// confirmation: the receipt's protest and discharge are never refused for its age.
// ===========================================================================
namespace {
std::pair<std::string, int> GuDepVerdict(const CMutableTransaction& mtx, int nHeight, const CHouse& house, const Coin& receipt,
                                         bool fMempool)
{
    const COutPoint rOut(uint256S("rc"), 0);
    auto fnGetHouse = [&](uint32_t id, CHouse& out) { if (id == house.nHouseID) { out = house; return true; } return false; };
    auto fnGetCoin = [&](const COutPoint& o, Coin& c) { if (o == rOut) { c = receipt; return true; } return false; };
    CValidationState state; CHouse houseOut; bool fChanged = false;
    const bool f = CheckDepositOperation(CTransaction(mtx), state, nHeight, fnGetHouse, fnGetCoin, houseOut, fChanged, fMempool ? OpPath::ATMP : OpPath::BLOCK);
    int nDoS = 0;
    state.IsInvalid(nDoS);
    return {f ? std::string("OK") : state.GetRejectReason(), nDoS};
}
CHouse GuDepHouseAt(const DemandScene& sc, int h)
{
    CHouse house = MakeOpenDepositHouse(sc.H);
    house.nDepositUnits = sc.P;
    house.SetDepositWtMaturity((unsigned __int128)sc.P * sc.MAT);
    house.nLastAttestHeight = (uint32_t)h - 1;
    return house;
}
} // namespace

// Security's condition 1 on deposits: h = S - 1 refused, h = S and S + 11 accepted, h = S + 12 refused, with and without
// a choice; no S from the switch, S before it; DoS 100 in a block, 0 on the mempool path.
BOOST_AUTO_TEST_CASE(gu_deposit_demand_window_both_ends)
{
    const DemandScene sc;
    const uint32_t S = 1100;
    const Coin plain = sc.Receipt(0);
    GuDepSwitch sw(0);
    const DemandTokenChoice gold = GuDepChoice(ISSUED_KIND_GOLD_MG, {GUD_GOLD});
    const DemandTokenChoice usd = GuDepChoice(ISSUED_KIND_USD_CENTS, {GUD_USD});
    const auto at = [&](const CMutableTransaction& mtx, int h) {
        CUnitsView units(nullptr);
        GuDepUnits(units, sc.H, h, GUD_ADDED + 31 * GUD_DAY);
        GuDepUsdRate(units, sc.H, S - 100, 7500);
        ReadViewScope scope(&units);
        return RunDeposit(mtx, h, GuDepHouseAt(sc, h), plain);
    };
    for (const DemandTokenChoice& c : {DemandTokenChoice(), gold, usd}) {
        const CMutableTransaction mtx = GuDepDemandTx(sc, c, S);
        const std::string strCase = strprintf("choice kind %d", (int)c.nKind);
        BOOST_CHECK_MESSAGE(at(mtx, S - 1) == "bad-deposit-demand-bid-height", strCase + ": " + at(mtx, S - 1));
        BOOST_CHECK_MESSAGE(at(mtx, S) == "OK", strCase + ": " + at(mtx, S));
        BOOST_CHECK_MESSAGE(at(mtx, S + 11) == "OK", strCase + ": " + at(mtx, S + 11));
        BOOST_CHECK_MESSAGE(at(mtx, S + 12) == "bad-deposit-demand-expired", strCase + ": " + at(mtx, S + 12));
        BOOST_CHECK_MESSAGE(at(GuDepDemandTx(sc, c), S) == "bad-deposit-demand-no-bid-height", strCase);
    }
    const CHouse house = GuDepHouseAt(sc, S + 12);
    const CMutableTransaction mtx = GuDepDemandTx(sc, DemandTokenChoice(), S);
    BOOST_CHECK(GuDepVerdict(mtx, S + 12, house, plain, false) == std::make_pair(std::string("bad-deposit-demand-expired"), 100));
    BOOST_CHECK(GuDepVerdict(mtx, S + 12, house, plain, true) == std::make_pair(std::string("bad-deposit-demand-expired"), 0));
    BOOST_CHECK(GuDepVerdict(mtx, S - 1, house, plain, false) == std::make_pair(std::string("bad-deposit-demand-bid-height"), 100));
    BOOST_CHECK(GuDepVerdict(mtx, S - 1, house, plain, true) == std::make_pair(std::string("bad-deposit-demand-bid-height"), 0));
    const CMutableTransaction none = GuDepDemandTx(sc, DemandTokenChoice());
    BOOST_CHECK(GuDepVerdict(none, S, house, plain, false) == std::make_pair(std::string("bad-deposit-demand-no-bid-height"), 100));
    BOOST_CHECK(GuDepVerdict(none, S, house, plain, true) == std::make_pair(std::string("bad-deposit-demand-no-bid-height"), 0));
    {
        GuDepSwitch off(S + 1);
        const CHouse h0 = GuDepHouseAt(sc, S);
        BOOST_CHECK(GuDepVerdict(mtx, S, h0, plain, false) == std::make_pair(std::string("bad-deposit-demand-bid-height-not-yet"), 100));
        BOOST_CHECK(GuDepVerdict(mtx, S, h0, plain, true) == std::make_pair(std::string("bad-deposit-demand-bid-height-not-yet"), 0));
        BOOST_CHECK_EQUAL(RunDeposit(none, S, h0, plain), "OK");   // the old rule
    }
}

// The trailer: without S the old bytes (with or without a choice); with S the choice slot (kind 0 and no ids for none)
// then S. One encoding. S is in the demand id, so a re-dated demand fails its custody script and its pre-auth.
BOOST_AUTO_TEST_CASE(gu_deposit_demand_bid_height_trailer_and_binding)
{
    const DemandScene sc;
    const uint32_t S = 1100;
    const DemandTokenChoice gold = GuDepChoice(ISSUED_KIND_GOLD_MG, {GUD_GOLD});
    DepositDemand d;
    BOOST_REQUIRE(DecodeDepositPayload(MakeDemandTx(sc, sc.payout, sc.PreAuth(sc.payout), sc.Custody()).vchDepositPayload, d));
    const auto enc = [](const DepositDemand& x) {
        CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
        ss << x;
        return std::vector<unsigned char>(ss.begin(), ss.end());
    };
    const std::vector<unsigned char> vBase = enc(d);
    // S without a choice: the empty slot (kind 0, no ids) then S
    DepositDemand dS = d;
    dS.nBidHeight = S;
    std::vector<unsigned char> vWant = vBase;
    {
        CDataStream t(SER_NETWORK, PROTOCOL_VERSION);
        t << DemandTokenChoice() << S;
        vWant.insert(vWant.end(), t.begin(), t.end());
    }
    BOOST_CHECK(enc(dS) == vWant);
    DepositDemand back;
    BOOST_REQUIRE(DecodeDepositPayload(vWant, back));
    BOOST_CHECK_EQUAL(back.nBidHeight, S);
    BOOST_CHECK(!back.choice.IsSet());
    // A choice and S: the choice then S. A choice without S: the old trailer.
    DepositDemand dC = d;
    dC.choice = gold;
    const std::vector<unsigned char> vChoice = enc(dC);
    dC.nBidHeight = S;
    std::vector<unsigned char> vChoiceS = vChoice;
    {
        CDataStream t(SER_NETWORK, PROTOCOL_VERSION);
        t << S;
        vChoiceS.insert(vChoiceS.end(), t.begin(), t.end());
    }
    BOOST_CHECK(enc(dC) == vChoiceS);
    DepositDemand backC;
    BOOST_REQUIRE(DecodeDepositPayload(vChoiceS, backC));
    BOOST_CHECK(backC.choice == gold);
    BOOST_CHECK_EQUAL(backC.nBidHeight, S);
    DepositDemand backC0;
    BOOST_REQUIRE(DecodeDepositPayload(vChoice, backC0));
    BOOST_CHECK_EQUAL(backC0.nBidHeight, 0U);
    // One encoding: S of 0; ids under no kind; a short S; bytes after S
    {
        DepositDemand x;
        std::vector<unsigned char> v0 = vBase;
        CDataStream t(SER_NETWORK, PROTOCOL_VERSION);
        t << DemandTokenChoice() << (uint32_t)0;
        v0.insert(v0.end(), t.begin(), t.end());
        BOOST_CHECK(!DecodeDepositPayload(v0, x));
        DemandTokenChoice idsNoKind;
        idsNoKind.vTokenID = {GUD_GOLD};
        std::vector<unsigned char> v1 = vBase;
        CDataStream t1(SER_NETWORK, PROTOCOL_VERSION);
        t1 << idsNoKind << S;
        v1.insert(v1.end(), t1.begin(), t1.end());
        BOOST_CHECK(!DecodeDepositPayload(v1, x));
        BOOST_CHECK(!DecodeDepositPayload(std::vector<unsigned char>(vWant.begin(), vWant.end() - 1), x));
        std::vector<unsigned char> v2 = vWant;
        v2.push_back(0x01);
        BOOST_CHECK(!DecodeDepositPayload(v2, x));
    }
    // The id: S in it only when set
    BOOST_CHECK(GuDepDemandId(sc, DemandTokenChoice(), 0) == sc.DemandId(sc.payout));
    BOOST_CHECK(GuDepDemandId(sc, DemandTokenChoice(), S) != sc.DemandId(sc.payout));
    BOOST_CHECK(GuDepDemandId(sc, gold, S) != GuDepDemandId(sc, gold));
    BOOST_CHECK(GuDepDemandId(sc, gold, S) != GuDepDemandId(sc, gold, S + 1));
    // Re-dated: its custody carries the old id; with the custody re-made, the pre-auth signed the old id
    GuDepSwitch sw(0);
    const CHouse house = GuDepHouseAt(sc, S);
    const Coin plain = sc.Receipt(0);
    const CMutableTransaction good = GuDepDemandTx(sc, DemandTokenChoice(), S);
    BOOST_CHECK_EQUAL(RunDeposit(good, S, house, plain), "OK");
    CMutableTransaction redated = Repack<DepositDemand>(good, [&](DepositDemand& x) { x.nBidHeight = S - 1; });
    BOOST_CHECK_EQUAL(RunDeposit(redated, S, house, plain), "bad-deposit-demand-custody-script");
    redated.vout[0].scriptPubKey = NoteDemandCustodyScript(sc.pub, GuDepDemandId(sc, DemandTokenChoice(), S - 1));
    BOOST_CHECK_EQUAL(RunDeposit(redated, S, house, plain), "bad-deposit-demand-preauth-sig");
}

// Security's condition 2 on deposits: a discharge 500 blocks after the demand, and a protest after the week, are never
// refused for its age.
BOOST_AUTO_TEST_CASE(gu_deposit_demand_expiry_binds_only_its_confirmation)
{
    const DemandScene sc;
    const uint32_t S = 1100;
    const uint32_t W = Params().GetConsensus().nDemandWindow;
    GuDepSwitch sw(0);
    const uint32_t nTag = S | NOTE_DEMAND_PREAUTH_BIT;
    const uint256 id = GuDepDemandId(sc, DemandTokenChoice(), S);
    const CScript custody = NoteDemandCustodyScript(sc.pub, id);
    Coin demanded = sc.Receipt(nTag);
    demanded.out.scriptPubKey = custody;
    const std::vector<unsigned char> preauth = GuDepPreAuth(sc, DemandTokenChoice(), DemandTokenChoice(), S);
    const CScript scriptPay(sc.payout.begin(), sc.payout.end());
    {
        const int h = (int)S + 500;
        const CHouse house = GuDepHouseAt(sc, h);
        const CAmount due = (CAmount)sc.P + DepositMaturityInterest(sc.P, (uint32_t)h - sc.ORIG, sc.R);
        BOOST_CHECK_EQUAL(RunDeposit(MakeDischargeTx(sc, house, due, preauth, scriptPay), h, house, demanded), "OK");
    }
    {
        const int h = (int)(S + W);
        const CHouse house = GuDepHouseAt(sc, h);
        BOOST_CHECK_EQUAL(RunDeposit(MakeProtestTx(sc, nTag, house, preauth, {}, custody), h, house, demanded), "OK");
    }
}

namespace {
/** The family rules' switch at nHeight for one scope; never again after it. */
struct FamilyRuleHeight {
    explicit FamilyRuleHeight(int nHeight) { UpdateFamilyRuleHeight(nHeight); }
    ~FamilyRuleHeight() { UpdateFamilyRuleHeight(Consensus::FAMILY_RULE_HEIGHT_NEVER); }
};
} // namespace

// FR-1 package 1, BINDING step B4, S1X-56: from the family rules' switch a deposit PROTEST re-issues the receipt under
// a new id, H(prior id, the payout it restates, its choice when set), and restates a pre-auth over that id, so the
// DEMAND's pre-auth (over the prior id, to the DEMAND's payout) no longer discharges the receipt. Below the switch,
// today's: the re-issue keeps the id, and the DEMAND's pre-auth still discharges to the old payout.
BOOST_AUTO_TEST_CASE(s1x_56_protest_reissues_under_a_new_id)
{
    const DemandScene sc;
    const uint32_t nTag = 1100 | NOTE_DEMAND_PREAUTH_BIT;
    const int nAt = 1100 + (int)Params().GetConsensus().nDemandWindow;   // the protest
    const int nPay = nAt + 1;                                            // the discharge
    CHouse house = MakeOpenDepositHouse(sc.H);
    house.nDepositUnits = sc.P;
    house.SetDepositWtMaturity((unsigned __int128)sc.P * sc.MAT);
    house.nLastAttestHeight = (uint32_t)nAt - 5;   // Open at the protest
    const Coin demanded = sc.Receipt(nTag);

    const uint256 idPrior = sc.DemandId(sc.payout);
    const std::vector<unsigned char>& payoutA = sc.payout;                // the DEMAND's
    const CScript scriptA(payoutA.begin(), payoutA.end());
    const CScript scriptB = DepositScriptForPubKey(FreshPubKey());       // the protest's
    const std::vector<unsigned char> payoutB(scriptB.begin(), scriptB.end());
    const uint256 idNewB = DepositProtestDemandId(idPrior, payoutB, DemandTokenChoice());
    const uint256 idNewA = DepositProtestDemandId(idPrior, payoutA, DemandTokenChoice());
    auto PreAuth = [&](const std::vector<unsigned char>& vchPayout, const uint256& id) {
        std::vector<unsigned char> sig;
        BOOST_REQUIRE(sc.key.Sign(DepositPreAuthSigHash(sc.H, sc.P, sc.R, sc.MAT, sc.ORIG, vchPayout, id), sig));
        return sig;
    };
    const std::vector<unsigned char> preauthDemand = PreAuth(payoutA, idPrior);
    // The receipt the protest re-issued: on the custody script carrying id, protested.
    auto Reissued = [&](const uint256& id) {
        Coin c = sc.Receipt(nTag | NOTE_DEMAND_PROTESTED_BIT);
        c.out.scriptPubKey = NoteDemandCustodyScript(sc.pub, id);
        return c;
    };
    // The interest rounded up, as the wallet pays it: valid on both sides of the switch (ARITH A2's rounding).
    const CAmount due = (CAmount)sc.P + DepositMaturityInterest(sc.P, (uint32_t)nPay - sc.ORIG, sc.R, /*fUp=*/true);
    auto Discharge = [&](const CHouse& h, const Coin& receipt, const std::vector<unsigned char>& vchPayout,
                         const std::vector<unsigned char>& vchPreAuth) {
        return RunDeposit(MakeDischargeTx(sc, h, due + ReceiptSatsAt(nPay, receipt), vchPreAuth,
                                          CScript(vchPayout.begin(), vchPayout.end()), vchPayout), nPay, h, receipt);
    };

    // Never (every public network): today's verdicts. The protest restates payout B over the prior id; the re-issue
    // keeps it, and both the DEMAND's pre-auth (to A) and the protest's (to B) discharge it.
    CHouse hProtested;
    BOOST_REQUIRE_EQUAL(RunDeposit(MakeProtestTx(sc, nTag, house, PreAuth(payoutB, idPrior), payoutB,
                                                 NoteDemandCustodyScript(sc.pub, idPrior)), nAt, house, demanded,
                                   &hProtested), "OK");
    BOOST_CHECK_EQUAL(Discharge(hProtested, Reissued(idPrior), payoutA, preauthDemand), "OK");
    BOOST_CHECK_EQUAL(Discharge(hProtested, Reissued(idPrior), payoutB, PreAuth(payoutB, idPrior)), "OK");

    {
        // A switch configured above the protest's height: still today's.
        FamilyRuleHeight sw(nAt + 1);
        BOOST_CHECK_EQUAL(RunDeposit(MakeProtestTx(sc, nTag, house, PreAuth(payoutB, idPrior), payoutB,
                                                   NoteDemandCustodyScript(sc.pub, idPrior)), nAt, house, demanded),
                          "OK");
    }

    FamilyRuleHeight sw(nAt);
    // From the switch: the protest built before it (the pre-auth over the prior id) is refused, so is one whose
    // re-issue keeps the prior id; the rebuilt one (a fresh pre-auth over the new id, which the re-issue carries) is
    // valid. The wallet re-signs even when the payout is unchanged: the id still changes.
    BOOST_CHECK_EQUAL(RunDeposit(MakeProtestTx(sc, nTag, house, PreAuth(payoutB, idPrior), payoutB,
                                               NoteDemandCustodyScript(sc.pub, idPrior)), nAt, house, demanded),
                      "bad-deposit-protest-preauth-sig");
    BOOST_CHECK_EQUAL(RunDeposit(MakeProtestTx(sc, nTag, house, PreAuth(payoutB, idNewB), payoutB,
                                               NoteDemandCustodyScript(sc.pub, idPrior)), nAt, house, demanded),
                      "bad-deposit-protest-custody-script");
    BOOST_CHECK_EQUAL(RunDeposit(MakeProtestTx(sc, nTag, house, preauthDemand, payoutA,
                                               NoteDemandCustodyScript(sc.pub, idPrior)), nAt, house, demanded),
                      "bad-deposit-protest-preauth-sig");
    BOOST_CHECK_EQUAL(RunDeposit(MakeProtestTx(sc, nTag, house, PreAuth(payoutA, idNewA), payoutA,
                                               NoteDemandCustodyScript(sc.pub, idNewA)), nAt, house, demanded), "OK");
    CHouse hProtestedOn;
    BOOST_REQUIRE_EQUAL(RunDeposit(MakeProtestTx(sc, nTag, house, PreAuth(payoutB, idNewB), payoutB,
                                                 NoteDemandCustodyScript(sc.pub, idNewB)), nAt, house, demanded,
                                   &hProtestedOn), "OK");
    // The re-issued receipt: the DEMAND's pre-auth no longer pays it to A; the protest's pays it to B.
    BOOST_CHECK_EQUAL(Discharge(hProtestedOn, Reissued(idNewB), payoutA, preauthDemand),
                      "bad-deposit-discharge-preauth-sig");
    BOOST_CHECK_EQUAL(Discharge(hProtestedOn, Reissued(idNewB), payoutB, PreAuth(payoutB, idNewB)), "OK");
}

// The re-issued id commits to the prior id, the payout and the choice (when set), and is never the prior id.
BOOST_AUTO_TEST_CASE(s1x_56_protest_id_preimage)
{
    const uint256 idPrior = uint256S("5156");
    const std::vector<unsigned char> payoutA = ParseHex("76a914aabbccddeeff0011223344556677889900aabbcc88ac");
    std::vector<unsigned char> payoutB = payoutA;
    payoutB[5] ^= 1;
    DemandTokenChoice choice;
    choice.nKind = ISSUED_KIND_USD_CENTS;
    choice.vTokenID.push_back(uint256S("70c1"));
    BOOST_REQUIRE(choice.IsSet());
    const uint256 id = DepositProtestDemandId(idPrior, payoutA, DemandTokenChoice());
    BOOST_CHECK(id != idPrior);
    BOOST_CHECK(id == DepositProtestDemandId(idPrior, payoutA, DemandTokenChoice()));
    BOOST_CHECK(id != DepositProtestDemandId(uint256S("5157"), payoutA, DemandTokenChoice()));
    BOOST_CHECK(id != DepositProtestDemandId(idPrior, payoutB, DemandTokenChoice()));
    BOOST_CHECK(id != DepositProtestDemandId(idPrior, payoutA, choice));
}

// FR-1 package 1, ARITH step A2, DEP-ROUND: from the family rules' switch a deposit receipt's interest rounds up and
// the spread it bears at a discharge rounds down (the pot still takes it rounded up): nobody can split a receipt. A
// WITHDRAW and a DISCHARGE paying today's floor pass below the switch and are refused from it; what the wallet builds
// (the interest up and the spread down, at every height) passes on both sides.
BOOST_AUTO_TEST_CASE(dep_round_a_receipt_is_owed_its_interest_rounded_up)
{
    BOOST_REQUIRE_EQUAL(g_nHouseRateTestOverride, 1000U);   // a mg is a sat
    // WITHDRAW at an Open house.
    {
        CKey keyHolder; keyHolder.MakeNewKey(true);
        const CPubKey pubH = keyHolder.GetPubKey();
        const std::vector<unsigned char> holderPub(pubH.begin(), pubH.end());
        const uint32_t H = 5; const uint64_t P = 100000; const uint32_t R = 500, MAT = 1000, ORIG = 50;
        Coin receipt(CTxOut(DEPOSIT_DUST_VALUE, DepositScriptForPubKey(holderPub)), 60, false, false, false, uint256());
        receipt.SetDeposit(H, P, R, MAT, ORIG);
        auto fnGetCoin = [&](const COutPoint& o, Coin& c) {
            if (o == COutPoint(uint256S("dr"), 0)) { c = receipt; return true; } return false;
        };
        int nHeight = 2000;
        while (DepositMaturityInterest(P, (uint32_t)nHeight - ORIG, R) ==
               DepositMaturityInterest(P, (uint32_t)nHeight - ORIG, R, true))
            nHeight++;
        const CAmount amountToday = (CAmount)P + DepositMaturityInterest(P, (uint32_t)nHeight - ORIG, R);
        const CAmount amountRule = (CAmount)P + DepositMaturityInterest(P, (uint32_t)nHeight - ORIG, R, true);
        BOOST_REQUIRE_EQUAL(amountRule, amountToday + 1);
        auto run = [&](CAmount payout) {
            DepositWithdraw wd; wd.nHouseID = H; wd.vchHolderPubKey = holderPub;
            CMutableTransaction mtx; mtx.nVersion = TRANSACTION_DEPOSIT_VERSION; mtx.nDepositOp = DEPOSIT_OP_WITHDRAW;
            mtx.vin.push_back(CTxIn(COutPoint(uint256S("dr"), 0)));
            mtx.vout.push_back(CTxOut(payout, DepositScriptForPubKey(holderPub)));
            CDataStream s0(SER_NETWORK, PROTOCOL_VERSION);
            s0 << wd;
            mtx.vchDepositPayload.assign(s0.begin(), s0.end());
            BOOST_REQUIRE(keyHolder.Sign(DepositWithdrawSigHash(CTransaction(mtx)), wd.vchHolderSig));
            CDataStream ss(SER_NETWORK, PROTOCOL_VERSION); ss << wd;
            mtx.vchDepositPayload.assign(ss.begin(), ss.end());
            CHouse house = MakeOpenDepositHouse(H);
            house.nLastAttestHeight = nHeight - 100;
            house.nDepositUnits = P;
            house.SetDepositWtMaturity((unsigned __int128)P * MAT);
            auto fnGetHouse = [&](uint32_t id, CHouse& out) {
                if (id == H) { out = house; return true; }
                return false;
            };
            CValidationState state; CHouse houseOut; bool fChanged = false;
            return CheckDepositOperation(CTransaction(mtx), state, nHeight, fnGetHouse, fnGetCoin, houseOut, fChanged,
                                         OpPath::BLOCK)
                ? std::string("OK") : state.GetRejectReason();
        };
        BOOST_CHECK_EQUAL(run(amountToday), "OK");
        BOOST_CHECK_EQUAL(run(amountRule), "OK");
        FamilyRuleHeight sw(nHeight);
        BOOST_CHECK_EQUAL(run(amountToday), "bad-deposit-withdraw-underpaid");
        BOOST_CHECK_EQUAL(run(amountRule), "OK");
    }
    // DISCHARGE at a Stressed thin-till house (BL1-9's): the holder's floor and the pot.
    {
        const DemandScene sc;
        int nAt = 1100;
        while (DepositMaturityInterest(sc.P, (uint32_t)nAt - sc.ORIG, sc.R) ==
               DepositMaturityInterest(sc.P, (uint32_t)nAt - sc.ORIG, sc.R, true))
            nAt++;
        const std::vector<unsigned char> preauth = sc.PreAuth(sc.payout);
        const CScript scriptPay(sc.payout.begin(), sc.payout.end());
        const Coin demanded = sc.Receipt(1000 | NOTE_DEMAND_PREAUTH_BIT);
        const CHouse hStressed = MakeBl19House(sc.H, sc.P, (unsigned __int128)sc.P * sc.MAT, true, 1000);
        BOOST_REQUIRE_EQUAL(HouseEffectiveStatus(hStressed, nAt), HOUSE_STATUS_STRESSED);
        const uint64_t nOwedToday = sc.P + DepositMaturityInterest(sc.P, (uint32_t)nAt - sc.ORIG, sc.R);
        const uint64_t nOwedRule = sc.P + DepositMaturityInterest(sc.P, (uint32_t)nAt - sc.ORIG, sc.R, true);
        std::vector<CAmount> vToday, vRule, vRuleDown;
        GoldBrassageAmounts(hStressed, nAt, std::vector<uint64_t>{nOwedToday}, vToday);
        GoldBrassageAmounts(hStressed, nAt, std::vector<uint64_t>{nOwedRule}, vRule, &vRuleDown);
        BOOST_REQUIRE(vToday[0] > 0 && vRule[0] > 0);
        const CAmount amountToday = (CAmount)nOwedToday - vToday[0];
        const CAmount amountRule = (CAmount)nOwedRule - vRuleDown[0];   // the wallet's, at every height
        BOOST_REQUIRE(amountRule > amountToday);
        auto run = [&](CAmount amountPayout, CAmount amountPot) {
            CMutableTransaction m = MakeDischargeTx(sc, hStressed, amountPayout + ReceiptSatsAt(nAt, demanded), preauth,
                                                    scriptPay);
            SpreadOut(m, hStressed, amountPot);
            return RunDeposit(m, nAt, hStressed, demanded);
        };
        BOOST_CHECK_EQUAL(run(amountToday, vToday[0]), "OK");
        BOOST_CHECK_EQUAL(run(amountRule, vRule[0]), "OK");
        FamilyRuleHeight sw(nAt);
        BOOST_CHECK_EQUAL(run(amountToday, vRule[0]), "bad-deposit-discharge-underpaid");   // the pot in full
        BOOST_CHECK_EQUAL(run(amountRule, vRule[0]), "OK");
        BOOST_CHECK_EQUAL(run(amountRule - 1, vRule[0]), "bad-deposit-discharge-underpaid");
        BOOST_CHECK_EQUAL(run(amountRule, vRule[0] - 1), "bad-deposit-discharge-brassage-short");
    }
}

// FR-1 package 1, ARITH step A3, S4X-N1: ORIGINATE holds N + D + the batch to the money range and the capital cap, but
// not the whole book a failure snapshot counts (pending swaps and live shortfalls with them), which MINT keeps in money
// range (HouseIssueFitsMoneyRange). From the family rules' switch ORIGINATE keeps it there too ("over-cap"); below it,
// today's. The capacity is forced past MAX_MONEY, so only the money range decides.
BOOST_AUTO_TEST_CASE(s4x_n1_originate_keeps_the_whole_book_in_money_range)
{
    auto fnNoCoin = [](const COutPoint&, Coin&) { return false; };
    const auto fnCapPrev = g_fnCapitalForChecksTestOverride;
    g_fnCapitalForChecksTestOverride = [](const CHouse&, int, CHouseCapital& cap) {
        cap.nCapacityMg = 3 * (uint64_t)MAX_MONEY;
    };
    CHouse house = MakeOpenDepositHouse(3);
    house.nMintedUnits = 1000000000000000ULL;   // N + D + the batch well inside MAX_MONEY
    CKey keyPartner;
    keyPartner.MakeNewKey(true);
    const CPubKey pubPartner = keyPartner.GetPubKey();
    house.vPartner.Edit(0).vchPubKey = std::vector<unsigned char>(pubPartner.begin(), pubPartner.end());
    auto fnGetHouse = [&](uint32_t id, CHouse& out) { if (id == 3) { out = house; return true; } return false; };
    const uint64_t nBatch = 100000000;
    CMutableTransaction mtx = MakeOriginateTx(3, {nBatch});
    {
        DepositOriginate org;
        BOOST_REQUIRE(DecodeDepositPayload(mtx.vchDepositPayload, org));
        org.vApproverSig.clear();
        CDataStream s0(SER_NETWORK, PROTOCOL_VERSION);
        s0 << org;
        mtx.vchDepositPayload.assign(s0.begin(), s0.end());
        std::vector<unsigned char> vchSig;
        BOOST_REQUIRE(keyPartner.Sign(DepositOriginateSigHash(CTransaction(mtx), house.houseID), vchSig));
        org.vApproverSig.push_back(vchSig);
        CDataStream s1(SER_NETWORK, PROTOCOL_VERSION);
        s1 << org;
        mtx.vchDepositPayload.assign(s1.begin(), s1.end());
    }
    // Pending swaps of nPending units at the block's start.
    auto Run = [&](uint64_t nPending) {
        CUnitsView units(nullptr);
        units.Put(SwapPendingKey(3), nPending);
        ReadViewScope scope(&units);
        CValidationState state; CHouse houseOut; bool fChanged = false;
        if (!CheckDepositOperation(CTransaction(mtx), state, 1000, fnGetHouse, fnNoCoin, houseOut, fChanged,
                                   OpPath::BLOCK))
            return state.GetRejectReason();
        return std::string("OK");
    };
    const uint64_t nFits = (uint64_t)MAX_MONEY - house.nMintedUnits - nBatch;   // the book exactly at MAX_MONEY
    BOOST_CHECK_EQUAL(Run(nFits), "OK");
    BOOST_CHECK_EQUAL(Run(nFits + 1), "OK");   // today's: the book a unit past MAX_MONEY is taken
    {
        FamilyRuleHeight sw(1001);             // a switch above the block: today's
        BOOST_CHECK_EQUAL(Run(nFits + 1), "OK");
    }
    {
        FamilyRuleHeight sw(1000);
        BOOST_CHECK_EQUAL(Run(nFits), "OK");
        BOOST_CHECK_EQUAL(Run(nFits + 1), "bad-deposit-originate-over-cap");
        CUnitsView units(nullptr);
        units.Put(SwapPendingKey(3), nFits + 1);
        ReadViewScope scope(&units);
        CheckDepositRefusalScores(mtx, 1000, fnGetHouse, fnNoCoin, "bad-deposit-originate-over-cap");
    }
    g_fnCapitalForChecksTestOverride = fnCapPrev;
}

// ===========================================================================
// Family refactor OP-3 (optable.md 3.1d): the deposit halves of BL1-13, BL1-14, R7-20, BL2-3 and R6-G part 2.
// ===========================================================================

/** A deposit op's verdict and score on a path ("OK", 0 when it passes). */
static std::pair<std::string, int> DepositVerdict(const CMutableTransaction& mtx, int nHeight, const CHouse& house,
                                                  const std::function<bool(const COutPoint&, Coin&)>& fnGetCoin, OpPath path)
{
    auto fnGetHouse = [&](uint32_t id, CHouse& out) { if (id == house.nHouseID) { out = house; return true; } return false; };
    CValidationState state; CHouse houseOut; bool fChanged = false;
    if (CheckDepositOperation(CTransaction(mtx), state, nHeight, fnGetHouse, fnGetCoin, houseOut, fChanged, path))
        return {"OK", 0};
    int nDoS = -1;
    state.IsInvalid(nDoS);
    return {state.GetRejectReason(), nDoS};
}

/** CheckTransaction's verdict and score ("OK", 0 when it passes). */
static std::pair<std::string, int> ShapeVerdict(const CMutableTransaction& mtx)
{
    CValidationState state;
    if (CheckTransaction(CTransaction(mtx), state))
        return {"OK", 0};
    int nDoS = -1;
    state.IsInvalid(nDoS);
    return {state.GetRejectReason(), nDoS};
}

static const std::vector<OpPath> ALL_PATHS{OpPath::BLOCK, OpPath::ATMP, OpPath::SWEEP};

// BL1-13: from the family rules' switch a CLAIM's escrow-change flag is 0 or 1. A byte of 2 reads as set everywhere, so
// below the switch it claims as 1 does; from the switch it is refused, 100 in a block and 0 on the mempool's paths.
BOOST_AUTO_TEST_CASE(op3_bl1_13_deposit_claim_flag_is_a_boolean_from_the_switch)
{
    CKey keyHolder; keyHolder.MakeNewKey(true);
    const CPubKey pubH = keyHolder.GetPubKey();
    const std::vector<unsigned char> holderPub(pubH.begin(), pubH.end());
    const uint32_t H = 5; const uint64_t P = 100000; const uint32_t R = 500, MAT = 1000, ORIG = 50;
    const uint256 houseID = uint256S("f00d");
    Coin receipt(CTxOut(DEPOSIT_DUST_VALUE, DepositScriptForPubKey(holderPub)), 60, false, false, false, uint256());
    receipt.SetDeposit(H, P, R, MAT, ORIG);
    Coin escrow(CTxOut(2 * (CAmount)P, HouseEscrowScript(houseID)), 40, false, false, false, uint256());
    escrow.SetHouseEscrow(H);
    const COutPoint rOut(uint256S("cl"), 0), eOut(uint256S("es"), 0);
    const auto fnGetCoin = [&](const COutPoint& o, Coin& c) {
        if (o == rOut) { c = receipt; return true; }
        if (o == eOut) { c = escrow; return true; }
        return false;
    };
    // An insolvent house with a frozen snapshot, as deposit_claim_gate's.
    CHouse house = MakeOpenDepositHouse(H);
    house.houseID = houseID;
    house.status = HOUSE_STATUS_INSOLVENT;
    house.nInsolventHeight = 900;
    house.nMintedUnits = 0; house.nInsolventUnits = 0;
    house.amountInsolventPot = 1000000;
    house.nInsolventSatsPerGram = 1000;
    house.nDepositUnits = P; house.nInsolventDepositPrincipal = P;
    house.SetDepositWtMaturity((unsigned __int128)P * MAT);
    // P to the holder and P back to the pot as change at vout[1], with the flag byte given; the holder signs the tx.
    const auto build = [&](uint8_t nFlag) {
        DepositClaim clm; clm.nHouseID = H; clm.fEscrowChange = nFlag; clm.vchHolderPubKey = holderPub;
        clm.vchHolderSig = std::vector<unsigned char>(70, 0x30);
        CMutableTransaction mtx; mtx.nVersion = TRANSACTION_DEPOSIT_VERSION; mtx.nDepositOp = DEPOSIT_OP_CLAIM;
        mtx.vin.push_back(CTxIn(rOut));
        mtx.vin.push_back(CTxIn(eOut));
        mtx.vout.push_back(CTxOut((CAmount)P, DepositScriptForPubKey(holderPub)));
        mtx.vout.push_back(CTxOut((CAmount)P, HouseEscrowScript(houseID)));
        { CDataStream s0(SER_NETWORK, PROTOCOL_VERSION); s0 << clm; mtx.vchDepositPayload.assign(s0.begin(), s0.end()); }
        std::vector<unsigned char> sig;
        BOOST_REQUIRE(keyHolder.Sign(DepositClaimSigHash(CTransaction(mtx)), sig));
        clm.vchHolderSig = sig;
        CDataStream ss(SER_NETWORK, PROTOCOL_VERSION); ss << clm;
        mtx.vchDepositPayload.assign(ss.begin(), ss.end());
        return mtx;
    };
    const int nAt = 1000;
    for (const uint8_t nFlag : {1, 2}) {
        for (const OpPath path : ALL_PATHS)
            BOOST_CHECK_EQUAL(DepositVerdict(build(nFlag), nAt, house, fnGetCoin, path).first, "OK");   // switch never
    }
    {
        FamilyRuleScope swNext(nAt + 1);
        BOOST_CHECK_EQUAL(DepositVerdict(build(2), nAt, house, fnGetCoin, OpPath::BLOCK).first, "OK");   // the block before
    }
    FamilyRuleScope sw(nAt);
    // From the switch the one-step claim is refused for the two-step claims (D-2026-12-24-4), after the flag: a claim
    // with a good flag reports -two-step, one with a flag above 1 still -flag.
    {
        const auto v = DepositVerdict(build(1), nAt, house, fnGetCoin, OpPath::BLOCK);
        BOOST_CHECK_EQUAL(v.first, "bad-deposit-claim-two-step");
        BOOST_CHECK_EQUAL(v.second, 10);
    }
    for (const OpPath path : ALL_PATHS) {
        const auto v = DepositVerdict(build(2), nAt, house, fnGetCoin, path);
        BOOST_CHECK_EQUAL(v.first, "bad-deposit-claim-flag");
        BOOST_CHECK_EQUAL(v.second, path == OpPath::BLOCK ? 100 : 0);
    }
}

// BL1-14 and R7-20: a PROTEST's payout script and pre-auth signature take DEMAND's bounds at shape, and a DEMAND's or
// PROTEST's custody output takes the form that carries the demand id. Each was refused later at 100 by the contextual
// check (no payable script is longer than 34 bytes, a strict-DER signature is at most 72, and the custody script is
// pinned exactly there), so only the reason changes, and the score: 100 at shape, on every path.
BOOST_AUTO_TEST_CASE(op3_bl1_14_r7_20_deposit_demand_and_protest_shape)
{
    const DemandScene sc;
    const CHouse house = MakeOpenDepositHouse(sc.H);
    const uint32_t nTag = 1100 | NOTE_DEMAND_PREAUTH_BIT;
    const std::vector<unsigned char> sig70(70, 0x30);
    const auto protest = [&](const std::vector<unsigned char>& vchPayout, const std::vector<unsigned char>& vchPreAuth) {
        CMutableTransaction m = MakeProtestTx(sc, nTag, house, sig70);
        DepositProtest pr;
        BOOST_REQUIRE(DecodeDepositPayload(m.vchDepositPayload, pr));
        pr.vchPayoutScript = vchPayout;
        pr.vchPreAuthSig = vchPreAuth;
        CDataStream ss(SER_NETWORK, PROTOCOL_VERSION); ss << pr;
        m.vchDepositPayload.assign(ss.begin(), ss.end());
        return m;
    };
    const std::pair<std::string, int> ok("OK", 0), fields("bad-deposit-protest-fields", 100),
                                      sigShape("bad-deposit-demand-sig-shape", 100), vout("bad-deposit-demand-vout", 100);
    BOOST_CHECK(ShapeVerdict(protest(sc.payout, sig70)) == ok);
    BOOST_CHECK(ShapeVerdict(protest({}, sig70)) == fields);
    BOOST_CHECK(ShapeVerdict(protest(std::vector<unsigned char>(128, 0x51), sig70)) == ok);
    BOOST_CHECK(ShapeVerdict(protest(std::vector<unsigned char>(129, 0x51), sig70)) == fields);
    BOOST_CHECK(ShapeVerdict(protest(sc.payout, {})) == sigShape);
    BOOST_CHECK(ShapeVerdict(protest(sc.payout, std::vector<unsigned char>(80, 0x30))) == ok);
    BOOST_CHECK(ShapeVerdict(protest(sc.payout, std::vector<unsigned char>(81, 0x30))) == sigShape);
    // R7-20: the 23-byte custody form, which carries no demand id.
    CMutableTransaction pro23 = protest(sc.payout, sig70);
    pro23.vout[0].scriptPubKey = NotePreAuthScript(sc.pub);
    BOOST_CHECK(ShapeVerdict(pro23) == vout);
    const CMutableTransaction dem = MakeDemandTx(sc, sc.payout, sig70, sc.Custody());
    BOOST_CHECK(ShapeVerdict(dem) == ok);
    BOOST_CHECK(ShapeVerdict(MakeDemandTx(sc, sc.payout, sig70, NotePreAuthScript(sc.pub))) == vout);
}

// BL2-3: the terms a DEMAND or PROTEST restates are pinned to its receipt by its contextual check too, which the
// mempool's tip sweep re-runs: a receipt a reorg re-tagged (its ORIGINATE now confirmed a block later) evicts the pooled
// child at 0. In a block and in ATMP CheckTxInputs refuses it first, with the same reason.
BOOST_AUTO_TEST_CASE(op3_bl2_3_deposit_terms_pinned_by_the_contextual_check)
{
    const DemandScene sc;
    CHouse house = MakeOpenDepositHouse(sc.H);
    house.nDepositUnits = sc.P;
    const COutPoint rOut(uint256S("rc"), 0);
    const auto serve = [rOut](const Coin& coin) {
        return std::function<bool(const COutPoint&, Coin&)>([rOut, coin](const COutPoint& o, Coin& c) {
            if (o != rOut) return false;
            c = coin;
            return true;
        });
    };
    const auto inputs = [&](const CMutableTransaction& m, const Coin& coin) {
        CCoinsView base;
        CCoinsViewCache view(&base);
        view.AddCoin(rOut, Coin(coin), false);
        CValidationState state;
        CAmount nFee = 0;
        return Consensus::CheckTxInputs(CTransaction(m), state, view, 1200, nFee) ? std::string("OK") : state.GetRejectReason();
    };
    // DEMAND.
    {
        const CMutableTransaction dem = MakeDemandTx(sc, sc.payout, sc.PreAuth(sc.payout), sc.Custody());
        const Coin plain = sc.Receipt(0);
        Coin moved = plain;
        moved.nDepositOriginationHeight = sc.ORIG + 1;
        for (const OpPath path : ALL_PATHS)
            BOOST_CHECK_EQUAL(DepositVerdict(dem, 1100, house, serve(plain), path).first, "OK");
        for (const OpPath path : ALL_PATHS) {
            const auto v = DepositVerdict(dem, 1100, house, serve(moved), path);
            BOOST_CHECK_EQUAL(v.first, "bad-deposit-demand-terms-mismatch");
            BOOST_CHECK_EQUAL(v.second, path == OpPath::BLOCK ? 100 : 0);
        }
        BOOST_CHECK_EQUAL(inputs(dem, plain), "OK");
        BOOST_CHECK_EQUAL(inputs(dem, moved), "bad-deposit-demand-terms-mismatch");
    }
    // PROTEST.
    {
        const uint32_t nTag = 1100 | NOTE_DEMAND_PREAUTH_BIT;
        const int nAt = 1100 + (int)Params().GetConsensus().nDemandWindow;
        house.nLastAttestHeight = (uint32_t)nAt - 5;
        const CMutableTransaction pro = MakeProtestTx(sc, nTag, house, sc.PreAuth(sc.payout));
        const Coin demanded = sc.Receipt(nTag);
        Coin moved = demanded;
        moved.nDepositOriginationHeight = sc.ORIG + 1;
        for (const OpPath path : ALL_PATHS)
            BOOST_CHECK_EQUAL(DepositVerdict(pro, nAt, house, serve(demanded), path).first, "OK");
        for (const OpPath path : ALL_PATHS) {
            const auto v = DepositVerdict(pro, nAt, house, serve(moved), path);
            BOOST_CHECK_EQUAL(v.first, "bad-deposit-protest-terms-mismatch");
            BOOST_CHECK_EQUAL(v.second, path == OpPath::BLOCK ? 100 : 0);
        }
        BOOST_CHECK_EQUAL(inputs(pro, demanded), "OK");
        BOOST_CHECK_EQUAL(inputs(pro, moved), "bad-deposit-protest-terms-mismatch");
    }
}

// R6-G part 2 (deposit): from the family rules' switch a DISCHARGE's payout also carries the receipt's own sats on top of
// its floor; "bad-deposit-discharge-underpaid" as before.
BOOST_AUTO_TEST_CASE(op3_r6g_deposit_discharge_pays_the_receipts_sats)
{
    const DemandScene sc;
    CHouse house = MakeOpenDepositHouse(sc.H);
    house.nDepositUnits = sc.P;
    house.SetDepositWtMaturity((unsigned __int128)sc.P * sc.MAT);
    const std::vector<unsigned char> preauth = sc.PreAuth(sc.payout);
    const CScript scriptPay(sc.payout.begin(), sc.payout.end());
    const int nAt = 1100;
    const CAmount due = (CAmount)sc.P + DepositMaturityInterest(sc.P, (uint32_t)nAt - sc.ORIG, sc.R);
    // From the switch the floor is the interest rounded up (A2).
    const CAmount dueUp = (CAmount)sc.P + DepositMaturityInterest(sc.P, (uint32_t)nAt - sc.ORIG, sc.R, /*fUp=*/true);
    const Coin demanded = sc.Receipt(1000 | NOTE_DEMAND_PREAUTH_BIT);
    BOOST_REQUIRE_EQUAL(demanded.out.nValue, DEPOSIT_DUST_VALUE);
    BOOST_CHECK_EQUAL(RunDeposit(MakeDischargeTx(sc, house, due, preauth, scriptPay), nAt, house, demanded), "OK");
    {
        FamilyRuleScope swNext(nAt + 1);
        BOOST_CHECK_EQUAL(RunDeposit(MakeDischargeTx(sc, house, due, preauth, scriptPay), nAt, house, demanded), "OK");
    }
    FamilyRuleScope sw(nAt);
    BOOST_CHECK_EQUAL(RunDeposit(MakeDischargeTx(sc, house, dueUp, preauth, scriptPay), nAt, house, demanded),
                      "bad-deposit-discharge-underpaid");
    BOOST_CHECK_EQUAL(RunDeposit(MakeDischargeTx(sc, house, dueUp + DEPOSIT_DUST_VALUE - 1, preauth, scriptPay), nAt,
                                 house, demanded), "bad-deposit-discharge-underpaid");
    BOOST_CHECK_EQUAL(RunDeposit(MakeDischargeTx(sc, house, dueUp + DEPOSIT_DUST_VALUE, preauth, scriptPay), nAt, house,
                                 demanded), "OK");
}

// OP-3 part 4b: part 1's bounds change no block verdict. Each DEMAND or PROTEST that part 1 refuses at shape, run
// through the checks a block runs after shape (CheckTxInputs, then CheckDepositOperation on the block path), is refused
// there too, 100: a PROTEST over DEMAND's bounds (a payout of 129 bytes, a pre-auth signature of 81) and the 23-byte
// custody form on a DEMAND and on a PROTEST. Each mutant differs from a tx the same checks take in that one field.
BOOST_AUTO_TEST_CASE(op3_p4b_part1_deposit_bounds_were_refused_in_blocks)
{
    const DemandScene sc;
    CHouse house = MakeOpenDepositHouse(sc.H);
    house.nDepositUnits = sc.P;
    const COutPoint rOut(uint256S("rc"), 0);
    const auto block = [&](const CMutableTransaction& m, int nAt, const Coin& coin) {
        CCoinsView base;
        CCoinsViewCache view(&base);
        view.AddCoin(rOut, Coin(coin), false);
        CValidationState state;
        CAmount nFee = 0;
        if (!Consensus::CheckTxInputs(CTransaction(m), state, view, nAt, nFee)) {
            int nDoS = -1;
            state.IsInvalid(nDoS);
            return std::make_pair(state.GetRejectReason(), nDoS);
        }
        const auto fnGetCoin = [&](const COutPoint& o, Coin& c) { if (o != rOut) return false; c = coin; return true; };
        return DepositVerdict(m, nAt, house, fnGetCoin, OpPath::BLOCK);
    };
    const std::pair<std::string, int> ok("OK", 0);
    // DEMAND of a plain receipt.
    const Coin plain = sc.Receipt(0);
    BOOST_CHECK(block(MakeDemandTx(sc, sc.payout, sc.PreAuth(sc.payout), sc.Custody()), 1100, plain) == ok);
    BOOST_CHECK(block(MakeDemandTx(sc, sc.payout, sc.PreAuth(sc.payout), NotePreAuthScript(sc.pub)), 1100, plain) ==
                std::make_pair(std::string("bad-deposit-demand-custody-script"), 100));
    // PROTEST of a receipt demanded at 1100.
    const uint32_t nTag = 1100 | NOTE_DEMAND_PREAUTH_BIT;
    const int nAt = 1100 + (int)Params().GetConsensus().nDemandWindow;
    house.nLastAttestHeight = (uint32_t)nAt - 5;
    const Coin demanded = sc.Receipt(nTag);
    BOOST_CHECK(block(MakeProtestTx(sc, nTag, house, sc.PreAuth(sc.payout)), nAt, demanded) == ok);
    const std::vector<unsigned char> payout129(129, 0x51);
    BOOST_CHECK(block(MakeProtestTx(sc, nTag, house, sc.PreAuth(payout129), payout129), nAt, demanded) ==
                std::make_pair(std::string("bad-deposit-protest-payout-script"), 100));
    std::vector<unsigned char> sig81 = sc.PreAuth(sc.payout);
    BOOST_REQUIRE_LT(sig81.size(), 81U);
    sig81.resize(81, 0x00);   // the valid signature, padded past strict DER
    BOOST_CHECK(block(MakeProtestTx(sc, nTag, house, sig81), nAt, demanded) ==
                std::make_pair(std::string("bad-deposit-protest-preauth-sig"), 100));
    BOOST_CHECK(block(MakeProtestTx(sc, nTag, house, sc.PreAuth(sc.payout), {}, NotePreAuthScript(sc.pub)), nAt,
                      demanded) == std::make_pair(std::string("bad-deposit-protest-custody-script"), 100));
}

// ===========================================================================
// FR-1 RULE-A S5 (gateway docs/freebank/fr1/rulea_ban.md 3.1.5, 3.1.6; BL1-2, NT4-5): the deposit arms' stages. Each
// arm decodes in BYTES, reads the house (its authorizers' keys) and the receipt and verifies its authorizer in AUTH,
// reads status, clock and rates in GUARD, and walks state in WORK, so a check that read the house's status, the clock
// or a rate before the authorizer now comes after it. A discharge without the house's key has no tx-binding
// authorizer (a NONE form): its record checks come first and every standing pre-auth after the status, the freezes and
// the rate. Verdicts don't change; a tx failing two checks now reports the first in the new order. One double-failure
// tx per moved reason, on the block and the mempool path; wallet_tests' rulea_s5_moved_pairs_wallet_classes asserts
// both classes.
// ===========================================================================
namespace {
struct S5DepVerdict {
    std::string strReason;
    int nDoS = -1;
    OpStageCounts counts = {};
};
using S5Coins = std::function<bool(const COutPoint&, Coin&)>;
S5DepVerdict S5RunDep(const CMutableTransaction& mtx, int nHeight, const CHouse& house, const S5Coins& fnGetCoin,
                      OpPath path)
{
    auto fnGetHouse = [&](uint32_t id, CHouse& out) {
        if (id != house.nHouseID) return false;
        out = house;
        return true;
    };
    CValidationState state;
    CHouse houseOut;
    bool fChanged = false;
    S5DepVerdict v;
    const bool fOk = CheckDepositOperation(CTransaction(mtx), state, nHeight, fnGetHouse, fnGetCoin, houseOut, fChanged,
                                           path);
    v.strReason = fOk ? "" : state.GetRejectReason();
    state.IsInvalid(v.nDoS);
    v.counts = OpStageLast();
    return v;
}
const char* S5DepStage(OpStage st)
{
    static const char* const NAME[] = {"OUTSIDE", "BYTES", "AUTH", "GUARD", "WORK"};
    return NAME[(int)st];
}
bool S5DepNoEarlyReads(const OpStageCounts& c)
{
    for (const OpStage st : {OpStage::BYTES, OpStage::AUTH})
        for (const OpReadKind k : {OpReadKind::INDEX, OpReadKind::SCAN})
            if (c.n[(int)st][(int)k] != 0)
                return false;
    return true;
}
struct S5DepCase {
    CMutableTransaction mtx;
    CHouse house;
    S5Coins fnGetCoin;
};
/** A run that finds no rate: no override, an empty units view. */
class S5DepNoRate
{
    const uint64_t m_nPrev;
    CUnitsView m_units{nullptr};
    ReadViewScope m_scope{&m_units};

public:
    S5DepNoRate() : m_nPrev(g_nHouseRateTestOverride) { g_nHouseRateTestOverride = 0; }
    ~S5DepNoRate() { g_nHouseRateTestOverride = m_nPrev; }
};
S5DepVerdict S5RunDepEnv(const S5DepCase& c, int nHeight, OpPath path, bool fNoRate)
{
    std::unique_ptr<S5DepNoRate> noRate(fNoRate ? new S5DepNoRate() : nullptr);
    return S5RunDep(c.mtx, nHeight, c.house, c.fnGetCoin, path);
}
/** As discount_tests' S5Pair: both fails both checks, second only the displaced one. fBothNoRate, fSecondNoRate: that
 *  run finds no rate. */
void S5DepPair(const std::string& strCase, const char* pszClasses, const S5DepCase& both, const S5DepCase& second,
               int nHeight, const std::string& strFirst, OpStage stageFirst, int nFirstDoS,
               const std::string& strDisplaced, bool fBothNoRate = false, bool fSecondNoRate = false)
{
    for (const OpPath path : {OpPath::BLOCK, OpPath::ATMP}) {
        const std::string strWhat = "S5 " + strCase + (path == OpPath::BLOCK ? " (block)" : " (mempool)");
        const S5DepVerdict v = S5RunDepEnv(both, nHeight, path, fBothNoRate);
        BOOST_CHECK_MESSAGE(v.strReason == strFirst, strWhat + ": refused " + v.strReason + ", want " + strFirst +
                            " (before S5: " + strDisplaced + "; " + pszClasses + ")");
        BOOST_CHECK_MESSAGE(v.counts.refusedAt == stageFirst, strWhat + ": refused in " +
                            S5DepStage(v.counts.refusedAt) + ", want " + S5DepStage(stageFirst));
        const int nWant = path == OpPath::BLOCK ? nFirstDoS : 0;
        BOOST_CHECK_MESSAGE(v.nDoS == nWant, strWhat + ": scores " + std::to_string(v.nDoS) + ", want " +
                            std::to_string(nWant));
        BOOST_CHECK_MESSAGE(S5DepNoEarlyReads(v.counts), strWhat + ": an index or scan read before AUTH ended");
    }
    const S5DepVerdict v2 = S5RunDepEnv(second, nHeight, OpPath::BLOCK, fSecondNoRate);
    BOOST_CHECK_MESSAGE(v2.strReason == strDisplaced, "S5 " + strCase + ": the displaced check alone must refuse " +
                        strDisplaced + ", got " + v2.strReason);
}
std::vector<unsigned char> S5DepWrongSig()
{
    CKey key;
    key.MakeNewKey(true);
    std::vector<unsigned char> vchSig;
    BOOST_REQUIRE(key.Sign(uint256S("5bad"), vchSig));
    return vchSig;
}
template <typename P>
void S5SetDep(CMutableTransaction& mtx, const P& p)
{
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << p;
    mtx.vchDepositPayload.assign(ss.begin(), ss.end());
}
template <typename P>
CMutableTransaction S5EditDep(const CMutableTransaction& mtxIn, const std::function<void(P&)>& fnEdit)
{
    P p;
    BOOST_REQUIRE(DecodeDepositPayload(mtxIn.vchDepositPayload, p));
    fnEdit(p);
    CMutableTransaction mtx = mtxIn;
    S5SetDep(mtx, p);
    return mtx;
}
S5Coins S5OneCoin(const COutPoint& out, const Coin& coin)
{
    return [out, coin](const COutPoint& o, Coin& c) {
        if (o != out) return false;
        c = coin;
        return true;
    };
}
const S5Coins S5_NO_COIN = [](const COutPoint&, Coin&) { return false; };
} // namespace

BOOST_AUTO_TEST_CASE(rulea_s5_moved_deposit_reasons_follow_the_authorizer)
{
    // -- ORIGINATE (BL1-2): the approvers before the house's status, the rate and members-only.
    {
        CKey keyPartner;
        keyPartner.MakeNewKey(true);
        const CPubKey pubPartner = keyPartner.GetPubKey();
        CHouse house = MakeOpenDepositHouse(3);
        house.vPartner.Edit(0).vchPubKey.assign(pubPartner.begin(), pubPartner.end());
        CHouse hStressed = house;
        hStressed.nLastAttestHeight = 2000;
        hStressed.nStressSinceHeight = 2000;
        const CMutableTransaction mJunk = MakeOriginateTx(3, {100000});   // a junk approver signature
        S5DepPair("ORIGINATE approver before house-not-open", "CURABLE before CURABLE", {mJunk, hStressed, S5_NO_COIN},
                  {SignOriginateAs(mJunk, keyPartner, house.houseID), hStressed, S5_NO_COIN}, 2000,
                  "bad-deposit-originate-approver", OpStage::AUTH, 100, "bad-deposit-originate-house-not-open");
        CHouse hMembers = house;
        hMembers.nFlags |= HOUSE_FLAG_MEMBERS_ONLY;
        CMutableTransaction mP2PK = mJunk;
        mP2PK.vout[0].scriptPubKey = CScript() << ToByteVector(pubPartner) << OP_CHECKSIG;   // not P2PKH
        S5DepPair("ORIGINATE approver before members-only-script",
                  "CURABLE before LASTING: the wallet's builder checks the receipts' scripts", {mP2PK, hMembers,
                  S5_NO_COIN}, {SignOriginateAs(mP2PK, keyPartner, house.houseID), hMembers, S5_NO_COIN}, 1000,
                  "bad-deposit-originate-approver", OpStage::AUTH, 100, "bad-house-members-only-script");
    }
    // -- WITHDRAW: the holder before the house's status, the clock, the rate and the payment.
    {
        CKey keyHolder;
        keyHolder.MakeNewKey(true);
        const CPubKey pubH = keyHolder.GetPubKey();
        const std::vector<unsigned char> holderPub(pubH.begin(), pubH.end());
        const uint32_t H = 5;
        const uint64_t P = 100000;
        const uint32_t R = 500, MAT = 1000, ORIG = 50;
        Coin receipt(CTxOut(DEPOSIT_DUST_VALUE, DepositScriptForPubKey(holderPub)), 60, false, false, false, uint256());
        receipt.SetDeposit(H, P, R, MAT, ORIG);
        const S5Coins fnCoin = S5OneCoin(COutPoint(uint256S("wd"), 0), receipt);
        auto build = [&](CAmount payout, bool fWrongSig) {
            DepositWithdraw wd;
            wd.nHouseID = H;
            wd.vchHolderPubKey = holderPub;
            CMutableTransaction mtx;
            mtx.nVersion = TRANSACTION_DEPOSIT_VERSION;
            mtx.nDepositOp = DEPOSIT_OP_WITHDRAW;
            mtx.vin.push_back(CTxIn(COutPoint(uint256S("wd"), 0)));
            mtx.vout.push_back(CTxOut(payout, DepositScriptForPubKey(holderPub)));
            S5SetDep(mtx, wd);
            if (fWrongSig)
                wd.vchHolderSig = S5DepWrongSig();
            else
                BOOST_REQUIRE(keyHolder.Sign(DepositWithdrawSigHash(CTransaction(mtx)), wd.vchHolderSig));
            S5SetDep(mtx, wd);
            return mtx;
        };
        const int nAt = 2000;
        const CAmount due = (CAmount)P + DepositMaturityInterest(P, (uint32_t)nAt - ORIG, R);
        CHouse house = MakeOpenDepositHouse(H);
        house.nDepositUnits = P;
        house.nLastAttestHeight = nAt - 100;
        CHouse hStressed = house;
        hStressed.nLastAttestHeight = nAt;
        hStressed.nStressSinceHeight = nAt;
        S5DepPair("WITHDRAW sig before house-not-open", "LASTING before CURABLE", {build(due, true), hStressed, fnCoin},
                  {build(due, false), hStressed, fnCoin}, nAt, "bad-deposit-withdraw-sig", OpStage::AUTH, 100,
                  "bad-deposit-withdraw-house-not-open");
        S5DepPair("WITHDRAW sig before not-matured", "LASTING before CURABLE", {build(due, true), house, fnCoin},
                  {build(due, false), house, fnCoin}, (int)MAT - 100, "bad-deposit-withdraw-sig", OpStage::AUTH, 100,
                  "bad-deposit-not-matured");
        S5DepPair("WITHDRAW sig before underpaid", "LASTING before LASTING", {build(due - 1, true), house, fnCoin},
                  {build(due - 1, false), house, fnCoin}, nAt, "bad-deposit-withdraw-sig", OpStage::AUTH, 100,
                  "bad-deposit-withdraw-underpaid");
    }
    // -- PROTEST: the holder, the custody and the payout before the house's status and the clock.
    {
        const DemandScene sc;
        CHouse house = MakeOpenDepositHouse(sc.H);
        house.nDepositUnits = sc.P;
        const uint32_t nTag = 1100 | NOTE_DEMAND_PREAUTH_BIT;
        const S5Coins fnCoin = S5OneCoin(COutPoint(uint256S("rc"), 0), sc.Receipt(nTag));
        const std::vector<unsigned char> preauth = sc.PreAuth(sc.payout);
        const int nAt = 1100 + (int)Params().GetConsensus().nDemandWindow;
        house.nLastAttestHeight = (uint32_t)nAt - 5;
        CHouse hDeferred = house;
        hDeferred.nDeferInvokedHeight = (uint32_t)nAt - 50;
        auto wrongSig = [](const CMutableTransaction& m) {
            return S5EditDep<DepositProtest>(m, [](DepositProtest& pr) { pr.vchHolderSig = S5DepWrongSig(); });
        };
        const CMutableTransaction mDeferred = MakeProtestTx(sc, nTag, hDeferred, preauth);
        S5DepPair("PROTEST sig before house-status", "LASTING before CURABLE", {wrongSig(mDeferred), hDeferred, fnCoin},
                  {mDeferred, hDeferred, fnCoin}, nAt, "bad-deposit-protest-sig", OpStage::AUTH, 100,
                  "bad-deposit-protest-house-status");
        const CMutableTransaction mOpen = MakeProtestTx(sc, nTag, house, preauth);
        S5DepPair("PROTEST sig before early", "LASTING before CURABLE", {wrongSig(mOpen), house, fnCoin},
                  {mOpen, house, fnCoin}, nAt - 1, "bad-deposit-protest-sig", OpStage::AUTH, 100,
                  "bad-deposit-protest-early");
        S5DepPair("PROTEST custody before house-status", "CURABLE before CURABLE", {mDeferred, hDeferred, S5_NO_COIN},
                  {mDeferred, hDeferred, fnCoin}, nAt, "bad-deposit-protest-custody", OpStage::AUTH, 10,
                  "bad-deposit-protest-house-status");
        const CScript escrow = HouseEscrowScript(house.houseID);
        const std::vector<unsigned char> vEscrow(escrow.begin(), escrow.end());
        S5DepPair("PROTEST payout-script before house-status", "LASTING before CURABLE",
                  {MakeProtestTx(sc, nTag, hDeferred, sc.PreAuth(vEscrow), vEscrow), hDeferred, fnCoin},
                  {mDeferred, hDeferred, fnCoin}, nAt, "bad-deposit-protest-payout-script", OpStage::AUTH, 100,
                  "bad-deposit-protest-house-status");
    }
    // -- DISCHARGE: the prior, the house's authorisation and the receipts before the house's status; the standing
    // pre-auths after the status, the freezes and the rate.
    {
        const DemandScene sc;
        CHouse house = MakeOpenDepositHouse(sc.H);
        house.nDepositUnits = sc.P;
        house.SetDepositWtMaturity((unsigned __int128)sc.P * sc.MAT);
        const std::vector<unsigned char> preauth = sc.PreAuth(sc.payout);
        const CScript scriptPay(sc.payout.begin(), sc.payout.end());
        const int nAt = 1100;
        const CAmount due = (CAmount)sc.P + DepositMaturityInterest(sc.P, (uint32_t)nAt - sc.ORIG, sc.R);
        const S5Coins fnCoin = S5OneCoin(COutPoint(uint256S("rc"), 0), sc.Receipt(1000 | NOTE_DEMAND_PREAUTH_BIT));
        const S5Coins fnPlain = S5OneCoin(COutPoint(uint256S("rc"), 0), sc.Receipt(0));
        CHouse hDeferred = house;
        hDeferred.nDeferInvokedHeight = 1050;
        hDeferred.nLastAttestHeight = 1090;
        const CMutableTransaction mDeferred = MakeDischargeTx(sc, hDeferred, due, preauth, scriptPay);
        S5DepPair("DISCHARGE prior before house-status", "CURABLE before CURABLE",
                  {MakeDischargeTx(sc, house, due, preauth, scriptPay), [&] { CHouse h = hDeferred; h.nProtestOpen = 2;
                   return h; }(), fnCoin}, {mDeferred, hDeferred, fnCoin}, nAt, "bad-deposit-discharge-prior",
                  OpStage::AUTH, 10, "bad-deposit-discharge-house-status");
        S5DepPair("DISCHARGE no-receipt before house-status", "CURABLE before CURABLE", {mDeferred, hDeferred, fnPlain},
                  {mDeferred, hDeferred, fnCoin}, nAt, "bad-deposit-discharge-no-receipt", OpStage::AUTH, 10,
                  "bad-deposit-discharge-house-status");
        const CScript escrow = HouseEscrowScript(house.houseID);
        const std::vector<unsigned char> vEscrow(escrow.begin(), escrow.end());
        S5DepPair("DISCHARGE payout-script before house-status", "LASTING before CURABLE",
                  {MakeDischargeTx(sc, hDeferred, due, sc.PreAuth(vEscrow), scriptPay, vEscrow), hDeferred, fnCoin},
                  {mDeferred, hDeferred, fnCoin}, nAt, "bad-deposit-discharge-payout-script", OpStage::AUTH, 100,
                  "bad-deposit-discharge-house-status");
        // The house's authorisation (NT4-5: a bad signature scores 100 in a block, 0 on the mempool's paths).
        CKey keyRate, keyOther;
        keyRate.MakeNewKey(true);
        keyOther.MakeNewKey(true);
        const CPubKey pubRate = keyRate.GetPubKey();
        const std::vector<unsigned char> vchRate(pubRate.begin(), pubRate.end());
        auto authed = [&](const CMutableTransaction& base, const CKey& keySigns) {
            DepositDischarge dc;
            BOOST_REQUIRE(DecodeDepositPayload(base.vchDepositPayload, dc));
            dc.vchHousePubKey = vchRate;
            CMutableTransaction m = base;
            S5SetDep(m, dc);
            BOOST_REQUIRE(keySigns.Sign(DepositDischargeHouseSigHash(CTransaction(m), house.houseID), dc.vchHouseSig));
            S5SetDep(m, dc);
            return m;
        };
        CUnitsView units(nullptr);
        units.Put(RateKeyKey(sc.H), vchRate);
        ReadViewScope scope(&units);
        S5DepPair("DISCHARGE house-auth before house-status", "LASTING before CURABLE",
                  {authed(mDeferred, keyOther), hDeferred, fnCoin}, {authed(mDeferred, keyRate), hDeferred, fnCoin},
                  nAt,
                  "bad-deposit-discharge-house-auth", OpStage::AUTH, 100, "bad-deposit-discharge-house-status");
        // The standing pre-auths after the rate, in both forms: the house-authorised one refused in GUARD after its
        // authorizer, the unauthorised one (a NONE form, no latch) too.
        const CMutableTransaction mBadPreAuth = MakeDischargeTx(sc, house, due, sc.PreAuth(vEscrow), scriptPay);
        auto wrongRate = [](const CMutableTransaction& m) {
            return S5EditDep<DepositDischarge>(m, [](DepositDischarge& dc) { dc.nRateNamed = 1; });
        };
        S5DepPair("DISCHARGE rate before preauth-sig",
                  "CURABLE before LASTING: the wallet's builder verifies each pre-auth",
                  {wrongRate(mBadPreAuth), house, fnCoin}, {mBadPreAuth, house, fnCoin}, nAt,
                  "bad-deposit-discharge-rate", OpStage::GUARD, 0, "bad-deposit-discharge-preauth-sig");
        S5DepPair("DISCHARGE (house-authorised) rate before preauth-sig",
                  "CURABLE before LASTING: the wallet's builder verifies each pre-auth",
                  {authed(wrongRate(mBadPreAuth), keyRate), house, fnCoin},
                  {authed(mBadPreAuth, keyRate), house, fnCoin}, nAt, "bad-deposit-discharge-rate", OpStage::GUARD, 0,
                  "bad-deposit-discharge-preauth-sig");
        // A good discharge in both forms still connects, its pre-auths verified in WORK.
        BOOST_CHECK_EQUAL(S5RunDep(MakeDischargeTx(sc, house, due, preauth, scriptPay), nAt, house, fnCoin,
                                   OpPath::BLOCK).strReason, "");
        BOOST_CHECK_EQUAL(S5RunDep(authed(MakeDischargeTx(sc, house, due, preauth, scriptPay), keyRate), nAt, house,
                                   fnCoin, OpPath::BLOCK).strReason, "");
    }
    // -- CLAIM: the receipt and the holder before the house's status and the collection.
    {
        CKey keyHolder;
        keyHolder.MakeNewKey(true);
        const CPubKey pubH = keyHolder.GetPubKey();
        const std::vector<unsigned char> holderPub(pubH.begin(), pubH.end());
        const uint32_t H = 5;
        const uint64_t P = 100000;
        const uint32_t R = 500, MAT = 1000, ORIG = 50;
        const uint256 houseID = uint256S("f00d");
        Coin receipt(CTxOut(DEPOSIT_DUST_VALUE, DepositScriptForPubKey(holderPub)), 60, false, false, false, uint256());
        receipt.SetDeposit(H, P, R, MAT, ORIG);
        const COutPoint rOut(uint256S("cl"), 0), eOut(uint256S("es"), 0);
        Coin escrow(CTxOut((CAmount)P, HouseEscrowScript(houseID)), 40, false, false, false, uint256());
        escrow.SetHouseEscrow(H);
        const S5Coins fnCoins = [&](const COutPoint& o, Coin& c) {
            if (o == rOut) { c = receipt; return true; }
            if (o == eOut) { c = escrow; return true; }
            return false;
        };
        const S5Coins fnNoReceipt = S5OneCoin(eOut, escrow);
        auto build = [&](bool fWrongSig) {
            DepositClaim clm;
            clm.nHouseID = H;
            clm.fEscrowChange = 0;
            clm.vchHolderPubKey = holderPub;
            CMutableTransaction mtx;
            mtx.nVersion = TRANSACTION_DEPOSIT_VERSION;
            mtx.nDepositOp = DEPOSIT_OP_CLAIM;
            mtx.vin.push_back(CTxIn(rOut));
            mtx.vin.push_back(CTxIn(eOut));
            mtx.vout.push_back(CTxOut((CAmount)P, DepositScriptForPubKey(holderPub)));
            S5SetDep(mtx, clm);
            if (fWrongSig)
                clm.vchHolderSig = S5DepWrongSig();
            else
                BOOST_REQUIRE(keyHolder.Sign(DepositClaimSigHash(CTransaction(mtx)), clm.vchHolderSig));
            S5SetDep(mtx, clm);
            return mtx;
        };
        CHouse hOpen = MakeOpenDepositHouse(H);
        hOpen.houseID = houseID;
        hOpen.nDepositUnits = P;
        S5DepPair("CLAIM no-receipt before not-insolvent", "CURABLE before CURABLE", {build(false), hOpen, fnNoReceipt},
                  {build(false), hOpen, fnCoins}, 1000, "bad-deposit-claim-no-receipt", OpStage::AUTH, 100,
                  "bad-deposit-claim-not-insolvent");
        S5DepPair("CLAIM sig before not-insolvent", "LASTING before CURABLE", {build(true), hOpen, fnCoins},
                  {build(false), hOpen, fnCoins}, 1000, "bad-deposit-claim-sig", OpStage::AUTH, 100,
                  "bad-deposit-claim-not-insolvent");
        CHouse hCollecting = hOpen;
        hCollecting.status = HOUSE_STATUS_INSOLVENT;
        hCollecting.nInsolventHeight = 900;
        hCollecting.amountInsolventPot = 1000000;
        hCollecting.nInsolventSatsPerGram = 1000;
        hCollecting.nInsolventDepositPrincipal = P;
        hCollecting.SetDepositWtMaturity((unsigned __int128)P * MAT);
        hCollecting.nLoanBookFace = 1000;   // a bill still in the book: collect, then pay
        S5DepPair("CLAIM sig before collecting", "LASTING before CURABLE", {build(true), hCollecting, fnCoins},
                  {build(false), hCollecting, fnCoins}, 1000, "bad-deposit-claim-sig", OpStage::AUTH, 100,
                  "bad-deposit-claim-collecting");
    }
}

// NT4-5 (deposit half): a discharge's bad house-auth signature is state-dependent (its digest commits to the house's
// permanent id, read through the dense id a reorg can remap, and two houses can share a rate key): it scores 100 in a
// block and 0 on the mempool's paths.
BOOST_AUTO_TEST_CASE(rulea_s5_nt4_5_bad_house_auth_scores_by_path)
{
    const DemandScene sc;
    CHouse house = MakeOpenDepositHouse(sc.H);
    house.nDepositUnits = sc.P;
    house.SetDepositWtMaturity((unsigned __int128)sc.P * sc.MAT);
    const CScript scriptPay(sc.payout.begin(), sc.payout.end());
    const int nAt = 1100;
    const CAmount due = (CAmount)sc.P + DepositMaturityInterest(sc.P, (uint32_t)nAt - sc.ORIG, sc.R);
    const S5Coins fnCoin = S5OneCoin(COutPoint(uint256S("rc"), 0), sc.Receipt(1000 | NOTE_DEMAND_PREAUTH_BIT));
    CKey keyRate;
    keyRate.MakeNewKey(true);
    const CPubKey pubRate = keyRate.GetPubKey();
    const std::vector<unsigned char> vchRate(pubRate.begin(), pubRate.end());
    CMutableTransaction m = MakeDischargeTx(sc, house, due, sc.PreAuth(sc.payout), scriptPay);
    m = S5EditDep<DepositDischarge>(m, [&](DepositDischarge& dc) {
        dc.vchHousePubKey = vchRate;
        dc.vchHouseSig = S5DepWrongSig();
    });
    CUnitsView units(nullptr);
    units.Put(RateKeyKey(sc.H), vchRate);
    ReadViewScope scope(&units);
    for (const OpPath path : {OpPath::BLOCK, OpPath::ATMP, OpPath::SWEEP}) {
        const S5DepVerdict v = S5RunDep(m, nAt, house, fnCoin, path);
        BOOST_CHECK_EQUAL(v.strReason, "bad-deposit-discharge-house-auth");
        BOOST_CHECK_EQUAL(v.nDoS, path == OpPath::BLOCK ? 100 : 0);
        BOOST_CHECK(v.counts.refusedAt == OpStage::AUTH);
    }
}

// RULE-A S5's declared deposit rows the cases above leave out, one double-failure tx each (s5-s4-declared.txt names the
// proving case on every row, and why a row no tx a node checks can reach has none). As there: the tx fails both
// checks, is refused now with the row's second reason, in its stage, scoring its literal in a block and 0 on the
// mempool's path; the first check alone still refuses with the row's first reason.
BOOST_AUTO_TEST_CASE(rulea_s5_deposit_remaining_rows)
{
    // -- ORIGINATE: the per-receipt maturity and the approvers before the house's status, the rate and the members.
    {
        CKey keyPartner;
        keyPartner.MakeNewKey(true);
        const CPubKey pubPartner = keyPartner.GetPubKey();
        CHouse house = MakeOpenDepositHouse(3);
        house.vPartner.Edit(0).vchPubKey.assign(pubPartner.begin(), pubPartner.end());
        CHouse hStressed = house;
        hStressed.nLastAttestHeight = 2000;
        hStressed.nStressSinceHeight = 2000;
        CHouse hMembers = house;   // no receipt holder is a member
        hMembers.nFlags |= HOUSE_FLAG_MEMBERS_ONLY;
        auto signedAt = [&](uint32_t nMaturity) {
            const CMutableTransaction m = S5EditDep<DepositOriginate>(MakeOriginateTx(3, {100000}),
                [&](DepositOriginate& o) { o.vMaturityHeight[0] = nMaturity; });
            return SignOriginateAs(m, keyPartner, house.houseID);
        };
        const CMutableTransaction mGood = signedAt(100000);
        for (const int nAt : {1000, 2000}) {
            const CHouse& hOld = nAt == 2000 ? hStressed : hMembers;
            const std::string strOld = nAt == 2000 ? "bad-deposit-originate-house-not-open" : "bad-house-not-member";
            S5DepPair("ORIGINATE not-future before " + strOld, "LASTING before CURABLE",
                      {signedAt((uint32_t)nAt), hOld, S5_NO_COIN}, {mGood, hOld, S5_NO_COIN}, nAt,
                      "bad-deposit-originate-not-future", OpStage::AUTH, 100, strOld);
            S5DepPair("ORIGINATE term-too-long before " + strOld, "CURABLE before CURABLE",
                      {signedAt((uint32_t)nAt + MAX_DEPOSIT_TERM_BLOCKS + 1), hOld, S5_NO_COIN},
                      {mGood, hOld, S5_NO_COIN}, nAt, "bad-deposit-originate-term-too-long", OpStage::AUTH, 100,
                      strOld);
        }
        S5DepPair("ORIGINATE approver before not-member", "CURABLE before CURABLE",
                  {MakeOriginateTx(3, {100000}), hMembers, S5_NO_COIN}, {mGood, hMembers, S5_NO_COIN}, 1000,
                  "bad-deposit-originate-approver", OpStage::AUTH, 100, "bad-house-not-member");
        S5DepPair("ORIGINATE rate-stale before not-member", "CURABLE before CURABLE", {mGood, hMembers, S5_NO_COIN},
                  {mGood, hMembers, S5_NO_COIN}, 1000, "bad-deposit-originate-rate-stale", OpStage::GUARD, 0,
                  "bad-house-not-member", /*fBothNoRate=*/true);
        // The declared rows no ORIGINATE a node checks can reach: a redeem-only house's receipts to a non-member are
        // "-not-member" (an ISSUE move), and a receipt that is not P2PKH (all "-members-only-script" refuses) fails the
        // shape first ("-output-script", in CheckTransaction).
        CHouse hRedeemOnly = hMembers;
        hRedeemOnly.nFlags |= HOUSE_FLAG_REDEEM_ONLY;
        BOOST_CHECK_EQUAL(S5RunDep(mGood, 1000, hRedeemOnly, S5_NO_COIN, OpPath::BLOCK).strReason,
                          "bad-house-not-member");
        CMutableTransaction mP2PK = mGood;
        mP2PK.vout[0].scriptPubKey = CScript() << ToByteVector(pubPartner) << OP_CHECKSIG;
        BOOST_CHECK_EQUAL(GuDepShape(mP2PK), "bad-deposit-output-script");
    }
    // -- WITHDRAW: the receipt and the holder before the house's status and the rate.
    {
        CKey keyHolder;
        keyHolder.MakeNewKey(true);
        const CPubKey pubH = keyHolder.GetPubKey();
        const std::vector<unsigned char> holderPub(pubH.begin(), pubH.end());
        const uint32_t H = 5;
        const uint64_t P = 100000;
        const uint32_t R = 500, MAT = 1000, ORIG = 50;
        Coin receipt(CTxOut(DEPOSIT_DUST_VALUE, DepositScriptForPubKey(holderPub)), 60, false, false, false, uint256());
        receipt.SetDeposit(H, P, R, MAT, ORIG);
        const S5Coins fnCoin = S5OneCoin(COutPoint(uint256S("wd"), 0), receipt);
        auto build = [&](CAmount payout, bool fWrongSig, uint64_t nRateNamed) {
            DepositWithdraw wd;
            wd.nHouseID = H;
            wd.vchHolderPubKey = holderPub;
            wd.nRateNamed = nRateNamed;
            CMutableTransaction mtx;
            mtx.nVersion = TRANSACTION_DEPOSIT_VERSION;
            mtx.nDepositOp = DEPOSIT_OP_WITHDRAW;
            mtx.vin.push_back(CTxIn(COutPoint(uint256S("wd"), 0)));
            mtx.vout.push_back(CTxOut(payout, DepositScriptForPubKey(holderPub)));
            S5SetDep(mtx, wd);
            if (fWrongSig)
                wd.vchHolderSig = S5DepWrongSig();
            else
                BOOST_REQUIRE(keyHolder.Sign(DepositWithdrawSigHash(CTransaction(mtx)), wd.vchHolderSig));
            S5SetDep(mtx, wd);
            return mtx;
        };
        const int nAt = 2000;
        const CAmount due = (CAmount)P + DepositMaturityInterest(P, (uint32_t)nAt - ORIG, R);
        CHouse house = MakeOpenDepositHouse(H);
        house.nDepositUnits = P;
        house.nLastAttestHeight = nAt - 100;
        CHouse hStressed = house;
        hStressed.nLastAttestHeight = nAt;
        hStressed.nStressSinceHeight = nAt;
        S5DepPair("WITHDRAW no-receipt before house-not-open", "CURABLE before CURABLE",
                  {build(due, false, 0), hStressed, S5_NO_COIN}, {build(due, false, 0), hStressed, fnCoin}, nAt,
                  "bad-deposit-withdraw-no-receipt", OpStage::AUTH, 100, "bad-deposit-withdraw-house-not-open");
        S5DepPair("WITHDRAW sig before no-rate", "LASTING before CURABLE", {build(due, true, 0), house, fnCoin},
                  {build(due, false, 0), house, fnCoin}, nAt, "bad-deposit-withdraw-sig", OpStage::AUTH, 100,
                  "bad-deposit-withdraw-no-rate", /*fBothNoRate=*/true, /*fSecondNoRate=*/true);
        S5DepPair("WITHDRAW sig before rate", "LASTING before CURABLE", {build(due, true, 1), house, fnCoin},
                  {build(due, false, 1), house, fnCoin}, nAt, "bad-deposit-withdraw-sig", OpStage::AUTH, 100,
                  "bad-deposit-withdraw-rate");   // 1 sat a gram: not the bid
    }
    // -- PROTEST: the demand's height, the priors, the custody and the payout before the house's status and the clock;
    // and the sweep's re-check of the receipt's terms (the two evict rows).
    {
        const DemandScene sc;
        CHouse house = MakeOpenDepositHouse(sc.H);
        house.nDepositUnits = sc.P;
        const uint32_t nTag = 1100 | NOTE_DEMAND_PREAUTH_BIT;
        const COutPoint rOut(uint256S("rc"), 0);
        const S5Coins fnCoin = S5OneCoin(rOut, sc.Receipt(nTag));
        const std::vector<unsigned char> preauth = sc.PreAuth(sc.payout);
        const int nAt = 1100 + (int)Params().GetConsensus().nDemandWindow;
        house.nLastAttestHeight = (uint32_t)nAt - 5;
        CHouse hDeferred = house;
        hDeferred.nDeferInvokedHeight = (uint32_t)nAt - 50;
        const CMutableTransaction mDeferred = MakeProtestTx(sc, nTag, hDeferred, preauth);
        const CMutableTransaction mOpen = MakeProtestTx(sc, nTag, house, preauth);
        auto staleFor = [&](const CHouse& h) {   // the priors of a house with another protest open
            CHouse hPrior = h;
            hPrior.nProtestOpen = 7;
            return MakeProtestTx(sc, nTag, hPrior, preauth);
        };
        S5DepPair("PROTEST no-demand-height before house-status", "LASTING before CURABLE",
                  {MakeProtestTx(sc, NOTE_DEMAND_PREAUTH_BIT, hDeferred, preauth), hDeferred, fnCoin},
                  {mDeferred, hDeferred, fnCoin}, nAt, "bad-deposit-protest-no-demand-height", OpStage::AUTH, 10,
                  "bad-deposit-protest-house-status");
        S5DepPair("PROTEST prior before house-status", "CURABLE before CURABLE",
                  {staleFor(hDeferred), hDeferred, fnCoin}, {mDeferred, hDeferred, fnCoin}, nAt,
                  "bad-deposit-protest-prior", OpStage::AUTH, 10, "bad-deposit-protest-house-status");
        S5DepPair("PROTEST prior before early", "CURABLE before CURABLE", {staleFor(house), house, fnCoin},
                  {mOpen, house, fnCoin}, nAt - 1, "bad-deposit-protest-prior", OpStage::AUTH, 10,
                  "bad-deposit-protest-early");
        S5DepPair("PROTEST custody before early", "CURABLE before CURABLE", {mOpen, house, S5_NO_COIN},
                  {mOpen, house, fnCoin}, nAt - 1, "bad-deposit-protest-custody", OpStage::AUTH, 10,
                  "bad-deposit-protest-early");
        const CScript escrow = HouseEscrowScript(house.houseID);
        const std::vector<unsigned char> vEscrow(escrow.begin(), escrow.end());
        S5DepPair("PROTEST payout-script before early", "LASTING before CURABLE",
                  {MakeProtestTx(sc, nTag, house, sc.PreAuth(vEscrow), vEscrow), house, fnCoin}, {mOpen, house, fnCoin},
                  nAt - 1, "bad-deposit-protest-payout-script", OpStage::AUTH, 100, "bad-deposit-protest-early");
        // The evict rows: a pooled PROTEST whose receipt the chain now holds on other terms (CheckTxInputs refuses that
        // first on the block's and admission's paths, so only the sweep, which re-runs this checker alone, reports
        // the moved reason), at a house now Deferred or before its window.
        Coin coinOther = sc.Receipt(nTag);
        coinOther.SetDeposit(sc.H, sc.P + 1, sc.R, sc.MAT, sc.ORIG);
        coinOther.nDemandHeight = nTag;
        const S5Coins fnOther = S5OneCoin(rOut, coinOther);
        const struct { const CMutableTransaction* pTx; const CHouse* pHouse; int nAt; const char* pszOld; } vEvict[] = {
            {&mDeferred, &hDeferred, nAt, "bad-deposit-protest-house-status"},
            {&mOpen, &house, nAt - 1, "bad-deposit-protest-early"}};
        for (const auto& e : vEvict) {
            const std::string strRow = std::string("S5 evict row PROTEST ") + e.pszOld + " -> terms-mismatch";
            for (const OpPath path : {OpPath::SWEEP, OpPath::BLOCK, OpPath::ATMP}) {
                const S5DepVerdict v = S5RunDep(*e.pTx, e.nAt, *e.pHouse, fnOther, path);
                BOOST_CHECK_MESSAGE(v.strReason == "bad-deposit-protest-terms-mismatch", strRow + ": refused " +
                                    v.strReason + " (before S5: " + e.pszOld + ")");
                BOOST_CHECK_MESSAGE(v.counts.refusedAt == OpStage::AUTH, strRow + ": refused in " +
                                    S5DepStage(v.counts.refusedAt));
                BOOST_CHECK_EQUAL(v.nDoS, path == OpPath::BLOCK ? 100 : 0);
            }
            BOOST_CHECK_EQUAL(S5RunDep(*e.pTx, e.nAt, *e.pHouse, fnCoin, OpPath::SWEEP).strReason, e.pszOld);
        }
    }
    // -- DISCHARGE: the house's key and the custody before the house's status; the rate and the freezes before the
    // standing pre-auths.
    {
        const DemandScene sc;
        CHouse house = MakeOpenDepositHouse(sc.H);
        house.nDepositUnits = sc.P;
        house.SetDepositWtMaturity((unsigned __int128)sc.P * sc.MAT);
        const std::vector<unsigned char> preauth = sc.PreAuth(sc.payout);
        const CScript scriptPay(sc.payout.begin(), sc.payout.end());
        const int nAt = 1100;
        const CAmount due = (CAmount)sc.P + DepositMaturityInterest(sc.P, (uint32_t)nAt - sc.ORIG, sc.R);
        const COutPoint rOut(uint256S("rc"), 0);
        const S5Coins fnCoin = S5OneCoin(rOut, sc.Receipt(1000 | NOTE_DEMAND_PREAUTH_BIT));
        Coin coinPlainScript = sc.Receipt(1000 | NOTE_DEMAND_PREAUTH_BIT);
        coinPlainScript.out.scriptPubKey = DepositScriptForPubKey(sc.pub);   // carries no demand id
        CHouse hDeferred = house;
        hDeferred.nDeferInvokedHeight = 1050;
        hDeferred.nLastAttestHeight = 1090;
        const CMutableTransaction mDeferred = MakeDischargeTx(sc, hDeferred, due, preauth, scriptPay);
        S5DepPair("DISCHARGE custody before house-status", "LASTING before CURABLE",
                  {mDeferred, hDeferred, S5OneCoin(rOut, coinPlainScript)}, {mDeferred, hDeferred, fnCoin}, nAt,
                  "bad-deposit-discharge-custody", OpStage::AUTH, 100, "bad-deposit-discharge-house-status");
        CKey keyRate, keyOther;
        keyRate.MakeNewKey(true);
        keyOther.MakeNewKey(true);
        auto authedAs = [&](const CMutableTransaction& base, const CKey& key) {   // key names itself and signs
            DepositDischarge dc;
            BOOST_REQUIRE(DecodeDepositPayload(base.vchDepositPayload, dc));
            const CPubKey pub = key.GetPubKey();
            dc.vchHousePubKey.assign(pub.begin(), pub.end());
            CMutableTransaction m = base;
            S5SetDep(m, dc);
            BOOST_REQUIRE(key.Sign(DepositDischargeHouseSigHash(CTransaction(m), house.houseID), dc.vchHouseSig));
            S5SetDep(m, dc);
            return m;
        };
        {
            CUnitsView units(nullptr);
            const CPubKey pubRate = keyRate.GetPubKey();
            units.Put(RateKeyKey(sc.H), std::vector<unsigned char>(pubRate.begin(), pubRate.end()));
            ReadViewScope scope(&units);
            S5DepPair("DISCHARGE house-key before house-status", "CURABLE before CURABLE",
                      {authedAs(mDeferred, keyOther), hDeferred, fnCoin},
                      {authedAs(mDeferred, keyRate), hDeferred, fnCoin}, nAt, "bad-deposit-discharge-house-key",
                      OpStage::AUTH, 10, "bad-deposit-discharge-house-status");
        }
        const CScript escrow = HouseEscrowScript(house.houseID);
        const std::vector<unsigned char> vEscrow(escrow.begin(), escrow.end());
        const CMutableTransaction mBadPreAuth = MakeDischargeTx(sc, house, due, sc.PreAuth(vEscrow), scriptPay);
        S5DepPair("DISCHARGE no-rate before preauth-sig", "CURABLE before LASTING: the wallet's builder verifies each "
                  "pre-auth", {mBadPreAuth, house, fnCoin}, {mBadPreAuth, house, fnCoin}, nAt,
                  "bad-deposit-discharge-no-rate", OpStage::GUARD, 0, "bad-deposit-discharge-preauth-sig",
                  /*fBothNoRate=*/true);
        // The freeze: a discharge with choices (from the gold and USD switch) delivering a token coin frozen at the
        // parent, its pre-auth signed over another choice.
        CUnitsView units(nullptr);
        GuDepUnits(units, sc.H, nAt, GUD_ADDED + 31 * GUD_DAY);
        ReadViewScope scope(&units);
        GuDepSwitch sw(0);
        const DemandTokenChoice gold = GuDepChoice(ISSUED_KIND_GOLD_MG, {GUD_GOLD});
        const DemandTokenChoice usd = GuDepChoice(ISSUED_KIND_USD_CENTS, {GUD_USD});
        CMutableTransaction mChoice = Repack<DepositDischarge>(
            MakeDischargeTx(sc, house, 0, GuDepPreAuth(sc, gold, usd), scriptPay),
            [&](DepositDischarge& d) { d.vChoice = {gold}; });
        mChoice.vin.push_back(CTxIn(GUD_TOKEN_IN));
        CIssuedOut o;
        o.tokenID = GUD_GOLD;
        o.nUnits = (uint64_t)due;
        mChoice.vIssuedOut.push_back(o);
        const Coin receiptGold = GuDepReceipt(sc, (uint32_t)(nAt - 3) | NOTE_DEMAND_PREAUTH_BIT, gold);
        auto coins = [&](uint64_t nFrozen) -> S5Coins {
            const Coin tok = GuDepTokenCoin(GUD_GOLD, (uint64_t)due, nFrozen);
            return [=](const COutPoint& out, Coin& c) {
                if (out == COutPoint(uint256S("rc"), 0)) { c = receiptGold; return true; }
                if (out == GUD_TOKEN_IN) { c = tok; return true; }
                return false;
            };
        };
        S5DepPair("DISCHARGE token-frozen before preauth-sig", "CURABLE before LASTING", {mChoice, house, coins(1)},
                  {mChoice, house, coins(0)}, nAt, "bad-deposit-discharge-token-frozen", OpStage::GUARD, 100,
                  "bad-deposit-discharge-preauth-sig");
    }
    // -- CLAIM: the receipt before the collection.
    {
        CKey keyHolder;
        keyHolder.MakeNewKey(true);
        const CPubKey pubH = keyHolder.GetPubKey();
        const std::vector<unsigned char> holderPub(pubH.begin(), pubH.end());
        const uint32_t H = 5;
        const uint64_t P = 100000;
        const uint32_t R = 500, MAT = 1000, ORIG = 50;
        const uint256 houseID = uint256S("f00d");
        Coin receipt(CTxOut(DEPOSIT_DUST_VALUE, DepositScriptForPubKey(holderPub)), 60, false, false, false, uint256());
        receipt.SetDeposit(H, P, R, MAT, ORIG);
        const COutPoint rOut(uint256S("cl"), 0), eOut(uint256S("es"), 0);
        Coin escrow(CTxOut((CAmount)P, HouseEscrowScript(houseID)), 40, false, false, false, uint256());
        escrow.SetHouseEscrow(H);
        const S5Coins fnCoins = [=](const COutPoint& o, Coin& c) {
            if (o == rOut) { c = receipt; return true; }
            if (o == eOut) { c = escrow; return true; }
            return false;
        };
        DepositClaim clm;
        clm.nHouseID = H;
        clm.fEscrowChange = 0;
        clm.vchHolderPubKey = holderPub;
        CMutableTransaction mtx;
        mtx.nVersion = TRANSACTION_DEPOSIT_VERSION;
        mtx.nDepositOp = DEPOSIT_OP_CLAIM;
        mtx.vin.push_back(CTxIn(rOut));
        mtx.vin.push_back(CTxIn(eOut));
        mtx.vout.push_back(CTxOut((CAmount)P, DepositScriptForPubKey(holderPub)));
        S5SetDep(mtx, clm);
        BOOST_REQUIRE(keyHolder.Sign(DepositClaimSigHash(CTransaction(mtx)), clm.vchHolderSig));
        S5SetDep(mtx, clm);
        CHouse hCollecting = MakeOpenDepositHouse(H);
        hCollecting.houseID = houseID;
        hCollecting.nDepositUnits = P;
        hCollecting.status = HOUSE_STATUS_INSOLVENT;
        hCollecting.nInsolventHeight = 900;
        hCollecting.amountInsolventPot = 1000000;
        hCollecting.nInsolventSatsPerGram = 1000;
        hCollecting.nInsolventDepositPrincipal = P;
        hCollecting.SetDepositWtMaturity((unsigned __int128)P * MAT);
        hCollecting.nLoanBookFace = 1000;   // a bill still in the book: collect, then pay
        S5DepPair("CLAIM no-receipt before collecting", "CURABLE before CURABLE",
                  {mtx, hCollecting, S5OneCoin(eOut, escrow)}, {mtx, hCollecting, fnCoins}, 1000,
                  "bad-deposit-claim-no-receipt", OpStage::AUTH, 100, "bad-deposit-claim-collecting");
    }
}

BOOST_AUTO_TEST_SUITE_END()
