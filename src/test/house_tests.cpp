// Copyright (c) 2016 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <house.h>
#include <houserate.h>       // CShortfallLedger, ShortfallLedgerKey (S2X-6)
#include <issued.h>

#include <bill.h>            // MAX_BILL_TENOR_BLOCKS, LOAN_BOOK_MAX_FACE (B1)
#include <chainparams.h>     // SelectParams / CreateChainParams (v0.2.18 silence clock)
#include <coins.h>
#include <consensus/tx_verify.h>
#include <consensus/validation.h>
#include <consensus_ops.h>     // OpStageLast (RULE-A S4)
#include <deposit.h>         // MAX_DEPOSIT_TERM_BLOCKS (B1 max-magnitude vectors)
#include <key.h>
#include <note.h>
#include <token.h>           // TokenClaimSigHash (UR-ext-13)
#include <pool.h>            // Pool*SigHash (UR-ext-13 case 3)
#include <random.h>
#include <script/standard.h>
#include <settle.h>          // SettleExchange, MAX_SETTLE_PAYLOAD (UR1-3: the EXCHANGE carries both approver sets)
#include <streams.h>
#include <test/sidechain_test_util.h>   // SideDBScope (the equity proof reads the bill DB)
#include <test/damage_watch.h>
#include <test/test_bitcoin.h>
#include <test/sidedb_test_access.h>
#include <txmempool.h>
#include <txdb.h>              // HouseDB (UR-ext-10)
#include <units.h>             // CUnitsView (S2X-6)
#include <policy/policy.h>     // IsStandardTx (MM-1)
#include <utilstrencodings.h>
#include <validation.h>        // HouseOverdueBills, pbilltree
#include <version.h>

#include <algorithm>
#include <functional>
#include <limits>

#include <boost/test/unit_test.hpp>

// Contextual house-op validator (validation.cpp, external linkage; not in a
// public header). Forward-declared here so the negative direction of every 3.5
// consensus guard - previously reachable only through the wallet, which never
// builds a rejectable tx - can be exercised directly (R-i6 test-quality fixes).
bool CheckHouseOperation(const CTransaction& tx, CValidationState& state, int nHeight,
                         const std::function<bool(uint32_t, CHouse&)>& fnGetHouse,
                         const std::function<bool(const uint256&)>& fnHaveHouseHash,
                         const std::function<bool(const std::string&)>& fnHaveClassID,
                         const std::function<bool(const COutPoint&, Coin&)>& fnGetProofCoin,
                         const std::function<bool(uint32_t, uint256&)>& fnGetBlockHash,
                         CHouse& houseOut, OpPath path, size_t* pnPinnedPayouts = nullptr);
bool CheckHouseMemberOperation(const CTransaction& tx, CValidationState& state, int nHeight,
                               const std::function<bool(uint32_t, CHouse&)>& fnGetHouse,
                               const std::function<bool(uint32_t, const uint160&, CHouseMember&)>& fnGetMember,
                               const std::function<uint32_t(uint32_t)>& fnGetCount,
                               HouseMemberEffects& effOut, OpPath path);   // RULE-A S4's member test

BOOST_FIXTURE_TEST_SUITE(house_tests, CsMainTestingSetup)

// Stage 0 C1 shim for the digest tests: a house tx whose input is hp and whose output pays a script made from ho,
// carrying the payload (C1 digests take the whole transaction).
template <typename P>
static CTransaction C1HouseTx(uint8_t nOp, const P& p, const uint256& hp, const uint256& ho)
{
    CMutableTransaction m;
    m.nVersion = TRANSACTION_HOUSE_VERSION;
    m.nHouseOp = nOp;
    m.vin.push_back(CTxIn(COutPoint(hp, 0)));
    m.vout.push_back(CTxOut(1000, CScript() << std::vector<unsigned char>(ho.begin(), ho.end())));
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << p;
    m.vchHousePayload.assign(ss.begin(), ss.end());
    return CTransaction(m);
}
static CTransaction C1HouseTx(const uint256& hp, const uint256& ho) { return C1HouseTx(HOUSE_OP_TOPUP, HouseTopup(), hp, ho); }

// Build a fully valid REGISTER tx for nPartners partners at the given tier
static CMutableTransaction MakeRegisterTx(HouseRegister& regOut, std::vector<CKey>& vKey,
                                          uint8_t nTier, uint32_t nThresholdM, size_t nPartners,
                                          const std::string& strClassID = "clyde")
{
    HouseRegister reg;
    reg.nTier = nTier;
    reg.nThresholdM = nThresholdM;
    reg.strClassID = strClassID;
    reg.nDenomMgGold = 1000;

    CKey keyRedemption;
    keyRedemption.MakeNewKey(true);
    CPubKey pubRedemption = keyRedemption.GetPubKey();
    reg.vchRedemptionDestPK = std::vector<unsigned char>(pubRedemption.begin(), pubRedemption.end());

    vKey.clear();
    for (size_t i = 0; i < nPartners; i++) {
        CKey key;
        key.MakeNewKey(true);
        CPubKey pub = key.GetPubKey();
        reg.vPartnerPubKey.push_back(std::vector<unsigned char>(pub.begin(), pub.end()));
        reg.vPledgeAmount.push_back(HOUSE_MIN_PLEDGE * (i + 1));
        vKey.push_back(key);
    }

    const uint256 declDigest = HouseDeclarationDigest(reg);
    for (size_t i = 0; i < nPartners; i++) {
        std::vector<unsigned char> vchSig;
        BOOST_REQUIRE(vKey[i].Sign(HouseRegisterSigHash(declDigest, i, reg.vPledgeAmount[i]), vchSig));
        reg.vPartnerSig.push_back(vchSig);
    }

    const uint256 houseID = HouseIDFromDeclaration(reg);

    CMutableTransaction mtx;
    mtx.nVersion = TRANSACTION_HOUSE_VERSION;
    mtx.nHouseOp = HOUSE_OP_REGISTER;

    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << reg;
    mtx.vchHousePayload = std::vector<unsigned char>(ss.begin(), ss.end());

    // funding input placeholder (prevout must be non-null for CheckTransaction)
    mtx.vin.push_back(CTxIn(COutPoint(uint256S("01"), 0)));

    for (size_t i = 0; i < nPartners; i++)
        mtx.vout.push_back(CTxOut(reg.vPledgeAmount[i], HouseEscrowScript(houseID)));

    regOut = reg;
    return mtx;
}

BOOST_AUTO_TEST_CASE(house_id_derivation)
{
    // Content-derived, deterministic, and sensitive to every declaration field
    HouseRegister reg;
    std::vector<CKey> vKey;
    MakeRegisterTx(reg, vKey, HOUSE_TIER_BONDED_SOLO, 1, 1);

    const uint256 id1 = HouseIDFromDeclaration(reg);
    BOOST_CHECK(!id1.IsNull());
    BOOST_CHECK(HouseIDFromDeclaration(reg) == id1);

    HouseRegister reg2 = reg;
    reg2.strClassID = "other";
    BOOST_CHECK(HouseIDFromDeclaration(reg2) != id1);

    HouseRegister reg3 = reg;
    reg3.vPledgeAmount[0] += 1;
    BOOST_CHECK(HouseIDFromDeclaration(reg3) != id1);
}

BOOST_AUTO_TEST_CASE(house_sighash_domain_separation)
{
    // Every op sighash must differ for identical field values
    const uint256 h = uint256S("aa");
    std::vector<unsigned char> pk(33, 0x02);

    const uint256 outs = uint256S("cc");
    std::vector<uint256> v;
    v.push_back(HouseRegisterSigHash(h, 0, 1000));
    const uint256 ins = uint256S("bb");   // S1X-16: the four approval digests bind the inputs
    const CTransaction t0 = C1HouseTx(ins, outs);   // Stage 0 C1: the tx-class digests take the whole tx
    v.push_back(HouseTopupSigHash(t0, h));
    v.push_back(HouseAdmitSigHash(h, pk, 1000, 500));
    v.push_back(HouseExitSigHash(t0, h));
    v.push_back(HouseWinddownSigHash(t0, h));
    v.push_back(HouseReclaimSigHash(t0, h));

    for (size_t i = 0; i < v.size(); i++) {
        for (size_t j = i + 1; j < v.size(); j++)
            BOOST_CHECK(v[i] != v[j]);
    }

    // And distinct from the bill domain (same-family escrow scripts)
    BOOST_CHECK(HouseWinddownSigHash(t0, h) != HouseExitSigHash(t0, h));

    // Exit/winddown digests vary with the output set (freshness), the inputs (S1X-16: no replay by whoever funds the
    // same outputs) and the house's canonical id
    const CTransaction tOut = C1HouseTx(ins, uint256S("dd")), tIn = C1HouseTx(uint256S("dd"), outs);
    BOOST_CHECK(HouseExitSigHash(t0, h) != HouseExitSigHash(tOut, h));
    BOOST_CHECK(HouseWinddownSigHash(t0, h) != HouseWinddownSigHash(tOut, h));
    BOOST_CHECK(HouseExitSigHash(t0, h) != HouseExitSigHash(tIn, h));
    BOOST_CHECK(HouseWinddownSigHash(t0, h) != HouseWinddownSigHash(tIn, h));
    BOOST_CHECK(HouseTopupSigHash(t0, h) != HouseTopupSigHash(tIn, h));
    BOOST_CHECK(HouseReclaimSigHash(t0, h) != HouseReclaimSigHash(tIn, h));
    BOOST_CHECK(HouseReclaimSigHash(t0, h) != HouseReclaimSigHash(t0, uint256S("ab")));
    BOOST_CHECK(HouseAdmitSigHash(h, pk, 1000, 500) != HouseAdmitSigHash(h, pk, 1000, 501));
}

BOOST_AUTO_TEST_CASE(house_escrow_script)
{
    const uint256 houseID = uint256S("1234");
    const CScript script = HouseEscrowScript(houseID);
    BOOST_CHECK(IsHouseEscrowScript(script));
    BOOST_CHECK_EQUAL(script.size(), 35);

    BOOST_CHECK(!IsHouseEscrowScript(CScript()));
    BOOST_CHECK(!IsHouseEscrowScript(CScript() << OP_TRUE));
}

BOOST_AUTO_TEST_CASE(house_class_id_rules)
{
    BOOST_CHECK(IsValidHouseClassID("clyde"));
    BOOST_CHECK(IsValidHouseClassID("a"));
    BOOST_CHECK(IsValidHouseClassID("x123abc"));
    BOOST_CHECK(IsValidHouseClassID("0123456789abcdef"));   // 16 chars

    BOOST_CHECK(!IsValidHouseClassID(""));
    BOOST_CHECK(!IsValidHouseClassID("0123456789abcdefg"));  // 17
    BOOST_CHECK(!IsValidHouseClassID("Clyde"));              // uppercase
    BOOST_CHECK(!IsValidHouseClassID("cly de"));             // space
    BOOST_CHECK(!IsValidHouseClassID("cly-de"));             // punctuation
}

BOOST_AUTO_TEST_CASE(house_payload_roundtrip)
{
    HouseRegister reg;
    std::vector<CKey> vKey;
    MakeRegisterTx(reg, vKey, HOUSE_TIER_MULTI_PARTNER, 2, 3);

    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << reg;
    HouseRegister reg2;
    BOOST_REQUIRE(DecodeHousePayload(std::vector<unsigned char>(ss.begin(), ss.end()), reg2));
    BOOST_CHECK_EQUAL(reg2.nTier, reg.nTier);
    BOOST_CHECK_EQUAL(reg2.nThresholdM, reg.nThresholdM);
    BOOST_CHECK_EQUAL(reg2.strClassID, reg.strClassID);
    BOOST_CHECK(reg2.vPartnerPubKey == reg.vPartnerPubKey);
    BOOST_CHECK(reg2.vPledgeAmount == reg.vPledgeAmount);

    // Trailing bytes rejected
    CDataStream ss2(SER_NETWORK, PROTOCOL_VERSION);
    ss2 << reg;
    ss2 << uint8_t(0xff);
    BOOST_CHECK(!DecodeHousePayload(std::vector<unsigned char>(ss2.begin(), ss2.end()), reg2));

    // The other payloads round-trip too
    HouseReclaim rec;
    rec.nHouseID = 7;
    rec.nPartnerIndex = 2;
    rec.vchSig = std::vector<unsigned char>(70, 0x30);
    CDataStream ss3(SER_NETWORK, PROTOCOL_VERSION);
    ss3 << rec;
    HouseReclaim rec2;
    BOOST_REQUIRE(DecodeHousePayload(std::vector<unsigned char>(ss3.begin(), ss3.end()), rec2));
    BOOST_CHECK_EQUAL(rec2.nHouseID, 7);
    BOOST_CHECK_EQUAL(rec2.nPartnerIndex, 2);
}

BOOST_AUTO_TEST_CASE(house_tx_serialization_roundtrip)
{
    HouseRegister reg;
    std::vector<CKey> vKey;
    CMutableTransaction mtx = MakeRegisterTx(reg, vKey, HOUSE_TIER_RESTRICTED, 2, 2);

    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << mtx;
    CMutableTransaction mtx2;
    ss >> mtx2;
    BOOST_CHECK_EQUAL(mtx2.nVersion, TRANSACTION_HOUSE_VERSION);
    BOOST_CHECK_EQUAL(mtx2.nHouseOp, HOUSE_OP_REGISTER);
    BOOST_CHECK(mtx2.vchHousePayload == mtx.vchHousePayload);
    BOOST_CHECK(CTransaction(mtx2).GetHash() == CTransaction(mtx).GetHash());
}

BOOST_AUTO_TEST_CASE(house_register_shape_valid)
{
    // All four tiers pass the context-free shape checks
    CValidationState state;
    HouseRegister reg;
    std::vector<CKey> vKey;

    BOOST_CHECK(CheckHouseTransactionShape(CTransaction(MakeRegisterTx(reg, vKey, HOUSE_TIER_BONDED_SOLO, 1, 1, "t0solo")), state));
    BOOST_CHECK(CheckHouseTransactionShape(CTransaction(MakeRegisterTx(reg, vKey, HOUSE_TIER_ENCUMBERED_SOLO, 1, 1, "t1solo")), state));
    BOOST_CHECK(CheckHouseTransactionShape(CTransaction(MakeRegisterTx(reg, vKey, HOUSE_TIER_RESTRICTED, 2, 2, "t2multi")), state));
    BOOST_CHECK(CheckHouseTransactionShape(CTransaction(MakeRegisterTx(reg, vKey, HOUSE_TIER_MULTI_PARTNER, 3, 5, "t3multi")), state));
}

BOOST_AUTO_TEST_CASE(house_register_shape_rejections)
{
    CValidationState state;
    HouseRegister reg;
    std::vector<CKey> vKey;

    // Solo with 2 partners
    {
        CMutableTransaction mtx = MakeRegisterTx(reg, vKey, HOUSE_TIER_BONDED_SOLO, 1, 2);
        BOOST_CHECK(!CheckHouseTransactionShape(CTransaction(mtx), state));
    }
    // Multi with 1 partner
    {
        CMutableTransaction mtx = MakeRegisterTx(reg, vKey, HOUSE_TIER_MULTI_PARTNER, 1, 1);
        BOOST_CHECK(!CheckHouseTransactionShape(CTransaction(mtx), state));
    }
    // Multi-partner tier with threshold M=1 (single-point control) rejected
    {
        CMutableTransaction mtx = MakeRegisterTx(reg, vKey, HOUSE_TIER_MULTI_PARTNER, 1, 3);
        BOOST_CHECK(!CheckHouseTransactionShape(CTransaction(mtx), state));
    }
    {
        CMutableTransaction mtx = MakeRegisterTx(reg, vKey, HOUSE_TIER_RESTRICTED, 1, 2);
        BOOST_CHECK(!CheckHouseTransactionShape(CTransaction(mtx), state));
    }
    // Threshold above the set size
    {
        CMutableTransaction mtx = MakeRegisterTx(reg, vKey, HOUSE_TIER_MULTI_PARTNER, 4, 3);
        BOOST_CHECK(!CheckHouseTransactionShape(CTransaction(mtx), state));
    }
    // Bad class id
    {
        CMutableTransaction mtx = MakeRegisterTx(reg, vKey, HOUSE_TIER_BONDED_SOLO, 1, 1, "BADID");
        BOOST_CHECK(!CheckHouseTransactionShape(CTransaction(mtx), state));
    }
    // Pledge below floor: rebuild payload with a sub-minimum pledge
    {
        CMutableTransaction mtx = MakeRegisterTx(reg, vKey, HOUSE_TIER_BONDED_SOLO, 1, 1);
        HouseRegister bad = reg;
        bad.vPledgeAmount[0] = HOUSE_MIN_PLEDGE - 1;
        CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
        ss << bad;
        mtx.vchHousePayload = std::vector<unsigned char>(ss.begin(), ss.end());
        mtx.vout[0].nValue = HOUSE_MIN_PLEDGE - 1;
        BOOST_CHECK(!CheckHouseTransactionShape(CTransaction(mtx), state));
    }
    // Escrow output value mismatching the declared pledge
    {
        CMutableTransaction mtx = MakeRegisterTx(reg, vKey, HOUSE_TIER_BONDED_SOLO, 1, 1);
        mtx.vout[0].nValue += 1;
        BOOST_CHECK(!CheckHouseTransactionShape(CTransaction(mtx), state));
    }
    // Duplicate partner key
    {
        CMutableTransaction mtx = MakeRegisterTx(reg, vKey, HOUSE_TIER_RESTRICTED, 2, 2);
        HouseRegister bad = reg;
        bad.vPartnerPubKey[1] = bad.vPartnerPubKey[0];
        CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
        ss << bad;
        mtx.vchHousePayload = std::vector<unsigned char>(ss.begin(), ss.end());
        const uint256 houseID = HouseIDFromDeclaration(bad);
        mtx.vout[0].scriptPubKey = HouseEscrowScript(houseID);
        mtx.vout[1].scriptPubKey = HouseEscrowScript(houseID);
        BOOST_CHECK(!CheckHouseTransactionShape(CTransaction(mtx), state));
    }
    // Zero denomination
    {
        CMutableTransaction mtx = MakeRegisterTx(reg, vKey, HOUSE_TIER_BONDED_SOLO, 1, 1);
        HouseRegister bad = reg;
        bad.nDenomMgGold = 0;
        CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
        ss << bad;
        mtx.vchHousePayload = std::vector<unsigned char>(ss.begin(), ss.end());
        const uint256 houseID = HouseIDFromDeclaration(bad);
        mtx.vout[0].scriptPubKey = HouseEscrowScript(houseID);
        BOOST_CHECK(!CheckHouseTransactionShape(CTransaction(mtx), state));
    }
}

BOOST_AUTO_TEST_CASE(house_approver_shape_rules)
{
    // Exercised through the ADMIT shape path: duplicate / descending approver
    // indices and mismatched sig arrays must be rejected
    CValidationState state;

    HouseAdmit admit;
    admit.nHouseID = 1;
    CKey keyNew;
    keyNew.MakeNewKey(true);
    CPubKey pubNew = keyNew.GetPubKey();
    admit.vchNewPubKey = std::vector<unsigned char>(pubNew.begin(), pubNew.end());
    admit.vchNewSig = std::vector<unsigned char>(70, 0x30);
    admit.vApproverIndex = {0, 1};
    admit.vApproverSig = {std::vector<unsigned char>(70, 0x30), std::vector<unsigned char>(70, 0x30)};

    CMutableTransaction mtx;
    mtx.nVersion = TRANSACTION_HOUSE_VERSION;
    mtx.nHouseOp = HOUSE_OP_ADMIT;
    mtx.vin.push_back(CTxIn(COutPoint(uint256S("01"), 0)));
    mtx.vout.push_back(CTxOut(HOUSE_MIN_PLEDGE, HouseEscrowScript(uint256S("aa"))));

    auto encode = [&](const HouseAdmit& a) {
        CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
        ss << a;
        mtx.vchHousePayload = std::vector<unsigned char>(ss.begin(), ss.end());
    };

    encode(admit);
    BOOST_CHECK(CheckHouseTransactionShape(CTransaction(mtx), state));

    // Duplicate index
    HouseAdmit bad = admit;
    bad.vApproverIndex = {1, 1};
    encode(bad);
    BOOST_CHECK(!CheckHouseTransactionShape(CTransaction(mtx), state));

    // Descending order
    bad = admit;
    bad.vApproverIndex = {1, 0};
    encode(bad);
    BOOST_CHECK(!CheckHouseTransactionShape(CTransaction(mtx), state));

    // Sig / index count mismatch
    bad = admit;
    bad.vApproverSig.pop_back();
    encode(bad);
    BOOST_CHECK(!CheckHouseTransactionShape(CTransaction(mtx), state));

    // No approvers at all
    bad = admit;
    bad.vApproverIndex.clear();
    bad.vApproverSig.clear();
    encode(bad);
    BOOST_CHECK(!CheckHouseTransactionShape(CTransaction(mtx), state));
}

BOOST_AUTO_TEST_CASE(house_register_sig_binding)
{
    // A founding signature must break if the declaration or the signer's own
    // pledge amount changes (anti front-run binding)
    HouseRegister reg;
    std::vector<CKey> vKey;
    MakeRegisterTx(reg, vKey, HOUSE_TIER_RESTRICTED, 2, 2);

    const uint256 declDigest = HouseDeclarationDigest(reg);
    const uint256 sighash = HouseRegisterSigHash(declDigest, 0, reg.vPledgeAmount[0]);
    BOOST_CHECK(CPubKey(reg.vPartnerPubKey[0]).Verify(sighash, reg.vPartnerSig[0]));

    // Different pledge -> different sighash -> signature no longer verifies
    const uint256 sighashBad = HouseRegisterSigHash(declDigest, 0, reg.vPledgeAmount[0] + 1);
    BOOST_CHECK(!CPubKey(reg.vPartnerPubKey[0]).Verify(sighashBad, reg.vPartnerSig[0]));

    // Different partner index (same amount) also breaks
    const uint256 sighashIdx = HouseRegisterSigHash(declDigest, 1, reg.vPledgeAmount[0]);
    BOOST_CHECK(!CPubKey(reg.vPartnerPubKey[0]).Verify(sighashIdx, reg.vPartnerSig[0]));

    // Mutated declaration (class id) breaks every founding signature
    HouseRegister reg2 = reg;
    reg2.strClassID = "other";
    const uint256 declDigest2 = HouseDeclarationDigest(reg2);
    const uint256 sighash2 = HouseRegisterSigHash(declDigest2, 0, reg2.vPledgeAmount[0]);
    BOOST_CHECK(!CPubKey(reg.vPartnerPubKey[0]).Verify(sighash2, reg.vPartnerSig[0]));
}

BOOST_AUTO_TEST_CASE(house_record_serialization)
{
    CHouse house;
    house.nHouseID = 42;
    house.houseID = uint256S("beef");
    house.nTier = HOUSE_TIER_MULTI_PARTNER;
    house.nThresholdM = 2;
    house.strClassID = "ayr";
    house.nDenomMgGold = 1000;
    house.status = HOUSE_STATUS_OPEN;
    house.nRegisteredHeight = 100;

    HousePartner p1;
    p1.vchPubKey = std::vector<unsigned char>(33, 0x02);
    p1.amountPledge = HOUSE_MIN_PLEDGE;
    p1.vOutPledge.push_back(COutPoint(uint256S("aa"), 0));
    p1.status = HOUSE_PARTNER_ACTIVE;

    HousePartner p2 = p1;
    p2.status = HOUSE_PARTNER_TAIL;
    p2.nTailUnlockHeight = 158000;

    house.vPartner.Add(p1);
    house.vPartner.Add(p2);

    // Active-escrow counts ACTIVE pledges only (CM-2)
    BOOST_CHECK_EQUAL(house.ActiveEscrow(), HOUSE_MIN_PLEDGE);
    BOOST_CHECK_EQUAL(house.ActivePartnerCount(), 1);

    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << house;
    CHouse house2;
    ss >> house2;
    BOOST_CHECK_EQUAL(house2.nHouseID, 42);
    BOOST_CHECK_EQUAL(house2.strClassID, "ayr");
    BOOST_CHECK(house2.vPartner.empty());   // RF-6: the partners are the 'P' record, not the house record
    BOOST_REQUIRE(DeserializeHousePartners(SerializeHousePartners(house), house2));
    BOOST_REQUIRE_EQUAL(house2.vPartner.size(), 2);
    BOOST_CHECK_EQUAL(house2.vPartner[1].status, HOUSE_PARTNER_TAIL);
    BOOST_CHECK_EQUAL(house2.vPartner[1].nTailUnlockHeight, 158000);
    BOOST_CHECK_EQUAL(house2.ActiveEscrow(), HOUSE_MIN_PLEDGE);
}

BOOST_AUTO_TEST_CASE(hr3_2_partner_record_par_trailer_and_par_tier)
{
    // HR3-2: the 'P' record carries the partners' par amounts in a version-2 trailer, written only when one is non-zero
    CHouse house;
    house.nHouseID = 9;
    for (int i = 0; i < 2; i++) {
        HousePartner p;
        p.vchPubKey = std::vector<unsigned char>(33, (unsigned char)(0x02 + i));
        p.amountPledge = HOUSE_MIN_PLEDGE;
        p.amountInsolventPledge = 100;
        house.vPartner.Add(p);
    }
    const std::string strNoPar = SerializeHousePartners(house);
    BOOST_CHECK_EQUAL((uint8_t)strNoPar[0], HOUSE_PARTNERS_SER_VERSION_NO_PAR);
    const size_t nV15NoPar = SerializeHouseMasterV15(house).size();
    house.vPartner.Edit(0).amountInsolventPar = 50;
    const std::string strPar = SerializeHousePartners(house);
    BOOST_CHECK_EQUAL((uint8_t)strPar[0], HOUSE_PARTNERS_SER_VERSION);
    BOOST_CHECK(SerializeHouseMasterV15(house).size() > nV15NoPar);   // getsidedbhashes 4 sees the par amounts
    {
        CHouse h2;
        h2.nHouseID = 9;
        BOOST_REQUIRE(DeserializeHousePartners(strPar, h2));
        BOOST_REQUIRE_EQUAL(h2.vPartner.size(), 2U);
        BOOST_CHECK_EQUAL(h2.vPartner[0].amountInsolventPar, 50);
        BOOST_CHECK_EQUAL(h2.vPartner[1].amountInsolventPar, 0);
        BOOST_CHECK_EQUAL(h2.vPartner[0].amountInsolventPledge, 100);
        BOOST_CHECK(SerializeHousePartners(h2) == strPar);
        CHouse h3;
        BOOST_REQUIRE(DeserializeHousePartners(strNoPar, h3));
        BOOST_CHECK_EQUAL(h3.vPartner[0].amountInsolventPar, 0);
    }
    // One encoding per state: a version-2 record whose amounts are all 0, or whose trailer is the wrong size, doesn't read
    {
        CHouse h0 = house;
        h0.vPartner.Edit(0).amountInsolventPar = 0;
        CDataStream ss(SER_DISK, CLIENT_VERSION);
        ss << HOUSE_PARTNERS_SER_VERSION << h0.vPartner << h0.vEscrowTranche << std::vector<CAmount>{0, 0};
        CHouse h4;
        BOOST_CHECK(!DeserializeHousePartners(std::string(ss.begin(), ss.end()), h4));
        CDataStream ss2(SER_DISK, CLIENT_VERSION);
        ss2 << HOUSE_PARTNERS_SER_VERSION << h0.vPartner << h0.vEscrowTranche << std::vector<CAmount>{5};
        BOOST_CHECK(!DeserializeHousePartners(std::string(ss2.begin(), ss2.end()), h4));
    }

    // The par tier (HouseResidualShares): A has 100 older + 50 late, B 100 older
    std::vector<std::pair<size_t, CAmount>> vShare;
    CAmount nSum = 0;
    HouseResidualShares(house, 250, vShare, nSum);   // late back at par, the rest 100/100 by the older money
    BOOST_REQUIRE_EQUAL(vShare.size(), 2U);
    BOOST_CHECK_EQUAL(vShare[0].second, 150);
    BOOST_CHECK_EQUAL(vShare[1].second, 100);
    BOOST_CHECK_EQUAL(nSum, 250);
    HouseResidualShares(house, 40, vShare, nSum);    // short of the late money: it takes all, B nothing (as without it)
    BOOST_REQUIRE_EQUAL(vShare.size(), 1U);
    BOOST_CHECK_EQUAL(vShare[0].first, 0U);
    BOOST_CHECK_EQUAL(vShare[0].second, 40);
    // Security (c): no older money left - the rest by the late amounts
    house.vPartner.Edit(0).amountInsolventPledge = 0;
    house.vPartner.Edit(1).amountInsolventPledge = 0;
    house.vPartner.Edit(1).amountInsolventPar = 30;
    HouseResidualShares(house, 160, vShare, nSum);
    BOOST_REQUIRE_EQUAL(vShare.size(), 2U);
    BOOST_CHECK_EQUAL(vShare[0].second, 100);
    BOOST_CHECK_EQUAL(vShare[1].second, 60);
    // No late money: the split as before
    house.vPartner.Edit(0).amountInsolventPar = 0;
    house.vPartner.Edit(1).amountInsolventPar = 0;
    house.vPartner.Edit(0).amountInsolventPledge = 300;
    house.vPartner.Edit(1).amountInsolventPledge = 100;
    HouseResidualShares(house, 200, vShare, nSum);
    BOOST_REQUIRE_EQUAL(vShare.size(), 2U);
    BOOST_CHECK_EQUAL(vShare[0].second, 150);
    BOOST_CHECK_EQUAL(vShare[1].second, 50);
}

BOOST_AUTO_TEST_CASE(hr3_2_founding_pledges_are_never_late)
{
    // A house younger than the lookback L: the founders' REGISTER pledges stay the weight, and B's TOPUP just before
    // the episode's start S is late money. Regtest clock = height; S = 100, L ~ 25,921 clock blocks.
    CHouse house;
    house.nHouseID = 11;
    house.txidRegister = uint256S("f0");
    std::map<COutPoint, Coin> mapCoin;
    const auto add = [&mapCoin](const COutPoint& out, CAmount nValue, int nHeight) {
        Coin coin(CTxOut(nValue, CScript() << OP_TRUE), nHeight, false, false, false, uint256());
        coin.SetHouseEscrow(11);
        mapCoin[out] = coin;
        return out;
    };
    for (int i = 0; i < 2; i++) {
        HousePartner p;
        p.vchPubKey = std::vector<unsigned char>(33, (unsigned char)(0x02 + i));
        p.vOutPledge.push_back(add(COutPoint(house.txidRegister, i), 10 * COIN, 1));   // founding, height 1
        house.vPartner.Add(p);
    }
    house.vPartner.Edit(1).vOutPledge.push_back(add(COutPoint(uint256S("aa"), 0), 30 * COIN, 95));   // B's TOPUP at 95
    const auto fnGetCoin = [&mapCoin](const COutPoint& out, Coin& coin) {
        const auto it = mapCoin.find(out);
        if (it == mapCoin.end())
            return false;
        coin = it->second;
        return true;
    };
    const uint32_t nStart = 100;
    BOOST_REQUIRE(HousePledgeCoinIsLate(1, nStart, HouseLateMoneyLookback(nStart)));   // height 1 is inside L
    for (size_t i = 0; i < house.vPartner.size(); i++) {
        HousePartner& p = house.vPartner.Edit(i);
        BOOST_REQUIRE(HousePartnerLiveSplit(house, p, nStart, fnGetCoin, p.amountInsolventPledge, p.amountInsolventPar));
    }
    BOOST_CHECK_EQUAL(house.vPartner[0].amountInsolventPledge, 10 * COIN);
    BOOST_CHECK_EQUAL(house.vPartner[0].amountInsolventPar, 0);
    BOOST_CHECK_EQUAL(house.vPartner[1].amountInsolventPledge, 10 * COIN);
    BOOST_CHECK_EQUAL(house.vPartner[1].amountInsolventPar, 30 * COIN);
    // A surplus of 80 (the pledges' 50 plus 30 of other escrow, no senior claims): B's 30 back at par, the other 50
    // split 25/25 - A's share as if B had never topped up (pot 50, split 25/25).
    std::vector<std::pair<size_t, CAmount>> vShare;
    CAmount nSum = 0;
    HouseResidualShares(house, 80 * COIN, vShare, nSum);
    BOOST_REQUIRE_EQUAL(vShare.size(), 2U);
    BOOST_CHECK_EQUAL(vShare[0].second, 25 * COIN);
    BOOST_CHECK_EQUAL(vShare[1].second, 55 * COIN);
}

BOOST_AUTO_TEST_CASE(house_serialization_v2_attest_fields)
{
    // 3.4 fields round-trip; version byte guards the layout (D10)
    CHouse house;
    house.nHouseID = 7;
    house.strClassID = "paisley";
    {
        HousePartner p;
        p.vchPubKey = std::vector<unsigned char>(33, 0x02);
        p.amountPledge = HOUSE_MIN_PLEDGE;
        p.amountInsolventPledge = 12345;   // residual weight (review fix)
        house.vPartner.Add(p);
    }
    house.nLastAttestHeight = 5000;
    house.amountLastAttestReserves = 123456789;
    house.nStressSinceHeight = 5100;
    house.nInsolventHeight = 6108;
    house.nInsolventUnits = 300000;
    house.amountInsolventPot = 100000000;
    house.EscrowListAdd(HOUSE_ESCROW_LIST_CHANGE, COutPoint(uint256S("cc"), 1));

    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << house;
    // First byte on the wire is the serialization version
    BOOST_CHECK_EQUAL((uint8_t)ss[0], HOUSE_SER_VERSION);

    CHouse h2;
    ss >> h2;
    BOOST_CHECK_EQUAL(h2.nLastAttestHeight, 5000);
    BOOST_CHECK_EQUAL(h2.amountLastAttestReserves, 123456789);
    BOOST_CHECK_EQUAL(h2.nStressSinceHeight, 5100);
    BOOST_CHECK_EQUAL(h2.nInsolventHeight, 6108);
    BOOST_CHECK_EQUAL(h2.nInsolventUnits, 300000);
    BOOST_CHECK_EQUAL(h2.amountInsolventPot, 100000000);
    BOOST_CHECK_EQUAL(h2.EscrowListCount(HOUSE_ESCROW_LIST_CHANGE), 1U);   // RF-6: the count; the outpoint is a key
    BOOST_CHECK(h2.vPartner.empty());   // RF-6: the partners are the 'P' record
    BOOST_REQUIRE(DeserializeHousePartners(SerializeHousePartners(house), h2));
    BOOST_REQUIRE_EQUAL(h2.vPartner.size(), 1);
    BOOST_CHECK_EQUAL(h2.vPartner[0].amountInsolventPledge, 12345);

    // An unknown (FUTURE) version byte is a hard read failure, never defaulted
    CDataStream ss2(SER_NETWORK, PROTOCOL_VERSION);
    ss2 << house;
    ss2[0] = (char)(HOUSE_SER_VERSION + 1);
    CHouse h3;
    BOOST_CHECK_THROW(ss2 >> h3, std::ios_base::failure);
}

BOOST_AUTO_TEST_CASE(house_serialization_v5_deposit_fields)
{
    // Phase 3.8 term-deposit accounting round-trips, including the 128-bit
    // weighted-maturity accumulator (which overflows u64: one term is
    // principal <= MAX_MONEY times a maturity height).
    CHouse house;
    house.nHouseID = 9;
    house.strClassID = "glasgow";
    house.nMintedUnits = 700000000;
    house.nDepositUnits = 250000000;
    house.nInsolventDepositPrincipal = 40000000;
    const unsigned __int128 wt =
        (unsigned __int128)2000000000000000ULL * (unsigned __int128)1500000ULL; // ~3e21 > 2^64
    house.SetDepositWtMaturity(wt);

    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << house;
    BOOST_CHECK_EQUAL((uint8_t)ss[0], HOUSE_SER_VERSION);   // 5

    CHouse h2;
    ss >> h2;
    BOOST_CHECK_EQUAL(h2.nMintedUnits, 700000000);
    BOOST_CHECK_EQUAL(h2.nDepositUnits, 250000000);
    BOOST_CHECK_EQUAL(h2.nInsolventDepositPrincipal, 40000000);
    BOOST_CHECK(h2.DepositWtMaturity() == wt);
    BOOST_CHECK_EQUAL(h2.nDepositWtMatHi, (uint64_t)(wt >> 64));
    BOOST_CHECK_EQUAL(h2.nDepositWtMatLo, (uint64_t)wt);
}

BOOST_AUTO_TEST_CASE(house_v4_to_v5_migration)
{
    // A pre-3.8 (v4) record - no deposit leg - must still read, with the deposit
    // fields defaulting to 0. We synthesise a v4 stream from a v5 one whose
    // deposit fields are 0: the trailing 32 bytes (four zeroed u64) are exactly
    // the v5 addendum, so dropping them + stamping version 4 yields a valid v4
    // record. (This is the no-wipe upgrade path for the live HouseDB.)
    CHouse house;
    house.nHouseID = 11;
    house.strClassID = "ayr2";
    house.nMintedUnits = 123456;
    house.nLastAttestHeight = 4321;
    house.amountLastAttestReserves = 99999999;
    house.EscrowListAdd(HOUSE_ESCROW_LIST_RESERVE, COutPoint(uint256S("ab"), 0));
    // deposit fields left at their constructor default of 0

    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << house;
    std::vector<char> bytes(ss.begin(), ss.end());
    BOOST_REQUIRE_EQUAL((uint8_t)bytes[0], (uint8_t)HOUSE_SER_VERSION);
    bytes[0] = (char)4;                 // stamp as v4
    // Drop the v5 addendum (four zeroed u64 deposit fields, 32B), the v6
    // addendum (zeroed u32 nDeferEndedHeight, 4B), the v7 addendum (zeroed u32
    // nLastSettleHeight, 4B) AND the v8 addendum (three zeroed u64 loan-book
    // fields, 24B) - all post-date v4.
    bytes.resize(bytes.size() - 64);

    // RF-6: every record from before v16 is refused (-reindex). Disk format 6 already refuses every released datadir,
    // so only a 3+3b dev datadir holds one; no migration path remains.
    CDataStream ssV4(bytes, SER_NETWORK, PROTOCOL_VERSION);
    CHouse h2;
    BOOST_CHECK_THROW(ssV4 >> h2, std::ios_base::failure);
}

BOOST_AUTO_TEST_CASE(house_v5_to_v6_migration)
{
    // A pre-DR-2 (v5) record - no episode-end stamp - must still read, with
    // nDeferEndedHeight defaulting to 0 (= no episode has closed; a demanded
    // note on such a record keeps the uncapped accrual until the next recovery
    // stamps it). Same synthesis as v4->v5: a v6 record whose nDeferEndedHeight
    // is 0 ends in exactly the 4-byte v6 addendum, so dropping it + stamping
    // version 5 yields a valid v5 record.
    CHouse house;
    house.nHouseID = 12;
    house.strClassID = "ayr3";
    house.nMintedUnits = 654321;
    house.nDepositUnits = 777;                       // v5 leg must survive the round-trip
    house.nDeferCumBlocks = 42;
    // nDeferEndedHeight left at its constructor default of 0

    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << house;
    std::vector<char> bytes(ss.begin(), ss.end());
    BOOST_REQUIRE_EQUAL((uint8_t)bytes[0], (uint8_t)HOUSE_SER_VERSION);
    bytes[0] = (char)5;                 // stamp as v5
    // Drop the zeroed u32 nDeferEndedHeight (v6), the zeroed u32
    // nLastSettleHeight (v7) and the three zeroed u64 loan-book fields (v8).
    bytes.resize(bytes.size() - 32);

    // RF-6: every record from before v16 is refused (-reindex). Disk format 6 already refuses every released datadir,
    // so only a 3+3b dev datadir holds one; no migration path remains.
    CDataStream ssV5(bytes, SER_NETWORK, PROTOCOL_VERSION);
    CHouse h2;
    BOOST_CHECK_THROW(ssV5 >> h2, std::ios_base::failure);
}

BOOST_AUTO_TEST_CASE(house_effective_status_derivation)
{
    // The full lazy-derivation matrix (D3). Registration at height 1000:
    // deadline = 1000 + MISS_N*CADENCE; grace holds through the deadline
    // block itself, lazy stress starts at deadline + 1.
    CHouse house;
    house.status = HOUSE_STATUS_OPEN;
    house.nRegisteredHeight = 1000;
    house.nLastAttestHeight = 1000;
    const uint32_t nDeadline = 1000 + HOUSE_ATTEST_MISS_N * HOUSE_ATTEST_CADENCE;

    // Healthy: before and AT the deadline
    BOOST_CHECK_EQUAL(HouseEffectiveStatus(house, 1000), HOUSE_STATUS_OPEN);
    BOOST_CHECK_EQUAL(HouseEffectiveStatus(house, nDeadline), HOUSE_STATUS_OPEN);

    // Gram-notes release: a missed cadence no longer stresses a house (stress starts only on unpaid demand); it
    // stays Open past the deadline, with nothing stored.
    BOOST_CHECK_EQUAL(HouseEffectiveStatus(house, nDeadline + 1), HOUSE_STATUS_OPEN);
    BOOST_CHECK_EQUAL(HouseEffectiveStatus(house, nDeadline + 1 + HOUSE_STRESSED_WINDOW), HOUSE_STATUS_OPEN);
    BOOST_CHECK_EQUAL(house.nStressSinceHeight, 0); // nothing stored
    const uint32_t nLazyOrigin = nDeadline + 1;

    // Ratio-breach stress (tx-written by ATTEST): stressed immediately, even
    // while the cadence clock is fresh
    CHouse hRatio = house;
    hRatio.nLastAttestHeight = 2000;   // fresh attestation...
    hRatio.nStressSinceHeight = 2000;  // ...that showed a sub-floor ratio (T2)
    BOOST_CHECK_EQUAL(HouseEffectiveStatus(hRatio, 2000), HOUSE_STATUS_STRESSED);
    BOOST_CHECK_EQUAL(HouseEffectiveStatus(hRatio, 2000 + HOUSE_STRESSED_WINDOW - 1), HOUSE_STATUS_STRESSED);
    BOOST_CHECK_EQUAL(HouseEffectiveStatus(hRatio, 2000 + HOUSE_STRESSED_WINDOW), HOUSE_STATUS_INSOLVENT);

    // A stored origin alone drives the window clock (the missed-cadence origin is gone).
    CHouse hBoth = house;
    hBoth.nStressSinceHeight = nLazyOrigin + 500;
    BOOST_CHECK_EQUAL(HouseEffectiveStatus(hBoth, nLazyOrigin + HOUSE_STRESSED_WINDOW), HOUSE_STATUS_STRESSED);
    BOOST_CHECK_EQUAL(HouseEffectiveStatus(hBoth, nLazyOrigin + 500 + HOUSE_STRESSED_WINDOW), HOUSE_STATUS_INSOLVENT);
    // ...and a stored origin EARLIER than the lazy one wins unchanged
    CHouse hEarly = house;
    hEarly.nStressSinceHeight = 1500;  // ratio breach well before the cadence deadline
    BOOST_CHECK_EQUAL(HouseEffectiveStatus(hEarly, 1500 + HOUSE_STRESSED_WINDOW), HOUSE_STATUS_INSOLVENT);

    // Recovery shape (T4 writes done by ATTEST connect): cleared stress +
    // fresh clock derives Open again
    CHouse hRec = hRatio;
    hRec.nStressSinceHeight = 0;
    hRec.nLastAttestHeight = 2500;
    BOOST_CHECK_EQUAL(HouseEffectiveStatus(hRec, 2500), HOUSE_STATUS_OPEN);

    // Stored terminal states short-circuit the derivation
    CHouse hIns = house;
    hIns.status = HOUSE_STATUS_INSOLVENT;
    BOOST_CHECK_EQUAL(HouseEffectiveStatus(hIns, 1000), HOUSE_STATUS_INSOLVENT);
    CHouse hWound = house;
    hWound.status = HOUSE_STATUS_WOUNDDOWN;
    hWound.nLastAttestHeight = 0; // even with an ancient clock...
    BOOST_CHECK_EQUAL(HouseEffectiveStatus(hWound, 999999), HOUSE_STATUS_WOUNDDOWN);
}

BOOST_AUTO_TEST_CASE(house_attest_floor_logic)
{
    // HouseAttestNewStressOrigin: T2 below-floor / T4 recovery / in-band (D9).
    // rho = 10%, buffer = +5 -> recovery at 15%. Units are sats 1:1 (v1).
    CHouse house;
    house.status = HOUSE_STATUS_OPEN;
    house.nRegisteredHeight = 1000;
    house.nLastAttestHeight = 1000;
    house.nMintedUnits = 1000000;   // N: floor = 100k sats, buffer target = 150k

    // Healthy house, healthy report (>= 15%): stays clear
    BOOST_CHECK_EQUAL(HouseAttestNewStressOrigin(house, 150000, 1100), 0);
    BOOST_CHECK_EQUAL(HouseAttestNewStressOrigin(house, 1000000, 1100), 0);

    // Below floor (< 10%): stress originates at this attest's height
    BOOST_CHECK_EQUAL(HouseAttestNewStressOrigin(house, 99999, 1100), 1100);
    BOOST_CHECK_EQUAL(HouseAttestNewStressOrigin(house, 0, 1100), 1100);

    // Exactly at the floor (10.0%) is NOT below floor - in-band, healthy stays healthy
    BOOST_CHECK_EQUAL(HouseAttestNewStressOrigin(house, 100000, 1100), 0);
    // Just under the buffer (14.9999%): in-band, healthy stays healthy
    BOOST_CHECK_EQUAL(HouseAttestNewStressOrigin(house, 149999, 1100), 0);

    // Stressed house (ratio origin 1050): in-band PRESERVES the origin...
    CHouse hStressed = house;
    hStressed.nStressSinceHeight = 1050;
    BOOST_CHECK_EQUAL(HouseAttestNewStressOrigin(hStressed, 120000, 1100), 1050);
    // ...below-floor keeps the ORIGINAL clock (no reset-by-re-breach)...
    BOOST_CHECK_EQUAL(HouseAttestNewStressOrigin(hStressed, 50000, 1100), 1050);
    // ...and only >= floor+buffer recovers
    BOOST_CHECK_EQUAL(HouseAttestNewStressOrigin(hStressed, 149999, 1100), 1050);
    BOOST_CHECK_EQUAL(HouseAttestNewStressOrigin(hStressed, 150000, 1100), 0);

    // (Gram-notes release: no lazy missed-cadence origin to materialize any more; ATTEST connect no longer calls
    // this helper for an open house - validation.cpp's gold-till recovery test replaced it.)

    // Zero liabilities: any report (even 0 reserves) is a recovery - a house
    // with no notes outstanding cannot be liquidity-stressed
    CHouse hEmpty = house;
    hEmpty.nMintedUnits = 0;
    hEmpty.nStressSinceHeight = 1050;
    BOOST_CHECK_EQUAL(HouseAttestNewStressOrigin(hEmpty, 0, 1100), 0);
}

BOOST_AUTO_TEST_CASE(gold_brassage_schedule)
{
    // v1.1.0 (D-2026-11-05-1): an Open house redeems at par whatever its till (option A). A house that is not Open
    // (here Stressed) owes the spread on the counted gold till / notes against the 2% till floor - par at or above it,
    // the full 4% at a quarter of it, the same quadratic curve between. Nothing about the attested ECX reserves enters.
    uint64_t nTill = 0;
    g_fnCapitalForChecksTestOverride = [&nTill](const CHouse&, int, CHouseCapital& cap) { cap.nTillMg = nTill; };
    const int H = 100;
    CHouse house;
    house.nMintedUnits = 1000000000;           // 1 tonne of notes, in mg
    house.amountLastAttestReserves = 0;        // never attested: no longer the full spread
    CHouse hEmpty;
    BOOST_CHECK_EQUAL(GoldBrassageBps(hEmpty, H), 0u);
    // Open: par at any till, even none.
    house.status = HOUSE_STATUS_OPEN;
    BOOST_REQUIRE_EQUAL(HouseEffectiveStatus(house, H), HOUSE_STATUS_OPEN);
    nTill = 0;
    BOOST_CHECK_EQUAL(GoldBrassageBps(house, H), 0u);
    nTill = 10000000;                          // 1%: below the floor, still par while Open
    BOOST_CHECK_EQUAL(GoldTillRatioBps(house, H), 100u);
    BOOST_CHECK_EQUAL(GoldBrassageBps(house, H), 0u);
    // Stressed: the curve.
    house.status = HOUSE_STATUS_STRESSED;
    house.nStressSinceHeight = (uint32_t)H - 1;
    BOOST_REQUIRE_EQUAL(HouseEffectiveStatus(house, H), HOUSE_STATUS_STRESSED);
    nTill = 20000000;                          // 2% = the floor: par
    BOOST_CHECK_EQUAL(GoldTillRatioBps(house, H), 200u);
    BOOST_CHECK_EQUAL(GoldBrassageBps(house, H), 0u);
    nTill = 900000000;                         // 90%: par
    BOOST_CHECK_EQUAL(GoldBrassageBps(house, H), 0u);
    nTill = 12500000;                          // 1.25%, the midpoint of [0.5%, 2%]: a quarter of the full spread
    BOOST_CHECK_EQUAL(GoldBrassageBps(house, H), HOUSE_BRASSAGE_MAX_BPS / 4);
    nTill = 5000000;                           // 0.5% = theta: the full spread
    BOOST_CHECK_EQUAL(GoldBrassageBps(house, H), HOUSE_BRASSAGE_MAX_BPS);
    nTill = 0;
    BOOST_CHECK_EQUAL(GoldBrassageBps(house, H), HOUSE_BRASSAGE_MAX_BPS);
    house.amountLastAttestReserves = 500000000;   // a big ECX attestation changes nothing
    BOOST_CHECK_EQUAL(GoldBrassageBps(house, H), HOUSE_BRASSAGE_MAX_BPS);
    nTill = 19900000;                          // a whisker under the floor: almost nothing
    BOOST_CHECK(GoldBrassageBps(house, H) < 5);
    g_fnCapitalForChecksTestOverride = nullptr;
}

BOOST_AUTO_TEST_CASE(house_brassage_schedule)
{
    // 3.5 D1/D8: the redemption spread as a function of the ATTESTED ratio.
    // rho = 1000 bps, theta = 250 bps, max = 300 bps, quadratic in proximity.
    CHouse house;
    house.nMintedUnits = 1000000000;   // N = 1e9 units

    // No liabilities -> ratio is 100% by definition, no spread
    CHouse hEmpty;
    BOOST_CHECK_EQUAL(HouseAttestedRatioBps(hEmpty), 10000);
    BOOST_CHECK_EQUAL(HouseBrassageBps(hEmpty), 0);

    // At and above the floor: EXACT PAR. This is the invariant that keeps 3.4's
    // "redemption at par" promise intact for an Open house - and an Open house
    // is always here, because a below-floor attestation is precisely what makes
    // a house Stressed.
    house.amountLastAttestReserves = 100000000;   // R = 1e8 -> rr = 10.00% = rho
    BOOST_CHECK_EQUAL(HouseAttestedRatioBps(house), 1000);
    BOOST_CHECK_EQUAL(HouseBrassageBps(house), 0);
    house.amountLastAttestReserves = 500000000;   // rr = 50%
    BOOST_CHECK_EQUAL(HouseBrassageBps(house), 0);

    // At and below theta: the full spread
    house.amountLastAttestReserves = 25000000;    // rr = 2.50% = theta
    BOOST_CHECK_EQUAL(HouseAttestedRatioBps(house), 250);
    BOOST_CHECK_EQUAL(HouseBrassageBps(house), HOUSE_BRASSAGE_MAX_BPS);
    house.amountLastAttestReserves = 0;           // rr = 0
    BOOST_CHECK_EQUAL(HouseBrassageBps(house), HOUSE_BRASSAGE_MAX_BPS);

    // Between: quadratic, so it opens GENTLY just under the floor rather than
    // with a cliff (the sim's prox^2).
    house.amountLastAttestReserves = 99000000;    // rr = 9.90%, a whisker below rho
    const uint32_t nJustUnder = HouseBrassageBps(house);
    BOOST_CHECK(nJustUnder < 5);                  // ~0.05 bps - almost nothing
    house.amountLastAttestReserves = 62500000;    // rr = 6.25% - the midpoint of [theta, rho]
    BOOST_CHECK_EQUAL(HouseBrassageBps(house), HOUSE_BRASSAGE_MAX_BPS / 4);  // prox=0.5 -> prox^2=0.25

    // Monotone: the closer to theta, the steeper the exit
    uint32_t nPrev = 0;
    for (CAmount R = 100000000; R >= 25000000; R -= 5000000) {
        house.amountLastAttestReserves = R;
        const uint32_t nBps = HouseBrassageBps(house);
        BOOST_CHECK(nBps >= nPrev);
        BOOST_CHECK(nBps <= HOUSE_BRASSAGE_MAX_BPS);
        nPrev = nBps;
    }

    // The spread amount itself
    BOOST_CHECK_EQUAL(HouseBrassageAmount(1000000, 300), 30000);   // 3% of 1e6
    BOOST_CHECK_EQUAL(HouseBrassageAmount(1000000, 0), 0);
    BOOST_CHECK_EQUAL(HouseBrassageAmount(0, 300), 0);
    BOOST_CHECK_EQUAL(HouseBrassageAmount(100, 300), 3);
    BOOST_CHECK_EQUAL(HouseBrassageAmount(10, 300), 0);            // floors to nothing on dust

    // 128-bit: R*10000 overflows u64 at money-range reserves, and the spread on
    // a lambda-max supply must not wrap.
    CHouse hBig;
    hBig.nMintedUnits = (uint64_t)MAX_MONEY * 3;
    hBig.amountLastAttestReserves = MAX_MONEY;
    BOOST_CHECK_EQUAL(HouseAttestedRatioBps(hBig), 3333);          // 33.3% - above rho, no spread
    BOOST_CHECK_EQUAL(HouseBrassageBps(hBig), 0);
    BOOST_CHECK(HouseBrassageAmount((uint64_t)MAX_MONEY * 3, HOUSE_BRASSAGE_MAX_BPS) <= (CAmount)MAX_MONEY);
}

BOOST_AUTO_TEST_CASE(house_deferral_derivation)
{
    // 3.5: the option clause folds into the LAZY machine - 'd' is derived from
    // the stored invocation height alone. v0.2.18 (operator Q4/Q5): there is NO
    // end date; the only way from 'd' to 'i' is silence (next test).
    CHouse house;
    house.status = HOUSE_STATUS_OPEN;
    house.nRegisteredHeight = 1000;
    house.nLastAttestHeight = 1000;
    house.nStressSinceHeight = 1100;          // stressed by a ratio breach
    BOOST_CHECK_EQUAL(HouseEffectiveStatus(house, 1200), HOUSE_STATUS_STRESSED);

    // Invoking at 1200 REPLACES the ordinary stress clock
    house.nDeferInvokedHeight = 1200;
    house.nDeferActivations = 1;
    house.nDeferLastActivation = 1200;
    house.nLastAttestHeight = 1190;           // DEFER needs a fresh attestation
    BOOST_CHECK_EQUAL(HouseEffectiveStatus(house, 1200), HOUSE_STATUS_DEFERRED);
    // ...and the 1008-block stress clock no longer bites while deferring.
    BOOST_CHECK_EQUAL(HouseEffectiveStatus(house, 1100 + HOUSE_STRESSED_WINDOW + 1), HOUSE_STATUS_DEFERRED);

    // v0.2.28 (FAILED_HOUSE_DESIGN.md C, Michael 2026-10-16 "12 months"): a house that keeps attesting stays
    // suspended up to nSuspensionCap after DEFER - and no further. (v0.2.18-v0.2.27 had no end date.)
    const uint32_t nCapAt = 1200u + Params().GetConsensus().nSuspensionCap;
    BOOST_CHECK_EQUAL(HouseDeferCapInsolventHeight(house), nCapAt);
    for (const uint32_t nAt : {1200u + 50u, nCapAt - 101u}) {
        CHouse h = house;
        h.nLastAttestHeight = nAt - 1;        // attesting on cadence
        BOOST_CHECK_EQUAL(HouseEffectiveStatus(h, (int)nAt), HOUSE_STATUS_DEFERRED);
        BOOST_CHECK_EQUAL(HouseEffectiveStatus(h, (int)nAt + 100), HOUSE_STATUS_DEFERRED);
    }
    {
        CHouse h = house;
        h.nLastAttestHeight = nCapAt - 1;     // attested the block before: the cap still ends it
        BOOST_CHECK_EQUAL(HouseEffectiveStatus(h, (int)nCapAt - 1), HOUSE_STATUS_DEFERRED);
        BOOST_CHECK_EQUAL(HouseEffectiveStatus(h, (int)nCapAt), HOUSE_STATUS_INSOLVENT);
        BOOST_CHECK_EQUAL(HouseInsolventSince(h, (int)nCapAt), nCapAt);
        BOOST_CHECK_EQUAL(HouseDeferInsolventHeight(h), nCapAt);
    }

    // Recovery (the ATTEST effect) lifts it: cleared origin + cleared invocation
    CHouse hRecovered = house;
    hRecovered.nDeferInvokedHeight = 0;
    hRecovered.nDeferRenewals = 0;
    hRecovered.nStressSinceHeight = 0;
    hRecovered.nLastAttestHeight = 1500;
    BOOST_CHECK_EQUAL(HouseEffectiveStatus(hRecovered, 1500), HOUSE_STATUS_OPEN);
    BOOST_CHECK_EQUAL(HouseDeferSilenceInsolventHeight(hRecovered), 0u);   // not suspended

    // Suspended-block accounting (published) includes the running episode
    BOOST_CHECK_EQUAL(house.DeferSuspendedBlocks(1500), 300);   // 1500 - 1200
    BOOST_CHECK_EQUAL(house.DeferSuspendedBlocks(1200), 0);
    CHouse hClosed = house;
    hClosed.nDeferInvokedHeight = 0;
    hClosed.nDeferCumBlocks = 300;
    BOOST_CHECK_EQUAL(hClosed.DeferSuspendedBlocks(9999), 300); // closed episode: no accrual

    // A stored terminal status still short-circuits everything
    CHouse hWound = house;
    hWound.status = HOUSE_STATUS_WOUNDDOWN;
    BOOST_CHECK_EQUAL(HouseEffectiveStatus(hWound, 999999), HOUSE_STATUS_WOUNDDOWN);
}

// v0.2.18 Q5: a SUSPENDED house becomes insolvent only by silence - it misses
// HOUSE_ATTEST_MISS_N cadences, then nDeferSilenceWindow more blocks. Checked
// at both networks' values (main 4,032; regtest small so gates can reach it).
static void CheckSilenceClock(uint32_t nSilence)
{
    BOOST_REQUIRE_EQUAL(Params().GetConsensus().nDeferSilenceWindow, nSilence);
    CHouse house;
    house.status = HOUSE_STATUS_OPEN;
    house.nRegisteredHeight = 1000;
    house.nStressSinceHeight = 1100;
    house.nDeferInvokedHeight = 1200;
    house.nDeferActivations = 1;
    house.nDeferLastActivation = 1200;
    const uint32_t L = 1195;                  // last attestation
    house.nLastAttestHeight = L;
    const uint32_t nDeadline = L + HOUSE_ATTEST_MISS_N * HOUSE_ATTEST_CADENCE;   // last height still "on cadence"
    const uint32_t nInsolvent = nDeadline + 1 + nSilence;
    BOOST_CHECK_EQUAL(HouseDeferSilenceInsolventHeight(house), nInsolvent);

    BOOST_CHECK_EQUAL(HouseEffectiveStatus(house, (int)nDeadline), HOUSE_STATUS_DEFERRED);
    BOOST_CHECK_EQUAL(HouseEffectiveStatus(house, (int)nDeadline + 1), HOUSE_STATUS_DEFERRED);  // clock started
    BOOST_CHECK_EQUAL(HouseEffectiveStatus(house, (int)nInsolvent - 1), HOUSE_STATUS_DEFERRED);
    BOOST_CHECK_EQUAL(HouseEffectiveStatus(house, (int)nInsolvent), HOUSE_STATUS_INSOLVENT);
    BOOST_CHECK_EQUAL(HouseEffectiveStatus(house, (int)nInsolvent + 1000000), HOUSE_STATUS_INSOLVENT);

    // Attesting AGAIN inside the silence clock (one block before it runs out)
    // keeps the house suspended: the deadline is derived from the new height.
    CHouse hAttested = house;
    hAttested.nLastAttestHeight = nInsolvent - 1;
    BOOST_CHECK_EQUAL(HouseEffectiveStatus(hAttested, (int)nInsolvent), HOUSE_STATUS_DEFERRED);
    BOOST_CHECK_EQUAL(HouseDeferSilenceInsolventHeight(hAttested),
                      nInsolvent - 1 + HOUSE_ATTEST_MISS_N * HOUSE_ATTEST_CADENCE + 1 + nSilence);
    BOOST_CHECK_EQUAL(HouseEffectiveStatus(hAttested, (int)HouseDeferSilenceInsolventHeight(hAttested)),
                      HOUSE_STATUS_INSOLVENT);

    // A live protest does not shorten the suspended house's clock: while
    // suspended the clause governs (silence is the only way out).
    CHouse hProtest = house;
    hProtest.nProtestOpen = 1;
    hProtest.nProtestHeight = 1150;
    BOOST_CHECK_EQUAL(HouseEffectiveStatus(hProtest, (int)nInsolvent - 1), HOUSE_STATUS_DEFERRED);

    // Gram-notes release: an OPEN house that misses its cadence stays Open (stress starts only on unpaid demand).
    CHouse hOpen = house;
    hOpen.nDeferInvokedHeight = 0;
    hOpen.nStressSinceHeight = 0;
    BOOST_CHECK_EQUAL(HouseEffectiveStatus(hOpen, (int)nDeadline), HOUSE_STATUS_OPEN);
    BOOST_CHECK_EQUAL(HouseEffectiveStatus(hOpen, (int)nDeadline + 1), HOUSE_STATUS_OPEN);
    BOOST_CHECK_EQUAL(HouseEffectiveStatus(hOpen, (int)(nDeadline + 1 + HOUSE_STRESSED_WINDOW)), HOUSE_STATUS_OPEN);
}

BOOST_AUTO_TEST_CASE(house_suspended_silence_clock)
{
    CheckSilenceClock(4032);                  // main: ~4 weeks (operator Q5)
    SelectParams(CBaseChainParams::REGTEST);
    CheckSilenceClock(40);                    // regtest: gate-testable
    SelectParams(CBaseChainParams::BETA);     // restore the fixture's network
    // The schedule is the same on every network: 10%/yr from block 0.
    for (const std::string& net : {CBaseChainParams::MAIN, CBaseChainParams::BETA, CBaseChainParams::REGTEST}) {
        const std::unique_ptr<const CChainParams> params = CreateChainParams(net);
        const std::vector<Consensus::DeferInterestStep>& v = params->GetConsensus().vDeferInterestSchedule;
        BOOST_REQUIRE_EQUAL(v.size(), 1u);
        BOOST_CHECK_EQUAL(v[0].nHeight, 0u);
        BOOST_CHECK_EQUAL(v[0].nBps, 1000u);
    }
}

BOOST_AUTO_TEST_CASE(house_mint_caps_rho_at_mint)
{
    // 3.5 D2: the binding mint cap is min(capital lambda*E, reserve R/rho).
    CHouse house;
    house.nTier = HOUSE_TIER_MULTI_PARTNER;   // lambda = 3.0
    HousePartner p;
    p.vchPubKey = std::vector<unsigned char>(33, 0x02);
    p.amountPledge = 100000000;               // 1 BTX escrow
    p.status = HOUSE_PARTNER_ACTIVE;
    house.vPartner.Add(p);

    // Capital cap = 3 * 1e8 = 3e8 units, independent of reserves
    BOOST_CHECK_EQUAL(HouseCapitalCapUnits(house), 300000000);

    // A house that has NEVER attested carries R = 0: reserve cap 0, so the
    // binding cap is 0 - it must attest before it can mint anything.
    BOOST_CHECK_EQUAL(house.amountLastAttestReserves, 0);
    BOOST_CHECK_EQUAL(HouseReserveCapUnits(house), 0);
    BOOST_CHECK_EQUAL(HouseMintCapUnits(house), 0);

    // rho = 10%: an attested till of R supports R/rho = 10*R units
    house.amountLastAttestReserves = 10000000;         // 0.1 BTX
    BOOST_CHECK_EQUAL(HouseReserveCapUnits(house), 100000000);   // 1e8
    BOOST_CHECK_EQUAL(HouseMintCapUnits(house), 100000000);      // RESERVE binds

    // Enough till to out-run the capital cap -> capital binds again
    house.amountLastAttestReserves = 50000000;         // 0.5 BTX -> 5e8 units
    BOOST_CHECK_EQUAL(HouseReserveCapUnits(house), 500000000);
    BOOST_CHECK_EQUAL(HouseMintCapUnits(house), 300000000);      // CAPITAL binds

    // Exactly at the crossover both agree
    house.amountLastAttestReserves = 30000000;         // 0.3 BTX -> 3e8 units
    BOOST_CHECK_EQUAL(HouseReserveCapUnits(house), HouseCapitalCapUnits(house));
    BOOST_CHECK_EQUAL(HouseMintCapUnits(house), 300000000);

    // The pre-3.5 hole this closes: escrow alone no longer authorizes issuance.
    // Top up escrow 10x with an unchanged till - the capital cap explodes, the
    // BINDING cap does not move.
    house.vPartner.Edit(0).amountPledge = 1000000000;       // 10 BTX
    BOOST_CHECK_EQUAL(HouseCapitalCapUnits(house), 3000000000);
    BOOST_CHECK_EQUAL(HouseMintCapUnits(house), 300000000);      // still the till

    // Money-range operands do not overflow u64 (R*100 = 2.1e17)
    CHouse hMax;
    hMax.amountLastAttestReserves = MAX_MONEY;
    BOOST_CHECK_EQUAL(HouseReserveCapUnits(hMax), (uint64_t)MAX_MONEY * 10);
}

BOOST_AUTO_TEST_CASE(house_attest_hash_helpers)
{
    // Challenge binds house, height, block hash, and outpoint independently
    const uint256 houseA = uint256S("aa"), houseB = uint256S("bb");
    const uint256 blockA = uint256S("c1"), blockB = uint256S("c2");
    const COutPoint outA(uint256S("d1"), 0), outB(uint256S("d1"), 1);

    const uint256 base = HouseAttestChallenge(houseA, 100, blockA, outA);
    BOOST_CHECK(base == HouseAttestChallenge(houseA, 100, blockA, outA));    // deterministic
    BOOST_CHECK(base != HouseAttestChallenge(houseB, 100, blockA, outA));    // cross-house
    BOOST_CHECK(base != HouseAttestChallenge(houseA, 101, blockA, outA));    // height
    BOOST_CHECK(base != HouseAttestChallenge(houseA, 100, blockB, outA));    // reorg
    BOOST_CHECK(base != HouseAttestChallenge(houseA, 100, blockA, outB));    // outpoint

    // Proof-set hash covers outpoints + pubkeys, NOT signatures
    AttestProof p1;
    p1.outpoint = outA;
    p1.vchPubKey = std::vector<unsigned char>(33, 0x02);
    p1.vchSig = std::vector<unsigned char>(70, 0x30);
    AttestProof p2 = p1;
    p2.vchSig = std::vector<unsigned char>(70, 0x31);                        // different sig
    BOOST_CHECK(HouseAttestProofSetHash({p1}) == HouseAttestProofSetHash({p2}));
    AttestProof p3 = p1;
    p3.outpoint = outB;
    BOOST_CHECK(HouseAttestProofSetHash({p1}) != HouseAttestProofSetHash({p3}));
    BOOST_CHECK(HouseAttestProofSetHash({p1, p3}) != HouseAttestProofSetHash({p3, p1})); // order-bound

    // Approver sighash binds every field
    const uint256 ps = HouseAttestProofSetHash({p1});
    const uint256 ho = uint256S("ee");
    const uint256 hp = uint256S("dd");
    (void)ps;
    // Stage 0 C1: the payload's fields (as-of, reserves, the proof set without its signatures), the inputs (S1X-35), the
    // outputs and the house's canonical id
    HouseAttest a0;
    a0.nAsOfHeight = 100;
    a0.amountReserves = 5000;
    a0.vProofs = {p1};
    auto fnSh = [&](const HouseAttest& a, const uint256& hpx, const uint256& hox, const uint256& id) {
        return HouseAttestSigHash(C1HouseTx(HOUSE_OP_ATTEST, a, hpx, hox), id);
    };
    const uint256 sh = fnSh(a0, hp, ho, houseA);
    BOOST_CHECK(sh != fnSh(a0, hp, ho, houseB));
    { HouseAttest a = a0; a.nAsOfHeight = 101; BOOST_CHECK(sh != fnSh(a, hp, ho, houseA)); }
    { HouseAttest a = a0; a.amountReserves = 5001; BOOST_CHECK(sh != fnSh(a, hp, ho, houseA)); }
    { HouseAttest a = a0; a.vProofs = {p3}; BOOST_CHECK(sh != fnSh(a, hp, ho, houseA)); }
    { HouseAttest a = a0; a.vProofs = {p2}; BOOST_CHECK(sh == fnSh(a, hp, ho, houseA)); }   // a proof's own sig is stripped
    BOOST_CHECK(sh != fnSh(a0, hp, uint256S("ef"), houseA));
    BOOST_CHECK(sh != fnSh(a0, uint256S("de"), ho, houseA));   // S1X-35: the prevouts
}

// Build a shape-valid ATTEST tx around the given payload
static CMutableTransaction MakeAttestTx(const HouseAttest& att)
{
    CMutableTransaction mtx;
    mtx.nVersion = TRANSACTION_HOUSE_VERSION;
    mtx.nHouseOp = HOUSE_OP_ATTEST;
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << att;
    mtx.vchHousePayload = std::vector<unsigned char>(ss.begin(), ss.end());
    mtx.vin.push_back(CTxIn(COutPoint(uint256S("01"), 0)));   // fee funding
    mtx.vout.push_back(CTxOut(1000, CScript() << OP_TRUE));   // change
    return mtx;
}

BOOST_AUTO_TEST_CASE(house_attest_shape)
{
    CKey key;
    key.MakeNewKey(true);
    const CPubKey pub = key.GetPubKey();

    HouseAttest att;
    att.nHouseID = 1;
    att.nSchemaVersion = 1;
    att.nAsOfHeight = 100;
    att.amountReserves = 50000;
    AttestProof proof;
    proof.outpoint = COutPoint(uint256S("d1"), 0);
    proof.vchPubKey = std::vector<unsigned char>(pub.begin(), pub.end());
    proof.vchSig = std::vector<unsigned char>(70, 0x30);
    att.vProofs.push_back(proof);
    att.vApproverIndex.push_back(0);
    att.vApproverSig.push_back(std::vector<unsigned char>(70, 0x30));

    CValidationState state;
    BOOST_CHECK(CheckHouseTransactionShape(CTransaction(MakeAttestTx(att)), state));

    // Wrong schema version
    {
        HouseAttest bad = att;
        bad.nSchemaVersion = 2;
        CValidationState s;
        BOOST_CHECK(!CheckHouseTransactionShape(CTransaction(MakeAttestTx(bad)), s));
    }
    // Duplicate proof outpoint (would double-count the coin)
    {
        HouseAttest bad = att;
        bad.vProofs.push_back(proof);
        CValidationState s;
        BOOST_CHECK(!CheckHouseTransactionShape(CTransaction(MakeAttestTx(bad)), s));
    }
    // Positive claim with no proofs: refused. A zero claim with proofs is a token-only till's (its proofs sum to no
    // sats): the shape admits it, and the contextual check refuses it before native tokens.
    {
        HouseAttest bad = att;
        bad.vProofs.clear();
        CValidationState s;
        BOOST_CHECK(!CheckHouseTransactionShape(CTransaction(MakeAttestTx(bad)), s));
        HouseAttest zero = att;
        zero.amountReserves = 0;
        CValidationState s2;
        BOOST_CHECK(CheckHouseTransactionShape(CTransaction(MakeAttestTx(zero)), s2));
    }
    // Zero-reserve, zero-proof attestation is a VALID honest report
    {
        HouseAttest zero = att;
        zero.amountReserves = 0;
        zero.vProofs.clear();
        CValidationState s;
        BOOST_CHECK(CheckHouseTransactionShape(CTransaction(MakeAttestTx(zero)), s));
    }
    // Null outpoint / bad pubkey size / oversized sig / no approvers
    {
        HouseAttest bad = att;
        bad.vProofs[0].outpoint.SetNull();
        CValidationState s;
        BOOST_CHECK(!CheckHouseTransactionShape(CTransaction(MakeAttestTx(bad)), s));
        HouseAttest bad2 = att;
        bad2.vProofs[0].vchPubKey = std::vector<unsigned char>(20, 0x02);
        CValidationState s2;
        BOOST_CHECK(!CheckHouseTransactionShape(CTransaction(MakeAttestTx(bad2)), s2));
        HouseAttest bad3 = att;
        bad3.vProofs[0].vchSig = std::vector<unsigned char>(81, 0x30);
        CValidationState s3;
        BOOST_CHECK(!CheckHouseTransactionShape(CTransaction(MakeAttestTx(bad3)), s3));
        HouseAttest bad4 = att;
        bad4.vApproverIndex.clear();
        bad4.vApproverSig.clear();
        CValidationState s4;
        BOOST_CHECK(!CheckHouseTransactionShape(CTransaction(MakeAttestTx(bad4)), s4));
    }
    // Too many proofs
    {
        HouseAttest bad = att;
        bad.vProofs.clear();
        for (size_t i = 0; i <= MAX_ATTEST_PROOFS; i++) {
            AttestProof p = proof;
            p.outpoint = COutPoint(uint256S("d1"), (uint32_t)i);
            bad.vProofs.push_back(p);
        }
        CValidationState s;
        BOOST_CHECK(!CheckHouseTransactionShape(CTransaction(MakeAttestTx(bad)), s));
    }
    // Negative / oversized reserve claim
    {
        HouseAttest bad = att;
        bad.amountReserves = -1;
        CValidationState s;
        BOOST_CHECK(!CheckHouseTransactionShape(CTransaction(MakeAttestTx(bad)), s));
    }
}

// ---------------------------------------------------------------------------
// R-i6: the NEGATIVE direction of the 3.5 house-op consensus guards.
//
// Before this, no test invoked CheckHouseOperation at all - the guards were
// reachable only through the wallet, which fail-fasts on the same conditions and
// so never builds a rejectable tx. Deleting a guard left the whole suite green.
// Each case below drives the contextual check directly and asserts the EXACT
// reject reason, so a fixture that trips an earlier guard is caught rather than
// passing for the wrong reason. Every reason asserted here fires BEFORE any
// ECDSA in its branch, so a placeholder approver/reclaim signature suffices.
// ---------------------------------------------------------------------------

namespace {
static bool GuardNoHash(const uint256&) { return false; }
static bool GuardNoClass(const std::string&) { return false; }
static bool GuardNoBlock(uint32_t, uint256&) { return false; }

// An effectively-OPEN multi-partner house: fresh attestation, ample reserves,
// no stress, not deferring. Partner 0 ACTIVE, partner 1 TAIL and past unlock.
/** Stage 0 rule A: a tail RECLAIM's signature is checked before its capital read, so a cap case signs: as the guard house's
 *  tail partner (partner 1), this key. */
static const CKey& GuardTailKey()
{
    static CKey key;
    if (!key.IsValid())
        key.MakeNewKey(true);
    return key;
}
static std::vector<unsigned char> GuardTailPub()
{
    const CPubKey pub = GuardTailKey().GetPubKey();
    return std::vector<unsigned char>(pub.begin(), pub.end());
}

static CHouse MakeGuardHouse()
{
    CHouse house;
    house.nHouseID = 7;
    house.houseID = uint256S("f00d");
    house.nTier = HOUSE_TIER_MULTI_PARTNER;
    house.nThresholdM = 1;
    house.strClassID = "guard";
    house.nDenomMgGold = 1000;
    house.status = HOUSE_STATUS_OPEN;
    house.nRegisteredHeight = 1000;
    house.nLastAttestHeight = 1000;
    house.amountLastAttestReserves = 100 * COIN;

    HousePartner p0;
    p0.vchPubKey = std::vector<unsigned char>(33, 0x02);
    p0.amountPledge = HOUSE_MIN_PLEDGE;
    p0.vOutPledge.push_back(COutPoint(uint256S("a0"), 0));
    p0.status = HOUSE_PARTNER_ACTIVE;

    HousePartner p1 = p0;
    p1.vchPubKey = GuardTailPub();   // Stage 0 rule A: MakeReclaimTx(..., &houseID) signs as this partner
    p1.vOutPledge.clear();
    p1.vOutPledge.push_back(COutPoint(uint256S("a1"), 0));
    p1.status = HOUSE_PARTNER_TAIL;
    p1.nTailUnlockHeight = 900;

    house.vPartner.Add(p0);
    house.vPartner.Add(p1);
    return house;
}

// A house-escrow coin (fHouseEscrow, this house) at value v.
static Coin GuardEscrowCoin(uint32_t nHouseID, CAmount v)
{
    Coin coin(CTxOut(v, HouseEscrowScript(uint256S("f00d"))), 1000, false, false, false, uint256());
    coin.SetHouseEscrow(nHouseID);
    return coin;
}

static CMutableTransaction MakeReclaimTx(uint32_t nHouseID, uint32_t nPartnerIdx, const COutPoint& spend,
                                         const uint256* pSignForHouseID = nullptr)
{
    HouseReclaim rec;
    rec.nHouseID = nHouseID;
    rec.nPartnerIndex = nPartnerIdx;
    rec.vchSig = std::vector<unsigned char>(70, 0x30);
    CMutableTransaction mtx;
    mtx.nVersion = TRANSACTION_HOUSE_VERSION;
    mtx.nHouseOp = HOUSE_OP_RECLAIM;
    mtx.vin.push_back(CTxIn(spend));
    mtx.vout.push_back(CTxOut(1 * COIN, GetScriptForDestination(CKeyID())));
    if (pSignForHouseID) {   // signed as the guard house's tail partner (GuardTailKey), Stage 0 C1: the whole tx
        rec.vchSig.clear();
        CDataStream ss0(SER_NETWORK, PROTOCOL_VERSION);
        ss0 << rec;
        mtx.vchHousePayload = std::vector<unsigned char>(ss0.begin(), ss0.end());
        BOOST_REQUIRE(GuardTailKey().Sign(HouseReclaimSigHash(CTransaction(mtx), *pSignForHouseID), rec.vchSig));
    }
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << rec;
    mtx.vchHousePayload = std::vector<unsigned char>(ss.begin(), ss.end());
    return mtx;
}

static CMutableTransaction MakeHouseOpTx(uint8_t nOp, const CDataStream& payload)
{
    CMutableTransaction mtx;
    mtx.nVersion = TRANSACTION_HOUSE_VERSION;
    mtx.nHouseOp = nOp;
    mtx.vchHousePayload = std::vector<unsigned char>(payload.begin(), payload.end());
    mtx.vin.push_back(CTxIn(COutPoint(uint256S("01"), 0)));
    mtx.vout.push_back(CTxOut(1 * COIN, GetScriptForDestination(CKeyID())));
    return mtx;
}
} // namespace

BOOST_AUTO_TEST_CASE(house_reclaim_cannot_steal_escrow)
{
    // R-i6 CRITICAL regression: a tail partner must NOT spend the DEFER till or
    // the brassage pot (house-escrow coins in NO partner's pledge). The guard
    // fires before the D13 cap. The theft case is signed (HR4-3, testing 12-05: the
    // signature may come first under Stage 0 rule A, so an unsigned theft would
    // refuse as the signature's), so it holds with either order.
    CHouse house = MakeGuardHouse();
    const int nHeight = 1000;
    BOOST_CHECK_EQUAL(HouseEffectiveStatus(house, nHeight), HOUSE_STATUS_OPEN);

    const COutPoint tillOut(uint256S("dead"), 0);
    house.EscrowListAdd(HOUSE_ESCROW_LIST_RESERVE, tillOut);
    Coin till = GuardEscrowCoin(house.nHouseID, 50 * COIN);

    auto fnGetHouse = [&](uint32_t id, CHouse& out) { if (id == house.nHouseID) { out = house; return true; } return false; };
    auto fnGetCoin = [&](const COutPoint& o, Coin& c) {
        if (o == tillOut) { c = till; return true; }
        if (o == COutPoint(uint256S("a1"), 0)) { c = GuardEscrowCoin(house.nHouseID, HOUSE_MIN_PLEDGE); return true; }
        return false;
    };

    // Partner 1 (TAIL, unlocked) tries to reclaim the till -> theft rejected.
    {
        CMutableTransaction mtx = MakeReclaimTx(house.nHouseID, 1, tillOut, &house.houseID);
        CValidationState state; CHouse houseOut;
        BOOST_CHECK(!CheckHouseOperation(CTransaction(mtx), state, nHeight, fnGetHouse, GuardNoHash, GuardNoClass, fnGetCoin, GuardNoBlock, houseOut, OpPath::BLOCK));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-house-reclaim-not-own-pledge");
    }
    // Control: reclaiming its OWN pledge coin (a1) passes the ownership guard and
    // only then fails on the placeholder signature - proving no over-rejection.
    {
        CMutableTransaction mtx = MakeReclaimTx(house.nHouseID, 1, COutPoint(uint256S("a1"), 0));
        CValidationState state; CHouse houseOut;
        BOOST_CHECK(!CheckHouseOperation(CTransaction(mtx), state, nHeight, fnGetHouse, GuardNoHash, GuardNoClass, fnGetCoin, GuardNoBlock, houseOut, OpPath::BLOCK));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-house-reclaim-sig");
    }
}

// HR4-3 (testing 2026-12-05; houses max pass 4 #3, re-found by pass 6 #6; security 12-04: Medium, breaks Stage 0 rule A;
// houses batch, Michael 12-05 "Do the fixes"). A tail RECLAIM indexes every other partner's pledges (setOther, up to
// 4,032 nodes under cs_main), scans vin against it and reads a proof coin per input, and only then checks the partner's
// signature; an unsigned probe is a free refusal in the pool (about 1.5 ms at a multi-partner house with an old TAIL
// partner). Rule A: the signature comes before the reads that grow with the payload. Fix-agnostic:
//   - with a bad signature the refusal is the signature's, whatever else the tx spends (another partner's pledge, the
//     till), and the proof-coin reads don't grow with the inputs;
//   - controls (pass before and after): with a good signature the ownership guards still refuse theft, and a RECLAIM
//     of the partner's own pledges gets past the guards and the signature.
// On master the bad-signature cases refuse as wrong-partner / not-own-pledge and read one proof coin per input.
BOOST_AUTO_TEST_CASE(hr4_3_tail_reclaim_checks_its_signature_before_the_scans)
{
    CHouse house = MakeGuardHouse();
    const int nHeight = 1000;
    BOOST_REQUIRE_EQUAL(HouseEffectiveStatus(house, nHeight), HOUSE_STATUS_OPEN);
    const size_t nOwn = 40;   // the tail partner's own pledges (the cap is 64)
    house.vPartner.Edit(1).vOutPledge.clear();
    for (size_t i = 0; i < nOwn; i++)
        house.vPartner.Edit(1).vOutPledge.push_back(COutPoint(uint256S(strprintf("b1%02x", i)), 0));
    const COutPoint otherOut = house.vPartner[0].vOutPledge.at(0);   // partner 0's pledge (a0)
    const COutPoint tillOut(uint256S("dead"), 0);
    house.EscrowListAdd(HOUSE_ESCROW_LIST_RESERVE, tillOut);
    std::set<COutPoint> setEscrow(house.vPartner[1].vOutPledge.begin(), house.vPartner[1].vOutPledge.end());
    setEscrow.insert(otherOut);
    setEscrow.insert(tillOut);

    int nCoinReads = 0;
    auto fnGetHouse = [&](uint32_t id, CHouse& out) { if (id == house.nHouseID) { out = house; return true; } return false; };
    auto fnGetCoin = [&](const COutPoint& o, Coin& c) {
        nCoinReads++;
        if (!setEscrow.count(o))
            return false;
        c = GuardEscrowCoin(house.nHouseID, o == tillOut ? 50 * COIN : HOUSE_MIN_PLEDGE);
        return true;
    };
    // A tail RECLAIM by partner 1 spending vSpend; signed by its key, or carrying a 70-byte placeholder signature.
    auto reclaim = [&](const std::vector<COutPoint>& vSpend, bool fSign) {
        HouseReclaim rec;
        rec.nHouseID = house.nHouseID;
        rec.nPartnerIndex = 1;
        CMutableTransaction mtx;
        mtx.nVersion = TRANSACTION_HOUSE_VERSION;
        mtx.nHouseOp = HOUSE_OP_RECLAIM;
        for (const COutPoint& o : vSpend)
            mtx.vin.push_back(CTxIn(o));
        mtx.vout.push_back(CTxOut(1 * COIN, GetScriptForDestination(CKeyID())));
        if (fSign) {
            CDataStream ss0(SER_NETWORK, PROTOCOL_VERSION);
            ss0 << rec;
            mtx.vchHousePayload = std::vector<unsigned char>(ss0.begin(), ss0.end());
            BOOST_REQUIRE(GuardTailKey().Sign(HouseReclaimSigHash(CTransaction(mtx), house.houseID), rec.vchSig));
        } else {
            rec.vchSig = std::vector<unsigned char>(70, 0x30);
        }
        CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
        ss << rec;
        mtx.vchHousePayload = std::vector<unsigned char>(ss.begin(), ss.end());
        return CTransaction(mtx);
    };
    // The refusal reason ("" if accepted) and the proof-coin reads the check made.
    auto check = [&](const CTransaction& tx, int& nReads) {
        CValidationState state; CHouse houseOut;
        nCoinReads = 0;
        const bool fOk = CheckHouseOperation(tx, state, nHeight, fnGetHouse, GuardNoHash, GuardNoClass, fnGetCoin, GuardNoBlock, houseOut, OpPath::BLOCK);
        nReads = nCoinReads;
        return fOk ? std::string() : state.GetRejectReason();
    };
    const std::vector<COutPoint> vOwn = house.vPartner[1].vOutPledge;
    int nReads = 0;

    // 1. The rule: a bad signature is refused as one, before the ownership scans.
    BOOST_CHECK_EQUAL(check(reclaim({vOwn[0], otherOut}, false), nReads), "bad-house-reclaim-sig");   // master: wrong-partner
    BOOST_CHECK_EQUAL(check(reclaim({vOwn[0], tillOut}, false), nReads), "bad-house-reclaim-sig");    // master: not-own-pledge
    int nReadsOne = 0, nReadsAll = 0;
    BOOST_CHECK_EQUAL(check(reclaim({vOwn[0]}, false), nReadsOne), "bad-house-reclaim-sig");
    BOOST_CHECK_EQUAL(check(reclaim(vOwn, false), nReadsAll), "bad-house-reclaim-sig");
    BOOST_CHECK_MESSAGE(nReadsAll == nReadsOne, strprintf("HR4-3: an unsigned RECLAIM read %d proof coins with %u inputs and "
                        "%d with one: the reads before the signature grow with the payload", nReadsAll, nOwn, nReadsOne));

    // 2. Controls: a good signature doesn't let theft through, and the partner's own pledges pass the guards.
    const std::string strOther = check(reclaim({vOwn[0], otherOut}, true), nReads);
    BOOST_CHECK_MESSAGE(strOther == "bad-house-reclaim-wrong-partner" || strOther == "bad-house-reclaim-not-own-pledge",
                        "a signed RECLAIM of another partner's pledge: '" + strOther + "'");
    BOOST_CHECK_EQUAL(check(reclaim({vOwn[0], tillOut}, true), nReads), "bad-house-reclaim-not-own-pledge");
    const std::string strOwn = check(reclaim(vOwn, true), nReads);
    BOOST_CHECK_MESSAGE(strOwn != "bad-house-reclaim-sig" && strOwn != "bad-house-reclaim-wrong-partner" &&
                        strOwn != "bad-house-reclaim-not-own-pledge",
                        "a signed RECLAIM of the partner's own pledges was refused by a guard: '" + strOwn + "'");
}

// S1X-17 (testing 2026-11-25; consensus batch item 6, Michael's yes 11-25). EXIT accepts both authorisation forms and
// skips the approvers once the partner's own signature verifies, and the digest covers the outputs only, so anyone can
// add junk approver entries to a signed voluntary EXIT: a new txid for the same exit, orphaning its children. The batch
// makes it exactly one form (partner-signed: no approver entries). Fix-agnostic: the control must pass before and after.
BOOST_AUTO_TEST_CASE(s1x_17_exit_takes_exactly_one_authorisation_form)
{
    CHouse house = MakeGuardHouse();   // multi-partner, effectively Open at 1000
    std::vector<CKey> keys(3);
    house.vPartner.Clear();
    for (int i = 0; i < 3; i++) {
        keys[i].MakeNewKey(true);
        const CPubKey pub = keys[i].GetPubKey();
        HousePartner p;
        p.vchPubKey.assign(pub.begin(), pub.end());
        p.amountPledge = HOUSE_MIN_PLEDGE;
        p.vOutPledge.push_back(COutPoint(uint256S(strprintf("b%d", i)), 0));
        p.status = HOUSE_PARTNER_ACTIVE;
        house.vPartner.Add(p);
    }
    house.nThresholdM = 2;   // three active, so one may leave
    const int nHeight = 1000;
    BOOST_REQUIRE_EQUAL(HouseEffectiveStatus(house, nHeight), HOUSE_STATUS_OPEN);
    auto fnGetHouse = [&](uint32_t id, CHouse& out) { if (id == house.nHouseID) { out = house; return true; } return false; };
    auto fnNoCoin = [](const COutPoint&, Coin&) { return false; };

    auto build = [&](bool fJunkApprover) {
        CMutableTransaction mtx = MakeHouseOpTx(HOUSE_OP_EXIT, CDataStream(SER_NETWORK, PROTOCOL_VERSION));
        HouseExit ex;
        ex.nHouseID = house.nHouseID;
        ex.nPartnerIndex = 2;
        { CDataStream s0(SER_NETWORK, PROTOCOL_VERSION); s0 << ex; mtx.vchHousePayload.assign(s0.begin(), s0.end()); }   // Stage 0 C1: sign the finished tx
        BOOST_REQUIRE(keys[2].Sign(HouseExitSigHash(CTransaction(mtx), house.houseID), ex.vchPartnerSig));
        if (fJunkApprover) {   // what a relayer adds: unsigned by anyone, never checked
            ex.vApproverIndex.push_back(0);
            ex.vApproverSig.push_back(std::vector<unsigned char>(70, 0x30));
        }
        CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
        ss << ex;
        mtx.vchHousePayload.assign(ss.begin(), ss.end());
        return mtx;
    };

    {   // control: the partner's own signature, no approver entries
        CValidationState state; CHouse houseOut;
        BOOST_CHECK_MESSAGE(CheckHouseOperation(CTransaction(build(false)), state, nHeight, fnGetHouse, GuardNoHash, GuardNoClass,
                                                fnNoCoin, GuardNoBlock, houseOut, OpPath::BLOCK),
                            "control: a voluntary EXIT refused: " + state.GetRejectReason());
    }
    {
        const CMutableTransaction a = build(false), b = build(true);
        BOOST_CHECK(CTransaction(a).GetHash() != CTransaction(b).GetHash());
        CValidationState state; CHouse houseOut;
        const bool fOk = CheckHouseOperation(CTransaction(b), state, nHeight, fnGetHouse, GuardNoHash, GuardNoClass,
                                             fnNoCoin, GuardNoBlock, houseOut, OpPath::BLOCK);
        BOOST_CHECK_MESSAGE(!fOk, "S1X-17: a partner-signed EXIT with a junk approver entry added was accepted: same exit, "
                                  "new txid (anyone can re-wrap it)");
    }
}

namespace {
CMutableTransaction URX12Defer(const CHouse& house, const CKey& key);   // below: a DEFER on the house's priors, approved
} // namespace

BOOST_AUTO_TEST_CASE(house_op_status_guards)
{
    auto fnNoCoin = [](const COutPoint&, Coin&) { return false; };

    // DEFER is a Stressed-only tool: an Open house is refused (expropriation bar). RULE-A S4: the status follows the
    // till lock's script and the approvers, so the DEFER locks the till and its partner approves.
    {
        CKey keyPartner; keyPartner.MakeNewKey(true);
        const CPubKey pubPartner = keyPartner.GetPubKey();
        CHouse house = MakeGuardHouse();               // Open
        house.vPartner.Edit(0).vchPubKey = std::vector<unsigned char>(pubPartner.begin(), pubPartner.end());
        const CMutableTransaction mtx = URX12Defer(house, keyPartner);
        auto fnGetHouse = [&](uint32_t id, CHouse& out) { if (id == house.nHouseID) { out = house; return true; } return false; };
        CValidationState state; CHouse houseOut;
        BOOST_CHECK(!CheckHouseOperation(CTransaction(mtx), state, 1000, fnGetHouse, GuardNoHash, GuardNoClass, fnNoCoin, GuardNoBlock, houseOut, OpPath::BLOCK));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-house-defer-not-stressed");
    }
    // v0.2.18 (Q4): a REPEAT suspension is allowed. A house that suspended
    // recently AND has a huge cumulative suspension (both tripped the old D15
    // guard) gets a DEFER fully ACCEPTED, signature and all.
    {
        CKey keyPartner; keyPartner.MakeNewKey(true);
        const CPubKey pubPartner = keyPartner.GetPubKey();
        CHouse house = MakeGuardHouse();
        house.vPartner.Edit(0).vchPubKey = std::vector<unsigned char>(pubPartner.begin(), pubPartner.end());
        house.nLastAttestHeight = 2000; house.nStressSinceHeight = 2000; // Stressed at 2000, fresh attest
        house.nDeferActivations = 3;
        house.nDeferLastActivation = 1990;                               // inside the old 36-month window
        house.nDeferCumBlocks = 38880;                                   // the old 9-month cap
        house.nDeferEndedHeight = 1995;
        BOOST_CHECK_EQUAL(HouseEffectiveStatus(house, 2000), HOUSE_STATUS_STRESSED);
        HouseDefer def; def.nHouseID = house.nHouseID; def.nPrevLastActivation = house.nDeferLastActivation;
        CMutableTransaction mtx;
        mtx.nVersion = TRANSACTION_HOUSE_VERSION;
        mtx.nHouseOp = HOUSE_OP_DEFER;
        mtx.vin.push_back(CTxIn(COutPoint(uint256S("01"), 0)));
        mtx.vout.push_back(CTxOut(house.amountLastAttestReserves, HouseEscrowScript(house.houseID)));   // the till lock
        mtx.vout.push_back(CTxOut(1 * COIN, GetScriptForDestination(CKeyID())));
        def.vApproverIndex.push_back(0);
        std::vector<unsigned char> vchSig;
        { CDataStream s0(SER_NETWORK, PROTOCOL_VERSION); s0 << def; mtx.vchHousePayload.assign(s0.begin(), s0.end()); }   // Stage 0 C1: sign the finished tx
        BOOST_REQUIRE(keyPartner.Sign(HouseDeferSigHash(CTransaction(mtx), house.houseID), vchSig));
        def.vApproverSig.push_back(vchSig);
        CDataStream ss(SER_NETWORK, PROTOCOL_VERSION); ss << def;
        mtx.vchHousePayload = std::vector<unsigned char>(ss.begin(), ss.end());
        auto fnGetHouse = [&](uint32_t id, CHouse& out) { if (id == house.nHouseID) { out = house; return true; } return false; };
        CValidationState state; CHouse houseOut;
        BOOST_CHECK_MESSAGE(CheckHouseOperation(CTransaction(mtx), state, 2000, fnGetHouse, GuardNoHash, GuardNoClass, fnNoCoin, GuardNoBlock, houseOut, OpPath::BLOCK),
                            state.GetRejectReason());
        BOOST_CHECK_EQUAL(houseOut.nDeferActivations, 4u);
        BOOST_CHECK_EQUAL(houseOut.nDeferInvokedHeight, 2000u);
        BOOST_CHECK_EQUAL(houseOut.nDeferLastActivation, 2000u);
        BOOST_CHECK_EQUAL(houseOut.nDeferEndedHeight, 1995u);           // untouched by DEFER
        BOOST_CHECK_EQUAL(HouseEffectiveStatus(houseOut, 2001), HOUSE_STATUS_DEFERRED);
        // ...and a DEFER while already suspended is still refused (nothing to extend). RULE-A S4: a fresh one, on the
        // suspended house's priors and approved, so the status is the first check it fails.
        auto fnGetHouse2 = [&](uint32_t id, CHouse& out) { if (id == houseOut.nHouseID) { out = houseOut; return true; } return false; };
        CValidationState state2; CHouse houseOut2;
        BOOST_CHECK(!CheckHouseOperation(CTransaction(URX12Defer(houseOut, keyPartner)), state2, 2001, fnGetHouse2, GuardNoHash, GuardNoClass, fnNoCoin, GuardNoBlock, houseOut2, OpPath::BLOCK));
        BOOST_CHECK_EQUAL(state2.GetRejectReason(), "bad-house-defer-not-stressed");
    }
    // RELEASE is refused while the house is not effectively Open (till stays put). RULE-A S4: the status follows the
    // reserve lock's count and the approvers, so the house has a till locked and its partner approves.
    {
        CKey keyPartner; keyPartner.MakeNewKey(true);
        const CPubKey pubPartner = keyPartner.GetPubKey();
        CHouse house = MakeGuardHouse();
        house.vPartner.Edit(0).vchPubKey = std::vector<unsigned char>(pubPartner.begin(), pubPartner.end());
        house.nLastAttestHeight = 2000; house.nStressSinceHeight = 2000; // Stressed
        house.EscrowListAdd(HOUSE_ESCROW_LIST_RESERVE, COutPoint(uint256S("a9"), 0));
        HouseRelease rel; rel.nHouseID = house.nHouseID;
        rel.vApproverIndex.push_back(0);
        CDataStream s0(SER_NETWORK, PROTOCOL_VERSION); s0 << rel;
        CMutableTransaction mtx = MakeHouseOpTx(HOUSE_OP_RELEASE, s0);
        std::vector<unsigned char> vchApproval;
        BOOST_REQUIRE(keyPartner.Sign(HouseReleaseSigHash(CTransaction(mtx), house.houseID), vchApproval));
        rel.vApproverSig.push_back(vchApproval);
        CDataStream ss(SER_NETWORK, PROTOCOL_VERSION); ss << rel;
        mtx.vchHousePayload.assign(ss.begin(), ss.end());
        auto fnGetHouse = [&](uint32_t id, CHouse& out) { if (id == house.nHouseID) { out = house; return true; } return false; };
        CValidationState state; CHouse houseOut;
        BOOST_CHECK(!CheckHouseOperation(CTransaction(mtx), state, 2000, fnGetHouse, GuardNoHash, GuardNoClass, fnNoCoin, GuardNoBlock, houseOut, OpPath::BLOCK));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-house-release-not-open");
    }
    // RECLAIM is refused while the house is Stressed/Deferred - no pledge walks
    // out during the window - and this fires for a TAIL, unlock-passed partner
    // that would otherwise be eligible (the integration gate only ever presented
    // an ACTIVE partner, which trips the not-tail guard instead: R-i6 finding).
    {
        CHouse house = MakeGuardHouse();
        house.nLastAttestHeight = 2000; house.nStressSinceHeight = 2000; // Stressed
        BOOST_CHECK_EQUAL(HouseEffectiveStatus(house, 2000), HOUSE_STATUS_STRESSED);
        auto fnGetHouse = [&](uint32_t id, CHouse& out) { if (id == house.nHouseID) { out = house; return true; } return false; };
        // RULE-A S4: the partner's signature goes before the status read, so the tail partner signs.
        CMutableTransaction mtx = MakeReclaimTx(house.nHouseID, 1, COutPoint(uint256S("a1"), 0), &house.houseID);
        CValidationState state; CHouse houseOut;
        BOOST_CHECK(!CheckHouseOperation(CTransaction(mtx), state, 2000, fnGetHouse, GuardNoHash, GuardNoClass, fnNoCoin, GuardNoBlock, houseOut, OpPath::BLOCK));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-house-reclaim-stressed");
    }

    // v0.2.18 (Q4): RENEW is RETIRED - refused at every status, both by the
    // context-free shape check and (belt) by the contextual check.
    for (const bool fDeferred : {false, true}) {
        CHouse house = MakeGuardHouse();
        if (fDeferred) {
            house.nDeferInvokedHeight = 1500;
            BOOST_CHECK_EQUAL(HouseEffectiveStatus(house, 1001), HOUSE_STATUS_DEFERRED);
        }
        HouseRenew ren; ren.nHouseID = house.nHouseID;
        ren.vApproverIndex.push_back(0); ren.vApproverSig.push_back(std::vector<unsigned char>(70, 0x30));
        CDataStream ss(SER_NETWORK, PROTOCOL_VERSION); ss << ren;
        CMutableTransaction mtx = MakeHouseOpTx(HOUSE_OP_RENEW, ss);
        auto fnGetHouse = [&](uint32_t id, CHouse& out) { if (id == house.nHouseID) { out = house; return true; } return false; };
        CValidationState state; CHouse houseOut;
        BOOST_CHECK(!CheckHouseOperation(CTransaction(mtx), state, 1001, fnGetHouse, GuardNoHash, GuardNoClass, fnNoCoin, GuardNoBlock, houseOut, OpPath::BLOCK));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-house-renew-retired");
        CValidationState stateShape;
        BOOST_CHECK(!CheckHouseTransactionShape(CTransaction(mtx), stateShape));
        BOOST_CHECK_EQUAL(stateShape.GetRejectReason(), "bad-house-renew-retired");
    }
}

BOOST_AUTO_TEST_CASE(house_release_renew_sighash_prevouts_binding)
{
    // R-i6 replay fix: RELEASE/RENEW approvals must bind the tx prevouts, so an
    // approval published in one deferral episode cannot be replayed against a
    // fresh till in a later one (the till coins are OP_TRUE - the approver sig is
    // their sole authorization).
    const uint256 id = uint256S("ab");
    const uint256 outs = uint256S("cd");
    const uint256 pvA = uint256S("11");
    const uint256 pvB = uint256S("22");

    BOOST_CHECK(HouseReleaseSigHash(C1HouseTx(pvA, outs), id) == HouseReleaseSigHash(C1HouseTx(pvA, outs), id));
    BOOST_CHECK(HouseReleaseSigHash(C1HouseTx(pvA, outs), id) != HouseReleaseSigHash(C1HouseTx(pvB, outs), id));
    // (RENEW is retired; Stage 0 C4 removed its digest.)
}

//
// Phase 3.9 (B1) - the loan book L and match-funding. T-d1 gate.
//

/** A house with one active partner pledging amountEscrow. */
static CHouse LoanBookHouse(CAmount amountEscrow)
{
    CHouse h;
    h.nHouseID = 3;
    h.nTier = 1;
    h.nThresholdM = 1;
    HousePartner p;
    p.vchPubKey = std::vector<unsigned char>(33, 0x02);
    p.amountPledge = amountEscrow;
    p.status = HOUSE_PARTNER_ACTIVE;
    h.vPartner.Add(p);
    return h;
}

BOOST_AUTO_TEST_CASE(house_loan_book_helper_boundaries)
{
    // THE regression that matters: the obvious mathematical form of the excess -
    // max(0, nLoanBookFace - ActiveEscrow()) - is a uint64 minus an int64, so it
    // WRAPS whenever the book sits inside permanent capital. That is the state of
    // every house at genesis, and it made the slice come out as the whole deposit
    // book, which then drove a division by a zero loan book: a remote SIGFPE
    // reachable by the FIRST term deposit on a chain with no bills at all.
    {
        CHouse h = LoanBookHouse(100000000);
        h.nDepositUnits = 20000000;
        h.SetDepositWtMaturity((unsigned __int128)20000000 * 5000);
        BOOST_CHECK_EQUAL(h.nLoanBookFace, 0);
        BOOST_CHECK_EQUAL(HouseLoanBookExcess(h, 1000), 0);     // MUST NOT wrap
        BOOST_CHECK_EQUAL(HouseLoanBookSlice(h, 1000), 0);
        BOOST_CHECK(HouseLoanBookDuration(h, 1000) == 0); // MUST NOT divide by zero
        BOOST_CHECK(HouseMatchFundingOK(h, 1000));
    }
    {
        // Same, with no escrow at all.
        CHouse h = LoanBookHouse(0);
        h.nDepositUnits = 20000000;
        h.SetDepositWtMaturity((unsigned __int128)20000000 * 5000);
        BOOST_CHECK_EQUAL(HouseLoanBookExcess(h, 1000), 0);
        BOOST_CHECK_EQUAL(HouseLoanBookSlice(h, 1000), 0);
        BOOST_CHECK(HouseMatchFundingOK(h, 1000));
    }

    // D == 0 is structurally vacuous however large the book: the flagship
    // mint-funded flow can never punish itself (the failure that killed the
    // bare-ActiveEscrow pin).
    {
        CHouse h = LoanBookHouse(100000000);
        h.nLoanBookFace = 300000000;
        h.SetLoanWtMaturity((unsigned __int128)300000000 * 100000);
        BOOST_CHECK_EQUAL(HouseLoanBookExcess(h, 1000), 200000000);
        BOOST_CHECK_EQUAL(HouseLoanBookSlice(h, 1000), 0);      // no deposits
        BOOST_CHECK(HouseMatchFundingOK(h, 1000));
    }

    // A book inside permanent capital needs no matching, deposits or not.
    {
        CHouse h = LoanBookHouse(100000000);
        h.nLoanBookFace = 40000000;
        h.SetLoanWtMaturity((unsigned __int128)40000000 * 8740);
        h.nDepositUnits = 20000000;
        h.SetDepositWtMaturity((unsigned __int128)20000000 * 5320);
        BOOST_CHECK_EQUAL(HouseLoanBookExcess(h, 1000), 0);
        BOOST_CHECK_EQUAL(HouseLoanBookSlice(h, 1000), 0);
        BOOST_CHECK(HouseMatchFundingOK(h, 100));
    }

    // Exactly at the capacity boundary: L == E is still no excess.
    {
        CHouse h = LoanBookHouse(100000000);
        h.nLoanBookFace = 100000000;
        h.SetLoanWtMaturity((unsigned __int128)100000000 * 8740);
        h.nDepositUnits = 20000000;
        BOOST_CHECK_EQUAL(HouseLoanBookExcess(h, 1000), 0);
        BOOST_CHECK(HouseMatchFundingOK(h, 100));
        // One satoshi past it, the excess appears.
        h.nLoanBookFace = 100000001;
        BOOST_CHECK_EQUAL(HouseLoanBookExcess(h, 1000), 1);
    }
}

BOOST_AUTO_TEST_CASE(house_match_funding_duration_rule)
{
    // The spec's scene 2: L = 200M face of ~60-day paper, E = 100M, D = 50M of
    // 30-day money. slice = min(200M-100M, 50M) = 50M > 0, and short money
    // funding long assets fails.
    const int h0 = 100;
    CHouse h = LoanBookHouse(100000000);
    h.nLoanBookFace = 200000000;
    h.SetLoanWtMaturity((unsigned __int128)200000000 * (h0 + 8640));
    h.nDepositUnits = 50000000;
    h.SetDepositWtMaturity((unsigned __int128)50000000 * (h0 + 4320));

    BOOST_CHECK_EQUAL(HouseLoanBookSlice(h, 1000), 50000000);
    BOOST_CHECK(HouseLoanBookDuration(h, h0) == (unsigned __int128)200000000 * 8640);
    BOOST_CHECK(HouseDepositDuration(h, h0) == (unsigned __int128)50000000 * 4320);
    BOOST_CHECK(!HouseMatchFundingOK(h, h0));

    // Cure 1: longer deposits. The rule is L*DepDur >= slice*BookDur. Here
    // slice == D, and BookDur == L * avgRemaining, so the requirement collapses
    // to "the deposits' average remaining term must reach the BOOK's average
    // remaining term" - 8640 blocks. That is what proportional attribution
    // means: the deposit-funded sliver carries the book's average maturity, so
    // its size never softens the term requirement (spec s3.1 approximation (i)).
    h.SetDepositWtMaturity((unsigned __int128)50000000 * (h0 + 8640));
    BOOST_CHECK(HouseMatchFundingOK(h, h0));              // exact equality passes
    h.SetDepositWtMaturity((unsigned __int128)50000000 * (h0 + 8639));
    BOOST_CHECK(!HouseMatchFundingOK(h, h0));             // one block short fails

    // Cure 2: deposits mature and are withdrawn (never blocked, B1 OD-4), so the
    // slice collapses and the rule goes vacuous.
    h.nDepositUnits = 0;
    h.SetDepositWtMaturity(0);
    BOOST_CHECK_EQUAL(HouseLoanBookSlice(h, 1000), 0);
    BOOST_CHECK(HouseMatchFundingOK(h, h0));

    // Cure 3: more permanent capital lifts the book back inside capacity.
    h.nDepositUnits = 50000000;
    h.SetDepositWtMaturity((unsigned __int128)50000000 * (h0 + 4320));
    BOOST_CHECK(!HouseMatchFundingOK(h, h0));
    h.vPartner.Edit(0).amountPledge = 200000000;               // TOPUP
    BOOST_CHECK_EQUAL(HouseLoanBookExcess(h, 1000), 0);
    BOOST_CHECK(HouseMatchFundingOK(h, h0));
}

BOOST_AUTO_TEST_CASE(house_match_funding_no_ratchet_on_runoff)
{
    // Duration, not average maturity. Under an AVERAGE-based rule, retiring the
    // SHORT bill raises the book's average and can flip a compliant house into
    // violation - so a drawee paying his own bill early could freeze his bank,
    // and "let the book run off" would be a cure that makes things worse. With a
    // duration comparison, any bill leaving reduces book duration.
    const int h0 = 0;
    CHouse h = LoanBookHouse(0);                          // E = 0 so slice == min(L, D)
    // Book: 100M @ remaining 10, 100M @ remaining 10000.
    h.nLoanBookFace = 200000000;
    h.SetLoanWtMaturity((unsigned __int128)100000000 * 10 + (unsigned __int128)100000000 * 10000);
    h.nDepositUnits = 200000000;
    h.SetDepositWtMaturity((unsigned __int128)200000000 * 6000);
    BOOST_CHECK_EQUAL(HouseLoanBookSlice(h, 1000), 200000000);
    // slice == L, so the rule reduces to DepDur >= BookDur.
    const unsigned __int128 bookDurBefore = HouseLoanBookDuration(h, h0);
    BOOST_CHECK(HouseDepositDuration(h, h0) >= bookDurBefore);
    BOOST_CHECK(HouseMatchFundingOK(h, h0));

    // The acceptor of the SHORT bill retires it (shipped RETIRE has no maturity
    // gate, so this is always available to him).
    h.nLoanBookFace -= 100000000;
    h.SetLoanWtMaturity(h.LoanWtMaturity() - (unsigned __int128)100000000 * 10);
    BOOST_CHECK(HouseLoanBookDuration(h, h0) < bookDurBefore);   // duration FELL
    BOOST_CHECK(HouseMatchFundingOK(h, h0));                     // still compliant

    // The average, by contrast, doubled: 5005 -> 10000. An average-based rule
    // with DepositWAM 6000 would now be in violation, with no act of the house.
    const uint64_t avgAfter = (uint64_t)(h.LoanWtMaturity() / h.nLoanBookFace);
    BOOST_CHECK_EQUAL(avgAfter, 10000);
}

BOOST_AUTO_TEST_CASE(house_match_funding_max_magnitude)
{
    // The cross-multiplication must not overflow at the stated ceilings:
    // L <= MAX_MONEY < 2^51 and DepositDuration < 2^73 give a left side < 2^124;
    // slice < 2^51 and BookDuration < 2^71 give a right side < 2^122.
    CHouse h = LoanBookHouse(0);
    h.nLoanBookFace = (uint64_t)MAX_MONEY;
    h.SetLoanWtMaturity((unsigned __int128)MAX_MONEY * MAX_BILL_TENOR_BLOCKS);
    h.nDepositUnits = (uint64_t)MAX_MONEY;
    h.SetDepositWtMaturity((unsigned __int128)MAX_MONEY * MAX_DEPOSIT_TERM_BLOCKS);

    BOOST_CHECK_EQUAL(HouseLoanBookSlice(h, 1000), (uint64_t)MAX_MONEY);
    const unsigned __int128 bookDur = HouseLoanBookDuration(h, 0);
    const unsigned __int128 depDur = HouseDepositDuration(h, 0);
    BOOST_CHECK(bookDur == (unsigned __int128)MAX_MONEY * MAX_BILL_TENOR_BLOCKS);
    BOOST_CHECK(depDur == (unsigned __int128)MAX_MONEY * MAX_DEPOSIT_TERM_BLOCKS);
    // Both products are representable, and the longer deposit book wins.
    const unsigned __int128 lhs = (unsigned __int128)h.nLoanBookFace * depDur;
    const unsigned __int128 rhs = (unsigned __int128)HouseLoanBookSlice(h, 1000) * bookDur;
    BOOST_CHECK(lhs > rhs);
    BOOST_CHECK(lhs / h.nLoanBookFace == depDur);      // no wrap occurred
    BOOST_CHECK(HouseMatchFundingOK(h, 0));
    BOOST_CHECK_EQUAL(LOAN_BOOK_MAX_FACE, (uint64_t)MAX_MONEY);
}

BOOST_AUTO_TEST_CASE(house_ser_v8_loan_book_migration)
{
    // v8 adds the loan book. A v7 record must read at its old layout with the
    // book defaulting to empty - which is exactly right, since no discount op
    // existed before v8, so L was structurally 0 on every pre-B1 record.
    CHouse h = LoanBookHouse(100000000);
    h.houseID = uint256S("0a0b");
    h.strClassID = "ayr";
    h.vchRedemptionDestPK = std::vector<unsigned char>(33, 0x02);
    h.nMintedUnits = 90000000;
    h.nLoanBookFace = 40000000;
    h.SetLoanWtMaturity((unsigned __int128)40000000 * 8740);

    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << h;
    std::vector<unsigned char> vch(ss.begin(), ss.end());
    BOOST_CHECK_EQUAL(vch[0], HOUSE_SER_VERSION);
    // TRIPWIRE, and it has now fired once (B3 T-b1, v8 -> v9): bumping the
    // record version MUST come here, because the v7 synthesis below strips a
    // FIXED number of trailing bytes and every new version adds more. Update
    // BOTH this pin and the addendum arithmetic together, or the synthesis
    // silently builds a malformed record and the migration it claims to prove
    // proves nothing.
    BOOST_CHECK_EQUAL(HOUSE_SER_VERSION, 20);   // fired again at v9 -> v10 (members-only flags, 1 byte),
                                                // v10 -> v11 (token backing, 1 u64), v12 -> v13 (gram snapshot),
                                                // v13 -> v14 (Gold B no-cure height u32 + tranche list),
                                                // v14 -> v15 (UR-ext-12 episode counters: 2 u32 + 2 u8)
                                                // and v15 -> v16 (RF-6: the lists' counts, partners in 'P';
                                                // every older record refused), v16 -> v17 (GU-1: the attested
                                                // token list, 1 byte when empty), v17 -> v18 (GU-1 demands:
                                                // the token-choice counts, 2 u32), v18 -> v19 (R5-9: the
                                                // failed house's claim counts, 2 u32) and v19 -> v20 (the
                                                // protest's lapse, 1 u32)

    CHouse back;
    CDataStream ssIn(vch, SER_NETWORK, PROTOCOL_VERSION);
    ssIn >> back;
    BOOST_CHECK_EQUAL(back.nLoanBookFace, h.nLoanBookFace);
    BOOST_CHECK(back.LoanWtMaturity() == h.LoanWtMaturity());
    BOOST_CHECK_EQUAL(back.nMintedUnits, h.nMintedUnits);

    // Re-writing reproduces the same bytes (byte-exact reorg compare).
    CDataStream ssOut(SER_NETWORK, PROTOCOL_VERSION);
    ssOut << back;
    BOOST_CHECK(std::vector<unsigned char>(ssOut.begin(), ssOut.end()) == vch);

    // A v7 record (the live HouseDB's current layout) must read with the book
    // defaulting to empty: synthesise one by stamping v7 and dropping the
    // 24-byte v8 addendum from a record whose book is zero.
    {
        CHouse v8zero = LoanBookHouse(100000000);
        v8zero.nHouseID = 12;
        v8zero.strClassID = "clyde";
        v8zero.nMintedUnits = 5000;
        v8zero.nLastSettleHeight = 990;               // the v7 leg must survive
        CDataStream ssZ(SER_NETWORK, PROTOCOL_VERSION);
        ssZ << v8zero;
        std::vector<char> b(ssZ.begin(), ssZ.end());
        BOOST_REQUIRE_EQUAL((uint8_t)b[0], (uint8_t)HOUSE_SER_VERSION);
        b[0] = (char)7;
        // Strip EVERY post-v7 addendum, newest first:
        //   v8 loan book   = 3 x uint64 = 24 bytes
        //   v9 protest     = 3 x uint32 = 12 bytes
        //   v10 flags      = 1 x uint8  =  1 byte
        //   v11 tokens     = 1 x uint64 =  8 bytes
        static const size_t V8_ADDENDUM = 3 * sizeof(uint64_t);
        static const size_t V9_ADDENDUM = 3 * sizeof(uint32_t);
        static const size_t V10_ADDENDUM = sizeof(uint8_t);
        static const size_t V11_ADDENDUM = sizeof(uint64_t);
        static const size_t V12_ADDENDUM = 4 * sizeof(uint64_t) + 4 * sizeof(uint32_t);   // the token claim totals
        static const size_t V13_ADDENDUM = 2 * sizeof(uint64_t) + sizeof(uint32_t);       // the gram snapshot + equity
        static const size_t V14_ADDENDUM = sizeof(uint32_t) + 1 + sizeof(uint32_t);   // no-cure height, tranches, cure left
        static const size_t V15_ADDENDUM = 3 * sizeof(uint32_t) + 2 * sizeof(uint8_t);  // UR-ext-12 episode counters + end height
        static const size_t V17_ADDENDUM = 1;   // GU-1: the attested token list, empty (its compact size)
        static const size_t V18_ADDENDUM = 2 * sizeof(uint32_t);   // GU-1: the token-choice counts
        static const size_t V19_ADDENDUM = 2 * sizeof(uint32_t);   // R5-9: the failed house's claim counts
        static const size_t V20_ADDENDUM = sizeof(uint32_t);       // the protest's lapse
        b.resize(b.size() - (V8_ADDENDUM + V9_ADDENDUM + V10_ADDENDUM + V11_ADDENDUM + V12_ADDENDUM + V13_ADDENDUM +
                             V14_ADDENDUM + V15_ADDENDUM + V17_ADDENDUM + V18_ADDENDUM + V19_ADDENDUM + V20_ADDENDUM));
        // RF-6: every record from before v16 is refused (-reindex). Disk format 6 already refuses every released datadir,
        // so only a 3+3b dev datadir holds one; no migration path remains.
        CDataStream ssV7(b, SER_NETWORK, PROTOCOL_VERSION);
        CHouse h7;
        BOOST_CHECK_THROW(ssV7 >> h7, std::ios_base::failure);
    }

    // A FUTURE version is a hard read failure - consensus state is never
    // silently defaulted.
    vch[0] = HOUSE_SER_VERSION + 1;
    CHouse bad;
    CDataStream ssBad(vch, SER_NETWORK, PROTOCOL_VERSION);
    BOOST_CHECK_THROW(ssBad >> bad, std::ios_base::failure);
}

// ===========================================================================
// v0.2.28 (FAILED_HOUSE_DESIGN.md B, E): collect then pay; CLOSE; the mutual fund lock
// ===========================================================================
namespace {
// The guard house, failed: stored Insolvent with a snapshot of 100 note units against a pot of `pot`, and its two
// partners' pledge coins a0 / a1 live at pot/2 each.
static CHouse MakeFailedHouse(CAmount pot)
{
    CHouse house = MakeGuardHouse();
    // Gram-notes release: the old missed-cadence origin, stored (it no longer derives).
    house.nStressSinceHeight = house.nLastAttestHeight + HOUSE_ATTEST_MISS_N * HOUSE_ATTEST_CADENCE + 1;
    house.status = HOUSE_STATUS_INSOLVENT;
    house.nInsolventHeight = 1500;
    house.nInsolventUnits = 100;
    house.nMintedUnits = 40;                     // 60 units already claimed or burned
    house.amountInsolventPot = pot;
    house.nInsolventSatsPerGram = 1000;   // gram-notes release: the snapshot price (1 mg = 1 sat)
    house.vPartner.Edit(0).amountInsolventPledge = pot / 2;
    house.vPartner.Edit(1).amountInsolventPledge = pot / 2;
    return house;
}

static CMutableTransaction MakeCloseTx(uint32_t nHouseID, const std::vector<COutPoint>& vIn,
                                       const std::vector<CTxOut>& vOut)
{
    HouseClose cl;
    cl.nHouseID = nHouseID;
    CMutableTransaction mtx;
    mtx.nVersion = TRANSACTION_HOUSE_VERSION;
    mtx.nHouseOp = HOUSE_OP_CLOSE;
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << cl;
    mtx.vchHousePayload = std::vector<unsigned char>(ss.begin(), ss.end());
    for (const COutPoint& o : vIn)
        mtx.vin.push_back(CTxIn(o));
    mtx.vout = vOut;
    return mtx;
}
} // namespace

BOOST_AUTO_TEST_CASE(house_collection_gate)
{
    CHouse house = MakeFailedHouse(60);
    const uint32_t nE = HouseInsolventSince(house, 1000000);
    BOOST_REQUIRE(nE != 0);
    const uint32_t nWin = Params().GetConsensus().nCollectWindow;
    const uint32_t nBack = Params().GetConsensus().nCollectBackstop;
    house.nLoanBookFace = 5000;                  // the book has not run off
    BOOST_CHECK(!HouseCollectionDone(house, (int)(nE + nWin - 1)));
    // TG-2 (D-2026-11-27-1): a bill still in the book holds payouts past the window (it paid here before), up to the
    // backstop.
    BOOST_CHECK(!HouseCollectionDone(house, (int)(nE + nWin)));
    BOOST_CHECK(!HouseCollectionDone(house, (int)(nE + nWin + nBack - 1)));
    BOOST_CHECK(HouseCollectionDone(house, (int)(nE + nWin + nBack)));
    house.nLoanBookFace = 0;                     // ...or it has: payouts open at once
    BOOST_CHECK(HouseCollectionDone(house, (int)nE));
    BOOST_CHECK(!HouseCollectionDone(MakeGuardHouse(), 1000));   // not insolvent: never
}

BOOST_AUTO_TEST_CASE(house_close_after_the_claim_window)
{
    const COutPoint a0(uint256S("a0"), 0), a1(uint256S("a1"), 0);
    auto run = [&](const CHouse& house, int nHeight, const CMutableTransaction& mtx, CHouse& houseOut) {
        auto fnGetHouse = [&](uint32_t id, CHouse& out) { if (id == house.nHouseID) { out = house; return true; } return false; };
        auto fnGetCoin = [&](const COutPoint& o, Coin& c) {
            if (o == a0 || o == a1) { c = GuardEscrowCoin(house.nHouseID, house.amountInsolventPot / 2); return true; }
            if (o == COutPoint(uint256S("e9"), 0)) { c = GuardEscrowCoin(house.nHouseID, 7); return true; }  // unlisted
            return false;
        };
        CValidationState state;
        const bool f = CheckHouseOperation(CTransaction(mtx), state, nHeight, fnGetHouse, GuardNoHash, GuardNoClass,
                                           fnGetCoin, GuardNoBlock, houseOut, OpPath::BLOCK);
        return f ? std::string("OK") : state.GetRejectReason();
    };
    // Under par (pot 60 < 100 units): partners get nothing, the fund gets all 60.
    {
        const CHouse house = MakeFailedHouse(60);
        const int nOpen = (int)HouseClaimWindowCloses(house, 1000000);
        BOOST_REQUIRE(nOpen > 0);
        const CMutableTransaction good = MakeCloseTx(house.nHouseID, {a0, a1}, {CTxOut(60, MutualFundScript())});
        CHouse out;
        BOOST_CHECK_EQUAL(run(house, nOpen - 1, good, out), "bad-house-close-window-open");
        BOOST_CHECK_EQUAL(run(house, nOpen, good, out), "OK");
        BOOST_CHECK(HouseClosed(out));
        // A second CLOSE, and every claim after it, refuse.
        BOOST_CHECK_EQUAL(run(out, nOpen + 1, good, out), "bad-house-close-closed");
        // Pinned: every live escrow coin, the exact fund value, nothing escrow-shaped after.
        BOOST_CHECK_EQUAL(run(house, nOpen, MakeCloseTx(house.nHouseID, {a0}, {CTxOut(30, MutualFundScript())}), out),
                          "bad-house-close-incomplete");
        BOOST_CHECK_EQUAL(run(house, nOpen, MakeCloseTx(house.nHouseID, {a0, a1}, {CTxOut(59, MutualFundScript())}), out),
                          "bad-house-close-fund");
        BOOST_CHECK_EQUAL(run(house, nOpen, MakeCloseTx(house.nHouseID, {a0, a1},
                          {CTxOut(60, MutualFundScript()), CTxOut(1, MutualFundScript())}), out), "bad-house-close-stray");
        BOOST_CHECK_EQUAL(run(house, nOpen, MakeCloseTx(house.nHouseID, {a0, a1},
                          {CTxOut(60, MutualFundScript()), CTxOut(1, HouseEscrowScript(house.houseID))}), out),
                          "bad-house-close-stray");
        // Not insolvent: never.
        BOOST_CHECK_EQUAL(run(MakeGuardHouse(), 1000, good, out), "bad-house-close-not-insolvent");
        // A bill still in the book would be stuck for good once closed: clear it first (op 11, anyone).
        CHouse hBook = house;
        hBook.nLoanBookFace = 5000;
        BOOST_CHECK_EQUAL(run(hBook, nOpen, good, out), "bad-house-close-book-open");
        // An escrow coin the house does not list may not ride along (its value would leave as change).
        BOOST_CHECK_EQUAL(run(house, nOpen, MakeCloseTx(house.nHouseID, {a0, a1, COutPoint(uint256S("e9"), 0)},
                          {CTxOut(60, MutualFundScript())}), out), "bad-house-close-unlisted-escrow");
    }
    // Over par (pot 160 > 100 units): partners get EXACTLY the residual 60 (30 each), the fund the other 100.
    {
        const CHouse house = MakeFailedHouse(160);
        const int nOpen = (int)HouseClaimWindowCloses(house, 1000000);
        const CScript p0 = NoteScriptForPubKey(house.vPartner[0].vchPubKey);
        const CScript p1 = NoteScriptForPubKey(house.vPartner[1].vchPubKey);
        CHouse out;
        BOOST_CHECK_EQUAL(run(house, nOpen, MakeCloseTx(house.nHouseID, {a0, a1},
                          {CTxOut(30, p0), CTxOut(30, p1), CTxOut(100, MutualFundScript())}), out), "OK");
        // No sweep: the partners may not take the fund's share.
        BOOST_CHECK_EQUAL(run(house, nOpen, MakeCloseTx(house.nHouseID, {a0, a1},
                          {CTxOut(30, p0), CTxOut(130, p1), CTxOut(0, MutualFundScript())}), out),
                          "bad-house-close-payout");
    }
}

BOOST_AUTO_TEST_CASE(mutual_fund_output_is_locked)
{
    // Open at the script layer, locked by consensus: no transaction of any kind spends it.
    CCoinsView base;
    CCoinsViewCache cache(&base);
    const COutPoint fundOut(uint256S("f0f0"), 0);
    cache.AddCoin(fundOut, Coin(CTxOut(5 * COIN, MutualFundScript()), 100, false, false, false, uint256()), false);
    for (int nVersion : {1, TRANSACTION_HOUSE_VERSION}) {
        CMutableTransaction mtx;
        mtx.nVersion = nVersion;
        if (nVersion == TRANSACTION_HOUSE_VERSION) {
            mtx.nHouseOp = HOUSE_OP_CLOSE;
            HouseClose cl; cl.nHouseID = 7;
            CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
            ss << cl;
            mtx.vchHousePayload = std::vector<unsigned char>(ss.begin(), ss.end());
        }
        mtx.vin.push_back(CTxIn(fundOut));
        mtx.vout.push_back(CTxOut(4 * COIN, GetScriptForDestination(CKeyID())));
        CValidationState state;
        CAmount fee = 0;
        BOOST_CHECK(!Consensus::CheckTxInputs(CTransaction(mtx), state, cache, 200, fee));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-txns-spend-mutual-fund");
    }
    // It can never pass for an escrow script either.
    BOOST_CHECK(!IsHouseEscrowScript(MutualFundScript()));
}

// Gold B (D-2026-11-07-2/-3): a house closes only when it doesn't pay a demand. A protest starts a cure (Stressed for
// the window, then insolvent unless the demand is paid); one cure per 180 days - a fresh protest episode within
// HOUSE_CURE_SPACING_BLOCKS of the last one's END (UR-ext-12 precision 2) finds none, and the house is insolvent from
// that block.
BOOST_AUTO_TEST_CASE(house_one_cure_per_180_days)
{
    CHouse house = MakeGuardHouse();
    const uint32_t nH1 = 2000;
    // The first protest episode is a cure.
    HouseProtestEpisodeStart(house, nH1);
    BOOST_CHECK_EQUAL(house.nNoCureHeight, 0u);
    house.nProtestOpen = 1;              // what the protest op writes after the call
    house.nProtestHeight = nH1;
    house.nProtestDemandHeight = nH1 - 100;
    BOOST_CHECK_EQUAL(HouseEffectiveStatus(house, nH1), HOUSE_STATUS_STRESSED);
    BOOST_CHECK_EQUAL(HouseEffectiveStatus(house, nH1 + HOUSE_STRESSED_WINDOW - 1), HOUSE_STATUS_STRESSED);
    BOOST_CHECK_EQUAL(HouseEffectiveStatus(house, nH1 + HOUSE_STRESSED_WINDOW), HOUSE_STATUS_INSOLVENT);
    BOOST_CHECK_EQUAL(HouseInsolventSince(house, nH1 + HOUSE_STRESSED_WINDOW + 5), nH1 + HOUSE_STRESSED_WINDOW);
    // Cured: the demand paid takes the counter to zero and ends the episode; the heights stay as inert leftovers.
    const uint32_t nPaid = nH1 + 100;
    house.nProtestOpen = 0;
    HouseDischargeMaybeEndsEpisode(house, nPaid);
    BOOST_CHECK_EQUAL(house.nEpisodeEndHeight, nPaid);
    BOOST_CHECK_EQUAL(HouseEffectiveStatus(house, nH1 + HOUSE_STRESSED_WINDOW), HOUSE_STATUS_OPEN);

    // A second unpaid demand protested within 180 days of the episode's end: no cure, insolvent from that block.
    {
        CHouse h = house;
        const uint32_t nH2 = nPaid + HOUSE_CURE_SPACING_BLOCKS - 1;
        HouseProtestEpisodeStart(h, nH2);
        // R5-4 (D-2026-11-27-2 (3)): insolvent from the block AFTER the protest, for every reader.
        BOOST_CHECK_EQUAL(h.nNoCureHeight, nH2 + 1);
        BOOST_CHECK_EQUAL(HouseEffectiveStatus(h, nH2 - 1), HOUSE_STATUS_OPEN);
        BOOST_CHECK_EQUAL(HouseEffectiveStatus(h, nH2), HOUSE_STATUS_OPEN);
        BOOST_CHECK_EQUAL(HouseEffectiveStatus(h, nH2 + 1), HOUSE_STATUS_INSOLVENT);
        BOOST_CHECK_EQUAL(HouseInsolventSince(h, nH2 + 10), nH2 + 1);
    }
    // 180 days after the START but not the end: still no cure (precision 2).
    {
        CHouse h = house;
        HouseProtestEpisodeStart(h, nH1 + HOUSE_CURE_SPACING_BLOCKS);
        BOOST_CHECK_EQUAL(h.nNoCureHeight, nH1 + HOUSE_CURE_SPACING_BLOCKS + 1);   // R5-4: the next block
    }
    // 180 days after the episode's end, a protest is a fresh cure.
    {
        CHouse h = house;
        HouseProtestEpisodeStart(h, nPaid + HOUSE_CURE_SPACING_BLOCKS);
        BOOST_CHECK_EQUAL(h.nNoCureHeight, 0u);
    }

    // The v14 field round-trips.
    {
        CHouse h = house;
        h.nNoCureHeight = 4242;
        CDataStream ss(SER_DISK, CLIENT_VERSION);
        ss << h;
        CHouse back;
        ss >> back;
        BOOST_CHECK_EQUAL(back.nNoCureHeight, 4242u);
    }

    // The EQUITY op (17) is retired: bad loans never close a house, since a house can repay a bill for its borrower.
    {
        CMutableTransaction mtx;
        mtx.nVersion = TRANSACTION_HOUSE_VERSION;
        mtx.nHouseOp = HOUSE_OP_RETIRED_EQUITY;
        mtx.vin.push_back(CTxIn(COutPoint(uint256S("01"), 0)));
        mtx.vout.push_back(CTxOut(1000, CScript() << OP_TRUE));
        mtx.vchHousePayload = {0x01, 0x00, 0x00, 0x00};
        CValidationState state;
        BOOST_CHECK(!CheckHouseTransactionShape(CTransaction(mtx), state));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-house-op-retired");
    }
}

// Gold B clocks in time (GOLD_B.md §6): windows count clock blocks (600 s of chain active time), so a chain that makes a
// block every 30 minutes (three clock blocks each) runs its windows in a third of the blocks.
static Readout<int64_t> SparseClock(int nHeight) { return Readout<int64_t>::Known(nHeight <= 0 ? 0 : 3 * (int64_t)nHeight); }

BOOST_AUTO_TEST_CASE(clock_windows_count_time)
{
    const ClockAtFn fnPrev = g_fnClockAt;
    g_fnClockAt = &SparseClock;

    BOOST_CHECK_EQUAL(ClockSince(100, 110).Value(), 30);
    BOOST_CHECK_EQUAL(ClockSince(110, 100).Value(), 0);
    // 1008 clock blocks from block 1000 have run at the first h with 3h - 3000 >= 1008: 1336.
    BOOST_CHECK_EQUAL(ClockDeadlineHeight(1000, 1008, 5000).Value(), 1336u);
    // Not yet run by 1100 (300 of 1008): estimated 708 blocks on.
    BOOST_CHECK_EQUAL(ClockDeadlineHeight(1000, 1008, 1100).Value(), 1808u);
    // A bill issued at 1000 naming maturity 2000 (a 1000-clock-block term) matures at 1334 (3 x 334 = 1002 >= 1000).
    BOOST_CHECK_EQUAL(TermDeadlineHeight(1000, 2000, 0, 5000).Value(), 1334u);
    BOOST_CHECK_EQUAL(TermDeadlineHeight(0, 2000, 0, 5000).Value(), 2000u);   // no start: counts from the target

    // The cure: a protest at 2000 runs out at 2000 + 1008/3 = 2336.
    CHouse house = MakeGuardHouse();
    house.nProtestOpen = 1;
    house.nProtestHeight = 2000;
    house.nProtestDemandHeight = 1900;
    BOOST_CHECK_EQUAL(HouseEffectiveStatus(house, 2335), HOUSE_STATUS_STRESSED);
    BOOST_CHECK_EQUAL(HouseEffectiveStatus(house, 2336), HOUSE_STATUS_INSOLVENT);
    BOOST_CHECK_EQUAL(HouseInsolventSince(house, 2400), 2336u);
    BOOST_CHECK_EQUAL(HouseInsolventSince(house, 9999), 2336u);   // E never moves

    // One cure per 180 days counts time: 25920 clock blocks = 8640 of these blocks (from the episode's end: paid at 2000).
    house.nProtestOpen = 0;
    house.nEpisodeEndHeight = 2000;
    {
        CHouse h = house;
        HouseProtestEpisodeStart(h, 2000 + 8639);
        BOOST_CHECK_EQUAL(h.nNoCureHeight, 2000u + 8639 + 1);   // R5-4: the next block
    }
    {
        CHouse h = house;
        HouseProtestEpisodeStart(h, 2000 + 8640);
        BOOST_CHECK_EQUAL(h.nNoCureHeight, 0u);
    }

    // Interest accrues by time: a plain demand at 1000 paid at 1100 owes 300 clock blocks of interest, not 100.
    {
        CHouse h = MakeGuardHouse();
        const Consensus::Params& cp = Params().GetConsensus();
        const uint64_t nUnits = 52560000;
        BOOST_CHECK_EQUAL(NoteDemandInterest(h, 1000, nUnits, 1100, cp),
                          NoteDeferralInterest(nUnits, 3000, 3300, cp.vDeferInterestSchedule));
        g_fnClockAt = nullptr;   // the height clock: 100 blocks
        BOOST_CHECK_EQUAL(NoteDemandInterest(h, 1000, nUnits, 1100, cp),
                          NoteDeferralInterest(nUnits, 1000, 1100, cp.vDeferInterestSchedule));
    }

    g_fnClockAt = fnPrev;
}

// Gold B ramp (GOLD_B.md §5): each escrow tranche counts 1x, doubling per clean period (180 days of clock blocks) up to
// the 10% floor's 10x; new escrow starts at 1x; a protest resets every tranche.
BOOST_AUTO_TEST_CASE(escrow_ramp)
{
    const auto fnPrevCap = g_fnCapitalForChecksTestOverride;
    g_fnCapitalForChecksTestOverride = nullptr;   // the real count (the fixture's rate: 1000 sats per gram, so sats = mg)
    const uint32_t P = Params().GetConsensus().GramAt(1).nRampPeriodBlocks;
    CHouse h;
    h.nHouseID = 9;
    h.nRegisteredHeight = 100;
    HousePartner p;
    p.amountPledge = 1000000;
    p.status = HOUSE_PARTNER_ACTIVE;
    h.vPartner.Add(p);
    h.vEscrowTranche.Edit().emplace_back(0, 1000000, 100);
    auto fnCap = [&](const CHouse& house, int nHeight) {
        CHouseCapital cap;
        BOOST_REQUIRE(HouseCapitalForChecks(house, nHeight, 0, cap));
        return cap.nCapacityMg;
    };
    BOOST_CHECK_EQUAL(fnCap(h, 100 + P - 1), 1000000u);       // 1x
    BOOST_CHECK_EQUAL(fnCap(h, 100 + P), 2000000u);           // a clean period: 2x
    BOOST_CHECK_EQUAL(fnCap(h, 100 + 3 * P), 8000000u);       // 8x
    BOOST_CHECK_EQUAL(fnCap(h, 100 + 4 * P), 10000000u);      // capped at the floor's 10x
    // A top-up arrives at 1x.
    h.vPartner.Edit(0).amountPledge += 1000000;
    h.vEscrowTranche.Edit().emplace_back(0, 1000000, 100 + 4 * P);
    BOOST_CHECK_EQUAL(fnCap(h, 100 + 4 * P), 11000000u);
    // A protest resets every tranche to 1x.
    h.nProtestHeight = 100 + 4 * P + 10;
    BOOST_CHECK_EQUAL(fnCap(h, 100 + 4 * P + 10), 2000000u);
    BOOST_CHECK_EQUAL(fnCap(h, 100 + 5 * P + 10), 4000000u);
    // ...and so does the end of a suspension (security stage A V1): the time suspended is not clean.
    CHouse susp = h;
    susp.nDeferEndedHeight = 100 + 7 * P + 10;
    BOOST_CHECK_EQUAL(fnCap(susp, 100 + 7 * P + 10), 2000000u);   // back to 1x at the recovery, not 10x
    BOOST_CHECK_EQUAL(fnCap(susp, 100 + 8 * P + 10), 4000000u);
    // An exited partner's escrow doesn't count; a record without tranches counts from registration.
    CHouse legacy = h;
    legacy.vEscrowTranche.Edit().clear();
    legacy.nProtestHeight = 0;
    BOOST_CHECK_EQUAL(fnCap(legacy, 100 + P), 4000000u);      // 2,000,000 at 2x
    legacy.vPartner.Edit(0).status = HOUSE_PARTNER_TAIL;
    BOOST_CHECK_EQUAL(fnCap(legacy, 100 + P), 0u);
    g_fnCapitalForChecksTestOverride = fnPrevCap;
}

// Design 2026-11-08: a suspension's recovery that re-arms a live protest CONTINUES its cure with the time left
// (CHouse::nCureLeft), and the 180-day spacing counts from the end of the last episode (the recovery).
BOOST_AUTO_TEST_CASE(cure_continues_after_recovery)
{
    CHouse h = MakeGuardHouse();
    h.nProtestOpen = 1;
    h.nProtestHeight = 100;
    h.nDeferEndedHeight = 300;   // the recovery that re-armed the protest
    h.nCureLeft = 50;
    BOOST_CHECK_EQUAL(HouseCureWindow(h, 300), 50u);
    BOOST_CHECK_EQUAL(HouseEffectiveStatus(h, 349), HOUSE_STATUS_STRESSED);
    BOOST_CHECK_EQUAL(HouseEffectiveStatus(h, 350), HOUSE_STATUS_INSOLVENT);
    BOOST_CHECK_EQUAL(HouseInsolventSince(h, 400), 350u);
    // A fresh protest (no re-arm) gets the whole window.
    CHouse f = h;
    f.nDeferEndedHeight = 0;
    BOOST_CHECK_EQUAL(HouseCureWindow(f, 100), (uint64_t)HOUSE_STRESSED_WINDOW);
    // The spacing counts from the episode's end - here the payment at 320, after the recovery re-armed the protest -
    // not the protest's start or the recovery (UR-ext-12 precision 2).
    CHouse g = h;
    g.nProtestOpen = 0;
    HouseDischargeMaybeEndsEpisode(g, 320);
    HouseProtestEpisodeStart(g, 320 + HOUSE_CURE_SPACING_BLOCKS - 1);
    BOOST_CHECK_EQUAL(g.nNoCureHeight, 320u + HOUSE_CURE_SPACING_BLOCKS);   // R5-4: the next block
    CHouse g2 = h;
    g2.nProtestOpen = 0;
    HouseDischargeMaybeEndsEpisode(g2, 320);
    HouseProtestEpisodeStart(g2, 320 + HOUSE_CURE_SPACING_BLOCKS);
    BOOST_CHECK_EQUAL(g2.nNoCureHeight, 0u);
}

// The overdue bills the chain sees (information for the RPCs and the explorer; no rule reads it, D-2026-11-07-3):
// this house's bills unpaid nBillOverdueBlocks past maturity.
BOOST_AUTO_TEST_CASE(house_overdue_bills_seen)
{
    sidechain_test::SideDBScope sideDBs;
    CHouse house = MakeGuardHouse();
    CBill bill;
    bill.nBillID = 1;
    bill.billID = uint256S("b1");
    bill.amount = 5000;
    bill.nMaturityHeight = 1000;
    bill.nOwnerHouseID = house.nHouseID;
    CBill other = bill;
    other.nBillID = 2;
    other.billID = uint256S("b2");
    other.nOwnerHouseID = house.nHouseID + 1;
    BOOST_REQUIRE(SideDBTestAccess::WriteBills(*pbilltree, {bill, other}));
    BOOST_CHECK(HouseOverdueBills(house, 2000) == std::vector<uint32_t>{1});
    BOOST_CHECK(HouseOverdueBills(house, 1432).empty());
}

// testing (2026-11-10), ultra s3 UR3-3. Six contextual checks reject an op whose undo PRIORS are stale (a block just
// changed the house or bill record) at DoS 100 even in the mempool. Stale state is the honest relayer's case: a peer one
// block behind, or a block from another miner. The file's own rule (the ATTEST as-of checks: fMempool ? 0 : 100) says a
// mempool reject of something a block could have made stale must not ban. Represented by HOUSE_OP_DEFER's prior (the
// same pattern as ATTEST and bill DISCOUNT/RETIRE/HRETIRE_NOTES/RECOURSE). The block-context score must stay 100.
// FAILS on v1.2.1 (the mempool score is 100).
BOOST_AUTO_TEST_CASE(testing_ur3_3_stale_prior_does_not_ban_in_mempool)
{
    CKey keyPartner;
    keyPartner.MakeNewKey(true);
    const CPubKey pubPartner = keyPartner.GetPubKey();
    CHouse house = MakeGuardHouse();
    house.vPartner.Edit(0).vchPubKey = std::vector<unsigned char>(pubPartner.begin(), pubPartner.end());
    house.nLastAttestHeight = 2000;
    house.nStressSinceHeight = 2000;
    house.nDeferActivations = 3;
    house.nDeferLastActivation = 1990;   // the record NOW, after a block moved it
    house.nDeferCumBlocks = 38880;
    house.nDeferEndedHeight = 1995;
    BOOST_REQUIRE_EQUAL(HouseEffectiveStatus(house, 2000), HOUSE_STATUS_STRESSED);

    // Built and signed correctly against the record as it stood before that block (last activation 1980).
    HouseDefer def;
    def.nHouseID = house.nHouseID;
    def.nPrevLastActivation = 1980;
    CMutableTransaction mtx;
    mtx.nVersion = TRANSACTION_HOUSE_VERSION;
    mtx.nHouseOp = HOUSE_OP_DEFER;
    mtx.vin.push_back(CTxIn(COutPoint(uint256S("01"), 0)));
    mtx.vout.push_back(CTxOut(house.amountLastAttestReserves, HouseEscrowScript(house.houseID)));   // the till lock
    mtx.vout.push_back(CTxOut(1 * COIN, GetScriptForDestination(CKeyID())));
    def.vApproverIndex.push_back(0);
    std::vector<unsigned char> vchSig;
    { CDataStream s0(SER_NETWORK, PROTOCOL_VERSION); s0 << def; mtx.vchHousePayload.assign(s0.begin(), s0.end()); }   // Stage 0 C1: sign the finished tx
    BOOST_REQUIRE(keyPartner.Sign(HouseDeferSigHash(CTransaction(mtx), house.houseID), vchSig));
    def.vApproverSig.push_back(vchSig);
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << def;
    mtx.vchHousePayload = std::vector<unsigned char>(ss.begin(), ss.end());
    auto fnGetHouse = [&](uint32_t id, CHouse& out) { if (id == house.nHouseID) { out = house; return true; } return false; };
    auto fnNoCoin = [](const COutPoint&, Coin&) { return false; };

    // In a block it is invalid: refused at DoS 100.
    {
        CValidationState state;
        CHouse houseOut;
        BOOST_CHECK(!CheckHouseOperation(CTransaction(mtx), state, 2000, fnGetHouse, GuardNoHash, GuardNoClass, fnNoCoin, GuardNoBlock, houseOut, OpPath::BLOCK));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-house-defer-priors");
        int nDoS = -1;
        BOOST_CHECK(state.IsInvalid(nDoS) && nDoS == 100);
    }
    // In the mempool it is refused too, but the relaying peer did nothing wrong: DoS 0.
    {
        CValidationState state;
        CHouse houseOut;
        BOOST_CHECK(!CheckHouseOperation(CTransaction(mtx), state, 2000, fnGetHouse, GuardNoHash, GuardNoClass, fnNoCoin, GuardNoBlock, houseOut, OpPath::ATMP));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-house-defer-priors");
        int nDoS = -1;
        BOOST_CHECK_MESSAGE(state.IsInvalid(nDoS) && nDoS == 0,
                            "a stale-prior DEFER in the mempool scored DoS " << nDoS << " - an honest relayer one block behind is banned (UR3-3)");
    }

    // The same class at the ATTEST monotone check (the 7th site, freebankd 11-10): a block confirmed another ATTEST for
    // the house (last attest now 1999), and a peer relays one built before it with as-of 1999 - valid when built.
    CHouse h2 = MakeGuardHouse();
    h2.nLastAttestHeight = 1999;
    const int nEff = HouseEffectiveStatus(h2, 2000);
    BOOST_REQUIRE(nEff == HOUSE_STATUS_OPEN || nEff == HOUSE_STATUS_STRESSED);
    HouseAttest att;
    att.nHouseID = h2.nHouseID;
    att.nSchemaVersion = 1;
    att.nAsOfHeight = 1999;   // not in the future, not stale - only no longer above the last attest
    auto fnGetH2 = [&](uint32_t id, CHouse& out) { if (id == h2.nHouseID) { out = h2; return true; } return false; };
    for (const bool fMempool : {false, true}) {
        CValidationState state;
        CHouse houseOut;
        BOOST_CHECK(!CheckHouseOperation(CTransaction(MakeAttestTx(att)), state, 2000, fnGetH2, GuardNoHash, GuardNoClass, fnNoCoin, GuardNoBlock, houseOut, fMempool ? OpPath::ATMP : OpPath::BLOCK));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-house-attest-monotone");
        int nDoS = -1;
        BOOST_CHECK_MESSAGE(state.IsInvalid(nDoS) && nDoS == (fMempool ? 0 : 100),
                            "ATTEST monotone in " << (fMempool ? "the mempool" : "a block") << " scored DoS " << nDoS
                            << ", want " << (fMempool ? 0 : 100) << " (UR3-3, 7th site)");
    }
}

// GU-1 piece 5 (D-2026-12-23-3, draft 4 C), at the call site: a DEFER's till lock adds the attested tokens' part in sECX.
// HouseDeferLockSats has its own tests (houserate_tests); this one proves CheckHouseOperation's DEFER branch reads it, so
// a lock of the attested sECX alone is short once the house attested gold tokens (testing 12-23).
BOOST_AUTO_TEST_CASE(gu5_defer_lock_call_site_counts_attested_tokens)
{
    const int nSwitchBefore = Params().GetConsensus().nNativeTokenHeight;
    UpdateNativeTokenHeight(0);
    CKey keyPartner;
    keyPartner.MakeNewKey(true);
    const CPubKey pubPartner = keyPartner.GetPubKey();
    CHouse house = MakeGuardHouse();
    house.vPartner.Edit(0).vchPubKey = std::vector<unsigned char>(pubPartner.begin(), pubPartner.end());
    house.nLastAttestHeight = 2000;
    house.nStressSinceHeight = 2000;
    BOOST_REQUIRE_EQUAL(HouseEffectiveStatus(house, 2000), HOUSE_STATUS_STRESSED);
    // The house attested a gold token its charter names, live at the block's start.
    const uint256 gold = uint256S("90");
    house.vAttestTokens = {{gold, 400 * COIN}};
    CUnitsView units(nullptr);
    const ReadViewScope scope(&units, &units);
    {
        CIssuedToken t;
        t.tokenID = gold;
        t.nKind = ISSUED_KIND_GOLD_MG;
        units.Put(IssuedTokenKey(gold), t);
        CHouseCharter ch;
        CCharterToken e;
        e.nChainID = CHARTER_CHAIN_NATIVE;
        e.vchContract.assign(gold.begin(), gold.end());
        e.nAddedTime = 1000;
        ch.vToken.push_back(e);
        units.Put(HouseCharterKey(house.nHouseID), ch);
        CChainClock clock;
        clock.nHeight = 1999;
        clock.nMonoTime = clock.nActiveTime = 5000;
        units.Put(ChainClockKey(), clock);
    }
    const CAmount amountLock = HouseDeferLockSats(house, 2000);
    BOOST_REQUIRE_MESSAGE(amountLock > house.amountLastAttestReserves, "the attested tokens must add to the lock");

    auto fnGetHouse = [&](uint32_t id, CHouse& out) { if (id == house.nHouseID) { out = house; return true; } return false; };
    auto fnNoCoin = [](const COutPoint&, Coin&) { return false; };
    auto fnDefer = [&](CAmount amountOut) {
        HouseDefer def;
        def.nHouseID = house.nHouseID;
        def.nPrevLastActivation = house.nDeferLastActivation;
        CMutableTransaction mtx;
        mtx.nVersion = TRANSACTION_HOUSE_VERSION;
        mtx.nHouseOp = HOUSE_OP_DEFER;
        mtx.vin.push_back(CTxIn(COutPoint(uint256S("01"), 0)));
        mtx.vout.push_back(CTxOut(amountOut, HouseEscrowScript(house.houseID)));   // the till lock
        mtx.vout.push_back(CTxOut(1 * COIN, GetScriptForDestination(CKeyID())));
        def.vApproverIndex.push_back(0);
        { CDataStream s0(SER_NETWORK, PROTOCOL_VERSION); s0 << def; mtx.vchHousePayload.assign(s0.begin(), s0.end()); }
        std::vector<unsigned char> vchSig;
        BOOST_REQUIRE(keyPartner.Sign(HouseDeferSigHash(CTransaction(mtx), house.houseID), vchSig));
        def.vApproverSig.push_back(vchSig);
        CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
        ss << def;
        mtx.vchHousePayload = std::vector<unsigned char>(ss.begin(), ss.end());
        CValidationState state;
        CHouse houseOut;
        CheckHouseOperation(CTransaction(mtx), state, 2000, fnGetHouse, GuardNoHash, GuardNoClass, fnNoCoin, GuardNoBlock,
                            houseOut, OpPath::BLOCK);
        return state.GetRejectReason();
    };
    BOOST_CHECK_EQUAL(fnDefer(house.amountLastAttestReserves), "bad-house-defer-lock-short");   // the sECX alone
    BOOST_CHECK_EQUAL(fnDefer(amountLock - 1), "bad-house-defer-lock-short");
    BOOST_CHECK_NE(fnDefer(amountLock), "bad-house-defer-lock-short");
    // Before the switch the tokens count for nothing: the attested sECX locks.
    UpdateNativeTokenHeight(nSwitchBefore);
    BOOST_CHECK_NE(fnDefer(house.amountLastAttestReserves), "bad-house-defer-lock-short");
}

// The same declaration as a REGISTER_MO (members-only): the house id, and so the escrow outputs, bind the flags. The
// shape check verifies no founding signature (that is contextual), so the REGISTER's signatures can stay.
static CMutableTransaction AsRegisterMoTx(const CMutableTransaction& mtxReg, const HouseRegister& reg)
{
    CMutableTransaction mtx(mtxReg);
    HouseRegisterMO mo;
    mo.reg = reg;
    mo.nFlags = HOUSE_FLAG_MEMBERS_ONLY;
    mtx.nHouseOp = HOUSE_OP_REGISTER_MO;
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << mo;
    mtx.vchHousePayload.assign(ss.begin(), ss.end());
    const CScript escrow = HouseEscrowScript(HouseIDFromDeclaration(reg, mo.nFlags));
    for (CTxOut& o : mtx.vout)
        o.scriptPubKey = escrow;
    return mtx;
}

// testing (2026-11-10), ultra s1 UR1-3. The shape check gives every bill op past DISCOUNT the tight MAX_BILL_OP_PAYLOAD
// cap (4096) on the stated grounds that those ops "carry neither" an approver set nor a proof set - but BILL_OP_HCLAIM
// carries the house's full M-of-N approver set. So a house can register with a threshold whose approvals can't fit an
// HCLAIM, and its bills' escrow can then never be claimed. Whatever the fix (raise the cap, or refuse such a threshold
// at REGISTER and REGISTER_MO), the largest threshold either register op accepts must have its HCLAIM fit - and its
// settle EXCHANGE, which carries BOTH houses' approver sets in one MAX_SETTLE_PAYLOAD (4096) payload (freebankd
// 2026-11-10: that is what makes 24 the limit; NET has no payload cap of its own). Real shape checks throughout; only
// coinbase and op-range run before the bill size cap, and this HCLAIM passes both. FAILS on v1.2.1.
BOOST_AUTO_TEST_CASE(testing_ur1_3_registrable_threshold_fits_hclaim)
{
    // The largest threshold each multi-partner register op's shape check accepts (one partner per approver).
    uint32_t nLargestReg = 0, nLargestMo = 0;
    for (uint32_t M = MAX_HOUSE_PARTNERS; M >= 2 && (nLargestReg == 0 || nLargestMo == 0); M--) {
        HouseRegister reg;
        std::vector<CKey> vKey;
        const CMutableTransaction mtxReg = MakeRegisterTx(reg, vKey, HOUSE_TIER_MULTI_PARTNER, M, M, "ur13m" + std::to_string(M));
        CValidationState stateReg, stateMo;
        if (nLargestReg == 0 && CheckHouseTransactionShape(CTransaction(mtxReg), stateReg))
            nLargestReg = M;
        if (nLargestMo == 0 && CheckHouseTransactionShape(CTransaction(AsRegisterMoTx(mtxReg, reg)), stateMo))
            nLargestMo = M;
    }
    BOOST_REQUIRE_MESSAGE(nLargestReg >= 2, "no multi-partner REGISTER was accepted at all");
    BOOST_REQUIRE_MESSAGE(nLargestMo >= 2, "no multi-partner REGISTER_MO was accepted at all");
    BOOST_TEST_MESSAGE("largest threshold accepted: REGISTER " << nLargestReg << ", REGISTER_MO " << nLargestMo);
    const uint32_t nLargest = std::max(nLargestReg, nLargestMo);

    // A settle EXCHANGE between two such houses, every signature at the DER maximum (72 bytes).
    {
        SettleExchange x;
        x.nHouseA = 1;
        x.nHouseB = 2;
        x.nMode = 1;
        x.nUnitsANotes = 2;
        x.nUnitsBNotes = 1;
        x.nCountANotes = 1;
        x.nCountBNotes = 1;
        x.vchPresentKeyOfANotes.assign(33, 0x02);
        x.vchPresentKeyOfBNotes.assign(33, 0x03);
        x.amountResidual = SETTLE_MIN_RESIDUAL_SATS;
        x.vchPresentSigOfANotes.assign(72, 0x30);
        x.vchPresentSigOfBNotes.assign(72, 0x30);
        for (uint32_t i = 0; i < nLargest; i++) {
            x.vApproverIndexA.push_back(i);
            x.vApproverSigA.push_back(std::vector<unsigned char>(72, 0x30));
            x.vApproverIndexB.push_back(i);
            x.vApproverSigB.push_back(std::vector<unsigned char>(72, 0x30));
        }
        CMutableTransaction mtxS;
        mtxS.nVersion = TRANSACTION_SETTLE_VERSION;
        mtxS.nSettleOp = SETTLE_OP_EXCHANGE;
        CDataStream ssS(SER_NETWORK, PROTOCOL_VERSION);
        ssS << x;
        mtxS.vchSettlePayload.assign(ssS.begin(), ssS.end());
        mtxS.vin.push_back(CTxIn(COutPoint(uint256S("01"), 0)));
        mtxS.vin.push_back(CTxIn(COutPoint(uint256S("02"), 0)));
        mtxS.vout.push_back(CTxOut(SETTLE_MIN_RESIDUAL_SATS, CScript() << OP_TRUE));
        CValidationState stateS;
        CheckSettleTransactionShape(CTransaction(mtxS), stateS);   // only the size matters here
        BOOST_CHECK_MESSAGE(stateS.GetRejectReason() != "bad-settle-payload-size",
                            "two houses can register with threshold " << nLargest << " but their settle EXCHANGE ("
                            << mtxS.vchSettlePayload.size() << " bytes) exceeds the " << MAX_SETTLE_PAYLOAD
                            << "-byte cap: they can never settle bilaterally (UR1-3)");
    }

    // An HCLAIM carrying that many approvals, each a maximum-size DER signature (72 bytes).
    BillHClaim c;
    c.nBillID = 1;
    c.nOwnerHouseID = 1;
    c.amountFace = COIN;
    c.nBillMaturityHeight = 1000;
    for (uint32_t i = 0; i < nLargest; i++) {
        c.vApproverIndex.push_back(i);
        c.vApproverSig.push_back(std::vector<unsigned char>(72, 0x30));
    }
    CMutableTransaction mtx;
    mtx.nVersion = TRANSACTION_BILL_VERSION;
    mtx.nBillOp = BILL_OP_HCLAIM;
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << c;
    mtx.vchBillPayload.assign(ss.begin(), ss.end());
    mtx.vin.push_back(CTxIn(COutPoint(uint256S("01"), 0)));   // not a coinbase
    mtx.vout.push_back(CTxOut(1000, CScript() << OP_TRUE));
    CValidationState state;
    CheckBillTransactionShape(CTransaction(mtx), state);   // may fail later for other reasons: only the size matters here
    BOOST_CHECK_MESSAGE(state.GetRejectReason() != "bad-bill-payload-oversize",
                        "a house can register with threshold " << nLargest << " but an HCLAIM carrying that many approvals ("
                        << mtx.vchBillPayload.size() << " bytes) exceeds the " << MAX_BILL_OP_PAYLOAD
                        << "-byte cap: that house's bill escrow can never be claimed (UR1-3)");
}

// ===========================================================================
// testing (2026-11-10): UR-ext-12 (GPT-6.1, external s3 round 2; security: Medium). Defer/recover cycles keep an unpaid
// protest alive for ever: each recovery re-arms the cure with max(time left, 144) and each suspension gets its own
// 12-month cap, so a house that suspends, recovers, and suspends again a block later never reaches Insolvent. Michael
// signed off item 1 on 2026-11-10 (freebank docs-local/CONSENSUS_SIGNOFF_2026-11-10.md): one trouble episode lasts until
// every protest in it is paid; per episode one 7-day cure, one 24-hour floor and at most 12 months suspended in total.
// The bound under test: an unpaid demand reaches payment or Insolvent within 7 days of cure + 12 months suspended +
// 1 day of its protest, however many defer/recover cycles - here HOUSE_STRESSED_WINDOW + nSuspensionCap + 144 blocks
// (unit tests count windows in blocks).
// The house plays the attacker with real signed ops through CheckHouseOperation, one op per block: it lets each cure
// run to its last block, DEFERs there (attesting first when its last attestation is too old), then recovers with a
// zero-reserve ATTEST on the last block
// before its suspension would end. The protest is never paid. FAILS on master a00fb05 (still not Insolvent past the
// bound). If the fix adds undo priors to ATTEST or DEFER, set them in URX12Attest / URX12Defer: a refusal of either for
// priors, payload or signatures fails this test as a setup fault rather than passing it.
// ===========================================================================
namespace {
std::vector<unsigned char> URX12Sign(const CKey& key, const uint256& hash)
{
    std::vector<unsigned char> vchSig;
    BOOST_REQUIRE(key.Sign(hash, vchSig));
    return vchSig;
}

CMutableTransaction URX12Attest(const CHouse& house, uint32_t nHeight, const CKey& key)
{
    HouseAttest att;
    att.nHouseID = house.nHouseID;
    att.nSchemaVersion = 1;
    att.nAsOfHeight = nHeight - 1;
    att.nPrevLastAttestHeight = house.nLastAttestHeight;
    att.nPrevStressSince = house.nStressSinceHeight;
    att.amountPrevReserves = house.amountLastAttestReserves;
    att.nPrevDeferInvokedHeight = house.nDeferInvokedHeight;
    att.nPrevDeferRenewals = house.nDeferRenewals;
    att.nPrevDeferCumBlocks = house.nDeferCumBlocks;
    att.nPrevDeferEndedHeight = house.nDeferEndedHeight;
    att.nPrevCureLeft = house.nCureLeft;
    att.nPrevEpisodeDeferBlocks = house.nEpisodeDeferBlocks;   // UR-ext-12 fix: the new undo priors
    att.nPrevEpisodeFloorUsed = house.fEpisodeFloorUsed;
    att.nPrevDeferInEpisode = house.fDeferInEpisode;
    att.amountReserves = 0;   // zero reserves: the floor is 0 when nothing is minted
    CMutableTransaction mtx = MakeAttestTx(att);
    att.vApproverIndex.push_back(0);
    { CDataStream s0(SER_NETWORK, PROTOCOL_VERSION); s0 << att; mtx.vchHousePayload.assign(s0.begin(), s0.end()); }   // Stage 0 C1: sign the finished tx
    att.vApproverSig.push_back(URX12Sign(key, HouseAttestSigHash(CTransaction(mtx), house.houseID)));
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << att;
    mtx.vchHousePayload.assign(ss.begin(), ss.end());
    return mtx;
}

CMutableTransaction URX12Defer(const CHouse& house, const CKey& key)
{
    HouseDefer def;
    def.nHouseID = house.nHouseID;
    def.nPrevLastActivation = house.nDeferLastActivation;
    def.nPrevEpisodeAnchor = house.nEpisodeAnchor;             // UR-ext-12 fix: the new undo priors
    def.nPrevEpisodeDeferBlocks = house.nEpisodeDeferBlocks;
    def.nPrevEpisodeFloorUsed = house.fEpisodeFloorUsed;
    def.nPrevDeferInEpisode = house.fDeferInEpisode;
    CMutableTransaction mtx;
    mtx.nVersion = TRANSACTION_HOUSE_VERSION;
    mtx.nHouseOp = HOUSE_OP_DEFER;
    mtx.vin.push_back(CTxIn(COutPoint(uint256S("12"), house.nDeferActivations)));
    mtx.vout.push_back(CTxOut(std::max<CAmount>(house.amountLastAttestReserves, 1000), HouseEscrowScript(house.houseID)));
    mtx.vout.push_back(CTxOut(1 * COIN, GetScriptForDestination(CKeyID())));
    def.vApproverIndex.push_back(0);
    { CDataStream s0(SER_NETWORK, PROTOCOL_VERSION); s0 << def; mtx.vchHousePayload.assign(s0.begin(), s0.end()); }   // Stage 0 C1: sign the finished tx
    def.vApproverSig.push_back(URX12Sign(key, HouseDeferSigHash(CTransaction(mtx), house.houseID)));
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << def;
    mtx.vchHousePayload.assign(ss.begin(), ss.end());
    return mtx;
}

// Runs one house op at nHeight against `house`; on accept, `house` becomes the result. Returns "" or the reason.
std::string URX12Run(CHouse& house, const CMutableTransaction& mtx, uint32_t nHeight)
{
    const CHouse h = house;
    auto fnGetHouse = [h](uint32_t id, CHouse& out) { if (id != h.nHouseID) return false; out = h; return true; };
    auto fnNoCoin = [](const COutPoint&, Coin&) { return false; };
    auto fnBlock = [](uint32_t, uint256& hash) { hash = uint256S("b12"); return true; };
    CValidationState state;
    CHouse houseOut;
    if (!CheckHouseOperation(CTransaction(mtx), state, (int)nHeight, fnGetHouse, GuardNoHash, GuardNoClass, fnNoCoin,
                             fnBlock, houseOut, OpPath::BLOCK))
        return state.GetRejectReason().empty() ? std::string("(refused, no reason)") : state.GetRejectReason();
    house = houseOut;
    return std::string();
}

// The first height at or after nFrom whose effective status is not chStatus (scanning at most nMax blocks; 0 if none).
uint32_t URX12StatusEnds(const CHouse& house, uint32_t nFrom, char chStatus, uint32_t nMax)
{
    for (uint32_t h = nFrom; h < nFrom + nMax; h++)
        if (HouseEffectiveStatus(house, (int)h) != chStatus)
            return h;
    return 0;
}

bool URX12SetupFault(const std::string& strReason)
{
    return strReason.find("priors") != std::string::npos || strReason.find("payload") != std::string::npos ||
           strReason.find("approver") != std::string::npos || strReason.find("sig") != std::string::npos ||
           strReason.find("monotone") != std::string::npos || strReason.find("future") != std::string::npos ||
           strReason.find("stale") != std::string::npos || strReason.find("lock") != std::string::npos;
}
} // namespace

BOOST_AUTO_TEST_CASE(ur_ext_12_defer_recover_cycles_cannot_outrun_the_bound)
{
    CKey keyPartner;
    keyPartner.MakeNewKey(true);
    const CPubKey pubPartner = keyPartner.GetPubKey();
    CHouse house = MakeGuardHouse();
    house.vPartner.Edit(0).vchPubKey = std::vector<unsigned char>(pubPartner.begin(), pubPartner.end());
    house.nMintedUnits = 0;               // a zero-reserve ATTEST
    house.amountLastAttestReserves = 0;

    // A demand protested at P0 and never paid; the house attested at P0.
    const uint32_t P0 = 2000;
    house.nProtestOpen = 1;
    house.nProtestHeight = P0;
    house.nProtestDemandHeight = P0 - 10;
    house.nLastAttestHeight = P0;
    BOOST_REQUIRE_EQUAL(HouseEffectiveStatus(house, P0 + 1), HOUSE_STATUS_STRESSED);

    const Consensus::Params& cp = Params().GetConsensus();
    const uint32_t nSpan = HOUSE_ATTEST_MISS_N * HOUSE_ATTEST_CADENCE + 1 + cp.nDeferSilenceWindow;
    const uint32_t nBound = P0 + HOUSE_STRESSED_WINDOW + cp.nSuspensionCap + 144;
    const uint32_t nScan = cp.nSuspensionCap + nSpan + HOUSE_STRESSED_WINDOW + 1000;

    uint32_t h = P0 + 1;          // the next height to consider
    uint32_t nLastOp = P0;        // one op per house per block
    uint32_t nInsolvent = 0;      // the first height the house is effectively Insolvent
    int nDefers = 0, nRecoveries = 0;
    uint64_t nSuspended = 0;
    std::string strStop;

    for (int nGuard = 0; nGuard < 400 && h <= nBound + 1; nGuard++) {
        const char chStatus = HouseEffectiveStatus(house, (int)h);
        if (chStatus == HOUSE_STATUS_INSOLVENT) {
            nInsolvent = h;
            break;
        }
        if (chStatus == HOUSE_STATUS_STRESSED) {
            const uint32_t nEnd = URX12StatusEnds(house, h, HOUSE_STATUS_STRESSED, nScan);
            BOOST_REQUIRE_MESSAGE(nEnd != 0, "UR-ext-12 setup: the cure never ends");
            const uint32_t nDeferAt = nEnd - 1;   // the cure's last block
            if (nDeferAt < h || nDeferAt <= nLastOp) {
                h = nEnd;                         // no block left to suspend in
                continue;
            }
            if (nDeferAt < house.nLastAttestHeight ||
                    nDeferAt - house.nLastAttestHeight > HOUSE_ATTEST_CADENCE) {
                // DEFER needs a fresh attestation: attest on the block before.
                if (nDeferAt - 1 <= nLastOp || nDeferAt - 2 <= house.nLastAttestHeight) {   // as-of must be newer
                    h = nEnd;
                    continue;
                }
                const std::string strA = URX12Run(house, URX12Attest(house, nDeferAt - 1, keyPartner), nDeferAt - 1);
                BOOST_REQUIRE_MESSAGE(strA.empty(), "UR-ext-12 setup: the stressed house's ATTEST at " +
                                      std::to_string(nDeferAt - 1) + " was refused: " + strA);
                nLastOp = nDeferAt - 1;
            }
            const std::string strD = URX12Run(house, URX12Defer(house, keyPartner), nDeferAt);
            if (!strD.empty()) {
                BOOST_REQUIRE_MESSAGE(!URX12SetupFault(strD), "UR-ext-12 setup: DEFER at " + std::to_string(nDeferAt) +
                                      " refused for a builder reason: " + strD);
                strStop = "DEFER refused at " + std::to_string(nDeferAt) + ": " + strD;
                h = nEnd;
                continue;
            }
            nDefers++;
            nLastOp = nDeferAt;
            h = nDeferAt + 1;
            continue;
        }
        if (chStatus == HOUSE_STATUS_DEFERRED) {
            const uint32_t nEnd = URX12StatusEnds(house, h, HOUSE_STATUS_DEFERRED, nScan);
            BOOST_REQUIRE_MESSAGE(nEnd != 0, "UR-ext-12 setup: the suspension never ends");
            const uint32_t nRecoverAt = nEnd - 1;   // the suspension's last block
            if (nRecoverAt < h || nRecoverAt <= nLastOp || nRecoverAt - 1 <= house.nLastAttestHeight) {
                h = nEnd;
                continue;
            }
            const uint32_t nInvoked = house.nDeferInvokedHeight;
            const std::string strA = URX12Run(house, URX12Attest(house, nRecoverAt, keyPartner), nRecoverAt);
            BOOST_REQUIRE_MESSAGE(strA.empty(), "UR-ext-12 setup: the recovery ATTEST at " +
                                  std::to_string(nRecoverAt) + " was refused: " + strA);
            nLastOp = nRecoverAt;
            if (house.nDeferInvokedHeight == 0) {
                nRecoveries++;
                nSuspended += nRecoverAt - nInvoked;
            }
            h = nRecoverAt + 1;
            continue;
        }
        strStop = std::string("unexpected status '") + chStatus + "' at " + std::to_string(h);
        break;
    }

    // The attack must at least run: one suspension and one recovery, whatever the rule.
    BOOST_CHECK_MESSAGE(nDefers >= 1 && nRecoveries >= 1, "UR-ext-12 setup: the cycle never ran (defers " +
                        std::to_string(nDefers) + ", recoveries " + std::to_string(nRecoveries) + "; " + strStop + ")");
    BOOST_CHECK_MESSAGE(nInsolvent != 0 && nInsolvent <= nBound,
                        "UR-ext-12: a demand protested at " + std::to_string(P0) + " and never paid left the house " +
                        (nInsolvent ? "Insolvent only at " + std::to_string(nInsolvent)
                                    : std::string("not Insolvent at ") + std::to_string(h)) +
                        "; the bound is " + std::to_string(nBound) + " (7 days + 12 months + 1 day). " +
                        std::to_string(nDefers) + " DEFERs, " + std::to_string(nRecoveries) + " recoveries, " +
                        std::to_string(nSuspended) + " blocks suspended in all" +
                        (strStop.empty() ? std::string() : "; last stop: " + strStop));
}

// ===========================================================================
// testing (2026-11-10): UR-ext-13 (GPT-6.1, external s3 round 2). A payload signature carries no network: one made on
// easynet (or beta, or regtest) verifies on main whenever the same keys and objects exist there. Michael signed off
// item 9 on 2026-11-10 (freebank docs-local/CONSENSUS_SIGNOFF_2026-11-10.md): "put the network's genesis hash in every
// house-op signature hash". testing found the same gap in 16 more payload digests that bind neither the network nor
// the tx's prevouts, Bill ISSUE the clearest (security: Medium, 2026-11-10); widening item 9 to them waits on Michael.
// The fix (freebankd 2026-11-10): one shared helper appends Params()'s genesis hash inside each SigHash function, so
// each digest is computed here under main, easynet, beta and regtest and all four must differ.
// FAILS on master a00fb05 (every digest is identical on all four). Case 1 is item 9 as signed off; case 2 is the
// widening - if Michael says no to it, drop case 2.
// ===========================================================================
namespace {
typedef std::vector<std::pair<std::string, std::function<uint256()>>> URX13Set;

const uint256 URX13_ID = uint256S("ab13");
const uint256 URX13_HP = uint256S("1313");
const uint256 URX13_HO = uint256S("3131");
const std::vector<unsigned char> URX13_PUB(33, 0x02);
const std::vector<unsigned char> URX13_PUB2(33, 0x03);
const std::vector<unsigned char> URX13_SCRIPT = {0x76, 0xa9, 0x14, 0x13, 0x88, 0xac};

URX13Set URX13HouseDigests()
{
    const CTransaction tx{CMutableTransaction()};
    URX13Set v;
    v.push_back({"HouseRegisterSigHash", [] { return HouseRegisterSigHash(URX13_ID, 0, 100000); }});
    v.push_back({"HouseTopupSigHash", [tx] { return HouseTopupSigHash(tx, URX13_ID); }});
    v.push_back({"HouseAdmitSigHash", [] { return HouseAdmitSigHash(URX13_ID, URX13_PUB, 100000, 500); }});
    v.push_back({"HouseExitSigHash", [tx] { return HouseExitSigHash(tx, URX13_ID); }});
    v.push_back({"HouseWinddownSigHash", [tx] { return HouseWinddownSigHash(tx, URX13_ID); }});
    v.push_back({"HouseReclaimSigHash", [tx] { return HouseReclaimSigHash(tx, URX13_ID); }});
    v.push_back({"HouseDeferSigHash", [tx] { return HouseDeferSigHash(tx, URX13_ID); }});
    v.push_back({"HouseReleaseSigHash", [tx] { return HouseReleaseSigHash(tx, URX13_ID); }});
    v.push_back({"HouseMemberSigHash",
                 [tx] { return HouseMemberSigHash(tx, URX13_ID); }});
    v.push_back({"HouseRateSigHash", [tx] { return HouseRateSigHash(tx); }});
    v.push_back({"HouseCharterSigHash", [tx] { return HouseCharterSigHash(tx); }});
    v.push_back({"HouseAttestSigHash", [tx] { return HouseAttestSigHash(tx, URX13_ID); }});
    return v;
}

URX13Set URX13OtherDigests()
{
    const CTransaction tx{CMutableTransaction()};   // Stage 0 C1 digests take the tx
    const std::vector<uint64_t> vUnits{100};
    URX13Set v;
    v.push_back({"BillIssueSigHash", [] {
        return BillIssueSigHash(URX13_ID, 10000, 546, 8000, 144, URX13_PUB, URX13_PUB2, URX13_PUB, 5, uint256()); }});
    v.push_back({"BillEndorseSigHash", [] { return BillEndorseSigHash(URX13_ID, URX13_PUB, URX13_PUB, 100, 0); }});
    v.push_back({"BillRetireSigHash", [tx] { return BillRetireSigHash(tx, URX13_ID, false); }});
    v.push_back({"BillClaimSigHash", [tx] { return BillClaimSigHash(tx, URX13_ID, false); }});
    v.push_back({"DepositTransferSigHash", [tx] { return DepositTransferSigHash(tx); }});   // Stage 0 C1
    v.push_back({"DepositWithdrawSigHash", [tx] { return DepositWithdrawSigHash(tx); }});
    v.push_back({"DepositClaimSigHash", [tx] { return DepositClaimSigHash(tx); }});
    v.push_back({"DepositPreAuthSigHash",
                 [] { return DepositPreAuthSigHash(1, 100000, 500, 8000, 100, URX13_SCRIPT, uint256S("d1d")); }});
    v.push_back({"DepositProtestSigHash", [tx] { return DepositProtestSigHash(tx); }});
    v.push_back({"NoteTransferSigHash", [tx] { return NoteTransferSigHash(tx); }});   // Stage 0 C1
    v.push_back({"NoteRedeemSigHash", [tx] { return NoteRedeemSigHash(tx); }});
    v.push_back({"NoteClaimSigHash", [tx] { return NoteClaimSigHash(tx); }});
    v.push_back({"NoteDemandSigHash", [tx] { return NoteDemandSigHash(tx); }});
    v.push_back({"NotePreAuthSigHash", [vUnits] { return NotePreAuthSigHash(1, vUnits, URX13_SCRIPT, uint256()); }});
    v.push_back({"NoteProtestSigHash", [tx] { return NoteProtestSigHash(tx); }});
    v.push_back({"TokenClaimSigHash", [] {
        return TokenClaimSigHash(1, uint256S("7713"), URX13_SCRIPT, 10, URX13_SCRIPT); }});
    return v;
}

// Case 3 (security's suggestion 2026-11-10, defence in depth): the payload digests that already bind the tx's prevouts
// (or the tx itself), so they don't replay across networks today; the shared genesis helper covers them too.
URX13Set URX13BoundDigests()
{
    const CTransaction tx{CMutableTransaction()};
    const std::vector<uint64_t> vUnits{100};
    URX13Set v;
    v.push_back({"BillDiscountSigHash", [tx] { return BillDiscountSigHash(tx, URX13_ID, uint256()); }});
    v.push_back({"BillDiscountSellerSigHash", [tx] {
        return BillDiscountSellerSigHash(BillDiscountSigHash(tx, URX13_ID, uint256()), BillEndorsement()); }});
    v.push_back({"BillRecourseSigHash", [tx] { return BillRecourseSigHash(tx, URX13_ID); }});
    v.push_back({"BillHRetireNotesSigHash",
                 [tx] { return BillHRetireNotesSigHash(tx, URX13_ID); }});
    v.push_back({"BillHRetireEscrowSigHash",
                 [tx] { return BillHRetireEscrowSigHash(tx, URX13_ID); }});
    v.push_back({"DepositOriginateSigHash",
                 [tx] { return DepositOriginateSigHash(tx, uint256()); }});   // Stage 0 C1
    v.push_back({"NoteMintSigHash", [tx] { return NoteMintSigHash(tx, uint256()); }});
    v.push_back({"NoteLockSigHash", [tx] { return NoteLockSigHash(tx, uint256()); }});
    v.push_back({"NoteUnlockSigHash", [tx] { return NoteUnlockSigHash(tx, uint256()); }});
    v.push_back({"NoteSwapSigHash", [tx] { return NoteSwapSigHash(tx); }});
    v.push_back({"PoolCreateSigHash", [tx] { return PoolCreateSigHash(tx, uint256()); }});
    v.push_back({"PoolAddLiqSigHash", [tx] { return PoolAddLiqSigHash(tx); }});
    v.push_back({"PoolRemoveLiqSigHash", [tx] { return PoolRemoveLiqSigHash(tx); }});
    v.push_back({"PoolSwapSigHash", [tx] { return PoolSwapSigHash(tx); }});
    v.push_back({"PoolRetireSigHash", [tx] { return PoolRetireSigHash(tx, uint256()); }});
    v.push_back({"SettleExchangeSigHash", [tx] { return SettleExchangeSigHash(tx, uint256()); }});
    v.push_back({"SettleNetSigHash", [tx] { return SettleNetSigHash(tx, uint256()); }});
    v.push_back({"TokenKeysetSigHash", [tx] { return TokenKeysetSigHash(tx, uint256()); }});
    v.push_back({"TokenPostSigHash", [tx] { return TokenPostSigHash(tx); }});
    v.push_back({"IssuedSigHash", [tx] { return IssuedSigHash(tx); }});
    // S1X-11: the reserve-proof challenge and the proof-set hash carry the network too.
    v.push_back({"HouseAttestChallenge", [] { return HouseAttestChallenge(URX13_ID, 100, URX13_HP, COutPoint(URX13_HO, 1)); }});
    v.push_back({"HouseAttestProofSetHash", [] { return HouseAttestProofSetHash({}); }});
    return v;
}

const std::vector<std::string>& URX13Networks()
{
    static const std::vector<std::string> v = {CBaseChainParams::MAIN, CBaseChainParams::EASYNET,
                                               CBaseChainParams::BETA, CBaseChainParams::REGTEST};
    return v;
}

void URX13Check(const URX13Set& vSet, const std::string& strWhich)
{
    const std::string strWas = Params().NetworkIDString();
    const std::vector<std::string>& vNet = URX13Networks();
    std::vector<uint256> vGenesis;
    std::vector<std::vector<uint256>> vDigest;   // [network][digest]
    for (const std::string& strNet : vNet) {
        SelectParams(strNet);
        vGenesis.push_back(Params().GetConsensus().hashGenesisBlock);
        std::vector<uint256> d;
        for (const auto& e : vSet)
            d.push_back(e.second());
        vDigest.push_back(d);
    }
    SelectParams(strWas);

    // The fix can only work if the four genesis hashes differ (chainparams.cpp asserts each one).
    for (size_t a = 0; a < vNet.size(); a++)
        for (size_t b = a + 1; b < vNet.size(); b++)
            BOOST_REQUIRE_MESSAGE(vGenesis[a] != vGenesis[b], "UR-ext-13 setup: " + vNet[a] + " and " + vNet[b] +
                                  " share a genesis hash, so a genesis tag can't tell them apart");

    for (size_t i = 0; i < vSet.size(); i++) {
        std::string strSame;
        for (size_t a = 0; a < vNet.size(); a++)
            for (size_t b = a + 1; b < vNet.size(); b++)
                if (vDigest[a][i] == vDigest[b][i])
                    strSame += " " + vNet[a] + "=" + vNet[b];
        BOOST_CHECK_MESSAGE(strSame.empty(), "UR-ext-13 (" + strWhich + "): " + vSet[i].first +
                            " is the same digest on" + strSame + " - a signature made on one verifies on the other");
    }
}
} // namespace

BOOST_AUTO_TEST_CASE(ur_ext_13_house_sighashes_bind_the_network)
{
    URX13Check(URX13HouseDigests(), "a house op, item 9 as signed off");
}

BOOST_AUTO_TEST_CASE(ur_ext_13_other_payload_sighashes_bind_the_network)
{
    URX13Check(URX13OtherDigests(), "the widening, Michael's yes 2026-11-11");
}

BOOST_AUTO_TEST_CASE(ur_ext_13_prevout_bound_sighashes_bind_the_network)
{
    URX13Check(URX13BoundDigests(), "prevout-bound, defence in depth, with the widening");
}

// UR-ext-12 precision 2 (design 2026-11-10, security's conditions 4-5): an episode ends when its last protest is paid
// with the house not suspended, or at the recovery that ends the suspension it was paid in, whichever comes last. The
// 180-day spacing counts from that end; 0 = no earlier episode, so no spacing check (not "height 0").
BOOST_AUTO_TEST_CASE(ur_ext_12_precision2_spacing_from_the_end)
{
    CHouse house = MakeGuardHouse();
    BOOST_CHECK_EQUAL(house.nEpisodeEndHeight, 0u);

    // Condition 4: no earlier episode, no check - even a protest at block 1, or after old protests and recoveries whose
    // heights are leftovers (they are not ends).
    {
        CHouse h = house;
        HouseProtestEpisodeStart(h, 1);
        BOOST_CHECK_EQUAL(h.nNoCureHeight, 0u);
        CHouse h2 = house;
        h2.nProtestHeight = 500;
        h2.nDeferEndedHeight = 600;
        HouseProtestEpisodeStart(h2, 700);
        BOOST_CHECK_EQUAL(h2.nNoCureHeight, 0u);
    }

    // A discharge that leaves a protest open does not end the episode.
    {
        CHouse h = house;
        h.nProtestOpen = 1;
        HouseDischargeMaybeEndsEpisode(h, 900);
        BOOST_CHECK_EQUAL(h.nEpisodeEndHeight, 0u);
    }
    // The last one, with the house not suspended, does.
    {
        CHouse h = house;
        h.nProtestOpen = 0;
        HouseDischargeMaybeEndsEpisode(h, 900);
        BOOST_CHECK_EQUAL(h.nEpisodeEndHeight, 900u);
        // A later episode's end replaces it.
        HouseDischargeMaybeEndsEpisode(h, 40000);
        BOOST_CHECK_EQUAL(h.nEpisodeEndHeight, 40000u);
    }
    // Paid while suspended: the episode is not over (queued demands can't protest a suspended house). The recovery
    // ATTEST ends it (validation.cpp; covered by the gate).
    {
        CHouse h = house;
        h.nProtestOpen = 0;
        h.nDeferInvokedHeight = 850;
        HouseDischargeMaybeEndsEpisode(h, 900);
        BOOST_CHECK_EQUAL(h.nEpisodeEndHeight, 0u);
    }

    // The end, not the start: an episode that started at 1000 and ended at 2000 gives no cure to a protest 180 days
    // after the start, and one to a protest 180 days after the end.
    {
        CHouse h = house;
        h.nProtestHeight = 1000;
        h.nEpisodeEndHeight = 2000;
        CHouse a = h;
        HouseProtestEpisodeStart(a, 1000 + HOUSE_CURE_SPACING_BLOCKS);
        BOOST_CHECK_EQUAL(a.nNoCureHeight, 1000u + HOUSE_CURE_SPACING_BLOCKS + 1);   // R5-4: the next block
        CHouse b = h;
        HouseProtestEpisodeStart(b, 2000 + HOUSE_CURE_SPACING_BLOCKS - 1);
        BOOST_CHECK_EQUAL(b.nNoCureHeight, 2000u + HOUSE_CURE_SPACING_BLOCKS);   // R5-4: the next block
        CHouse c = h;
        HouseProtestEpisodeStart(c, 2000 + HOUSE_CURE_SPACING_BLOCKS);
        BOOST_CHECK_EQUAL(c.nNoCureHeight, 0u);
    }

    // The field round-trips, last in the v15 tail (then v17's token list, 1 byte when empty, the v18 and v19 counts and
    // the v20 lapse).
    {
        CHouse h = house;
        h.nEpisodeEndHeight = 0x01020304;
        CDataStream ss(SER_DISK, CLIENT_VERSION);
        ss << h;
        // Little-endian, the v15 tail's last four bytes; then the v17 empty token list (1 byte), the v18
        // token-choice counts (2 x u32, GU-1), the v19 claim counts (2 x u32, R5-9) and the v20 lapse (u32).
        static const size_t V17_V18_TAIL = 1 + 2 * sizeof(uint32_t) + 2 * sizeof(uint32_t) + sizeof(uint32_t);
        BOOST_REQUIRE(ss.size() >= 4 + V17_V18_TAIL);
        BOOST_CHECK_EQUAL((uint8_t)ss[ss.size() - V17_V18_TAIL], 0x00);   // v17: the empty token list
        BOOST_CHECK_EQUAL((uint8_t)ss[ss.size() - V17_V18_TAIL - 4], 0x04);
        BOOST_CHECK_EQUAL((uint8_t)ss[ss.size() - V17_V18_TAIL - 1], 0x01);
        CHouse back;
        ss >> back;
        BOOST_CHECK_EQUAL(back.nEpisodeEndHeight, 0x01020304u);
    }
}

// UR-ext-12 precision 2's episode-end record ('N') went with refactor step 3: the block's undo record restores the house
// record's before-image, nEpisodeEndHeight included (sidedb_undo_tests house_undo_record).

// MM-1 switch-on (security 11-11): the public networks require standard transactions, whichever one a build runs (one
// public network per build, so a gate on a build sees only its own: this covers all four). Regtest stays non-strict for
// the gates (FB_STD=1 runs them strict); beta is dead for our stack and keeps BitAssets' setting.
BOOST_AUTO_TEST_CASE(mm1_public_networks_require_standard)
{
    BOOST_CHECK(CreateChainParams(CBaseChainParams::MAIN)->RequireStandard());
    BOOST_CHECK(CreateChainParams(CBaseChainParams::EASYNET)->RequireStandard());
    BOOST_CHECK(!CreateChainParams(CBaseChainParams::REGTEST)->RequireStandard());
    BOOST_CHECK(!CreateChainParams(CBaseChainParams::BETA)->RequireStandard());
}

// MM-1 (security 11-11): a FreeBank family-script output is standard only where consensus tags it. The escrow script is
// <house id> OP_DROP OP_TRUE: untagged, it is an anyone-can-spend coin the payer may take for escrow (SA-N4's trap).
BOOST_AUTO_TEST_CASE(mm1_untagged_family_output_is_nonstandard)
{
    const uint256 houseID = uint256S("aa11");
    const CScript scriptEscrow = HouseEscrowScript(houseID);
    const CScript scriptPlain = GetScriptForDestination(CKeyID(uint160(std::vector<unsigned char>(20, 0x11))));
    std::string reason;

    // TOPUP posts its escrow at vout[0], which consensus tags: standard.
    CMutableTransaction topup;
    topup.nVersion = TRANSACTION_HOUSE_VERSION;
    topup.nHouseOp = HOUSE_OP_TOPUP;
    topup.vin.push_back(CTxIn(COutPoint(uint256S("01"), 0)));
    topup.vout.push_back(CTxOut(COIN, scriptEscrow));
    topup.vout.push_back(CTxOut(COIN, scriptPlain));
    BOOST_CHECK_MESSAGE(IsStandardTx(CTransaction(topup), reason, true), "TOPUP refused: " + reason);
    BOOST_CHECK_MESSAGE(AreFreeBankOutputsStandard(CTransaction(topup), reason), "a tagged TOPUP escrow was refused: " + reason);

    // The same script at a position consensus doesn't tag: refused (after the inputs are known, MM1-R1).
    CMutableTransaction stray = topup;
    std::swap(stray.vout[0], stray.vout[1]);
    BOOST_CHECK(!AreFreeBankOutputsStandard(CTransaction(stray), reason));
    BOOST_CHECK_EQUAL(reason, "freebank-untagged-family-output");

    // In a plain tx: refused.
    CMutableTransaction plain;
    plain.nVersion = 2;
    plain.vin.push_back(CTxIn(COutPoint(uint256S("02"), 0)));
    plain.vout.push_back(CTxOut(COIN, scriptEscrow));
    BOOST_CHECK(!AreFreeBankOutputsStandard(CTransaction(plain), reason));
    BOOST_CHECK_EQUAL(reason, "freebank-untagged-family-output");

    // MM1-R2: a family script must carry its OWN family's tag - B3 custody (a note script) or a token pool script where
    // consensus tags house escrow is refused.
    CMutableTransaction wrong = topup;
    wrong.vout[0].scriptPubKey = NotePreAuthScript(std::vector<unsigned char>(33, 0x02));
    BOOST_CHECK(!AreFreeBankOutputsStandard(CTransaction(wrong), reason));
    BOOST_CHECK_EQUAL(reason, "freebank-untagged-family-output");
    wrong.vout[0].scriptPubKey = TokenPoolScript(uint256S("bb22"));
    BOOST_CHECK(!AreFreeBankOutputsStandard(CTransaction(wrong), reason));
    BOOST_CHECK_EQUAL(reason, "freebank-untagged-family-output");
    // House, bill and pool escrow are one shape, told apart by tag only: a pool-escrow script where consensus tags
    // house escrow is that shape with an escrow tag, so standard (consensus governs which escrow it is).
    wrong.vout[0].scriptPubKey = PoolEscrowScript(7);
    BOOST_CHECK_MESSAGE(AreFreeBankOutputsStandard(CTransaction(wrong), reason), "escrow shape with an escrow tag: " + reason);

    // Data outputs: one, or two only when one is a withdrawal's sidechain object (multi-op-return otherwise).
    CMutableTransaction data = plain;
    data.vout.clear();
    data.vout.push_back(CTxOut(0, CScript() << OP_RETURN << std::vector<unsigned char>(10, 0x01)));
    data.vout.push_back(CTxOut(0, CScript() << OP_RETURN << std::vector<unsigned char>(10, 0x02)));
    data.vout.push_back(CTxOut(COIN, scriptPlain));
    BOOST_CHECK(!IsStandardTx(CTransaction(data), reason, true));
    BOOST_CHECK_EQUAL(reason, "multi-op-return");
}

// MM1-R1 (security 11-11): the worst case of the tag step - a bill op with a large payload and thousands of outputs.
// It runs only after the inputs exist (ATMP), so this measures what a tx with real inputs can cost; logged, not asserted.
BOOST_AUTO_TEST_CASE(mm1_tag_step_worst_case_time)
{
    // IsStandardTx refuses a FreeBank tx with more than MAX_STANDARD_FREEBANK_OUTPUTS outputs before the tag step runs.
    const CScript scriptPlain = GetScriptForDestination(CKeyID(uint160(std::vector<unsigned char>(20, 0x12))));
    {
        CMutableTransaction m;
        m.nVersion = TRANSACTION_NOTE_VERSION;
        m.nNoteOp = NOTE_OP_TRANSFER;
        m.vin.push_back(CTxIn(COutPoint(uint256S("04"), 0)));
        for (unsigned int i = 0; i <= MAX_STANDARD_FREEBANK_OUTPUTS; i++)
            m.vout.push_back(CTxOut(1000, scriptPlain));
        std::string reason;
        BOOST_CHECK(!IsStandardTx(CTransaction(m), reason, true));
        BOOST_CHECK_EQUAL(reason, "freebank-too-many-outputs");
        m.vout.pop_back();
        BOOST_CHECK_MESSAGE(IsStandardTx(CTransaction(m), reason, true), "at the cap: " + reason);
    }

    // The worst a standard tx can cost: a bill DISCOUNT at the output cap whose payload decodes in full each time (100
    // units, 64 reserve proofs, 64 approver sigs), then the same at 9,000 outputs (over both caps) to show the growth.
    BillDiscount d;
    d.nBillID = 1; d.nHouseID = 1; d.amountPrice = 100; d.amountFace = 100; d.nNoteOutputs = 100;
    d.vUnits.assign(100, 1);
    d.vchCustodyPubKey.assign(33, 0x02);
    for (int i = 0; i < (int)MAX_ATTEST_PROOFS; i++) {
        AttestProof pr;
        pr.outpoint = COutPoint(uint256S("05"), i);
        pr.vchPubKey.assign(33, 0x02);
        pr.vchSig.assign(72, 0x30);
        d.vReserveProofs.push_back(pr);
        d.vApproverIndex.push_back(i);
        d.vApproverSig.push_back(std::vector<unsigned char>(72, 0x30));
    }
    d.vchSellerSig.assign(72, 0x30);
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << d;
    for (const unsigned int nOut : {MAX_STANDARD_FREEBANK_OUTPUTS, 9000u}) {
        CMutableTransaction m;
        m.nVersion = TRANSACTION_BILL_VERSION;
        m.nBillOp = BILL_OP_DISCOUNT;
        m.vchBillPayload.assign(ss.begin(), ss.end());
        m.vin.push_back(CTxIn(COutPoint(uint256S("03"), 0)));
        for (unsigned int i = 0; i < nOut; i++)
            m.vout.push_back(CTxOut(1000, scriptPlain));
        const CTransaction tx(m);
        std::string reason;
        const int64_t t0 = GetTimeMicros();
        AreFreeBankOutputsStandard(tx, reason);
        const int64_t dt = GetTimeMicros() - t0;
        BOOST_TEST_MESSAGE("MM1-R1: the tag step on " << tx.vout.size() << " outputs and a " << ss.size()
                           << "-byte DISCOUNT payload (" << GetTransactionWeight(tx) / 4 << " vbytes) took " << dt << " us");
        BOOST_CHECK(dt >= 0);
    }
}


// ===========================================================================
// testing (2026-11-20): S2X-6 (Gemini 4 on s2 at v1.2.2; security: Medium; D-2026-11-20-2 rule 1, "A house can't wind
// down while it owes a swap shortfall claim (one paid in the last 90 days)"). WINDDOWN checks GetHouseLiabilities
// (minted + deposits + pending swaps), which leaves out the failed-swap shortfalls the house paid below its bid. A solo
// house's pledge unlocks at the WINDDOWN height (no tail), so a house can pay a swap short, wind down, and take its
// pledge before the holder's claim (which the waterfall pays only from a FAILED house) can reach it. The residual
// settle already waits for live shortfalls (bad-house-settle-swaps-outstanding).
// For a multi-partner house and a solo house, each with a valid partner signature: (1) control, no shortfall: WINDDOWN
// accepted; (2) a 2,000 mg shortfall paid the block before: WINDDOWN refused; (3) the same shortfall paid just past the
// 90-day lapse: WINDDOWN accepted (the rule bites only while the claim lives). (2) FAILS on master 457a538.
// ===========================================================================
BOOST_AUTO_TEST_CASE(s2x_6_winddown_refused_while_a_swap_shortfall_is_live)
{
    const int H = 20000;
    const int64_t nLapse = (int64_t)Params().GetConsensus().GramAt(H).nShortfallLapseSecs / 600;   // as the settle reads it
    BOOST_REQUIRE(nLapse > 0 && ClockAtHeight(H).Value() - nLapse - 1 > 0);
    struct Case { const char* name; int64_t nPaidClock; bool fRefuse; };
    const Case cases[] = {{"control, no shortfall", -1, false},
                          {"a shortfall paid the block before", ClockAtHeight(H - 1).Value(), true},
                          {"a shortfall paid just past the 90-day lapse", ClockAtHeight(H).Value() - nLapse - 1, false}};
    for (const uint8_t nTier : {(uint8_t)HOUSE_TIER_MULTI_PARTNER, (uint8_t)HOUSE_TIER_BONDED_SOLO}) {
        const std::string strTier = nTier == HOUSE_TIER_MULTI_PARTNER ? "multi-partner" : "solo";
        for (const Case& c : cases) {
            CKey keyPartner; keyPartner.MakeNewKey(true);
            const CPubKey pubPartner = keyPartner.GetPubKey();
            CHouse house = MakeGuardHouse();
            house.nTier = nTier;
            if (nTier != HOUSE_TIER_MULTI_PARTNER)
                house.vPartner.Truncate(1);                                    // one issuer
            house.vPartner.Edit(0).vchPubKey = std::vector<unsigned char>(pubPartner.begin(), pubPartner.end());
            house.nLastAttestHeight = H;                                     // fresh: effectively Open at H
            BOOST_REQUIRE_EQUAL(HouseEffectiveStatus(house, H), HOUSE_STATUS_OPEN);
            BOOST_REQUIRE_EQUAL(house.nMintedUnits, 0u);
            BOOST_REQUIRE_EQUAL(house.nDepositUnits, 0u);

            CUnitsView units(nullptr);
            if (c.nPaidClock >= 0) {
                CShortfallLedger led;
                led.vEntry.push_back(std::make_pair(c.nPaidClock, (uint64_t)2000));
                units.Put(ShortfallLedgerKey(house.nHouseID), led);
            }
            ReadViewScope scope(&units);
            BOOST_REQUIRE_EQUAL(HousePendingSwapUnitsForChecks(ReadView::BlockStart, house.nHouseID), 0u);
            const bool fLive = HouseLiveShortfallMgForChecks(ReadView::BlockStart, house.nHouseID, ClockAtHeight(H).Value(), nLapse) != 0;
            BOOST_REQUIRE_EQUAL(fLive, c.fRefuse);                          // the case is what it says

            HouseWinddown wd;
            wd.nHouseID = house.nHouseID;
            CMutableTransaction mtx;
            mtx.nVersion = TRANSACTION_HOUSE_VERSION;
            mtx.nHouseOp = HOUSE_OP_WINDDOWN;
            mtx.vin.push_back(CTxIn(COutPoint(uint256S("01"), 0)));
            mtx.vout.push_back(CTxOut(1 * COIN, GetScriptForDestination(CKeyID())));
            wd.vApproverIndex.push_back(0);
            std::vector<unsigned char> vchSig;
            { CDataStream s0(SER_NETWORK, PROTOCOL_VERSION); s0 << wd; mtx.vchHousePayload.assign(s0.begin(), s0.end()); }   // Stage 0 C1: sign the finished tx
            BOOST_REQUIRE(keyPartner.Sign(HouseWinddownSigHash(CTransaction(mtx), house.houseID), vchSig));
            wd.vApproverSig.push_back(vchSig);
            CDataStream ss(SER_NETWORK, PROTOCOL_VERSION); ss << wd;
            mtx.vchHousePayload = std::vector<unsigned char>(ss.begin(), ss.end());

            auto fnGetHouse = [&](uint32_t id, CHouse& out) { if (id == house.nHouseID) { out = house; return true; } return false; };
            auto fnNoCoin = [](const COutPoint&, Coin&) { return false; };
            CValidationState state; CHouse houseOut;
            const bool fOk = CheckHouseOperation(CTransaction(mtx), state, H, fnGetHouse, GuardNoHash, GuardNoClass,
                                                 fnNoCoin, GuardNoBlock, houseOut, OpPath::BLOCK);
            if (c.fRefuse) {
                BOOST_CHECK_MESSAGE(!fOk, "S2X-6 (" + strTier + ", " + c.name + "): WINDDOWN was accepted while the house "
                                          "owes a live swap shortfall claim (status after: " +
                                          std::to_string((int)houseOut.status) + ")");
                if (!fOk)
                    BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-house-winddown-shortfall");
            } else {
                BOOST_CHECK_MESSAGE(fOk, "S2X-6 control (" + strTier + ", " + c.name + "): WINDDOWN was refused: " +
                                         state.GetRejectReason());
                if (fOk)
                    BOOST_CHECK_EQUAL(houseOut.status, HOUSE_STATUS_WOUNDDOWN);
            }
        }
    }
}

// ===========================================================================
// testing (2026-12-02): S1X-68 (s1 Claude max run 7 on v1.2.8; security 11-29: Low, consensus).
// WINDDOWN doesn't require an empty loan book. CLOSE refuses while nLoanBookFace != 0 (bad-house-close-book-open: "once
// closed, ops 10/11 refuse, so a bill left in the book would be stuck for good"), but WINDDOWN checks only the status,
// GetHouseLiabilities (minted + deposits + pending swaps), a live swap shortfall and the approvers. So an Open house still
// holding discounted bills can wind down, and its partners' pledges start to unlock (a solo house's at once) with bills in
// the book. The fix (OPEN.md, security): "check nLoanBookFace as CLOSE does"; consensus, so Michael's yes before it is
// built. For a multi-partner house and a solo house, each with a valid partner signature: (1) control, an empty book:
// WINDDOWN accepted; (2) 1 mg in the book; (3) 250,000 mg in the book: WINDDOWN refused, for a reason none of WINDDOWN's
// existing checks gives (the reject string is the fix's to choose). (2) and (3) FAIL on master 8ae5976e.
// ===========================================================================
BOOST_AUTO_TEST_CASE(s1x_68_winddown_refused_while_the_loan_book_is_open)
{
    const int H = 20000;
    struct Case { const char* name; uint64_t nBookMg; bool fRefuse; };
    const Case cases[] = {{"control, an empty loan book", 0, false},
                          {"1 mg in the loan book", 1, true},
                          {"250,000 mg in the loan book", 250000, true}};
    // WINDDOWN's existing refusals: a refusal for any of these would be the test's setup, not the loan book.
    const char* const pszExisting[] = {"bad-house-winddown-payload", "bad-house-unknown", "bad-house-winddown-closed",
                                       "bad-house-winddown-liabilities", "bad-house-winddown-shortfall",
                                       "bad-house-winddown-approver"};
    for (const uint8_t nTier : {(uint8_t)HOUSE_TIER_MULTI_PARTNER, (uint8_t)HOUSE_TIER_BONDED_SOLO}) {
        const std::string strTier = nTier == HOUSE_TIER_MULTI_PARTNER ? "multi-partner" : "solo";
        for (const Case& c : cases) {
            CKey keyPartner; keyPartner.MakeNewKey(true);
            const CPubKey pubPartner = keyPartner.GetPubKey();
            CHouse house = MakeGuardHouse();
            house.nTier = nTier;
            if (nTier != HOUSE_TIER_MULTI_PARTNER)
                house.vPartner.Truncate(1);                                    // one issuer
            house.vPartner.Edit(0).vchPubKey = std::vector<unsigned char>(pubPartner.begin(), pubPartner.end());
            house.nLastAttestHeight = H;                                     // fresh: effectively Open at H
            house.nLoanBookFace = c.nBookMg;                                 // the house holds discounted bills of this face
            BOOST_REQUIRE_EQUAL(HouseEffectiveStatus(house, H), HOUSE_STATUS_OPEN);
            BOOST_REQUIRE_EQUAL(house.nMintedUnits, 0u);                     // no liabilities (GetHouseLiabilities' parts;
            BOOST_REQUIRE_EQUAL(house.nDepositUnits, 0u);                    // pending swaps below): only the book differs

            CUnitsView units(nullptr);                                       // no swap shortfall, nothing pending
            ReadViewScope scope(&units);
            BOOST_REQUIRE_EQUAL(HousePendingSwapUnitsForChecks(ReadView::BlockStart, house.nHouseID), 0u);

            HouseWinddown wd;
            wd.nHouseID = house.nHouseID;
            CMutableTransaction mtx;
            mtx.nVersion = TRANSACTION_HOUSE_VERSION;
            mtx.nHouseOp = HOUSE_OP_WINDDOWN;
            mtx.vin.push_back(CTxIn(COutPoint(uint256S("01"), 0)));
            mtx.vout.push_back(CTxOut(1 * COIN, GetScriptForDestination(CKeyID())));
            wd.vApproverIndex.push_back(0);
            std::vector<unsigned char> vchSig;
            { CDataStream s0(SER_NETWORK, PROTOCOL_VERSION); s0 << wd; mtx.vchHousePayload.assign(s0.begin(), s0.end()); }   // sign the finished tx
            BOOST_REQUIRE(keyPartner.Sign(HouseWinddownSigHash(CTransaction(mtx), house.houseID), vchSig));
            wd.vApproverSig.push_back(vchSig);
            CDataStream ss(SER_NETWORK, PROTOCOL_VERSION); ss << wd;
            mtx.vchHousePayload = std::vector<unsigned char>(ss.begin(), ss.end());

            auto fnGetHouse = [&](uint32_t id, CHouse& out) { if (id == house.nHouseID) { out = house; return true; } return false; };
            auto fnNoCoin = [](const COutPoint&, Coin&) { return false; };
            CValidationState state; CHouse houseOut;
            const bool fOk = CheckHouseOperation(CTransaction(mtx), state, H, fnGetHouse, GuardNoHash, GuardNoClass,
                                                 fnNoCoin, GuardNoBlock, houseOut, OpPath::BLOCK);
            if (c.fRefuse) {
                BOOST_CHECK_MESSAGE(!fOk, "S1X-68 (" + strTier + ", " + c.name + "): WINDDOWN was accepted while the house "
                                          "holds bills (status after: " + std::to_string((int)houseOut.status) + ")");
                if (!fOk) {
                    const std::string strWhy = state.GetRejectReason();
                    for (const char* psz : pszExisting)
                        BOOST_CHECK_MESSAGE(strWhy.compare(0, strlen(psz), psz) != 0,
                                            "S1X-68 (" + strTier + ", " + c.name + "): refused by an existing check (" +
                                            strWhy + "), not for the loan book");
                }
            } else {
                BOOST_CHECK_MESSAGE(fOk, "S1X-68 control (" + strTier + ", " + c.name + "): WINDDOWN was refused: " +
                                         state.GetRejectReason());
                if (fOk)
                    BOOST_CHECK_EQUAL(houseOut.status, HOUSE_STATUS_WOUNDDOWN);
            }
        }
    }
}

// S1X-6, RECLAIM (security 11-23: Medium; the MINT cases are in note_tests). A tail partner may take
// its pledge only while the house's capital still covers notes and deposits (bad-house-reclaim-cap, CapitalCapUnits).
// A live swap shortfall is still owed at failure (MaterializeInsolvency counts it), so it must use the room as pending
// swaps do. Capital capacity set to 100,000 mg (the test hook), 90,000 minted: (a) control, nothing owed: the cap passes
// (the placeholder signature fails after it); (b) 10,001 pending in swaps: refused at the cap (the rule as built);
// (c) a live 20,000 mg shortfall paid the block before: refused at the cap; (d) the same paid just past the 90-day
// lapse: the cap passes. (c) FAILS on master 4686200.
BOOST_AUTO_TEST_CASE(s1x_6_reclaim_counts_a_live_shortfall_against_the_capital)
{
    const int H = 20000;
    const int64_t nLapse = (int64_t)Params().GetConsensus().GramAt(H).nShortfallLapseSecs / 600;
    BOOST_REQUIRE(nLapse > 0 && ClockAtHeight(H).Value() - nLapse - 1 > 0);
    struct Case { const char* name; uint64_t nPending; int64_t nPaidClock; bool fRefuse; };
    const Case cases[] = {{"control, nothing owed", 0, -1, false},
                          {"10,001 pending in swaps (reference)", 10001, -1, true},
                          {"a live shortfall paid the block before", 0, ClockAtHeight(H - 1).Value(), true},
                          {"the shortfall paid just past the lapse", 0, ClockAtHeight(H).Value() - nLapse - 1, false}};
    const auto fnPrev = g_fnCapitalForChecksTestOverride;
    g_fnCapitalForChecksTestOverride = [](const CHouse&, int, CHouseCapital& cap) {
        cap.nEscrowMg = cap.nCapacityMg = 100000;
        cap.nTillMg = 100 * 100000;
    };
    for (const Case& c : cases) {
        CHouse house = MakeGuardHouse();
        house.nLastAttestHeight = H;                                     // fresh: effectively Open at H
        house.nMintedUnits = 90000;
        BOOST_REQUIRE_EQUAL(HouseEffectiveStatus(house, H), HOUSE_STATUS_OPEN);
        CUnitsView units(nullptr);
        if (c.nPending)
            units.Put(SwapPendingKey(house.nHouseID), c.nPending);
        if (c.nPaidClock >= 0) {
            CShortfallLedger led;
            led.vEntry.push_back(std::make_pair(c.nPaidClock, (uint64_t)20000));
            units.Put(ShortfallLedgerKey(house.nHouseID), led);
        }
        ReadViewScope scope(&units);

        auto fnGetHouse = [&](uint32_t id, CHouse& out) { if (id == house.nHouseID) { out = house; return true; } return false; };
        auto fnGetCoin = [&](const COutPoint& o, Coin& coin) {
            if (o == COutPoint(uint256S("a1"), 0)) { coin = GuardEscrowCoin(house.nHouseID, HOUSE_MIN_PLEDGE); return true; }
            return false;
        };
        CMutableTransaction mtx = MakeReclaimTx(house.nHouseID, 1, COutPoint(uint256S("a1"), 0), &house.houseID);
        CValidationState state; CHouse houseOut;
        CheckHouseOperation(CTransaction(mtx), state, H, fnGetHouse, GuardNoHash, GuardNoClass, fnGetCoin, GuardNoBlock,
                            houseOut, OpPath::BLOCK);
        const std::string strReason = state.GetRejectReason();
        if (c.fRefuse)
            BOOST_CHECK_MESSAGE(strReason == "bad-house-reclaim-cap", std::string("S1X-6 RECLAIM (") + c.name + "): the "
                                "tail partner's pledge left a house whose capital covers 90,000 minted only if what it "
                                "still owes is ignored (went on to: " + (strReason.empty() ? std::string("accepted") : strReason) + ")");
        else
            // Stage 0 rule A: the partner's signature comes first now, so the case signs; nothing owed, the RECLAIM passes
            BOOST_CHECK_MESSAGE(strReason.empty(), std::string("S1X-6 RECLAIM control (") + c.name +
                                "): want the signed RECLAIM to pass the cap, got " + strReason);
    }
    g_fnCapitalForChecksTestOverride = fnPrev;
}

// UF4-1, case 5 (security 11-23). A suspended house stays alive only by attesting: it turns
// Insolvent, by height alone, when its silence clock runs out (CheckSilenceClock above). Its ATTEST sent in the last
// block before that height is valid at the house's own tip, and every peer already one block on refuses it as
// bad-house-attest-closed. At ban score 100 each of those peers bans the house's node, at the moment its attestation
// matters most. On the mempool path the refusal must score 0, as attest-future/-stale/-monotone/-priors already do.
BOOST_AUTO_TEST_CASE(uf4_1_deferred_house_attest_at_its_silence_deadline_bans_no_peer)
{
    CHouse house;
    house.nHouseID = 1;
    house.houseID = uint256S("f00d");
    house.nTier = HOUSE_TIER_MULTI_PARTNER;
    house.nThresholdM = 1;
    house.status = HOUSE_STATUS_OPEN;
    house.nRegisteredHeight = 1000;
    house.nStressSinceHeight = 1100;
    house.nDeferInvokedHeight = 1200;
    house.nDeferActivations = 1;
    house.nDeferLastActivation = 1200;
    house.nLastAttestHeight = 1195;
    // RULE-A S4: the status follows the priors and the approvers, so the ATTEST carries the house's priors and its
    // partner's approval, and the status is the first check it fails.
    CKey key; key.MakeNewKey(true);
    const CPubKey pub = key.GetPubKey();
    HousePartner pt;
    pt.vchPubKey = std::vector<unsigned char>(pub.begin(), pub.end());
    pt.amountPledge = HOUSE_MIN_PLEDGE;
    pt.status = HOUSE_PARTNER_ACTIVE;
    house.vPartner.Add(pt);

    const uint32_t nInsolvent = HouseDeferSilenceInsolventHeight(house);
    BOOST_REQUIRE(nInsolvent > 1200);
    BOOST_REQUIRE_EQUAL(HouseEffectiveStatus(house, (int)nInsolvent - 1), HOUSE_STATUS_DEFERRED);
    BOOST_REQUIRE_EQUAL(HouseEffectiveStatus(house, (int)nInsolvent), HOUSE_STATUS_INSOLVENT);

    HouseAttest att;
    att.nHouseID = 1;
    att.nSchemaVersion = 1;
    att.nAsOfHeight = nInsolvent - 2;
    att.nPrevLastAttestHeight = house.nLastAttestHeight;
    att.nPrevStressSince = house.nStressSinceHeight;
    att.amountPrevReserves = house.amountLastAttestReserves;
    att.nPrevDeferInvokedHeight = house.nDeferInvokedHeight;
    att.nPrevDeferRenewals = house.nDeferRenewals;
    att.nPrevDeferCumBlocks = house.nDeferCumBlocks;
    att.nPrevDeferEndedHeight = house.nDeferEndedHeight;
    att.nPrevCureLeft = house.nCureLeft;
    att.nPrevEpisodeDeferBlocks = house.nEpisodeDeferBlocks;
    att.nPrevEpisodeFloorUsed = house.fEpisodeFloorUsed;
    att.nPrevDeferInEpisode = house.fDeferInEpisode;
    att.amountReserves = 50000;
    AttestProof proof;
    proof.outpoint = COutPoint(uint256S("d1"), 0);
    proof.vchPubKey = std::vector<unsigned char>(pub.begin(), pub.end());
    proof.vchSig = std::vector<unsigned char>(70, 0x30);
    att.vProofs.push_back(proof);
    att.vApproverIndex.push_back(0);
    CMutableTransaction mtx = MakeAttestTx(att);
    std::vector<unsigned char> vchApproval;
    BOOST_REQUIRE(key.Sign(HouseAttestSigHash(CTransaction(mtx), house.houseID), vchApproval));
    att.vApproverSig.push_back(vchApproval);
    {
        CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
        ss << att;
        mtx.vchHousePayload.assign(ss.begin(), ss.end());
    }

    auto fnGetHouse = [&](uint32_t id, CHouse& out) { if (id == 1) { out = house; return true; } return false; };
    auto fnNoCoin = [](const COutPoint&, Coin&) { return false; };
    auto verdict = [&](int nHeight, bool fMempool, int& nDoS) {
        CValidationState state; CHouse houseOut;
        BOOST_CHECK(!CheckHouseOperation(CTransaction(mtx), state, nHeight, fnGetHouse, GuardNoHash, GuardNoClass,
                                         fnNoCoin, GuardNoBlock, houseOut, fMempool ? OpPath::ATMP : OpPath::BLOCK));
        nDoS = 0;
        state.IsInvalid(nDoS);
        return state.GetRejectReason();
    };
    int nDoS = 0;
    // The house's own tip: still Deferred, so the status gate passes (a later gate refuses the junk proof).
    BOOST_CHECK(verdict((int)nInsolvent - 1, true, nDoS) != "bad-house-attest-closed");
    // A peer one block on.
    BOOST_CHECK_EQUAL(verdict((int)nInsolvent, true, nDoS), "bad-house-attest-closed");
    BOOST_CHECK_MESSAGE(nDoS == 0, "mempool attest-closed at the silence deadline scores " << nDoS << ", want 0 (UF4-1)");
    // In a block the refusal keeps its ban.
    BOOST_CHECK_EQUAL(verdict((int)nInsolvent, false, nDoS), "bad-house-attest-closed");
    BOOST_CHECK_EQUAL(nDoS, 100);
}

// ===========================================================================
// S1X-3 (security 2026-11-24: re-rated Medium). A
// SWAP moves its units out of nMintedUnits into pending, but the deferral recovery test at ATTEST (validation.cpp
// ~5110: till >= nMintedUnits x nTillMinBps), GoldParEligible and GoldTillRatioBps (issued_connect.cpp ~624-646) read
// nMintedUnits alone. In a run, as holders swap, a suspended house recovers on a till sized to the units left, the
// deferral lifts, and HOUSE_OP_RELEASE takes the locked till out of the pot while the swaps are still owed: the S1X-6
// class. Agreed fix: count pending swaps and the live shortfall (MaterializeInsolvency's lapse) in all three readers,
// one helper shared with S1X-6's caps.
// Setup: N = 100,000 minted; the till set (test hook) to exactly the floor for N. Cases: (a) nothing owed: the ATTEST
// recovers and RELEASE passes (control); (b) 50,000 pending in swaps: no recovery, RELEASE refused as not Open;
// (c) a live 50,000 mg shortfall paid the block before: the same; (d) that shortfall paid just past the lapse: recovers
// (control). Then par and the brassage curve at the same till. (b) and (c) FAIL on master 71b3558.
// ===========================================================================
namespace {
struct S1X3Scope {
    std::function<void(const CHouse&, int, CHouseCapital&)> fnPrev;
    CUnitsView units;
    std::unique_ptr<ReadViewScope> pScope;
    S1X3Scope(uint32_t nHouseID, uint64_t nTillMg, uint64_t nPending, uint64_t nShortfallMg, int64_t nPaidClock)
        : fnPrev(g_fnCapitalForChecksTestOverride), units(nullptr)
    {
        g_fnCapitalForChecksTestOverride = [nTillMg](const CHouse&, int, CHouseCapital& cap) {
            cap.nEscrowMg = cap.nCapacityMg = 100 * 1000 * 1000;   // capital never binds here
            cap.nTillMg = nTillMg;
        };
        if (nPending)
            units.Put(SwapPendingKey(nHouseID), nPending);
        if (nShortfallMg) {
            CShortfallLedger led;
            led.vEntry.push_back(std::make_pair(nPaidClock, nShortfallMg));
            units.Put(ShortfallLedgerKey(nHouseID), led);
        }
        pScope.reset(new ReadViewScope(&units));
    }
    ~S1X3Scope()
    {
        pScope.reset();
        g_fnCapitalForChecksTestOverride = fnPrev;
    }
};

CMutableTransaction S1X3Release(const CHouse& house, const CKey& key)
{
    CMutableTransaction mtx;
    mtx.nVersion = TRANSACTION_HOUSE_VERSION;
    mtx.nHouseOp = HOUSE_OP_RELEASE;
    for (const COutPoint& out : house.EscrowListLoad(HOUSE_ESCROW_LIST_RESERVE))
        mtx.vin.push_back(CTxIn(out));
    const CPubKey pub = key.GetPubKey();
    mtx.vout.push_back(CTxOut(1000, GetScriptForDestination(pub.GetID())));
    HouseRelease rel;
    rel.nHouseID = house.nHouseID;
    rel.vApproverIndex.push_back(0);
    { CDataStream s0(SER_NETWORK, PROTOCOL_VERSION); s0 << rel; mtx.vchHousePayload.assign(s0.begin(), s0.end()); }   // Stage 0 C1: sign the finished tx
    rel.vApproverSig.push_back(URX12Sign(key, HouseReleaseSigHash(CTransaction(mtx), house.houseID)));
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << rel;
    mtx.vchHousePayload.assign(ss.begin(), ss.end());
    return mtx;
}
} // namespace

BOOST_AUTO_TEST_CASE(s1x_3_recovery_par_and_brassage_count_what_the_house_still_owes)
{
    const uint32_t B = 20000;          // history enough for the shortfall lapse (as the S1X-6 tests)
    const int H = (int)B + 1300;
    const Consensus::GramParams& gp = Params().GetConsensus().GramAt(H);
    const int64_t nLapse = (int64_t)gp.nShortfallLapseSecs / 600;   // as MaterializeInsolvency reads it
    BOOST_REQUIRE(nLapse > 0 && ClockAtHeight(H).Value() - nLapse - 1 > 0);
    const uint64_t N = 100000, P = 50000, S = 50000;
    const uint64_t nTill = (uint64_t)(((unsigned __int128)N * gp.nTillMinBps + 9999) / 10000);   // the floor for N
    BOOST_REQUIRE(nTill > 0);

    CKey keyPartner;
    keyPartner.MakeNewKey(true);
    const CPubKey pubPartner = keyPartner.GetPubKey();
    // A suspended house: stressed at B+1100, deferred at B+1200 with its till locked, last attested at B+1195.
    CHouse house = MakeGuardHouse();
    house.vPartner.Edit(0).vchPubKey = std::vector<unsigned char>(pubPartner.begin(), pubPartner.end());
    house.nMintedUnits = N;
    house.amountLastAttestReserves = 0;
    house.nStressSinceHeight = B + 1100;
    house.nDeferInvokedHeight = B + 1200;
    house.nDeferActivations = 1;
    house.nDeferLastActivation = B + 1200;
    house.nLastAttestHeight = B + 1195;
    house.EscrowListAdd(HOUSE_ESCROW_LIST_RESERVE, COutPoint(uint256S("10c4"), 0));   // the till locked at DEFER
    BOOST_REQUIRE_EQUAL(HouseEffectiveStatus(house, H), HOUSE_STATUS_DEFERRED);

    struct Case { const char* name; uint64_t nPending; uint64_t nShortfall; int64_t nPaidClock; bool fRecovers; };
    const int64_t nPaidRecent = ClockAtHeight(H - 1).Value();
    const int64_t nPaidLapsed = ClockAtHeight(H).Value() - nLapse - 1;
    const Case cases[] = {{"(a) nothing owed", 0, 0, 0, true},
                          {"(b) 50,000 pending in swaps", P, 0, 0, false},
                          {"(c) a live 50,000 mg shortfall paid the block before", 0, S, nPaidRecent, false},
                          {"(d) that shortfall paid just past the lapse", 0, S, nPaidLapsed, true}};
    for (const Case& c : cases) {
        S1X3Scope scope(house.nHouseID, nTill, c.nPending, c.nShortfall, c.nPaidClock);
        CHouse h = house;
        const std::string strAttest = URX12Run(h, URX12Attest(house, H, keyPartner), H);
        BOOST_REQUIRE_MESSAGE(strAttest.empty(), std::string("S1X-3 setup ") + c.name + ": the ATTEST was refused: " + strAttest);
        const char chAfter = HouseEffectiveStatus(h, H + 1);
        CHouse hRel = h;
        const std::string strRelease = URX12Run(hRel, S1X3Release(h, keyPartner), H + 1);
        if (c.fRecovers) {
            BOOST_CHECK_MESSAGE(chAfter == HOUSE_STATUS_OPEN, std::string("S1X-3 control ") + c.name +
                                ": a till at the floor for every unit owed did not lift the deferral (status " + chAfter + ")");
            BOOST_CHECK_MESSAGE(strRelease.empty(), std::string("S1X-3 control ") + c.name + ": RELEASE after recovery "
                                "was refused: " + strRelease);
        } else {
            BOOST_CHECK_MESSAGE(chAfter != HOUSE_STATUS_OPEN, std::string("S1X-3 ") + c.name + ": the deferral lifted "
                                "on a till sized to the 100,000 minted units alone, though the house still owes more");
            BOOST_CHECK_MESSAGE(strRelease == "bad-house-release-not-open", std::string("S1X-3 ") + c.name +
                                ": RELEASE took the locked till out of the pot while the house still owes it (got " +
                                (strRelease.empty() ? std::string("accepted") : strRelease) + ")");
        }
    }

    // Par and the brassage curve read the same denominator. An Open house at the same till: par with nothing owed
    // (control), not with swaps pending or a live shortfall; the till ratio falls and a suspended house's spread rises.
    CHouse open = MakeGuardHouse();
    open.nMintedUnits = N;
    open.nLastAttestHeight = H - 1;
    BOOST_REQUIRE_EQUAL(HouseEffectiveStatus(open, H), HOUSE_STATUS_OPEN);
    uint32_t nRatio0 = 0, nSpread0 = 0;
    {
        S1X3Scope scope(open.nHouseID, nTill, 0, 0, 0);
        BOOST_CHECK_MESSAGE(GoldParEligible(open, H), "S1X-3 control: an Open house with its till at the floor is not par eligible");
        nRatio0 = GoldTillRatioBps(open, H);
        nSpread0 = GoldBrassageBps(house, H);   // the suspended house above, nothing owed
    }
    struct Owed { const char* name; uint64_t nPending; uint64_t nShortfall; int64_t nPaidClock; };
    const Owed owed[] = {{"50,000 pending in swaps", P, 0, 0},
                         {"a live 50,000 mg shortfall", 0, S, nPaidRecent}};
    for (const Owed& o : owed) {
        S1X3Scope scope(open.nHouseID, nTill, o.nPending, o.nShortfall, o.nPaidClock);
        BOOST_CHECK_MESSAGE(!GoldParEligible(open, H), std::string("S1X-3 par (") + o.name + "): the house still settles "
                            "at par on a till that covers only the minted units");
        const uint32_t nRatio = GoldTillRatioBps(open, H);
        BOOST_CHECK_MESSAGE(nRatio < nRatio0, std::string("S1X-3 till ratio (") + o.name + "): " + std::to_string(nRatio) +
                            " bps, the same as with nothing owed (" + std::to_string(nRatio0) + ")");
        const uint32_t nSpread = GoldBrassageBps(house, H);
        BOOST_CHECK_MESSAGE(nSpread > nSpread0, std::string("S1X-3 brassage (") + o.name + "): a suspended house's "
                            "spread is " + std::to_string(nSpread) + " bps, no higher than with nothing owed (" +
                            std::to_string(nSpread0) + ")");
    }
}

// No new #include lines: house_tests.cpp already has houserate.h, issued.h and units.h.

// ---------------------------------------------------------------------------
// S1X-5, the two house-op snapshot sites (security 2026-11-23: Medium). See the note_tests case
// for the gate and the three checks. Neither site can be held by the S1X-5 gate in practice, so these PIN that and
// pass on master 71b3558:
//  - residual settle (insolvent RECLAIM, validation.cpp ~4868): it already refuses while ANY swap is pending
//    (bad-house-settle-swaps-outstanding, before the snapshot), so with a swap pending at the failure it is refused
//    before and after E + the deadline; settled DONE, it reaches the same verdict as with no swap.
//  - CLOSE (~4724): it waits for the 2-year claim window, far past E + the swap deadline, so the gate is always open
//    by then. Pinned: the window outlasts the deadline; at the window's end a swap still pending does not hold CLOSE.
// The house failed by the stress path and was never materialized (status still Open), so each op would take the
// snapshot itself.
// ---------------------------------------------------------------------------
namespace {
bool S1X5HouseEnds(const std::string& s, const std::string& suffix)
{
    return s.size() > suffix.size() && s.compare(s.size() - suffix.size(), suffix.size(), suffix) == 0;
}

// The guard house, failed by the stress path (as token_tests' FailedHouse) and never materialized.
CHouse S1X5LazyFailedGuardHouse(uint64_t nMinted)
{
    CHouse house = MakeGuardHouse();
    house.nLastAttestHeight = 1000;
    house.nStressSinceHeight = house.nLastAttestHeight + HOUSE_ATTEST_MISS_N * HOUSE_ATTEST_CADENCE + 1;
    house.nMintedUnits = nMinted;
    return house;
}

// The units the checks read at h: the chain clock, and (nSwap 1) another holder's swap opened at E - 10 still pending,
// or (nSwap 2) settled DONE at h.
void S1X5HouseUnits(CUnitsView& units, uint32_t nHouseID, uint32_t E, int h, int nSwap)
{
    CChainClock clock;
    clock.nHeight = (uint32_t)(h - 1);
    clock.nMonoTime = clock.nActiveTime = (int64_t)h * 600;
    units.Put(ChainClockKey(), clock);
    if (!nSwap)
        return;
    const uint32_t D = Params().GetConsensus().GramAt((int)E).nSwapDeadlineSecs;
    const uint256 hashLock = uint256S("5150");
    CSwapRecord rec;
    rec.nHouseID = nHouseID;
    rec.nUnits = 20000;
    rec.nBid0 = 1000;
    rec.nDemandHeight = E - 10;
    rec.nDeadlineActive = (int64_t)(E - 10) * 600 + D + 234;
    rec.vchPayoutScript = ParseHex("76a914aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa88ac");
    SwapOpen(units, hashLock, rec);
    if (nSwap == 2)
        SwapSettle(units, hashLock, SWAP_DONE, 0, (int64_t)h * 600, h, 12960);
}

std::string S1X5HouseVerdict(const CHouse& house, const CMutableTransaction& mtx, int h, uint32_t E, int nSwap)
{
    CUnitsView units(nullptr);
    S1X5HouseUnits(units, house.nHouseID, E, h, nSwap);
    ReadViewScope scope(&units);
    auto fnGetHouse = [&](uint32_t id, CHouse& out) { if (id == house.nHouseID) { out = house; return true; } return false; };
    auto fnNoCoin = [](const COutPoint&, Coin&) { return false; };
    CValidationState state; CHouse houseOut;
    const bool f = CheckHouseOperation(CTransaction(mtx), state, h, fnGetHouse, GuardNoHash, GuardNoClass, fnNoCoin,
                                       GuardNoBlock, houseOut, OpPath::BLOCK);
    return f ? std::string("OK") : state.GetRejectReason();
}
} // namespace

BOOST_AUTO_TEST_CASE(s1x_5_residual_settle_waits_for_every_pending_swap)
{
    BOOST_REQUIRE(g_fClockIsHeightForTests);
    const CHouse house = S1X5LazyFailedGuardHouse(0);   // zero liability: the partners' settle is the first waterfall op
    const uint32_t E = HouseInsolventSince(house, 1000000);
    BOOST_REQUIRE(E > 20);
    BOOST_REQUIRE_EQUAL(house.status, HOUSE_STATUS_OPEN);
    const uint32_t D = Params().GetConsensus().GramAt((int)E).nSwapDeadlineSecs;
    const int64_t nDeadline = (int64_t)(E - 10) * 600 + D + 234;
    const uint32_t h1 = (uint32_t)((nDeadline - 1) / 600);
    const uint32_t h2 = E + (D + 599) / 600 + 1;
    BOOST_REQUIRE(h1 >= E);
    // RULE-A S4: the tail partner's signature goes before the status and the swap reads, so it signs.
    const CMutableTransaction mtx = MakeReclaimTx(house.nHouseID, 1, COutPoint(uint256S("a1"), 0), &house.houseID);
    const std::string strControl = S1X5HouseVerdict(house, mtx, (int)h1, E, 0);
    BOOST_REQUIRE_MESSAGE(strControl != "bad-house-reclaim-stressed" && strControl != "bad-house-settle-notes-outstanding",
                          "S1X-5 setup: the residual settle stopped before the snapshot site: " + strControl);
    for (uint32_t h : {h1, h2}) {
        const std::string s = S1X5HouseVerdict(house, mtx, (int)h, E, 1);
        BOOST_CHECK_MESSAGE(S1X5HouseEnds(s, "-swaps-outstanding") || S1X5HouseEnds(s, "-swaps-pending"),
                            "S1X-5 residual settle at height " + std::to_string(h) + ": the partners settled while a swap "
                            "the snapshot counts is still pending: got '" + s + "'");
    }
    BOOST_CHECK_EQUAL(S1X5HouseVerdict(house, mtx, (int)h1, E, 2), strControl);   // DONE: nothing pending
}

BOOST_AUTO_TEST_CASE(s1x_5_close_is_never_held_by_a_swap_past_the_deadline)
{
    BOOST_REQUIRE(g_fClockIsHeightForTests);
    const CHouse house = S1X5LazyFailedGuardHouse(40);
    const uint32_t E = HouseInsolventSince(house, 1000000);
    BOOST_REQUIRE(E > 20);
    BOOST_REQUIRE_EQUAL(house.status, HOUSE_STATUS_OPEN);
    const uint32_t D = Params().GetConsensus().GramAt((int)E).nSwapDeadlineSecs;
    const uint32_t nWait = (D + 599) / 600;
    const int64_t nDeadline = (int64_t)(E - 10) * 600 + D + 234;
    const uint32_t h1 = (uint32_t)((nDeadline - 1) / 600);
    const uint32_t nOpen = HouseClaimWindowCloses(house, 1000000);
    // The claim window outlasts any swap pending at the failure: if this ever fails, the S1X-5 gate can bind at CLOSE
    // and CLOSE needs the three checks the claims have.
    BOOST_REQUIRE_MESSAGE(nOpen > E + nWait + 1, "S1X-5: the claim window (" << nOpen - E << " blocks) no longer "
                          "outlasts the swap deadline (" << nWait << " clock blocks)");
    const CMutableTransaction mtx = MakeCloseTx(house.nHouseID, {}, {});
    BOOST_CHECK_EQUAL(S1X5HouseVerdict(house, mtx, (int)h1, E, 1), "bad-house-close-window-open");
    const std::string strControl = S1X5HouseVerdict(house, mtx, (int)nOpen, E, 0);
    BOOST_REQUIRE_MESSAGE(strControl != "bad-house-close-window-open" && strControl != "bad-house-close-not-insolvent",
                          "S1X-5 setup: CLOSE stopped before the snapshot site: " + strControl);
    const std::string s = S1X5HouseVerdict(house, mtx, (int)nOpen, E, 1);
    BOOST_CHECK_MESSAGE(!S1X5HouseEnds(s, "-swaps-pending"), "S1X-5 CLOSE: a swap still pending two years after the "
                        "failure held CLOSE (" + s + "); the gate must open once E + the deadline has passed");
    BOOST_CHECK_EQUAL(s, strControl);
}

// R5-9 step R1 (D-2026-12-24-4) and CLOSE-TC: with the family rules' switch on, CLOSE and the whole-house settle wait for
// every registered note and deposit claim to be paid, and every token claim to be collected. With it off (every public
// network until the refactor is complete), the verdicts are today's whatever the counts hold.
namespace {
struct R59SwitchAt {
    const int nBefore;
    explicit R59SwitchAt(int n) : nBefore(Params().GetConsensus().nFamilyRuleHeight) { UpdateFamilyRuleHeight(n); }
    ~R59SwitchAt() { UpdateFamilyRuleHeight(nBefore); }
};
// The house with the counts: registered claims (regs, paid) and token claims (claims, collected).
CHouse R59Counts(CHouse house, uint32_t nRegs, uint32_t nPaid, uint32_t nClaims, uint32_t nCollected)
{
    house.nFailedClaimRegs = nRegs;
    house.nFailedClaimPaid = nPaid;
    house.nTokenClaims = nClaims;
    house.nTokenCollected = nCollected;
    return house;
}
} // namespace

BOOST_AUTO_TEST_CASE(r59_close_waits_for_every_claim)
{
    const COutPoint a0(uint256S("a0"), 0), a1(uint256S("a1"), 0);
    auto check = [&](const CHouse& house, int nHeight, const CMutableTransaction& mtx, CHouse& houseOut) {
        auto fnGetHouse = [&](uint32_t id, CHouse& out) { if (id == house.nHouseID) { out = house; return true; } return false; };
        auto fnGetCoin = [&](const COutPoint& o, Coin& c) {
            if (o == a0 || o == a1) { c = GuardEscrowCoin(house.nHouseID, house.amountInsolventPot / 2); return true; }
            return false;
        };
        CValidationState state;
        const bool f = CheckHouseOperation(CTransaction(mtx), state, nHeight, fnGetHouse, GuardNoHash, GuardNoClass,
                                           fnGetCoin, GuardNoBlock, houseOut, OpPath::BLOCK);
        return f ? std::string("OK") : state.GetRejectReason();
    };
    auto run = [&](const CHouse& house, int nHeight, const CMutableTransaction& mtx) {
        CHouse out;
        return check(house, nHeight, mtx, out);
    };
    const CHouse house = MakeFailedHouse(60);   // under par: the fund gets all 60
    const int nOpen = (int)HouseClaimWindowCloses(house, 1000000);
    BOOST_REQUIRE(nOpen > 0);
    const CMutableTransaction good = MakeCloseTx(house.nHouseID, {a0, a1}, {CTxOut(60, MutualFundScript())});
    const CHouse hRegs = R59Counts(house, 3, 2, 0, 0);   // a registered claim unpaid
    const CHouse hTok = R59Counts(house, 0, 0, 2, 1);    // a token claim uncollected
    const CHouse hBoth = R59Counts(house, 3, 2, 2, 1);
    const CHouse hPaid = R59Counts(house, 3, 3, 2, 2);   // every claim paid
    BOOST_REQUIRE(Params().GetConsensus().nFamilyRuleHeight == Consensus::FAMILY_RULE_HEIGHT_NEVER);
    for (const CHouse& h : {house, hRegs, hTok, hBoth, hPaid})
        BOOST_CHECK_EQUAL(run(h, nOpen, good), "OK");   // off: today's verdict
    {
        R59SwitchAt on(0);
        BOOST_CHECK_EQUAL(run(house, nOpen, good), "OK");
        BOOST_CHECK_EQUAL(run(hRegs, nOpen, good), "bad-house-close-claims-unpaid");
        BOOST_CHECK_EQUAL(run(hTok, nOpen, good), "bad-house-close-token-claims-unpaid");
        BOOST_CHECK_EQUAL(run(hBoth, nOpen, good), "bad-house-close-claims-unpaid");
        // The window and the book still come first.
        BOOST_CHECK_EQUAL(run(hRegs, nOpen - 1, good), "bad-house-close-window-open");
        CHouse hBook = hRegs;
        hBook.nLoanBookFace = 5000;
        BOOST_CHECK_EQUAL(run(hBook, nOpen, good), "bad-house-close-book-open");
        // Every claim paid: CLOSE goes through, and leaves the counts as they were.
        CHouse out;
        BOOST_CHECK_EQUAL(check(hPaid, nOpen, good, out), "OK");
        BOOST_CHECK(HouseClosed(out));
        BOOST_CHECK_EQUAL(out.nFailedClaimRegs, 3U);
        BOOST_CHECK_EQUAL(out.nFailedClaimPaid, 3U);
    }
    {
        R59SwitchAt later(nOpen + 1);   // a gate's switch: off below its height, on from it
        BOOST_CHECK_EQUAL(run(hRegs, nOpen, good), "OK");
        BOOST_CHECK_EQUAL(run(hRegs, nOpen + 1, good), "bad-house-close-claims-unpaid");
        BOOST_CHECK_EQUAL(run(hTok, nOpen + 1, good), "bad-house-close-token-claims-unpaid");
    }
    // No token claim can share a block with CLOSE: the token window ends first, on every network.
    for (const std::string& net : {CBaseChainParams::MAIN, CBaseChainParams::BETA, CBaseChainParams::EASYNET,
                                   CBaseChainParams::REGTEST}) {
        const std::unique_ptr<CChainParams> params = CreateChainParams(net);   // held: the reference below points into it
        const Consensus::Params& c = params->GetConsensus();
        BOOST_CHECK_MESSAGE(c.nTokenClaimWindow < c.nInsolventClaimWindow, net + ": the token window outlasts CLOSE's");
    }
}

BOOST_AUTO_TEST_CASE(r59_settle_waits_for_every_claim)
{
    BOOST_REQUIRE(g_fClockIsHeightForTests);
    const CHouse house = S1X5LazyFailedGuardHouse(0);   // zero liability: the partners' settle is the first waterfall op
    const uint32_t E = HouseInsolventSince(house, 1000000);
    BOOST_REQUIRE(E > 20);
    const int h = (int)E + 1;
    // Signed by the trigger partner (RULE-A S4: the partner's signature is checked before the status picks the path).
    const CMutableTransaction mtx = MakeReclaimTx(house.nHouseID, 1, COutPoint(uint256S("a1"), 0), &house.houseID);
    const std::string strControl = S1X5HouseVerdict(house, mtx, h, E, 0);
    BOOST_REQUIRE_MESSAGE(strControl != "bad-house-reclaim-stressed" && strControl != "bad-house-settle-notes-outstanding",
                          "R5-9 setup: the residual settle stopped before the claim counts: " + strControl);
    const CHouse hRegs = R59Counts(house, 1, 0, 0, 0);
    const CHouse hTok = R59Counts(house, 0, 0, 1, 0);
    const CHouse hPaid = R59Counts(house, 4, 4, 1, 1);
    BOOST_REQUIRE(Params().GetConsensus().nFamilyRuleHeight == Consensus::FAMILY_RULE_HEIGHT_NEVER);
    for (const CHouse& hc : {hRegs, hTok, hPaid})
        BOOST_CHECK_EQUAL(S1X5HouseVerdict(hc, mtx, h, E, 0), strControl);   // off: today's verdict
    {
        R59SwitchAt on(0);
        BOOST_CHECK_EQUAL(S1X5HouseVerdict(house, mtx, h, E, 0), strControl);
        BOOST_CHECK_EQUAL(S1X5HouseVerdict(hPaid, mtx, h, E, 0), strControl);
        BOOST_CHECK_EQUAL(S1X5HouseVerdict(hRegs, mtx, h, E, 0), "bad-house-settle-claims-unpaid");
        BOOST_CHECK_EQUAL(S1X5HouseVerdict(hTok, mtx, h, E, 0), "bad-house-settle-token-claims-unpaid");
        // Units still counted (a registered claim keeps its units until paid) stop the settle first, as today.
        CHouse hUnits = hRegs;
        hUnits.nMintedUnits = 40;
        BOOST_CHECK_EQUAL(S1X5HouseVerdict(hUnits, mtx, h, E, 0), "bad-house-settle-notes-outstanding");
    }
}

// R5-9 step R1: the house record's v19 carries the two claim counts last. A v18 record reads at its own layout with
// both 0, into a CHouse that held other values. The hash by meaning (SerializeHouseMasterV15) is unchanged while both
// are 0 (rf7_house_v15_golden_vector pins those bytes) and marks the counts when either is not.
BOOST_AUTO_TEST_CASE(r59_house_record_v19)
{
    CHouse h = MakeFailedHouse(60);
    h.nFailedClaimRegs = 0x01020304;
    h.nFailedClaimPaid = 0x0a0b0c0d;
    CDataStream ss(SER_DISK, CLIENT_VERSION);
    ss << h;
    BOOST_CHECK_EQUAL((uint8_t)ss[0], (uint8_t)HOUSE_SER_VERSION);
    BOOST_CHECK_EQUAL(HOUSE_SER_VERSION, 20);
    const size_t V19_TAIL = 2 * sizeof(uint32_t);
    const size_t V20_TAIL = sizeof(uint32_t);   // the protest's lapse, after the counts
    BOOST_REQUIRE(ss.size() > V19_TAIL + V20_TAIL);
    BOOST_CHECK_EQUAL((uint8_t)ss[ss.size() - V20_TAIL - V19_TAIL], 0x04);   // little-endian
    BOOST_CHECK_EQUAL((uint8_t)ss[ss.size() - V20_TAIL - 1], 0x0a);
    const std::vector<char> v(ss.begin(), ss.end());
    {
        CHouse back;
        CDataStream sIn(v, SER_DISK, CLIENT_VERSION);
        sIn >> back;
        BOOST_CHECK_EQUAL(back.nFailedClaimRegs, h.nFailedClaimRegs);
        BOOST_CHECK_EQUAL(back.nFailedClaimPaid, h.nFailedClaimPaid);
        CDataStream sOut(SER_DISK, CLIENT_VERSION);
        sOut << back;
        BOOST_CHECK(std::vector<char>(sOut.begin(), sOut.end()) == v);   // byte-exact
    }
    {
        std::vector<char> v18 = v;
        v18[0] = 18;
        v18.resize(v18.size() - V20_TAIL - V19_TAIL);
        CDataStream s18(v18, SER_DISK, CLIENT_VERSION);
        CHouse r18;
        r18.nFailedClaimRegs = 7;
        r18.nFailedClaimPaid = 8;
        s18 >> r18;
        BOOST_CHECK(s18.empty());
        BOOST_CHECK_EQUAL(r18.nFailedClaimRegs, 0U);
        BOOST_CHECK_EQUAL(r18.nFailedClaimPaid, 0U);
        BOOST_CHECK_EQUAL(r18.nMintedUnits, h.nMintedUnits);
        BOOST_CHECK_EQUAL(r18.amountInsolventPot, h.amountInsolventPot);
    }
    // The hash by meaning: no mark at zero counts, and each count, when set, changes the bytes.
    CHouse z = h;
    z.nFailedClaimRegs = z.nFailedClaimPaid = 0;
    const std::string strZ = SerializeHouseMasterV15(z);
    BOOST_CHECK(strZ.find("failed-claims") == std::string::npos);
    CHouse r1 = z;
    r1.nFailedClaimRegs = 1;
    CHouse p1 = r1;
    p1.nFailedClaimPaid = 1;
    BOOST_CHECK(SerializeHouseMasterV15(r1) != strZ);
    BOOST_CHECK(SerializeHouseMasterV15(r1).find("failed-claims") != std::string::npos);
    BOOST_CHECK(SerializeHouseMasterV15(p1) != SerializeHouseMasterV15(r1));
    // The flush limit: one block's registrations can't take the confirmed bound past UINT32_MAX (token.h pins this at
    // compile time against the smallest transaction; step R2 pins it against the smallest registration).
    BOOST_CHECK((uint64_t)std::numeric_limits<uint32_t>::max() - FAILED_CLAIM_REGS_CONFIRMED_MAX >
                (uint64_t)(MAX_BLOCK_WEIGHT / MIN_TRANSACTION_WEIGHT));
}


// S1X-27: a pooled REGISTER is keyed by its declared house id and by its class id, so a second REGISTER colliding on
// either is found by one lookup (it was a scan decoding every pooled REGISTER), and a re-wrap is found too.
BOOST_AUTO_TEST_CASE(s1x_27_pooled_identity_keys_register)
{
    HouseRegister regA, regB, regC;
    std::vector<CKey> vKeyA, vKeyB, vKeyC;
    const CMutableTransaction mtxA = MakeRegisterTx(regA, vKeyA, HOUSE_TIER_BONDED_SOLO, 1, 1, "clyde");
    const CMutableTransaction mtxB = MakeRegisterTx(regB, vKeyB, HOUSE_TIER_BONDED_SOLO, 1, 1, "clyde");   // same class
    const CMutableTransaction mtxC = MakeRegisterTx(regC, vKeyC, HOUSE_TIER_BONDED_SOLO, 1, 1, "tweed");
    std::vector<uint256> vA, vB, vC, vRe;
    PooledIdentityKeys(CTransaction(mtxA), vA);
    PooledIdentityKeys(CTransaction(mtxB), vB);
    PooledIdentityKeys(CTransaction(mtxC), vC);
    BOOST_REQUIRE_EQUAL(vA.size(), 2u);
    BOOST_REQUIRE_EQUAL(vB.size(), 2u);
    BOOST_REQUIRE_EQUAL(vC.size(), 2u);
    BOOST_CHECK(vA[0] != vB[0]);   // other partners: other house id
    BOOST_CHECK(vA[1] == vB[1]);   // same class id
    BOOST_CHECK(vA[0] != vC[0] && vA[1] != vC[1] && vA[0] != vC[1] && vA[1] != vC[0]);
    CMutableTransaction mtxRe = mtxA;
    mtxRe.vin[0].prevout = COutPoint(uint256S("05"), 2);
    mtxRe.nLockTime = 9;
    PooledIdentityKeys(CTransaction(mtxRe), vRe);
    BOOST_CHECK(vRe == vA);

    CTxMemPool pool;
    TestMemPoolEntryHelper entry;
    const CTransaction txA(mtxA);
    {
        LOCK(pool.cs);
        pool.addUnchecked(txA.GetHash(), entry.FromTx(txA));
    }
    BOOST_CHECK(pool.HaveIdentityKey(vB));    // the class collides: house-op-in-mempool
    BOOST_CHECK(pool.HaveIdentityKey(vRe));   // the re-wrap collides
    BOOST_CHECK(!pool.HaveIdentityKey(vC));
    pool.removeRecursive(txA);
    BOOST_CHECK(!pool.HaveIdentityKey(vB));
}


// S1X-8 (security: Low; Michael 11-25 yes): the spread is one ceiling division over the exact curve. Below the floor
// every redemption owes at least 1 mg; it is never less than the old floored amount, and never more than it plus 1 mg
// over the exact rational value.
BOOST_AUTO_TEST_CASE(s1x_8_brassage_amount_rounds_up_once)
{
    const uint32_t nRho = 200;   // the 2% till floor, in bps
    BOOST_CHECK_EQUAL(BrassageAmountAt(1000000, nRho, nRho), 0);         // at the floor: par
    BOOST_CHECK_EQUAL(BrassageAmountAt(1000000, nRho + 5, nRho), 0);
    BOOST_CHECK_EQUAL(BrassageAmountAt(0, 0, nRho), 0);
    BOOST_CHECK_EQUAL(BrassageAmountAt(1, nRho - 1, nRho), 1);           // 1 mg just under the floor owes 1 mg
    BOOST_CHECK_EQUAL(HouseBrassageAmount(1, BrassageBpsAt(nRho - 1, nRho)), 0);   // the old rounding owed nothing
    BOOST_CHECK_EQUAL(BrassageAmountAt(24, 0, nRho), (24 * (int64_t)HOUSE_BRASSAGE_MAX_BPS + 9999) / 10000);
    for (uint64_t u : {1ULL, 7ULL, 24ULL, 25ULL, 999ULL, 123457ULL, 1000000007ULL}) {
        for (uint32_t r = 0; r <= nRho + 2; r++) {
            const CAmount a = BrassageAmountAt(u, r, nRho);
            BOOST_CHECK(a >= HouseBrassageAmount(u, BrassageBpsAt(r, nRho)));
            // Against the exact rational value U * MAX * p^2 / (10000 q^2) (or U * MAX / 10000 at or below theta).
            const uint32_t nTheta = nRho / 4;
            long double x = 0;
            if (r < nRho) {
                if (r <= nTheta) x = (long double)u * HOUSE_BRASSAGE_MAX_BPS / 10000;
                else {
                    const long double p = nRho - r, q = nRho - nTheta;
                    x = (long double)u * HOUSE_BRASSAGE_MAX_BPS * p * p / (10000 * q * q);
                }
            }
            BOOST_CHECK((long double)a >= x - 1e-6);
            BOOST_CHECK((long double)a < x + 1 + 1e-6);
            if (r < nRho)
                BOOST_CHECK(a >= 1);
        }
    }
}


// S1X-18 (security: Low; Michael 11-25 yes): ESCROW_MERGE consolidates ONE escrow list into one coin holding exactly the
// merged sum; every escrow input must be on that list (fail closed), and change never mixes with reserve.
BOOST_AUTO_TEST_CASE(s1x_18_escrow_merge)
{
    CHouse house = MakeGuardHouse();
    const COutPoint A(uint256S("a1"), 0), B(uint256S("b2"), 1), C(uint256S("c3"), 2), R(uint256S("d4"), 0);
    const COutPoint N(uint256S("e5"), 0);   // a listed escrow coin that also carries a note tag (security's note 3)
    for (const COutPoint& o : std::vector<COutPoint>{A, B, C, N}) house.EscrowListAdd(HOUSE_ESCROW_LIST_CHANGE, o);
    for (const COutPoint& o : std::vector<COutPoint>{R}) house.EscrowListAdd(HOUSE_ESCROW_LIST_RESERVE, o);
    auto fnGetHouse = [&](uint32_t id, CHouse& out) { if (id == house.nHouseID) { out = house; return true; } return false; };
    auto fnGetCoin = [&](const COutPoint& out, Coin& coin) {
        if (out == A || out == B || out == C || out == R || out == N) {
            coin = Coin(CTxOut(out == A ? 1000 : out == B ? 2000 : out == C ? 3000 : 4000, HouseEscrowScript(house.houseID)), 10, false, false, false, uint256());
            coin.SetHouseEscrow(house.nHouseID);
            if (out == N)
                coin.SetNote(house.nHouseID, 5, 0);
            return true;
        }
        coin = Coin(CTxOut(50000, CScript() << OP_TRUE), 10, false, false, false, uint256());   // a plain fee coin
        return true;
    };
    auto build = [&](uint8_t nList, const std::vector<COutPoint>& vIn, CAmount nOut) {
        HouseEscrowMerge m;
        m.nHouseID = house.nHouseID;
        m.nList = nList;
        CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
        ss << m;
        CMutableTransaction mtx = MakeHouseOpTx(HOUSE_OP_ESCROW_MERGE, ss);
        mtx.vin.clear();
        for (const COutPoint& o : vIn)
            mtx.vin.push_back(CTxIn(o));
        mtx.vin.push_back(CTxIn(COutPoint(uint256S("fee"), 0)));
        mtx.vout.clear();
        mtx.vout.push_back(CTxOut(nOut, HouseEscrowScript(house.houseID)));
        return mtx;
    };
    auto run = [&](const CMutableTransaction& mtx, CHouse& houseOut) {
        CValidationState state;
        const bool fOk = CheckHouseOperation(CTransaction(mtx), state, 1000, fnGetHouse, GuardNoHash, GuardNoClass,
                                             fnGetCoin, GuardNoBlock, houseOut, OpPath::BLOCK);
        return fOk ? std::string() : state.GetRejectReason();
    };
    {
        CHouse out;
        const CMutableTransaction mtx = build(HOUSE_ESCROW_LIST_CHANGE, {A, B}, 3000);
        BOOST_CHECK_EQUAL(run(mtx, out), "");
        std::vector<COutPoint> vWant = {C, N, COutPoint(CTransaction(mtx).GetHash(), 0)};
        std::sort(vWant.begin(), vWant.end());
        BOOST_CHECK(out.EscrowListLoad(HOUSE_ESCROW_LIST_CHANGE) == vWant);
        BOOST_CHECK(out.EscrowListLoad(HOUSE_ESCROW_LIST_RESERVE) == house.EscrowListLoad(HOUSE_ESCROW_LIST_RESERVE));   // the other list is untouched
        CValidationState state;
        BOOST_CHECK(CheckHouseTransactionShape(CTransaction(mtx), state));
    }
    CHouse out;
    BOOST_CHECK_EQUAL(run(build(HOUSE_ESCROW_LIST_CHANGE, {A, B}, 2999), out), "bad-house-merge-output");   // not the sum
    BOOST_CHECK_EQUAL(run(build(HOUSE_ESCROW_LIST_CHANGE, {A}, 1000), out), "bad-house-merge-inputs");      // one coin
    BOOST_CHECK_EQUAL(run(build(HOUSE_ESCROW_LIST_CHANGE, {A, R}, 5000), out), "bad-house-merge-not-listed");   // reserve into change
    BOOST_CHECK_EQUAL(run(build(HOUSE_ESCROW_LIST_RESERVE, {R, A}, 5000), out), "bad-house-merge-not-listed");  // change into reserve
    BOOST_CHECK_EQUAL(run(build(HOUSE_ESCROW_LIST_CHANGE, {A, N}, 5000), out), "bad-house-merge-tagged-input");  // a note tag would be lost
    {   // a stray escrow output beyond vout[0] is refused at the shape
        CMutableTransaction mtx = build(HOUSE_ESCROW_LIST_CHANGE, {A, B}, 3000);
        mtx.vout.push_back(CTxOut(10, HouseEscrowScript(house.houseID)));
        CValidationState state;
        BOOST_CHECK(!CheckHouseTransactionShape(CTransaction(mtx), state));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-house-merge-stray-escrow");
    }
}

// testing (2026-11-25): S1X-18, security's addition (d): a test at CLOSE's weight limit. A CLOSE (and a settle) must spend
// every coin on the house's escrow lists; each spread-paying REDEEM adds one, and only claims took them off. At 2,500
// listed change coins a CLOSE's inputs alone weigh past MAX_STANDARD_TX_WEIGHT, so policy would never relay it. MERGEs of
// up to 500 coins, each a standard transaction, bring the list back to one coin; 501 in one MERGE is refused.
BOOST_AUTO_TEST_CASE(s1x_18_merges_bring_a_close_back_under_the_weight_limit)
{
    CHouse house = MakeGuardHouse();
    const size_t N = 2500;
    std::map<COutPoint, CAmount> mapEscrow;   // every escrow coin the checks may read, with its value
    for (size_t i = 0; i < N; i++) {
        const COutPoint o(uint256S(strprintf("%x", 0xe00000 + i)), 0);
        house.EscrowListAdd(HOUSE_ESCROW_LIST_CHANGE, o);
        mapEscrow[o] = 1000 + (CAmount)i;
    }
    auto fnGetHouse = [&](uint32_t id, CHouse& out) { if (id == house.nHouseID) { out = house; return true; } return false; };
    auto fnGetCoin = [&](const COutPoint& out, Coin& coin) {
        auto it = mapEscrow.find(out);
        if (it != mapEscrow.end()) {
            coin = Coin(CTxOut(it->second, HouseEscrowScript(house.houseID)), 10, false, false, false, uint256());
            coin.SetHouseEscrow(house.nHouseID);
            return true;
        }
        coin = Coin(CTxOut(50000, CScript() << OP_TRUE), 10, false, false, false, uint256());   // a plain fee coin
        return true;
    };
    const CScript scriptPlain = CScript() << OP_DUP << OP_HASH160 << std::vector<unsigned char>(20, 0x18) << OP_EQUALVERIFY << OP_CHECKSIG;
    auto closeOf = [&](const std::vector<COutPoint>& vList) {
        HouseClose cl;
        cl.nHouseID = house.nHouseID;
        CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
        ss << cl;
        CMutableTransaction mtx = MakeHouseOpTx(HOUSE_OP_CLOSE, ss);
        mtx.vin.clear();
        for (const COutPoint& o : vList)
            mtx.vin.push_back(CTxIn(o));
        mtx.vin.push_back(CTxIn(COutPoint(uint256S("fee"), 0)));
        mtx.vout.clear();
        mtx.vout.push_back(CTxOut(100000, scriptPlain));
        return mtx;
    };
    auto mergeOf = [&](const std::vector<COutPoint>& vIn) {
        HouseEscrowMerge m;
        m.nHouseID = house.nHouseID;
        m.nList = HOUSE_ESCROW_LIST_CHANGE;
        CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
        ss << m;
        CMutableTransaction mtx = MakeHouseOpTx(HOUSE_OP_ESCROW_MERGE, ss);
        mtx.vin.clear();
        CAmount nSum = 0;
        for (const COutPoint& o : vIn) {
            mtx.vin.push_back(CTxIn(o));
            nSum += mapEscrow.at(o);
        }
        mtx.vin.push_back(CTxIn(COutPoint(uint256S("fee"), 1)));
        mtx.vout.clear();
        mtx.vout.push_back(CTxOut(nSum, HouseEscrowScript(house.houseID)));
        return mtx;
    };
    auto run = [&](const CMutableTransaction& mtx, CHouse& houseOut) {
        CValidationState state;
        const bool fOk = CheckHouseOperation(CTransaction(mtx), state, 1000, fnGetHouse, GuardNoHash, GuardNoClass,
                                             fnGetCoin, GuardNoBlock, houseOut, OpPath::BLOCK);
        return fOk ? std::string() : state.GetRejectReason();
    };

    // The premise: a CLOSE of all 2,500 listed coins is over the standard weight.
    const int64_t nCloseWeight = GetTransactionWeight(CTransaction(closeOf(house.EscrowListLoad(HOUSE_ESCROW_LIST_CHANGE))));
    BOOST_REQUIRE_MESSAGE(nCloseWeight >= (int64_t)MAX_STANDARD_TX_WEIGHT,
                          strprintf("S1X-18 setup: a CLOSE of %u listed coins weighs %d, under the standard %u", N, nCloseWeight,
                                    MAX_STANDARD_TX_WEIGHT));

    // 501 coins in one MERGE are refused.
    {
        CHouse out;
        const std::vector<COutPoint> vAll = house.EscrowListLoad(HOUSE_ESCROW_LIST_CHANGE);
        const std::vector<COutPoint> v501(vAll.begin(), vAll.begin() + 501);
        BOOST_CHECK_EQUAL(run(mergeOf(v501), out), "bad-house-merge-inputs");
    }

    // MERGEs of 500, each standard and valid, until one coin is left.
    int nMerges = 0;
    while (house.EscrowListCount(HOUSE_ESCROW_LIST_CHANGE) > 1) {
        const std::vector<COutPoint> vAll = house.EscrowListLoad(HOUSE_ESCROW_LIST_CHANGE);
        const size_t n = std::min<size_t>(MAX_HOUSE_ESCROW_MERGE_INPUTS, vAll.size());
        const std::vector<COutPoint> vIn(vAll.begin(), vAll.begin() + n);
        const CMutableTransaction mtx = mergeOf(vIn);
        const CTransaction tx(mtx);
        std::string strReason;
        BOOST_CHECK_MESSAGE(IsStandardTx(tx, strReason, true),
                            strprintf("S1X-18: a MERGE of %u coins is not standard (%s, weight %d)", n, strReason, GetTransactionWeight(tx)));
        CValidationState state;
        BOOST_REQUIRE(CheckHouseTransactionShape(tx, state));
        CHouse out;
        BOOST_REQUIRE_EQUAL(run(mtx, out), "");
        BOOST_REQUIRE_EQUAL(out.EscrowListCount(HOUSE_ESCROW_LIST_CHANGE), house.EscrowListCount(HOUSE_ESCROW_LIST_CHANGE) - n + 1);
        mapEscrow[COutPoint(tx.GetHash(), 0)] = tx.vout[0].nValue;
        house = out;
        BOOST_REQUIRE(++nMerges <= 10);
    }
    BOOST_CHECK_EQUAL(nMerges, 6);   // 2,500 -> 2,001 -> 1,502 -> 1,003 -> 504 -> 5 -> 1
    CAmount nTotal = 0;
    for (size_t i = 0; i < N; i++)
        nTotal += 1000 + (CAmount)i;
    BOOST_CHECK_EQUAL(mapEscrow.at(house.EscrowListLoad(HOUSE_ESCROW_LIST_CHANGE)[0]), nTotal);   // nothing left the escrow
    BOOST_CHECK(GetTransactionWeight(CTransaction(closeOf(house.EscrowListLoad(HOUSE_ESCROW_LIST_CHANGE)))) < (int64_t)MAX_STANDARD_TX_WEIGHT / 100);
}

// testing (2026-11-25): S1X-16a (security: Low; consensus batch fb8146d): an ADMIT approval names its expiry height,
// signed by the new partner and the approvers, and is refused at any height past it; it may name at most
// HOUSE_ADMIT_APPROVAL_MAX_BLOCKS ahead. Past the expiry the refusal scores 0 in the mempool (one block can turn it stale
// with no tx in between, UF4-1) and 100 at connect. The gate s1x_16a_admit_expiry_roundtrip shows it on a node.
BOOST_AUTO_TEST_CASE(s1x_16a_admit_approval_expires)
{
    CHouse house = MakeGuardHouse();   // multi-partner, effectively Open from 1000
    std::vector<CKey> keys(3);
    house.vPartner.Clear();
    for (int i = 0; i < 3; i++) {
        keys[i].MakeNewKey(true);
        const CPubKey pub = keys[i].GetPubKey();
        HousePartner p;
        p.vchPubKey.assign(pub.begin(), pub.end());
        p.amountPledge = HOUSE_MIN_PLEDGE;
        p.vOutPledge.push_back(COutPoint(uint256S(strprintf("c%d", i)), 0));
        p.status = HOUSE_PARTNER_ACTIVE;
        house.vPartner.Add(p);
    }
    house.nThresholdM = 2;
    const int H = 1000;
    auto fnGetHouse = [&](uint32_t id, CHouse& out) { if (id == house.nHouseID) { out = house; return true; } return false; };
    auto fnNoCoin = [](const COutPoint&, Coin&) { return false; };
    CKey keyNew;
    keyNew.MakeNewKey(true);
    const CPubKey pubNew = keyNew.GetPubKey();

    auto build = [&](uint32_t nSignedExpiry, uint32_t nPayloadExpiry) {
        HouseAdmit admit;
        admit.nHouseID = house.nHouseID;
        admit.vchNewPubKey.assign(pubNew.begin(), pubNew.end());
        const uint256 h = HouseAdmitSigHash(house.houseID, admit.vchNewPubKey, HOUSE_MIN_PLEDGE, nSignedExpiry);
        BOOST_REQUIRE(keyNew.Sign(h, admit.vchNewSig));
        for (uint32_t i : {0u, 1u}) {
            std::vector<unsigned char> sig;
            BOOST_REQUIRE(keys[i].Sign(h, sig));
            admit.vApproverIndex.push_back(i);
            admit.vApproverSig.push_back(sig);
        }
        admit.nExpiryHeight = nPayloadExpiry;
        CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
        ss << admit;
        CMutableTransaction mtx = MakeHouseOpTx(HOUSE_OP_ADMIT, ss);
        mtx.vout.clear();
        mtx.vout.push_back(CTxOut(HOUSE_MIN_PLEDGE, HouseEscrowScript(house.houseID)));
        return mtx;
    };
    struct Verdict { std::string strReason; int nDoS; };
    auto run = [&](const CMutableTransaction& mtx, int nHeight, bool fMempool) {
        BOOST_REQUIRE_EQUAL(HouseEffectiveStatus(house, nHeight), HOUSE_STATUS_OPEN);
        CValidationState state; CHouse houseOut;
        const bool fOk = CheckHouseOperation(CTransaction(mtx), state, nHeight, fnGetHouse, GuardNoHash, GuardNoClass,
                                             fnNoCoin, GuardNoBlock, houseOut, fMempool ? OpPath::ATMP : OpPath::BLOCK);
        Verdict v{fOk ? std::string() : state.GetRejectReason(), 0};
        state.IsInvalid(v.nDoS);
        return v;
    };

    // The boundary: valid in the block at the expiry height, refused in the next.
    const uint32_t E = H + 144;
    BOOST_CHECK_EQUAL(run(build(E, E), (int)E, false).strReason, "");
    for (const bool fMempool : {true, false}) {
        const Verdict v = run(build(E, E), (int)E + 1, fMempool);
        BOOST_CHECK_EQUAL(v.strReason, "bad-house-admit-expired");
        BOOST_CHECK_EQUAL(v.nDoS, fMempool ? 0 : 100);
    }
    // The cap: at most HOUSE_ADMIT_APPROVAL_MAX_BLOCKS ahead of the height it is checked at.
    BOOST_CHECK_EQUAL(run(build(H + HOUSE_ADMIT_APPROVAL_MAX_BLOCKS, H + HOUSE_ADMIT_APPROVAL_MAX_BLOCKS), H, false).strReason, "");
    BOOST_CHECK_EQUAL(run(build(H + HOUSE_ADMIT_APPROVAL_MAX_BLOCKS + 1, H + HOUSE_ADMIT_APPROVAL_MAX_BLOCKS + 1), H, false).strReason,
                      "bad-house-admit-expiry-far");
    // The signatures bind the expiry: a relayer can't extend an approval.
    BOOST_CHECK_EQUAL(run(build(E, E + 100), (int)E + 1, false).strReason, "bad-house-admit-new-sig");
}

// ===========================================================================
// testing (2026-11-26): S1X-35 (Claude max run 4 #3; security 11-26 Medium, the S1X-16b class; fixed in consensus batch 2,
// Michael 2026-11-26 "Yes, build all 6"). A displaced, unmined ATTEST, re-funded by anyone, executes later: the approvers
// signed as-of, reserves, proofs and outputs, not the inputs, and the undo priors are only compared with the record.
// The house is Stressed with a live protest; its wallet builds ATTEST_A; the partners DEFER instead (DEFER doesn't move
// the last attestation, so ATTEST_A's as-of stays newer); a relayer sends ATTEST_A with a funding input of its own and the
// post-DEFER priors, and on master it counts as a recovery and lifts the deferral the partners just invoked. The same for
// a DEFER re-funded with another input. (The relayer can't keep the house's own funding input: the house's input
// signature covers the payload with its old priors. CheckHouseOperation doesn't see input scripts, so that half isn't
// here.) Run4AttestDigest / Run4DeferDigest use the fix's form (with the prevouts) when it exists and master's otherwise,
// so this file builds before and after the fix.
// FAILS on master 7f65d2e (both re-funded ops accepted); passes on mb/consensus-batch-2 (both refused for their approver
// signature; the same ops signed over their own inputs are accepted).
// ===========================================================================
namespace {
// Stage 0 C1: the ATTEST and DEFER approvers sign the whole transaction (HouseAttestSigHash / HouseDeferSigHash(tx, id)).

// The ATTEST payload a wallet builds for `house` at nHeight (zero reserves; as-of nHeight - 1), priors from `house`.
HouseAttest Run4AttestPayload(const CHouse& house, uint32_t nHeight)
{
    HouseAttest att;
    att.nHouseID = house.nHouseID;
    att.nSchemaVersion = 1;
    att.nAsOfHeight = nHeight - 1;
    att.amountReserves = 0;
    att.nPrevLastAttestHeight = house.nLastAttestHeight;
    att.nPrevStressSince = house.nStressSinceHeight;
    att.amountPrevReserves = house.amountLastAttestReserves;
    att.nPrevDeferInvokedHeight = house.nDeferInvokedHeight;
    att.nPrevDeferRenewals = house.nDeferRenewals;
    att.nPrevDeferCumBlocks = house.nDeferCumBlocks;
    att.nPrevDeferEndedHeight = house.nDeferEndedHeight;
    att.nPrevCureLeft = house.nCureLeft;
    att.nPrevEpisodeDeferBlocks = house.nEpisodeDeferBlocks;
    att.nPrevEpisodeFloorUsed = house.fEpisodeFloorUsed;
    att.nPrevDeferInEpisode = house.fDeferInEpisode;
    return att;
}

// The ATTEST tx around `att`, funded by `funding`; the approver signs it if fSign (else att's signatures are kept).
CMutableTransaction Run4AttestTx(const CHouse& house, HouseAttest att, const COutPoint& funding, const CKey& key, bool fSign)
{
    CMutableTransaction mtx = MakeAttestTx(att);
    mtx.vin.clear();
    mtx.vin.push_back(CTxIn(funding));
    if (fSign) {
        att.vApproverIndex.assign(1, 0);
        { CDataStream s0(SER_NETWORK, PROTOCOL_VERSION); s0 << att; mtx.vchHousePayload.assign(s0.begin(), s0.end()); }
        att.vApproverSig.assign(1, URX12Sign(key, HouseAttestSigHash(CTransaction(mtx), house.houseID)));
    }
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << att;
    mtx.vchHousePayload.assign(ss.begin(), ss.end());
    return mtx;
}

// URX12Defer's DEFER, funded by `funding`; signed by the approver if fSign, else carrying vSigFrom's signatures.
CMutableTransaction Run4DeferTx(const CHouse& house, const COutPoint& funding, const CKey& key, bool fSign,
                                const CMutableTransaction* pSigFrom = nullptr)
{
    HouseDefer def;
    def.nHouseID = house.nHouseID;
    def.nPrevLastActivation = house.nDeferLastActivation;
    def.nPrevEpisodeAnchor = house.nEpisodeAnchor;
    def.nPrevEpisodeDeferBlocks = house.nEpisodeDeferBlocks;
    def.nPrevEpisodeFloorUsed = house.fEpisodeFloorUsed;
    def.nPrevDeferInEpisode = house.fDeferInEpisode;
    CMutableTransaction mtx;
    mtx.nVersion = TRANSACTION_HOUSE_VERSION;
    mtx.nHouseOp = HOUSE_OP_DEFER;
    mtx.vin.push_back(CTxIn(funding));
    mtx.vout.push_back(CTxOut(std::max<CAmount>(house.amountLastAttestReserves, 1000), HouseEscrowScript(house.houseID)));
    mtx.vout.push_back(CTxOut(1 * COIN, GetScriptForDestination(CKeyID())));
    if (fSign) {
        def.vApproverIndex.assign(1, 0);
        { CDataStream s0(SER_NETWORK, PROTOCOL_VERSION); s0 << def; mtx.vchHousePayload.assign(s0.begin(), s0.end()); }
        def.vApproverSig.assign(1, URX12Sign(key, HouseDeferSigHash(CTransaction(mtx), house.houseID)));
    } else {
        HouseDefer from;
        CDataStream ssFrom(pSigFrom->vchHousePayload, SER_NETWORK, PROTOCOL_VERSION);
        ssFrom >> from;
        def.vApproverIndex = from.vApproverIndex;
        def.vApproverSig = from.vApproverSig;
    }
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << def;
    mtx.vchHousePayload.assign(ss.begin(), ss.end());
    return mtx;
}

const char* Run4Status(const CHouse& house, uint32_t h)
{
    switch (HouseEffectiveStatus(house, (int)h)) {
    case HOUSE_STATUS_OPEN: return "Open";
    case HOUSE_STATUS_STRESSED: return "Stressed";
    case HOUSE_STATUS_DEFERRED: return "Deferred";
    case HOUSE_STATUS_INSOLVENT: return "Insolvent";
    default: return "other";
    }
}
} // namespace

BOOST_AUTO_TEST_CASE(s1x_35_a_displaced_attest_or_defer_cannot_be_refunded_by_another)
{
    CKey keyPartner;
    keyPartner.MakeNewKey(true);
    const CPubKey pubPartner = keyPartner.GetPubKey();
    CHouse house = MakeGuardHouse();
    house.vPartner.Edit(0).vchPubKey = std::vector<unsigned char>(pubPartner.begin(), pubPartner.end());
    house.nMintedUnits = 0;
    house.amountLastAttestReserves = 0;
    const uint32_t P0 = 2000;   // a demand protested at P0, unpaid; the house attested at P0
    house.nProtestOpen = 1;
    house.nProtestHeight = P0;
    house.nProtestDemandHeight = P0 - 10;
    house.nLastAttestHeight = P0;
    BOOST_REQUIRE_EQUAL(HouseEffectiveStatus(house, P0 + 1), HOUSE_STATUS_STRESSED);

    const COutPoint fundHouse(uint256S("35a0"), 0), fundRelayer(uint256S("35e1"), 3);

    // ATTEST_A: the house's wallet builds and its approver signs it at P0 + 4 (as-of P0 + 3); it is not mined.
    const HouseAttest attA = [&] {
        const CMutableTransaction m = Run4AttestTx(house, Run4AttestPayload(house, P0 + 4), fundHouse, keyPartner, true);
        HouseAttest a;
        CDataStream ss(m.vchHousePayload, SER_NETWORK, PROTOCOL_VERSION);
        ss >> a;
        return a;
    }();

    // The partners DEFER instead, at P0 + 5.
    const CMutableTransaction mtxDefer = Run4DeferTx(house, COutPoint(uint256S("35d0"), 0), keyPartner, true);
    std::string r = URX12Run(house, mtxDefer, P0 + 5);
    BOOST_REQUIRE_MESSAGE(r.empty(), "S1X-35 setup: the partners' DEFER was refused: " + r);
    BOOST_REQUIRE_MESSAGE(HouseEffectiveStatus(house, P0 + 6) == HOUSE_STATUS_DEFERRED,
                          std::string("S1X-35 setup: after the DEFER the house is ") + Run4Status(house, P0 + 6));

    // At P0 + 6 a relayer sends ATTEST_A with its own funding input and the post-DEFER priors, keeping the approver's
    // signature.
    {
        HouseAttest att = Run4AttestPayload(house, P0 + 4);   // the post-DEFER priors, ATTEST_A's as-of
        att.vApproverIndex = attA.vApproverIndex;
        att.vApproverSig = attA.vApproverSig;
        CHouse houseAfter = house;
        r = URX12Run(houseAfter, Run4AttestTx(house, att, fundRelayer, keyPartner, false), P0 + 6);
        BOOST_CHECK_MESSAGE(r == "bad-house-attest-approver",
                            "S1X-35: the displaced ATTEST re-funded by a relayer after the partners' DEFER was " +
                            (r.empty() ? std::string("ACCEPTED: the house is now ") + Run4Status(houseAfter, P0 + 7) +
                                             " (it was Deferred), so the deferral the partners invoked is lifted"
                                       : "refused for another reason: " + r));
        // Control: the same attestation signed over its own inputs is accepted (the partners' own recovery).
        houseAfter = house;
        r = URX12Run(houseAfter, Run4AttestTx(house, Run4AttestPayload(house, P0 + 4), fundRelayer, keyPartner, true), P0 + 6);
        BOOST_CHECK_MESSAGE(r.empty(), "S1X-35 control: the ATTEST signed over its own inputs was refused: " + r);
    }

    // A DEFER the partners signed over one funding input, re-funded by someone else before any other activation.
    {
        CHouse houseStressed = MakeGuardHouse();
        houseStressed.vPartner.Edit(0).vchPubKey = house.vPartner[0].vchPubKey;
        houseStressed.nMintedUnits = 0;
        houseStressed.amountLastAttestReserves = 0;
        houseStressed.nProtestOpen = 1;
        houseStressed.nProtestHeight = P0;
        houseStressed.nProtestDemandHeight = P0 - 10;
        houseStressed.nLastAttestHeight = P0;
        const CMutableTransaction mtxSigned = Run4DeferTx(houseStressed, fundHouse, keyPartner, true);
        CHouse h1 = houseStressed;
        r = URX12Run(h1, Run4DeferTx(houseStressed, fundRelayer, keyPartner, false, &mtxSigned), P0 + 5);
        BOOST_CHECK_MESSAGE(r == "bad-house-defer-approver",
                            "S1X-35: a DEFER the partners signed over another funding input, re-funded by a relayer, was " +
                            (r.empty() ? std::string("ACCEPTED") : "refused for another reason: " + r));
        CHouse h2 = houseStressed;
        r = URX12Run(h2, mtxSigned, P0 + 5);
        BOOST_CHECK_MESSAGE(r.empty(), "S1X-35 control: the DEFER over its own input was refused: " + r);
    }
}

// ===========================================================================
// testing (2026-11-26): S1X-50 (security 11-26: Low; from testing's S1X-15 site list). CLOSE pins every partner share
// and the mutual-fund output to exact values. A partner output is untagged P2PKH, and the fund output isn't tagged
// either (AddCoins tags no CLOSE output), so AreFreeBankOutputsStandard refuses a CLOSE in which either one is below
// dust. Then the failed house can't CLOSE through standard relay. The fund is the rounding remainder whenever the
// residual covers the live escrow, so a 1-sat fund is the ordinary case, not an edge case.
// The fix's layout isn't settled. Security's suggestion (not yet agreed): fold every share below dust into the fund,
// and if the fund is still below dust it goes to the fee (no fund output). So for each case this test asks only that
// SOME CLOSE be valid at consensus AND standard, trying two layouts: master's (exact shares + fund) and security's.
// If the fix chooses a third layout, add it to the candidates.
// FAILS on master 7f65d2e in cases (a), (b) and (c) (master's layout is refused "dust", security's is refused at
// consensus); the control passes.
// ===========================================================================
namespace {
struct Run4CloseCase {
    const char* name;
    CAmount pot;               // the insolvency pot (the senior claim is 100 units at 1 sat a mg)
    CAmount live0, live1;      // the two partners' live pledge coins
    CAmount pledge0, pledge1;  // their insolvent pledges (the share weights)
};

// The CLOSE outputs consensus pins today, and security's suggested layout.
void Run4CloseLayouts(const CHouse& house, CAmount live, std::vector<CTxOut>& vMaster, std::vector<CTxOut>& vFolded,
                      std::string& strShape)
{
    const CAmount senior = SeniorSatsReserved(house.nInsolventUnits + house.nInsolventDepositPrincipal,
                                              house.nInsolventGoldMg, house.amountInsolventPot,
                                              house.nInsolventSatsPerGram);
    const CAmount residual = house.amountInsolventPot > senior ? house.amountInsolventPot - senior : 0;
    const CAmount paid = std::min(residual, live);
    const CAmount sum = house.vPartner[0].amountInsolventPledge + house.vPartner[1].amountInsolventPledge;
    std::vector<CTxOut> vShare;
    CAmount shares = 0;
    for (size_t j = 0; j < 2 && paid > 0; j++) {
        const CAmount s = HouseResidualShare(house.vPartner[j].amountInsolventPledge, paid, sum);
        if (s > 0) {
            vShare.emplace_back(s, NoteScriptForPubKey(house.vPartner[j].vchPubKey));
            shares += s;
        }
    }
    const CAmount fund = live - shares;
    vMaster = vShare;
    if (fund > 0)
        vMaster.emplace_back(fund, MutualFundScript());
    const CAmount dust = GetDustThreshold(CTxOut(0, NoteScriptForPubKey(house.vPartner[0].vchPubKey)), ::dustRelayFee);
    vFolded.clear();
    CAmount folded = fund;
    for (const CTxOut& o : vShare) {
        if (o.nValue < dust)
            folded += o.nValue;
        else
            vFolded.push_back(o);
    }
    const CAmount dustFund = GetDustThreshold(CTxOut(0, MutualFundScript()), ::dustRelayFee);
    if (folded >= dustFund)
        vFolded.emplace_back(folded, MutualFundScript());
    strShape = strprintf("shares %s, fund %d (dust %d)",
                         [&] { std::string r; for (const CTxOut& o : vShare) r += (r.empty() ? "" : "+") + std::to_string(o.nValue); return r.empty() ? std::string("none") : r; }(),
                         fund, dust);
}
} // namespace

BOOST_AUTO_TEST_CASE(s1x_50_a_failed_house_can_always_close_through_standard_relay)
{
    const COutPoint a0(uint256S("a0"), 0), a1(uint256S("a1"), 0);
    const std::vector<Run4CloseCase> vCase = {
        {"control: every output above dust", 2000100, 1000000, 1000000, 1000000, 1000000},
        {"(a) a sub-dust partner share", 300100, 1000000, 1000, 1000000, 1000},
        {"(b) a sub-dust fund (the rounding remainder)", 50000000, 500000, 500001, 500000, 500000},
        {"(c) a sub-dust share and a sub-dust fund, below dust together", 50000000, 1000000, 101, 1000000, 100},
    };
    for (const Run4CloseCase& c : vCase) {
        CHouse house = MakeFailedHouse(c.pot);
        house.vPartner.Edit(0).amountInsolventPledge = c.pledge0;
        house.vPartner.Edit(1).amountInsolventPledge = c.pledge1;
        const int nOpen = (int)HouseClaimWindowCloses(house, 1000000);
        BOOST_REQUIRE(nOpen > 0);
        auto fnGetHouse = [&](uint32_t id, CHouse& out) { if (id == house.nHouseID) { out = house; return true; } return false; };
        auto fnGetCoin = [&](const COutPoint& o, Coin& coin) {
            if (o == a0) { coin = GuardEscrowCoin(house.nHouseID, c.live0); return true; }
            if (o == a1) { coin = GuardEscrowCoin(house.nHouseID, c.live1); return true; }
            return false;
        };
        std::vector<CTxOut> vMaster, vFolded;
        std::string strShape;
        Run4CloseLayouts(house, c.live0 + c.live1, vMaster, vFolded, strShape);
        std::string strReport;
        bool fAny = false;
        for (int k = 0; k < 2; k++) {
            const CMutableTransaction mtx = MakeCloseTx(house.nHouseID, {a0, a1}, k == 0 ? vMaster : vFolded);
            CValidationState state;
            CHouse houseOut;
            size_t nPinned = 0;   // MP1-13: the policy waives dust on the outputs consensus pins, as ATMP passes them
            const bool fConsensus = CheckHouseOperation(CTransaction(mtx), state, nOpen, fnGetHouse, GuardNoHash,
                                                        GuardNoClass, fnGetCoin, GuardNoBlock, houseOut, OpPath::BLOCK, &nPinned);
            std::string strPolicy;
            const bool fStandard = AreFreeBankOutputsStandard(CTransaction(mtx), strPolicy, nPinned);
            fAny = fAny || (fConsensus && fStandard);
            strReport += strprintf("%s layout: consensus %s, policy %s; ", k == 0 ? "master's" : "security's",
                                   fConsensus ? "OK" : state.GetRejectReason(), fStandard ? "OK" : strPolicy);
        }
        BOOST_CHECK_MESSAGE(fAny, strprintf("S1X-50 %s (%s): no CLOSE is both valid and standard: %s", c.name, strShape,
                                            strReport));
    }
}

// S1X-50, the residual settle (testing 2026-11-26; security 11-26 Medium): a RECLAIM at an insolvent house pays each
// partner's pinned share at P2PKH exactly, the same as CLOSE, so a share below dust made it non-standard too. A
// policy-level check (the consensus side of RECLAIM is unchanged): a RECLAIM carrying a 300-sat P2PKH share must pass
// AreFreeBankOutputsStandard. FAILS on master 7f65d2e ("dust").
BOOST_AUTO_TEST_CASE(s1x_50_a_residual_settle_with_a_sub_dust_share_is_standard)
{
    CMutableTransaction mtx = MakeReclaimTx(7, 1, COutPoint(uint256S("a1"), 0));
    CKey k;
    k.MakeNewKey(true);
    const CPubKey pub = k.GetPubKey();
    mtx.vout.insert(mtx.vout.begin(), CTxOut(300, NoteScriptForPubKey(std::vector<unsigned char>(pub.begin(), pub.end()))));
    std::string strReason;
    // MP1-13: the share is pinned (the house check's count, 1 here); ATMP passes the count it reports
    const bool fStandard = AreFreeBankOutputsStandard(CTransaction(mtx), strReason, 1);
    BOOST_CHECK_MESSAGE(fStandard, "S1X-50: a residual-settle RECLAIM with a 300-sat partner share is non-standard (" +
                                   strReason + "), so stock nodes never relay it");
    // MP1-13 (security 12-07): a tail partner's RECLAIM pins nothing, so the same 300-sat output is dust there
    strReason.clear();
    BOOST_CHECK(!AreFreeBankOutputsStandard(CTransaction(mtx), strReason, 0));
    BOOST_CHECK_EQUAL(strReason, "dust");
}

// HR1-3 (houses max run 1 #3; testing 2026-12-03). A residual settle (RECLAIM at an insolvent
// house) must carry the mutual fund output when the live escrow is over the residual (validation_house.cpp, the settle's
// amountFund), at the same place as CLOSE's. IsStandardTx's script-type exemption for the fund script names
// HOUSE_OP_CLOSE only (policy.cpp, "CLOSE's mutual fund output"), and S1X-50's fix covered the dust rule only, so such a
// settle is non-standard and stock nodes on main and easynet (fRequireStandard) never relay or mine it. The control: a
// CLOSE with the same outputs is standard. FAILS on master d7ddef53 ("scriptpubkey").
BOOST_AUTO_TEST_CASE(hr1_3_a_residual_settle_with_a_fund_output_is_standard)
{
    CKey k;
    k.MakeNewKey(true);
    const CPubKey pub = k.GetPubKey();
    const CTxOut share(1 * COIN, NoteScriptForPubKey(std::vector<unsigned char>(pub.begin(), pub.end())));
    const CTxOut fund(50000, MutualFundScript());
    const COutPoint escrow(uint256S("a1"), 0);
    std::string strReason;
    const bool fClose = IsStandardTx(CTransaction(MakeCloseTx(7, {escrow}, {share, fund})), strReason, true);
    BOOST_REQUIRE_MESSAGE(fClose, "control: a CLOSE paying one share and the fund is non-standard (" + strReason + ")");
    CMutableTransaction settle = MakeReclaimTx(7, 1, escrow);
    settle.vout = {share, fund};
    strReason.clear();
    const bool fSettle = IsStandardTx(CTransaction(settle), strReason, true);
    BOOST_CHECK_MESSAGE(fSettle, "HR1-3: a residual settle paying one share and the fund is non-standard (" + strReason +
                                 "), so stock nodes never relay it and the partners' residual stays held");
    // security 12-03: the exemption covers the first fund output only (consensus pins at most one), so a second one, in
    // a CLOSE or any RECLAIM, stays non-standard and can't ride the dust waiver.
    for (const bool fIsClose : {true, false}) {
        CMutableTransaction two = fIsClose ? MakeCloseTx(7, {escrow}, {share, fund}) : MakeReclaimTx(7, 1, escrow);
        two.vout = {share, fund, CTxOut(1, MutualFundScript())};
        strReason.clear();
        BOOST_CHECK_MESSAGE(!IsStandardTx(CTransaction(two), strReason, true),
                            std::string(fIsClose ? "CLOSE" : "RECLAIM") + " with two fund outputs is standard");
        BOOST_CHECK_EQUAL(strReason, "scriptpubkey");
    }
}

// HR1-1's class guard (Michael 2026-12-03; security's design review 12-03): a house record's stage stamp is in memory
// only. Two records that differ only in the stamp serialize to the same bytes, and every read resets it: a decode, and
// HouseDB's cache of decoded records. So no stamp survives a write, and the next block stages a database read.
BOOST_AUTO_TEST_CASE(hr1_1_the_stage_stamp_never_reaches_bytes_and_every_read_resets_it)
{
    const CHouse a = MakeFailedHouse(160);
    CHouse b = a;
    b.nStageBase = 5;
    CDataStream sa(SER_DISK, CLIENT_VERSION), sb(SER_DISK, CLIENT_VERSION);
    sa << a;
    sb << b;
    BOOST_CHECK(std::vector<char>(sa.begin(), sa.end()) == std::vector<char>(sb.begin(), sb.end()));
    CHouse c;
    c.nStageBase = 9;
    sb >> c;
    BOOST_CHECK_EQUAL(c.nStageBase, 0u);

    // Written with a stamp (a record staged in the block that writes it), read twice: the first a decode, the second
    // from the cache. Both carry 0, and a new block's stage takes the read.
    HouseDB db(1 << 20, true /* fMemory */);
    CHouse w = a;
    w.nStageBase = 3;
    BOOST_REQUIRE(SideDBTestAccess::WriteHouse(db, w));
    CHouse r1, r2;
    r1.nStageBase = 7;
    r2.nStageBase = 7;
    BOOST_REQUIRE(db.GetHouse(w.nHouseID, r1));
    BOOST_REQUIRE(db.GetHouse(w.nHouseID, r2));
    BOOST_CHECK_EQUAL(r1.nStageBase, 0u);
    BOOST_CHECK_EQUAL(r2.nStageBase, 0u);
    HouseBlockStage next;
    CValidationState state;
    BOOST_CHECK(next.Stage(r2, uint256S("01"), state));
}

// HR1-1's class guard: HouseBlockStage takes a record only if it was built on the house's current one. A database read
// (stamp 0, the block's start) stages first; a record built on Get's copy stages next; a record built on an older copy
// (HR1-1: RECOURSE's escrow form on the block-start copy after a same-block ESCROW_MERGE) is refused with no peer score,
// and the staged record stays as it was.
BOOST_AUTO_TEST_CASE(hr1_1_house_block_stage_refuses_a_record_built_on_an_older_copy)
{
    const CHouse h = MakeFailedHouse(160);   // as a database read hands it out: stamp 0
    HouseBlockStage st;
    CHouse x;
    BOOST_CHECK(!st.Get(h.nHouseID, x));
    CHouse m = h;                            // a slot-free writer (ESCROW_MERGE) on the database read
    m.nMintedUnits += 1;
    CValidationState s1;
    BOOST_REQUIRE(st.Stage(m, uint256S("01"), s1));
    BOOST_REQUIRE(st.Get(h.nHouseID, x));
    BOOST_CHECK_EQUAL(x.nStageBase, 1u);
    x.nMintedUnits += 1;                     // a writer on the staged record
    CValidationState s2;
    BOOST_REQUIRE(st.Stage(x, uint256S("02"), s2));
    CHouse y;
    BOOST_REQUIRE(st.Get(h.nHouseID, y));
    BOOST_CHECK_EQUAL(y.nStageBase, 2u);
    BOOST_CHECK_EQUAL(y.nMintedUnits, h.nMintedUnits + 2);

    for (const CHouse& stale : {h, x}) {     // the block-start copy, and the first staged version
        CHouse w = stale;
        w.nMintedUnits += 10;
        CValidationState s;
        BOOST_CHECK(!st.Stage(w, uint256S("03"), s));
        BOOST_CHECK_EQUAL(s.GetRejectReason(), "bad-house-stale-base");
        int nDoS = -1;
        BOOST_CHECK(s.IsInvalid(nDoS));
        BOOST_CHECK_EQUAL(nDoS, 0);
    }
    CHouse z;
    BOOST_REQUIRE(st.Get(h.nHouseID, z));
    BOOST_CHECK_EQUAL(z.nStageBase, 2u);
    BOOST_CHECK_EQUAL(z.nMintedUnits, h.nMintedUnits + 2);

    CHouse other = h;                        // another house's database read stages on its own
    other.nHouseID = h.nHouseID + 1;
    CValidationState s3;
    BOOST_CHECK(st.Stage(other, uint256S("04"), s3));
}

// The stage keeps a block's list changes out of its records: Get's copy holds none of its own and reads them through
// the stage, and Records() hands back each record with the block's changes relative to its source, as one record
// carrying every change would hold them. A run of writers, each on Get's copy (adds, removes, a re-add of a database
// entry, removing an entry added in the block), against one reference record that makes every change itself.
BOOST_AUTO_TEST_CASE(house_block_stage_keeps_list_changes_out_of_its_records)
{
    HouseDB db(1 << 20, true /* fMemory */);
    CHouse base = MakeFailedHouse(170);
    const COutPoint a(uint256S("a1"), 0), b(uint256S("b1"), 0), c(uint256S("c1"), 1), d(uint256S("d1"), 0),
        e(uint256S("e1"), 2), r1(uint256S("f1"), 0), r2(uint256S("f2"), 0);
    for (const COutPoint& o : {a, b, c})
        base.EscrowListAdd(HOUSE_ESCROW_LIST_CHANGE, o);
    base.EscrowListAdd(HOUSE_ESCROW_LIST_RESERVE, r1);
    BOOST_REQUIRE(SideDBTestAccess::WriteHouse(db, base));
    CHouse read;
    BOOST_REQUIRE(db.GetHouse(base.nHouseID, read));

    const uint8_t CH = HOUSE_ESCROW_LIST_CHANGE, RS = HOUSE_ESCROW_LIST_RESERVE;
    typedef std::function<void(CHouse&)> Writer;
    const std::vector<Writer> vWriter = {
        [&](CHouse& h) { BOOST_REQUIRE(h.EscrowListRemove(CH, a)); h.EscrowListAdd(CH, d); },
        [&](CHouse& h) { BOOST_REQUIRE(h.EscrowListRemove(CH, d)); h.EscrowListAdd(CH, e); },   // added in the block
        [&](CHouse& h) { BOOST_REQUIRE(h.EscrowListRemove(RS, r1)); h.EscrowListAdd(RS, r2); },
        [&](CHouse& h) { h.EscrowListAdd(CH, a); BOOST_REQUIRE(h.EscrowListRemove(CH, b)); },   // a, again
        [&](CHouse& h) { BOOST_REQUIRE(!h.EscrowListRemove(CH, b)); h.nMintedUnits += 1; },
    };
    CHouse ref = read;
    HouseBlockStage st;
    {
        CHouse first = read;   // the first writer on the database read
        vWriter[0](first);
        vWriter[0](ref);
        CValidationState state;
        BOOST_REQUIRE(st.Stage(first, uint256S("01"), state));
    }
    for (size_t i = 1; i < vWriter.size(); i++) {
        CHouse h;
        BOOST_REQUIRE(st.Get(read.nHouseID, h));
        for (const HouseEscrowList& l : h.escrowList)
            BOOST_CHECK(l.setAdded.empty() && l.setRemoved.empty());
        vWriter[i](h);
        vWriter[i](ref);
        CValidationState state;
        BOOST_REQUIRE(st.Stage(h, uint256S(strprintf("%02x", i + 1)), state));
    }
    CHouse got;
    BOOST_REQUIRE(st.Get(read.nHouseID, got));
    for (uint8_t nList = HOUSE_ESCROW_LIST_CHANGE; nList <= HOUSE_ESCROW_LIST_RESERVE; nList++) {
        BOOST_CHECK(got.escrowList[nList].setAdded.empty() && got.escrowList[nList].setRemoved.empty());
        BOOST_CHECK_EQUAL(got.EscrowListCount(nList), ref.EscrowListCount(nList));
        BOOST_CHECK(got.EscrowListLoad(nList) == ref.EscrowListLoad(nList));
        for (const COutPoint& o : {a, b, c, d, e, r1, r2})
            BOOST_CHECK_EQUAL(got.EscrowListed(nList, o), ref.EscrowListed(nList, o));
        std::set<COutPoint> setGot, setRef;
        got.EscrowListForEach(nList, [&](const COutPoint& o) { BOOST_CHECK(setGot.insert(o).second); return true; });
        ref.EscrowListForEach(nList, [&](const COutPoint& o) { setRef.insert(o); return true; });
        BOOST_CHECK(setGot == setRef);
    }
    BOOST_CHECK_EQUAL(got.nMintedUnits, ref.nMintedUnits);
    const std::vector<CHouse> vRecord = st.Records();
    BOOST_REQUIRE_EQUAL(vRecord.size(), 1U);
    BOOST_CHECK(vRecord[0].pEscrowSource == ref.pEscrowSource);
    for (uint8_t nList = HOUSE_ESCROW_LIST_CHANGE; nList <= HOUSE_ESCROW_LIST_RESERVE; nList++) {
        BOOST_CHECK(vRecord[0].escrowList[nList].setAdded == ref.escrowList[nList].setAdded);
        BOOST_CHECK(vRecord[0].escrowList[nList].setRemoved == ref.escrowList[nList].setRemoved);
        BOOST_CHECK_EQUAL(vRecord[0].escrowList[nList].nCount, ref.escrowList[nList].nCount);
    }
    // Written, the records read back as the reference's lists (taken before the write: the reference reads its lists
    // through the database it was read from, which the write moves on)
    std::vector<COutPoint> vRefList[2];
    for (uint8_t nList = HOUSE_ESCROW_LIST_CHANGE; nList <= HOUSE_ESCROW_LIST_RESERVE; nList++)
        vRefList[nList] = ref.EscrowListLoad(nList);
    BOOST_REQUIRE(SideDBTestAccess::WriteHouse(db, vRecord[0]));
    CHouse back;
    BOOST_REQUIRE(db.GetHouse(read.nHouseID, back));
    for (uint8_t nList = HOUSE_ESCROW_LIST_CHANGE; nList <= HOUSE_ESCROW_LIST_RESERVE; nList++) {
        BOOST_CHECK(back.EscrowListLoad(nList) == vRefList[nList]);
        BOOST_CHECK_EQUAL(back.EscrowListCount(nList), vRefList[nList].size());
    }
    // The class guard still holds: the database read is stale once the house is staged
    CHouse stale = read;
    stale.nMintedUnits += 10;
    CValidationState state;
    BOOST_CHECK(!st.Stage(stale, uint256S("10"), state));
    BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-house-stale-base");
}

// A house record's partners (HousePartnerList) and tranches (HouseSharedList): copies share each partner and the
// tranche list until one edits them; an edit of a shared partner gives the editor a record of its own for that partner
// alone, and of an unshared one changes it in place; a copy made after an edit gets its own record of each partner
// handed out (the editor may still write through its reference); Adopt swaps in a new list; the bytes are the vector's.
// The block stage's Get copies share the staged record's partners, and a copy's edit reaches the stage only when
// staged.
BOOST_AUTO_TEST_CASE(house_shared_lists_copies_share_until_edited)
{
    // The partners
    std::vector<HousePartner> vP(3);
    for (size_t i = 0; i < vP.size(); i++) {
        vP[i].amountPledge = (CAmount)(100 + i);
        vP[i].vOutPledge.push_back(COutPoint(uint256S(strprintf("7a%02x", i)), (uint32_t)i));
    }
    HousePartnerList pa;
    BOOST_CHECK(pa.empty() && pa.begin() == pa.end());
    pa.Adopt(std::vector<HousePartner>(vP));
    BOOST_CHECK_EQUAL(pa.size(), vP.size());
    CAmount nSum = 0;
    for (const HousePartner& p : pa)
        nSum += p.amountPledge;
    BOOST_CHECK_EQUAL(nSum, 303);
    HousePartnerList pb = pa;
    for (size_t i = 0; i < vP.size(); i++)
        BOOST_CHECK(pb.SharesWith(pa, i) && &pb[i] == &pa[i]);   // one record each
    // An edit of a shared partner: a record of its own for that partner alone
    pb.Edit(1).amountPledge = 7;
    BOOST_CHECK(!pb.SharesWith(pa, 1) && pb.SharesWith(pa, 0) && pb.SharesWith(pa, 2));
    BOOST_CHECK(pa[1].amountPledge == 101 && pb[1].amountPledge == 7);
    // Of an unshared one: in place
    const HousePartner* pB1 = &pb[1];
    pb.Edit(1).status = HOUSE_PARTNER_TAIL;
    BOOST_CHECK(&pb[1] == pB1 && pb[1].status == HOUSE_PARTNER_TAIL && pa[1].status == HOUSE_PARTNER_ACTIVE);
    // A copy made after an edit gets its own record of the partner handed out, so a write through the editor's
    // reference doesn't reach it; the partners never handed out stay shared
    HousePartnerList pc = pa;
    HousePartner& rC0 = pc.Edit(0);
    BOOST_CHECK(!pc.SharesWith(pa, 0) && pc.SharesWith(pa, 1));   // partner 0 was shared with pa: cloned alone
    HousePartnerList pd = pc;
    BOOST_CHECK(!pd.SharesWith(pc, 0) && pd.SharesWith(pc, 1) && pd.SharesWith(pc, 2));
    rC0.amountPledge = 5;
    BOOST_CHECK(pc[0].amountPledge == 5 && pd[0].amountPledge == 100 && pa[0].amountPledge == 100);
    HousePartnerList pe = pd;   // pd was never edited: pe shares every partner
    for (size_t i = 0; i < vP.size(); i++)
        BOOST_CHECK(pe.SharesWith(pd, i));
    // A move keeps what was handed out: a copy of the moved-to list still gets its own record of partner 0
    HousePartnerList pm = std::move(pc);
    BOOST_CHECK(pc.empty() && &pm[0] == &rC0);
    HousePartnerList pn = pm;
    BOOST_CHECK(!pn.SharesWith(pm, 0) && pn.SharesWith(pm, 1));
    // The list itself
    pn.Add(vP[0]);
    BOOST_CHECK(pn.size() == 4 && pm.size() == 3 && pn[3].amountPledge == 100);
    pn.Truncate(2);
    BOOST_CHECK(pn.size() == 2 && pn.SharesWith(pm, 1));
    pn.Truncate(5);
    BOOST_CHECK_EQUAL(pn.size(), 2U);
    pn.Clear();
    BOOST_CHECK(pn.empty() && pm.size() == 3);
    // The bytes: the vector's
    {
        CDataStream ssList(SER_DISK, PROTOCOL_VERSION), ssVector(SER_DISK, PROTOCOL_VERSION);
        ssList << pa;
        ssVector << vP;
        BOOST_CHECK(std::string(ssList.begin(), ssList.end()) == std::string(ssVector.begin(), ssVector.end()));
        CDataStream ssEmpty(SER_DISK, PROTOCOL_VERSION), ssNone(SER_DISK, PROTOCOL_VERSION);
        ssEmpty << HousePartnerList();
        ssNone << std::vector<HousePartner>();
        BOOST_CHECK(std::string(ssEmpty.begin(), ssEmpty.end()) == std::string(ssNone.begin(), ssNone.end()));
    }

    // The tranches
    std::vector<CEscrowTranche> v;
    for (uint32_t i = 0; i < 5; i++)
        v.emplace_back(i, (CAmount)(1000 + i), 10 + i);
    HouseSharedList<CEscrowTranche> a;
    BOOST_CHECK(a.empty() && a.begin() == a.end());
    a.Adopt(std::vector<CEscrowTranche>(v));
    BOOST_CHECK_EQUAL(a.size(), v.size());
    HouseSharedList<CEscrowTranche> b = a;
    BOOST_CHECK(a.SharesWith(b) && &a.Get() == &b.Get());   // one list
    // An edit on a shared list: a list of its own first
    b.Edit().emplace_back(9u, (CAmount)9, 99u);
    BOOST_CHECK(!a.SharesWith(b));
    BOOST_CHECK_EQUAL(a.size(), v.size());
    BOOST_CHECK_EQUAL(b.size(), v.size() + 1);
    // On an unshared one: in place
    const std::vector<CEscrowTranche>* pB = &b.Get();
    b.Edit()[0].amount = 7;
    BOOST_CHECK(&b.Get() == pB && b[0].amount == 7 && a[0].amount == 1000);
    // A copy made after an edit gets its own list, so a write through the editor's reference doesn't reach it
    HouseSharedList<CEscrowTranche> c = a;
    std::vector<CEscrowTranche>& vC = c.Edit();
    HouseSharedList<CEscrowTranche> d = c;
    BOOST_CHECK(!d.SharesWith(c));
    vC[1].amount = 5;
    BOOST_CHECK(c[1].amount == 5 && d[1].amount == 1001 && a[1].amount == 1001);
    HouseSharedList<CEscrowTranche> e = d;   // d was never edited: e shares it
    BOOST_CHECK(e.SharesWith(d));
    // The bytes: the vector's
    CDataStream ssList(SER_DISK, PROTOCOL_VERSION), ssVector(SER_DISK, PROTOCOL_VERSION);
    ssList << a;
    ssVector << v;
    BOOST_CHECK(std::string(ssList.begin(), ssList.end()) == std::string(ssVector.begin(), ssVector.end()));
    CDataStream ssEmpty(SER_DISK, PROTOCOL_VERSION), ssNone(SER_DISK, PROTOCOL_VERSION);
    ssEmpty << HouseSharedList<CEscrowTranche>();
    ssNone << std::vector<CEscrowTranche>();
    BOOST_CHECK(std::string(ssEmpty.begin(), ssEmpty.end()) == std::string(ssNone.begin(), ssNone.end()));

    // Records: a copy of an unedited record shares every partner and the tranche list; a partner write on the copy
    // leaves the original and the other partners shared
    CHouse hMade = MakeFailedHouse(171);
    hMade.vEscrowTranche.Edit().emplace_back(0u, (CAmount)171, 1u);
    CHouse h = hMade;
    BOOST_CHECK(!h.vEscrowTranche.SharesWith(hMade.vEscrowTranche));   // MakeFailedHouse's edit: h has its own
    BOOST_REQUIRE(h.vPartner.size() >= 2);
    CHouse h2 = h;
    for (size_t i = 0; i < h.vPartner.size(); i++)
        BOOST_CHECK(h2.vPartner.SharesWith(h.vPartner, i));
    BOOST_CHECK(h2.vEscrowTranche.SharesWith(h.vEscrowTranche));
    h2.vPartner.Edit(0).status = HOUSE_PARTNER_SETTLED;
    BOOST_CHECK(h.vPartner[0].status != HOUSE_PARTNER_SETTLED);
    BOOST_CHECK(!h2.vPartner.SharesWith(h.vPartner, 0) && h2.vPartner.SharesWith(h.vPartner, 1));
    BOOST_CHECK(h2.vEscrowTranche.SharesWith(h.vEscrowTranche));   // the tranches still shared
    // The round trip of the partner record keeps both lists
    CHouse hRead;
    BOOST_REQUIRE(DeserializeHousePartners(SerializeHousePartners(h2), hRead));
    BOOST_CHECK(SerializeHousePartners(hRead) == SerializeHousePartners(h2));

    // The block stage: Get's copies share the staged record's lists; a copy's edit stays its own until staged
    HouseBlockStage st;
    {
        CValidationState state;
        BOOST_REQUIRE(st.Stage(h, uint256S("01"), state));
    }
    CHouse g1, g2;
    BOOST_REQUIRE(st.Get(h.nHouseID, g1));
    BOOST_REQUIRE(st.Get(h.nHouseID, g2));
    for (size_t i = 0; i < g1.vPartner.size(); i++)
        BOOST_CHECK(g1.vPartner.SharesWith(g2.vPartner, i));
    BOOST_CHECK(g1.vEscrowTranche.SharesWith(g2.vEscrowTranche));
    const COutPoint extra(uint256S("91ff"), 9);
    g1.vPartner.Edit(0).vOutPledge.push_back(extra);
    BOOST_CHECK(!g1.vPartner.SharesWith(g2.vPartner, 0) && g1.vPartner.SharesWith(g2.vPartner, 1));
    const size_t nPledges = h.vPartner[0].vOutPledge.size();
    BOOST_CHECK_EQUAL(g2.vPartner[0].vOutPledge.size(), nPledges);
    CHouse g3;
    BOOST_REQUIRE(st.Get(h.nHouseID, g3));
    BOOST_CHECK_EQUAL(g3.vPartner[0].vOutPledge.size(), nPledges);   // the staged record, unchanged
    {
        CValidationState state;
        BOOST_REQUIRE(st.Stage(g1, uint256S("02"), state));
    }
    CHouse g4;
    BOOST_REQUIRE(st.Get(h.nHouseID, g4));
    BOOST_CHECK_EQUAL(g4.vPartner[0].vOutPledge.size(), nPledges + 1);
    BOOST_CHECK_EQUAL(g3.vPartner[0].vOutPledge.size(), nPledges);   // an earlier copy keeps what it read
}

// HR1-2 (houses max run 1 #2; testing 2026-12-03). CLOSE refuses an escrow coin the house doesn't
// list (fRefuseUnlisted: bad-house-close-unlisted-escrow); the residual settle passes false, so such a coin rides along,
// and since the trigger partner signs the whole tx and outputs past the pinned ones are free, its value leaves as that
// partner's change. HR1-1 makes such coins (a MERGE's coin dropped by a same-block RECOURSE). The control: the same
// settle without the coin is valid. FAILS on master d7ddef53 (accepted).
BOOST_AUTO_TEST_CASE(hr1_2_the_residual_settle_refuses_an_unlisted_escrow_coin)
{
    BOOST_REQUIRE(g_fClockIsHeightForTests);
    CHouse house = MakeFailedHouse(160);   // residual 60: 30 a partner, the fund 100 (house_close_after_the_claim_window)
    house.nMintedUnits = 0;                // every note claimed: the partners are next
    const int h = 2000;
    BOOST_REQUIRE_EQUAL(HouseEffectiveStatus(house, h), HOUSE_STATUS_INSOLVENT);
    BOOST_REQUIRE(HouseCollectionDone(house, h));
    const COutPoint a0(uint256S("a0"), 0), a1(uint256S("a1"), 0), e9(uint256S("e9"), 0);
    auto fnGetHouse = [&](uint32_t id, CHouse& out) { if (id == house.nHouseID) { out = house; return true; } return false; };
    auto fnGetCoin = [&](const COutPoint& o, Coin& c) {
        if (o == a0 || o == a1) { c = GuardEscrowCoin(house.nHouseID, 80); return true; }
        if (o == e9) { c = GuardEscrowCoin(house.nHouseID, 5000); return true; }   // this house's escrow, on no list
        return false;
    };
    auto settle = [&](const std::vector<COutPoint>& vIn, const std::vector<CTxOut>& vOut) {
        HouseReclaim rec;
        rec.nHouseID = house.nHouseID;
        rec.nPartnerIndex = 1;   // GuardTailKey's partner
        CMutableTransaction mtx;
        mtx.nVersion = TRANSACTION_HOUSE_VERSION;
        mtx.nHouseOp = HOUSE_OP_RECLAIM;
        for (const COutPoint& o : vIn)
            mtx.vin.push_back(CTxIn(o));
        mtx.vout = vOut;
        CDataStream ss0(SER_NETWORK, PROTOCOL_VERSION);
        ss0 << rec;
        mtx.vchHousePayload = std::vector<unsigned char>(ss0.begin(), ss0.end());
        BOOST_REQUIRE(GuardTailKey().Sign(HouseReclaimSigHash(CTransaction(mtx), house.houseID), rec.vchSig));
        CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
        ss << rec;
        mtx.vchHousePayload = std::vector<unsigned char>(ss.begin(), ss.end());
        return mtx;
    };
    auto run = [&](const CMutableTransaction& mtx) {
        CUnitsView units(nullptr);
        S1X5HouseUnits(units, house.nHouseID, house.nInsolventHeight, h, 0);   // the chain clock; no swaps
        ReadViewScope scope(&units);
        CValidationState state;
        CHouse out;
        const bool f = CheckHouseOperation(CTransaction(mtx), state, h, fnGetHouse, GuardNoHash, GuardNoClass, fnGetCoin,
                                           GuardNoBlock, out, OpPath::BLOCK);
        return f ? std::string("OK") : state.GetRejectReason();
    };
    const CScript p0 = NoteScriptForPubKey(house.vPartner[0].vchPubKey);
    const CScript p1 = NoteScriptForPubKey(house.vPartner[1].vchPubKey);
    const std::vector<CTxOut> vPinned = {CTxOut(30, p0), CTxOut(30, p1), CTxOut(100, MutualFundScript())};
    BOOST_REQUIRE_EQUAL(run(settle({a0, a1}, vPinned)), "OK");
    std::vector<CTxOut> vTake = vPinned;
    vTake.push_back(CTxOut(5000, p1));   // the unlisted coin's value, as the trigger partner's change
    const std::string s = run(settle({a0, a1, e9}, vTake));
    BOOST_CHECK_MESSAGE(s != "OK", "HR1-2: the residual settle accepted an escrow coin the house doesn't list; its 5,000 "
                                   "sats left as the trigger partner's change (CLOSE refuses the same coin)");
}

// testing 2026-11-27, R5-13 (s1 Claude max run 5 #13; security 11-27: Medium only if a probe costs over 1 ms at ~25k
// listed outpoints, "please measure"). The escrow change and reserve lock lists have no cap, and every no-slot tx on a house
// (DEMAND, pool CREATE, token ops, note TRANSFER) and the per-tip sweep re-read the whole record through
// HouseDB::GetHouse, which deserializes it uncached. This measures one GetHouse of a record holding 25,000 listed
// outpoints from an in-memory LevelDB (a lower bound: on disk it costs more) and checks security's 1 ms line.
BOOST_AUTO_TEST_CASE(r5_13_house_record_read_cost_at_25k_listed_outpoints)
{
    LOCK(cs_main);
    HouseDB db(8 << 20, true, true);   // in-memory
    CHouse h = MakeGuardHouse();
    h.nHouseID = 1;
    h.houseID = uint256S("13a1");
    h.strClassID = "r5-13";
    for (uint32_t i = 0; i < 25000; i++)
        h.EscrowListAdd(HOUSE_ESCROW_LIST_CHANGE, COutPoint(ArithToUint256(arith_uint256(i + 1)), i % 4));
    const uint32_t nLast = 1;
    BOOST_REQUIRE(SideDBTestAccess::WriteBlockEffects(db, {h}, &nLast, uint256S("13b1")));
    CHouse out;
    BOOST_REQUIRE(db.GetHouse(1, out));
    BOOST_REQUIRE_EQUAL(out.EscrowListCount(HOUSE_ESCROW_LIST_CHANGE), 25000U);
    const int N = 200;
    const int64_t t0 = GetTimeMicros();
    for (int i = 0; i < N; i++) {
        CHouse r;
        BOOST_REQUIRE(db.GetHouse(1, r));
    }
    const int64_t nPer = (GetTimeMicros() - t0) / N;
    BOOST_TEST_MESSAGE("R5-13: one GetHouse of a record with 25,000 listed outpoints takes " << nPer << " us (in-memory)");
    BOOST_CHECK_MESSAGE(nPer <= 1000, "R5-13: one GetHouse of a record with 25,000 listed outpoints takes " +
        std::to_string(nPer) + " us, over security's 1 ms line; every no-slot tx on the house and the per-tip sweep pay it");
}

// testing 2026-11-27, R5-13's fix (freebankd mb/run5 1a8fc272): HouseDB::GetHouse keeps decoded records (LRU, bounded by
// HOUSE_CACHE_MAX_BYTES), cleared by every house write. GetHouse is the record ConnectBlock reads, so a stale entry
// would be a node-local consensus split, not just a policy slip. These pin the cache to the database: both write paths
// (a block's effects, and its undo from the record since refactor step 3), copies independent of the cache, the bound.
static CHouse R513House(uint32_t nID, uint32_t nOutpoints)
{
    CHouse h = MakeGuardHouse();
    h.nHouseID = nID;
    h.houseID = ArithToUint256(arith_uint256(0x513000 + nID));
    h.strClassID = "r5-13-" + std::to_string(nID);
    for (uint32_t i = 0; i < nOutpoints; i++)
        h.EscrowListAdd(HOUSE_ESCROW_LIST_CHANGE, COutPoint(ArithToUint256(arith_uint256(((uint64_t)nID << 32) + i + 1)), i % 4));
    return h;
}

BOOST_AUTO_TEST_CASE(r5_13_house_cache_matches_the_database_after_every_write)
{
    LOCK(cs_main);
    HouseDB db(8 << 20, true, true);
    CHouse h = R513House(1, 25000);
    uint32_t nLast = 1;
    BOOST_REQUIRE(SideDBTestAccess::WriteBlockEffects(db, {h}, &nLast, uint256S("13d1")));
    CHouse r;
    BOOST_REQUIRE(db.GetHouse(1, r));
    BOOST_CHECK_EQUAL(db.HouseCacheEntries(), 1U);

    // A caller's copy is its own: changing it leaves the cached record alone.
    r.EscrowListRemove(HOUSE_ESCROW_LIST_CHANGE, COutPoint(ArithToUint256(arith_uint256((1ULL << 32) + 1)), 0));
    r.status = HOUSE_STATUS_INSOLVENT;
    CHouse r2;
    BOOST_REQUIRE(db.GetHouse(1, r2));
    BOOST_CHECK_EQUAL(r2.EscrowListCount(HOUSE_ESCROW_LIST_CHANGE), 25000U);
    BOOST_CHECK(r2.status == h.status);

    // The cost: a cached read of the 25,000-outpoint record is under security's 1 ms line (the copy, not a decode).
    {
        const int N = 200;
        const int64_t t0 = GetTimeMicros();
        for (int i = 0; i < N; i++) {
            CHouse c;
            BOOST_REQUIRE(db.GetHouse(1, c));
        }
        const int64_t nPer = (GetTimeMicros() - t0) / N;
        BOOST_TEST_MESSAGE("R5-13 fix: a cached GetHouse of the 25,000-outpoint record takes " << nPer << " us");
        BOOST_CHECK_MESSAGE(nPer <= 1000, "R5-13 fix: a cached GetHouse takes " + std::to_string(nPer) + " us");
    }

    // A block's effects (connect): the next read returns the new record.
    h.EscrowListAdd(HOUSE_ESCROW_LIST_CHANGE, COutPoint(uint256S("13e1"), 0));
    h.status = HOUSE_STATUS_DEFERRED;
    BOOST_REQUIRE(SideDBTestAccess::WriteBlockEffects(db, {h}, &nLast, uint256S("13d2")));
    BOOST_REQUIRE(db.GetHouse(1, r2));
    BOOST_CHECK_EQUAL(r2.EscrowListCount(HOUSE_ESCROW_LIST_CHANGE), 25001U);
    BOOST_CHECK(r2.status == HOUSE_STATUS_DEFERRED);

    // A disconnect (RestoreBlockUndo, what DisconnectBlock runs), with the cache primed on block 13d2's record: the
    // next read returns block 13d1's.
    BOOST_REQUIRE(db.GetHouse(1, r2));
    BOOST_CHECK_EQUAL(r2.EscrowListCount(HOUSE_ESCROW_LIST_CHANGE), 25001U);
    std::string strError;
    BOOST_REQUIRE(SideDBTestAccess::RestoreBlockUndo(db, uint256S("13d2"), uint256S("13d1"), strError));
    BOOST_REQUIRE(db.GetHouse(1, r2));
    BOOST_CHECK_EQUAL(r2.EscrowListCount(HOUSE_ESCROW_LIST_CHANGE), 25000U);
    BOOST_CHECK(r2.status == R513House(1, 25000).status);

    // Block 13d1 undone (the REGISTER), the cache primed again: the record is gone, cached or not.
    BOOST_REQUIRE(db.GetHouse(1, r2));
    BOOST_REQUIRE(SideDBTestAccess::RestoreBlockUndo(db, uint256S("13d1"), uint256S("13d0"), strError));
    BOOST_CHECK(!db.GetHouse(1, r2));
    BOOST_CHECK_EQUAL(db.HouseCacheEntries(), 0U);
}

// RF-6: the lists left the record, so the largest record is one at its partner caps (~217 KB with its partner part).
static CHouse R513CappedHouse(uint32_t nID)
{
    CHouse h = R513House(nID, 0);
    h.vPartner.Clear();
    h.vEscrowTranche.Edit().clear();
    for (size_t p = 0; p < MAX_HOUSE_PARTNERS; p++) {
        HousePartner partner;
        partner.vchPubKey.assign(33, 0x02);
        partner.amountPledge = HOUSE_MIN_PLEDGE;
        for (size_t k = 0; k < MAX_HOUSE_PLEDGE_OUTPOINTS; k++) {
            partner.vOutPledge.push_back(COutPoint(ArithToUint256(arith_uint256(((uint64_t)nID << 32) + p * 64 + k + 1)), 0));
            h.vEscrowTranche.Edit().emplace_back((uint32_t)p, HOUSE_MIN_PLEDGE, (uint32_t)(100 + k));
        }
        h.vPartner.Add(partner);
    }
    return h;
}

BOOST_AUTO_TEST_CASE(r5_13_house_cache_is_bounded_and_rereads_evicted_records)
{
    LOCK(cs_main);
    HouseDB db(8 << 20, true, true);
    // ~217 KB each at the partner caps: 320 of them pass the 64 MB bound.
    const uint32_t nHouses = 320;
    for (uint32_t id = 1; id <= nHouses; id++) {
        const uint32_t nLast = id;
        CHouse h = R513CappedHouse(id);
        if (id == 1)
            for (uint32_t i = 0; i < 25000; i++)
                h.EscrowListAdd(HOUSE_ESCROW_LIST_CHANGE, COutPoint(ArithToUint256(arith_uint256((1ULL << 32) + i + 1)), i % 4));
        BOOST_REQUIRE(SideDBTestAccess::WriteBlockEffects(db, {h}, &nLast, ArithToUint256(arith_uint256(0x13f000 + id))));
    }
    size_t nPeak = 0;
    for (uint32_t id = 1; id <= nHouses; id++) {
        CHouse r;
        BOOST_REQUIRE(db.GetHouse(id, r));
        BOOST_REQUIRE_EQUAL(r.vPartner.size(), MAX_HOUSE_PARTNERS);
        nPeak = std::max(nPeak, db.HouseCacheBytes());
    }
    BOOST_TEST_MESSAGE("R5-13 fix: cache peak " << nPeak << " bytes, " << db.HouseCacheEntries() << " entries of " << nHouses);
    BOOST_CHECK(nPeak <= HouseDB::HOUSE_CACHE_MAX_BYTES);
    BOOST_CHECK(db.HouseCacheEntries() < nHouses);   // the bound evicted some
    // House 1 was the least recently used: evicted, it rereads whole and correct from the database.
    CHouse r;
    BOOST_REQUIRE(db.GetHouse(1, r));
    BOOST_CHECK_EQUAL(r.EscrowListCount(HOUSE_ESCROW_LIST_CHANGE), 25000U);
    BOOST_CHECK(r.houseID == ArithToUint256(arith_uint256(0x513000 + 1)));
    BOOST_CHECK(r.vPartner[63].vOutPledge[63] == COutPoint(ArithToUint256(arith_uint256((1ULL << 32) + 63 * 64 + 63 + 1)), 0));
    const std::vector<COutPoint> vListed = r.EscrowListLoad(HOUSE_ESCROW_LIST_CHANGE);   // RF-6: sorted, from the keys
    BOOST_CHECK(std::binary_search(vListed.begin(), vListed.end(),
                                   COutPoint(ArithToUint256(arith_uint256((1ULL << 32) + 25000)), 24999 % 4)));
}

// ===========================================================================
// testing (2026-11-29): S1X-64 (Claude max run 7 #9; security 11-29: Medium, the S1X-3 / S1X-6 / S2X-6 class;
// D-2026-11-29-1). A tail RECLAIM checks the capital only when N + D != 0 (validation.cpp ~5703), and EXIT compares N + D
// with CapitalCapUnits, which subtracts what the house owes outside its notes (pending swaps, live shortfalls) and clamps
// at 0 (~5297). So once every note is swapped (N = D = 0) a partner leaves while capacity is below what is still owed.
// The fix (security): N + D + owed against the unclamped capacity at EXIT and RECLAIM. Capacity here is the test hook's,
// 60,000 mg per ACTIVE partner (the hook sees the house after the exit, for EXIT). N = D = 0 throughout.
// RECLAIM (the guard house: one active partner, the tail partner unlocked): owed 50,000 passes the cap (control); 100,000
// pending in swaps, or a live 100,000 mg shortfall paid the block before, is refused bad-house-reclaim-cap.
// EXIT by partner 1 of 2 (capacity after: 60,000): owed 50,000 passes (control); 100,000 pending or a live 100,000
// shortfall is refused bad-house-exit-cap; with 3 active partners (120,000 after the exit) 100,000 pending passes.
// The refused cases FAIL on master 8f44c298 (accepted); the controls pass before and after the fix.
// ===========================================================================
BOOST_AUTO_TEST_CASE(s1x_64_reclaim_and_exit_count_what_is_owed_with_no_notes_out)
{
    const int H = 20000;
    const int64_t nLapse = (int64_t)Params().GetConsensus().GramAt(H).nShortfallLapseSecs / 600;
    BOOST_REQUIRE(nLapse > 0);
    const auto fnPrev = g_fnCapitalForChecksTestOverride;
    g_fnCapitalForChecksTestOverride = [](const CHouse& h, int, CHouseCapital& cap) {
        cap.nEscrowMg = cap.nCapacityMg = 60000 * (uint64_t)h.ActivePartnerCount();
        cap.nTillMg = 100 * cap.nCapacityMg;
    };
    struct Case { const char* name; uint64_t nPending; uint64_t nShortfall; bool fRefuse; int nActive; };
    auto fnUnits = [&](CUnitsView& units, uint32_t nHouseID, const Case& c) {
        if (c.nPending)
            units.Put(SwapPendingKey(nHouseID), c.nPending);
        if (c.nShortfall) {
            CShortfallLedger led;
            led.vEntry.push_back(std::make_pair(ClockAtHeight(H - 1).Value(), c.nShortfall));
            units.Put(ShortfallLedgerKey(nHouseID), led);
        }
    };

    // RECLAIM
    const Case reclaimCases[] = {{"control, 50,000 pending (under capacity)", 50000, 0, false, 1},
                                 {"100,000 pending in swaps, capacity 60,000", 100000, 0, true, 1},
                                 {"a live 100,000 mg shortfall, capacity 60,000", 0, 100000, true, 1}};
    for (const Case& c : reclaimCases) {
        CHouse house = MakeGuardHouse();
        house.nLastAttestHeight = H;                                     // fresh: effectively Open at H
        BOOST_REQUIRE_EQUAL(HouseEffectiveStatus(house, H), HOUSE_STATUS_OPEN);
        BOOST_REQUIRE_EQUAL(house.nMintedUnits, 0u);
        BOOST_REQUIRE_EQUAL(house.nDepositUnits, 0u);
        BOOST_REQUIRE_EQUAL(house.ActivePartnerCount(), 1);
        CUnitsView units(nullptr);
        fnUnits(units, house.nHouseID, c);
        ReadViewScope scope(&units);
        BOOST_REQUIRE_EQUAL((uint64_t)HouseOwedOutsideNotesMg(house, H), c.nPending + c.nShortfall);   // the case is what it says

        auto fnGetHouse = [&](uint32_t id, CHouse& out) { if (id == house.nHouseID) { out = house; return true; } return false; };
        auto fnGetCoin = [&](const COutPoint& o, Coin& coin) {
            if (o == COutPoint(uint256S("a1"), 0)) { coin = GuardEscrowCoin(house.nHouseID, HOUSE_MIN_PLEDGE); return true; }
            return false;
        };
        CMutableTransaction mtx = MakeReclaimTx(house.nHouseID, 1, COutPoint(uint256S("a1"), 0), &house.houseID);
        CValidationState state; CHouse houseOut;
        const bool fOk = CheckHouseOperation(CTransaction(mtx), state, H, fnGetHouse, GuardNoHash, GuardNoClass, fnGetCoin,
                                             GuardNoBlock, houseOut, OpPath::BLOCK);
        const std::string strReason = state.GetRejectReason();
        if (c.fRefuse)
            BOOST_CHECK_MESSAGE(!fOk && strReason == "bad-house-reclaim-cap",
                                std::string("S1X-64 RECLAIM (") + c.name + "): a tail partner took its pledge back from a "
                                "house with no notes out whose capacity is below what it still owes (got: " +
                                (fOk ? std::string("accepted") : strReason) + ")");
        else
            BOOST_CHECK_MESSAGE(fOk, std::string("S1X-64 RECLAIM control (") + c.name + "): refused " + strReason);
    }

    // EXIT
    const Case exitCases[] = {{"control, 50,000 pending, capacity after the exit 60,000", 50000, 0, false, 2},
                              {"100,000 pending, capacity after the exit 60,000", 100000, 0, true, 2},
                              {"a live 100,000 mg shortfall, capacity after the exit 60,000", 0, 100000, true, 2},
                              {"control, 100,000 pending, 3 partners (capacity after the exit 120,000)", 100000, 0, false, 3}};
    for (const Case& c : exitCases) {
        CHouse house = MakeGuardHouse();
        house.nLastAttestHeight = H;
        house.vPartner.Clear();
        std::vector<CKey> keys(c.nActive);
        for (int i = 0; i < c.nActive; i++) {
            keys[i].MakeNewKey(true);
            const CPubKey pub = keys[i].GetPubKey();
            HousePartner p;
            p.vchPubKey.assign(pub.begin(), pub.end());
            p.amountPledge = HOUSE_MIN_PLEDGE;
            p.vOutPledge.push_back(COutPoint(uint256S(strprintf("c%d", i)), 0));
            p.status = HOUSE_PARTNER_ACTIVE;
            house.vPartner.Add(p);
        }
        house.nThresholdM = 1;
        BOOST_REQUIRE_EQUAL(HouseEffectiveStatus(house, H), HOUSE_STATUS_OPEN);
        CUnitsView units(nullptr);
        fnUnits(units, house.nHouseID, c);
        ReadViewScope scope(&units);
        BOOST_REQUIRE_EQUAL((uint64_t)HouseOwedOutsideNotesMg(house, H), c.nPending + c.nShortfall);

        CMutableTransaction mtx = MakeHouseOpTx(HOUSE_OP_EXIT, CDataStream(SER_NETWORK, PROTOCOL_VERSION));
        HouseExit ex;
        ex.nHouseID = house.nHouseID;
        ex.nPartnerIndex = 1;
        { CDataStream s0(SER_NETWORK, PROTOCOL_VERSION); s0 << ex; mtx.vchHousePayload.assign(s0.begin(), s0.end()); }   // Stage 0 C1
        BOOST_REQUIRE(keys[1].Sign(HouseExitSigHash(CTransaction(mtx), house.houseID), ex.vchPartnerSig));
        { CDataStream s1(SER_NETWORK, PROTOCOL_VERSION); s1 << ex; mtx.vchHousePayload.assign(s1.begin(), s1.end()); }
        auto fnGetHouse = [&](uint32_t id, CHouse& out) { if (id == house.nHouseID) { out = house; return true; } return false; };
        auto fnNoCoin = [](const COutPoint&, Coin&) { return false; };
        CValidationState state; CHouse houseOut;
        const bool fOk = CheckHouseOperation(CTransaction(mtx), state, H, fnGetHouse, GuardNoHash, GuardNoClass, fnNoCoin,
                                             GuardNoBlock, houseOut, OpPath::BLOCK);
        const std::string strReason = state.GetRejectReason();
        if (c.fRefuse)
            BOOST_CHECK_MESSAGE(!fOk && strReason == "bad-house-exit-cap",
                                std::string("S1X-64 EXIT (") + c.name + "): an active partner left a house with no notes out "
                                "whose capacity after the exit is below what it still owes (got: " +
                                (fOk ? std::string("accepted") : strReason) + ")");
        else
            BOOST_CHECK_MESSAGE(fOk, std::string("S1X-64 EXIT control (") + c.name + "): refused " + strReason);
    }
    g_fnCapitalForChecksTestOverride = fnPrev;
}

// ===========================================================================
// testing (2026-11-29): S1X-65 (b) (Claude max run 7 #2; security 11-29: Medium, A; D-2026-11-29-1: "give TOPUP the same
// 0.1 ECX minimum REGISTER and ADMIT already have"). TOPUP takes any vout[0] > 0 (house.cpp ~839), which lets a house build
// 64 x 64 = 4,096 dust tranches. Fix-agnostic about where the minimum lands: a TOPUP below HOUSE_MIN_PLEDGE must be
// refused by CheckTransaction or by the contextual check; one at exactly HOUSE_MIN_PLEDGE must pass both.
// The below-minimum cases FAIL on master 8f44c298 (accepted by both).
// ===========================================================================
BOOST_AUTO_TEST_CASE(s1x_65_topup_needs_the_minimum_pledge)
{
    const int H = 20000;
    CKey key; key.MakeNewKey(true);
    const CPubKey pub = key.GetPubKey();
    CHouse house = MakeGuardHouse();
    house.nLastAttestHeight = H;
    house.vPartner.Edit(0).vchPubKey.assign(pub.begin(), pub.end());
    BOOST_REQUIRE_EQUAL(HouseEffectiveStatus(house, H), HOUSE_STATUS_OPEN);
    BOOST_REQUIRE(house.vPartner[0].status == HOUSE_PARTNER_ACTIVE);
    auto fnBuild = [&](CAmount nValue) {
        HouseTopup topup;
        topup.nHouseID = house.nHouseID;
        topup.nPartnerIndex = 0;
        CMutableTransaction mtx;
        mtx.nVersion = TRANSACTION_HOUSE_VERSION;
        mtx.nHouseOp = HOUSE_OP_TOPUP;
        mtx.vin.push_back(CTxIn(COutPoint(uint256S("0f01"), 0)));
        mtx.vout.push_back(CTxOut(nValue, HouseEscrowScript(house.houseID)));
        mtx.vout.push_back(CTxOut(1 * COIN, GetScriptForDestination(CKeyID())));
        { CDataStream s0(SER_NETWORK, PROTOCOL_VERSION); s0 << topup; mtx.vchHousePayload.assign(s0.begin(), s0.end()); }   // Stage 0 C1
        BOOST_REQUIRE(key.Sign(HouseTopupSigHash(CTransaction(mtx), house.houseID), topup.vchSig));
        { CDataStream s1(SER_NETWORK, PROTOCOL_VERSION); s1 << topup; mtx.vchHousePayload.assign(s1.begin(), s1.end()); }
        return CTransaction(mtx);
    };
    auto fnGetHouse = [&](uint32_t id, CHouse& out) { if (id == house.nHouseID) { out = house; return true; } return false; };
    auto fnNoCoin = [](const COutPoint&, Coin&) { return false; };
    auto fnReject = [&](const CTransaction& tx) {
        CValidationState s1;
        if (!CheckTransaction(tx, s1))
            return "CheckTransaction: " + s1.GetRejectReason();
        CValidationState s2; CHouse houseOut;
        if (!CheckHouseOperation(tx, s2, H, fnGetHouse, GuardNoHash, GuardNoClass, fnNoCoin, GuardNoBlock, houseOut, OpPath::BLOCK))
            return "contextual: " + s2.GetRejectReason();
        return std::string();
    };
    // Controls: exactly the minimum, and well above it.
    for (const CAmount v : {HOUSE_MIN_PLEDGE, 5 * HOUSE_MIN_PLEDGE}) {
        const std::string r = fnReject(fnBuild(v));
        BOOST_CHECK_MESSAGE(r.empty(), strprintf("S1X-65 TOPUP control (%d sats): refused %s", v, r));
    }
    // The rule: below the minimum is refused (dust, and one sat short).
    for (const CAmount v : {(CAmount)1, (CAmount)1000, HOUSE_MIN_PLEDGE - 1}) {
        const std::string r = fnReject(fnBuild(v));
        BOOST_CHECK_MESSAGE(!r.empty(), strprintf("S1X-65: a TOPUP of %d sats (below HOUSE_MIN_PLEDGE %d) was accepted: "
                                                  "dust top-ups build the 4,096 tranches every capital check walks", v,
                                                  HOUSE_MIN_PLEDGE));
    }
}

// ===========================================================================
// testing (2026-11-29): S1X-65 (c), same results. The fix makes the capital check cheaper (one pass over the tranches,
// the clock reads hoisted); it must not change a single result. An independent model of the ramp, written from GOLD_B §5
// and the code's stated rule, against HouseCapitalForChecks on 400 random houses on a real clock (a ClockAt record per
// height with stalls and jumps, so clock blocks differ from heights; the main ramp period of 25,920 clock blocks):
//  - each ACTIVE partner's tranches count in order while their running sum stays within the partner's pledge; a
//    tranche that would pass it is skipped; what the counted tranches leave of the pledge counts from registration;
//  - a counted amount is floor(sats x 1000 / A30) mg (A30 = the house's highest ask, here the rate hook, random), times
//    m = 2^p up to the floor's limit (10000 / nCapitalMinBps), p = whole ramp periods of clock blocks since the latest of
//    the tranche's start, the house's last protest and the end of its last suspension (0 if that is not before the check);
//  - the clock of height h is the active time recorded for h - 1, in 600 s blocks (0 at heights 0 and 1);
//  - escrow = floor(active pledges x 1000 / A30); till = floor(till x 1000 / A30).
// Passes on master 8f44c298 and must pass after the fix.
// ===========================================================================
BOOST_AUTO_TEST_CASE(s1x_65_capital_check_matches_an_independent_ramp_model)
{
    // The real clock and ramp: no capital hook, no block clock (test_bitcoin.cpp sets both for every unit test).
    const auto fnCapPrev = g_fnCapitalForChecksTestOverride;
    const uint64_t nRatePrev = g_nHouseRateTestOverride;
    const bool fClockPrev = g_fClockIsHeightForTests;
    const bool fParamsClockPrev = Params().GetConsensus().fClockIsHeight;
    g_fnCapitalForChecksTestOverride = nullptr;
    g_fClockIsHeightForTests = false;
    UpdateClockIsHeight(false);

    FastRandomContext rng(uint256S("5165"));
    const int nTop = 70000;
    // The clock: active seconds per block mostly 600, with stalls (0), fast blocks and jumps.
    std::vector<int64_t> vActive(nTop + 1, 0);   // vActive[h] = the active time recorded for height h
    {
        int64_t t = 1000000;
        for (int h = 1; h <= nTop; h++) {
            const uint32_t r = rng.randrange(100);
            t += r < 10 ? 0 : r < 20 ? 300 : r < 80 ? 600 : r < 95 ? 1800 : 600 * (int64_t)(10 + rng.randrange(200));
            vActive[h] = t;
        }
    }
    CUnitsView units(nullptr);
    for (int h = 1; h <= nTop; h++) {
        CClockAt at;
        at.nActive = at.nMono = vActive[h];
        units.Put(ClockAtKey((uint32_t)h), at);
    }
    CChainClock clock;
    clock.nHeight = (uint32_t)nTop;
    clock.nMonoTime = clock.nActiveTime = vActive[nTop];
    units.Put(ChainClockKey(), clock);
    ReadViewScope scope(&units);

    auto fnClock = [&](int64_t h) -> int64_t { return h <= 1 ? 0 : vActive[h - 1] / 600; };   // the model's own reading
    int nChecked = 0, nMultiples[5] = {0, 0, 0, 0, 0};
    for (int k = 0; k < 400; k++) {
        const int nHeight = 1000 + (int)rng.randrange(nTop - 1000);   // the check's height (records exist below it)
        const Consensus::GramParams& gp = Params().GetConsensus().GramAt(nHeight);
        const uint64_t nMaxMultiple = std::max<uint64_t>(1, 10000 / std::max<uint32_t>(1, gp.nCapitalMinBps));
        const uint64_t nAsk = 1000 + rng.randrange(400000);
        g_nHouseRateTestOverride = nAsk;

        CHouse h;
        h.nHouseID = 100 + k;
        h.houseID = GetRandHash();
        h.nTier = HOUSE_TIER_MULTI_PARTNER;
        h.status = HOUSE_STATUS_OPEN;
        h.nRegisteredHeight = 1 + (uint32_t)rng.randrange(nHeight / 2);
        auto fnRandHeight = [&]() { return h.nRegisteredHeight + (uint32_t)rng.randrange(nHeight - h.nRegisteredHeight + 2); };   // up to nHeight + 1
        const uint32_t r1 = rng.randrange(3), r2 = rng.randrange(3);
        h.nProtestHeight = r1 == 0 ? 0 : fnRandHeight();
        h.nDeferEndedHeight = r2 == 0 ? 0 : fnRandHeight();
        const int nPartners = 1 + (int)rng.randrange(8);
        for (int i = 0; i < nPartners; i++) {
            HousePartner p;
            p.vchPubKey = std::vector<unsigned char>(33, 0x02);
            p.status = rng.randrange(4) == 0 ? HOUSE_PARTNER_TAIL : HOUSE_PARTNER_ACTIVE;
            const int nTr = (int)rng.randrange(12);
            CAmount sum = 0;
            for (int t = 0; t < nTr; t++) {
                const CAmount a = rng.randrange(8) == 0 ? (CAmount)(1 + rng.randrange(100000)) : HOUSE_MIN_PLEDGE + (CAmount)rng.randrange(5 * COIN);
                h.vEscrowTranche.Edit().emplace_back((uint32_t)i, a, fnRandHeight());
                sum += a;
            }
            // The pledge: the tranches' sum, more (an old record's part from registration) or less (the skip rule).
            const uint32_t r3 = rng.randrange(3);
            p.amountPledge = r3 == 0 ? sum : r3 == 1 ? sum + (CAmount)rng.randrange(3 * COIN) : (CAmount)rng.randrange(sum + 1);
            h.vPartner.Add(p);
        }
        // Tranches arrive in any order across partners (as TOPUPs interleave).
        for (size_t t = h.vEscrowTranche.size(); t > 1; t--)
            std::swap(h.vEscrowTranche.Edit()[t - 1], h.vEscrowTranche.Edit()[rng.randrange(t)]);
        const CAmount nTill = rng.randrange(2) ? 0 : (CAmount)rng.randrange(500 * COIN);

        // The model.
        auto fnMg = [&](CAmount sats) -> uint64_t {
            if (sats <= 0) return 0;
            const unsigned __int128 v = (unsigned __int128)(uint64_t)sats * 1000 / nAsk;
            return v > (unsigned __int128)MAX_MONEY ? (uint64_t)MAX_MONEY : (uint64_t)v;
        };
        auto fnMultiple = [&](uint32_t nSince) -> uint64_t {
            const uint32_t nClean = std::max(nSince, std::max(h.nProtestHeight, h.nDeferEndedHeight));
            int64_t nClockBlocks = 0;
            if ((int64_t)nHeight > (int64_t)nClean)
                nClockBlocks = std::max<int64_t>(0, fnClock(nHeight) - fnClock(nClean));
            const int64_t p = gp.nRampPeriodBlocks ? nClockBlocks / gp.nRampPeriodBlocks : 63;
            uint64_t m = 1;
            for (int64_t j = 0; j < p && m < nMaxMultiple; j++)
                m *= 2;
            const uint64_t mOut = std::min(m, nMaxMultiple);
            nMultiples[mOut >= 10 ? 4 : mOut >= 8 ? 3 : mOut >= 4 ? 2 : mOut >= 2 ? 1 : 0]++;
            return mOut;
        };
        unsigned __int128 nModelCap = 0;
        CAmount nModelActive = 0;
        for (size_t i = 0; i < h.vPartner.size(); i++) {
            if (h.vPartner[i].status != HOUSE_PARTNER_ACTIVE)
                continue;
            nModelActive += h.vPartner[i].amountPledge;
            CAmount counted = 0;
            for (const CEscrowTranche& tr : h.vEscrowTranche) {
                if (tr.nPartner != i)
                    continue;
                if (counted + tr.amount > h.vPartner[i].amountPledge)
                    continue;   // past the pledge: skipped
                counted += tr.amount;
                if (tr.amount > 0)
                    nModelCap += (unsigned __int128)fnMg(tr.amount) * fnMultiple(tr.nStartHeight);
            }
            if (h.vPartner[i].amountPledge - counted > 0)
                nModelCap += (unsigned __int128)fnMg(h.vPartner[i].amountPledge - counted) * fnMultiple(h.nRegisteredHeight);
        }
        const uint64_t nModelCapacity = (uint64_t)std::min<unsigned __int128>(nModelCap, std::numeric_limits<uint64_t>::max());

        CHouseCapital cap;
        TestDamageWatch watch;
        BOOST_REQUIRE(HouseCapitalForChecks(h, nHeight, nTill, cap));
        BOOST_REQUIRE(!watch.Seen());
        BOOST_CHECK_MESSAGE(cap.nCapacityMg == nModelCapacity,
                            strprintf("S1X-65 same results, house %d at height %d: HouseCapitalForChecks capacity %u mg, the "
                                      "model %u mg (%u partners, %u tranches, protest %u, suspension end %u, A30 %u)",
                                      k, nHeight, cap.nCapacityMg, nModelCapacity, (unsigned)h.vPartner.size(),
                                      (unsigned)h.vEscrowTranche.size(), h.nProtestHeight, h.nDeferEndedHeight, nAsk));
        BOOST_CHECK_EQUAL(cap.nEscrowMg, fnMg(nModelActive));
        BOOST_CHECK_EQUAL(cap.nTillMg, fnMg(nTill));
        nChecked++;
    }
    BOOST_TEST_MESSAGE(strprintf("S1X-65 same results: %d houses; counted amounts by multiple 1x %d, 2x %d, 4x %d, 8x %d, 10x %d",
                                 nChecked, nMultiples[0], nMultiples[1], nMultiples[2], nMultiples[3], nMultiples[4]));
    // The model must have seen every multiple, or it tests less than it says.
    for (int j = 0; j < 5; j++)
        BOOST_CHECK_MESSAGE(nMultiples[j] > 0, strprintf("S1X-65 same results: no counted amount at multiple class %d", j));

    g_fnCapitalForChecksTestOverride = fnCapPrev;
    g_nHouseRateTestOverride = nRatePrev;
    g_fClockIsHeightForTests = fClockPrev;
    UpdateClockIsHeight(fParamsClockPrev);
}

// ===========================================================================
// testing (2026-11-29): S1X-65 commit 2 (f68bd364; D-2026-11-29-1; security 11-29), the TOPUP merge. While a partner's
// newest tranche is under one ramp period old (clock blocks since its own start), a TOPUP must merge into it at the
// amount-weighted start rounded up; once it is a period old a merge is refused and the TOPUP adds a tranche.
// An independent model (its own clock reading, newest-tranche lookup and weighted start; no node helper) replays random
// TOPUP sequences on 60 houses on a real clock (stalls, jumps; the main ramp period). Each TOPUP is built with the priors
// the model chooses and connected through CheckHouseOperation; after every op the node's tranches must equal the model's,
// the opposite choice must be refused with its reason (merge-required / merge-not-young), and a wrong prior refused
// merge-prior. At the end HouseCapitalForChecks must equal the model's capacity at later heights, with protests and a
// suspension end resetting the ramp.
// The bounds (security accepted the loosening 11-29; m(s) = the multiple at a later height H of a tranche starting at s,
// with nClean = max(s, the house's last protest or suspension end), up to the floor's cap), for every merge, chained ones
// included, at many later heights (random, and either side of each part's period boundaries):
//   1. s_old <= s_w <= s_new, so (a_old + a_new) m(s_new) <= (a_old + a_new) m(s_w) <= (a_old + a_new) m(s_old);
//   2. (a_old + a_new) m(s_w) <= a_old m(s_old) + 2 a_new m(s_new)   (m(s_old) <= 2 m(s_new): under a period apart).
// In sats, so mg rounding can't trip them. "A merge never raises capacity" (a_old m(s_old) + a_new m(s_new)) is false for
// a step multiple; how often it breaks is counted and printed, not asserted.
// ===========================================================================
BOOST_AUTO_TEST_CASE(s1x65_topup_merge_replay_matches_an_independent_model)
{
    const auto fnCapPrev = g_fnCapitalForChecksTestOverride;
    const uint64_t nRatePrev = g_nHouseRateTestOverride;
    const bool fClockPrev = g_fClockIsHeightForTests;
    const bool fParamsClockPrev = Params().GetConsensus().fClockIsHeight;
    g_fnCapitalForChecksTestOverride = nullptr;
    g_fClockIsHeightForTests = false;
    UpdateClockIsHeight(false);

    FastRandomContext rng(uint256S("51650002"));
    const int nTop = 120000;
    std::vector<int64_t> vActive(nTop + 1, 0);
    {
        int64_t t = 2000000;
        for (int h = 1; h <= nTop; h++) {
            const uint32_t r = rng.randrange(100);
            t += r < 10 ? 0 : r < 20 ? 300 : r < 80 ? 600 : r < 95 ? 1800 : 600 * (int64_t)(10 + rng.randrange(200));
            vActive[h] = t;
        }
    }
    CUnitsView units(nullptr);
    for (int h = 1; h <= nTop; h++) {
        CClockAt at;
        at.nActive = at.nMono = vActive[h];
        units.Put(ClockAtKey((uint32_t)h), at);
    }
    CChainClock clock;
    clock.nHeight = (uint32_t)nTop;
    clock.nMonoTime = clock.nActiveTime = vActive[nTop];
    units.Put(ChainClockKey(), clock);
    ReadViewScope scope(&units);

    // The model's clock: block h is read at the active time recorded for h - 1, in 600 s clock blocks (0 at heights 0, 1).
    auto clk = [&](int64_t h) -> int64_t { return h <= 1 ? 0 : vActive[h - 1] / 600; };
    auto since = [&](int64_t nFrom, int64_t nTo) -> int64_t { return nTo > nFrom ? std::max<int64_t>(0, clk(nTo) - clk(nFrom)) : 0; };
    auto firstAtLeast = [&](int64_t nClockTarget) -> int64_t {   // the lowest height whose clock reaches the target
        int64_t lo = 1, hi = nTop;
        if (clk(hi) < nClockTarget) return nTop + 1;
        while (lo < hi) { const int64_t mid = (lo + hi) / 2; if (clk(mid) >= nClockTarget) hi = mid; else lo = mid + 1; }
        return lo;
    };
    auto multiple = [&](int64_t s, int64_t X, int64_t H) -> uint64_t {
        const Consensus::GramParams& g = Params().GetConsensus().GramAt((int)H);
        const uint64_t nMax = std::max<uint64_t>(1, 10000 / std::max<uint32_t>(1, g.nCapitalMinBps));
        const int64_t p = g.nRampPeriodBlocks ? since(std::max(s, X), H) / g.nRampPeriodBlocks : 63;
        uint64_t m = 1;
        for (int64_t j = 0; j < p && m < nMax; j++) m *= 2;
        return std::min(m, nMax);
    };

    struct MTranche { uint32_t nPartner; CAmount amount; uint32_t nStart; };
    struct Merge { CAmount aOld; uint32_t sOld; CAmount aNew; uint32_t sNew; uint32_t sW; };
    std::vector<Merge> vMerge;
    int nNew = 0, nChained = 0, nRefusals = 0;
    for (int k = 0; k < 60; k++) {
        const uint64_t nAsk = 1000 + rng.randrange(400000);
        g_nHouseRateTestOverride = nAsk;
        const int nPartners = 1 + (int)rng.randrange(4);
        std::vector<CKey> vKey(nPartners);
        CHouse house;
        house.nHouseID = 500 + k;
        house.houseID = GetRandHash();
        house.nTier = nPartners > 1 ? HOUSE_TIER_MULTI_PARTNER : HOUSE_TIER_BONDED_SOLO;
        house.nThresholdM = 1;
        house.strClassID = strprintf("s1x65m%d", k);
        house.nDenomMgGold = 1000;
        house.status = HOUSE_STATUS_OPEN;
        int h = 2 + (int)rng.randrange(20000);
        house.nRegisteredHeight = (uint32_t)h;
        std::vector<MTranche> vModel;
        for (int i = 0; i < nPartners; i++) {   // REGISTER: one tranche per partner at the registration height
            vKey[i].MakeNewKey(true);
            const CPubKey pub = vKey[i].GetPubKey();
            HousePartner p;
            p.vchPubKey.assign(pub.begin(), pub.end());
            p.status = HOUSE_PARTNER_ACTIVE;
            p.amountPledge = HOUSE_MIN_PLEDGE + (CAmount)rng.randrange(3 * COIN);
            p.vOutPledge.push_back(COutPoint(GetRandHash(), 0));
            house.vPartner.Add(p);
            house.vEscrowTranche.Edit().emplace_back((uint32_t)i, p.amountPledge, (uint32_t)h);
            vModel.push_back({(uint32_t)i, p.amountPledge, (uint32_t)h});
        }
        const int nOps = 10 + (int)rng.randrange(30);
        for (int op = 0; op < nOps; op++) {
            const uint32_t g = rng.randrange(10);
            h += g < 6 ? 1 + (int)rng.randrange(200) : g < 8 ? 500 + (int)rng.randrange(3000) : 3000 + (int)rng.randrange(15000);
            if (h >= nTop - 10) break;
            house.nLastAttestHeight = (uint32_t)(h - 1);   // attesting: Open throughout
            if (rng.randrange(8) == 0) house.nProtestHeight = (uint32_t)(h - (int)rng.randrange(5));   // a protest, paid
            if (rng.randrange(10) == 0) house.nDeferEndedHeight = (uint32_t)(h - (int)rng.randrange(5));   // a suspension, ended
            const uint32_t pIdx = rng.randrange(nPartners);
            if (house.vPartner[pIdx].vOutPledge.size() >= MAX_HOUSE_PLEDGE_OUTPOINTS) continue;
            const CAmount a = HOUSE_MIN_PLEDGE + (CAmount)rng.randrange(5 * COIN);

            // The model's choice.
            int nNewest = -1;
            for (int t = (int)vModel.size() - 1; t >= 0; t--)
                if (vModel[t].nPartner == pIdx) { nNewest = t; break; }
            const uint32_t nPeriod = Params().GetConsensus().GramAt(h).nRampPeriodBlocks;
            const bool fYoung = nNewest >= 0 && nPeriod != 0 && since(vModel[nNewest].nStart, h) < (int64_t)nPeriod;
            CAmount priorA = 0; uint32_t priorS = 0, sW = 0;
            if (fYoung) {
                priorA = vModel[nNewest].amount; priorS = vModel[nNewest].nStart;
                const unsigned __int128 num = (unsigned __int128)(uint64_t)priorA * priorS + (unsigned __int128)(uint64_t)a * (uint32_t)h;
                const unsigned __int128 den = (unsigned __int128)(uint64_t)(priorA + a);
                sW = (uint32_t)((num + den - 1) / den);
            }

            auto fnTx = [&](CAmount amountMergePrior, uint32_t nMergePriorStart) {
                HouseTopup topup;
                topup.nHouseID = house.nHouseID;
                topup.nPartnerIndex = pIdx;
                topup.amountMergePrior = amountMergePrior;
                topup.nMergePriorStart = nMergePriorStart;
                CMutableTransaction mtx;
                mtx.nVersion = TRANSACTION_HOUSE_VERSION;
                mtx.nHouseOp = HOUSE_OP_TOPUP;
                mtx.vin.push_back(CTxIn(COutPoint(GetRandHash(), 0)));
                mtx.vout.push_back(CTxOut(a, HouseEscrowScript(house.houseID)));
                mtx.vout.push_back(CTxOut(1 * COIN, GetScriptForDestination(CKeyID())));
                { CDataStream s0(SER_NETWORK, PROTOCOL_VERSION); s0 << topup; mtx.vchHousePayload.assign(s0.begin(), s0.end()); }   // Stage 0 C1
                BOOST_REQUIRE(vKey[pIdx].Sign(HouseTopupSigHash(CTransaction(mtx), house.houseID), topup.vchSig));
                { CDataStream s1(SER_NETWORK, PROTOCOL_VERSION); s1 << topup; mtx.vchHousePayload.assign(s1.begin(), s1.end()); }
                return CTransaction(mtx);
            };
            auto fnGetHouse = [&](uint32_t id, CHouse& out) { if (id == house.nHouseID) { out = house; return true; } return false; };
            auto fnNoCoin = [](const COutPoint&, Coin&) { return false; };
            auto fnCheck = [&](const CTransaction& tx, CHouse& houseOut) {
                CValidationState state;
                TestDamageWatch watch;
                const bool fOk = CheckHouseOperation(tx, state, h, fnGetHouse, GuardNoHash, GuardNoClass, fnNoCoin,
                                                     GuardNoBlock, houseOut, OpPath::BLOCK);
                BOOST_REQUIRE(!watch.Seen());
                return fOk ? std::string() : state.GetRejectReason();
            };

            // The opposite choice, and a wrong prior, are refused with their reasons.
            {
                CHouse hOut;
                if (fYoung) {
                    BOOST_CHECK_EQUAL(fnCheck(fnTx(0, 0), hOut), "bad-house-topup-merge-required");
                    BOOST_CHECK_EQUAL(fnCheck(fnTx(priorA + 1, priorS), hOut), "bad-house-topup-merge-prior");
                    nRefusals += 2;
                } else if (nNewest >= 0) {
                    BOOST_CHECK_EQUAL(fnCheck(fnTx(vModel[nNewest].amount, vModel[nNewest].nStart), hOut),
                                      "bad-house-topup-merge-not-young");
                    nRefusals++;
                }
            }
            // The model's choice is accepted, and the node's tranches become the model's.
            CHouse houseOut;
            const std::string r = fnCheck(fnTx(priorA, priorS), houseOut);
            BOOST_REQUIRE_MESSAGE(r.empty(), strprintf("S1X-65 merge replay, house %d op %d at height %d (%s): the model's TOPUP "
                                                       "was refused %s", k, op, h, fYoung ? "merge" : "new tranche", r));
            house = houseOut;
            if (fYoung) {
                const bool fChain = vMerge.size() && std::any_of(vMerge.begin(), vMerge.end(), [&](const Merge& m) {
                    return m.sW == priorS && m.aOld + m.aNew == priorA; });
                if (fChain) nChained++;
                vMerge.push_back({priorA, priorS, a, (uint32_t)h, sW});
                vModel[nNewest].amount += a;
                vModel[nNewest].nStart = sW;
            } else {
                vModel.push_back({pIdx, a, (uint32_t)h});
                nNew++;
            }
            BOOST_REQUIRE_EQUAL(house.vEscrowTranche.size(), vModel.size());
            for (size_t t = 0; t < vModel.size(); t++) {
                const CEscrowTranche& tr = house.vEscrowTranche[t];
                BOOST_CHECK_MESSAGE(tr.nPartner == vModel[t].nPartner && tr.amount == vModel[t].amount &&
                                    tr.nStartHeight == vModel[t].nStart,
                                    strprintf("S1X-65 merge replay, house %d op %d, tranche %u: node (%u, %d, %u), model (%u, %d, %u)",
                                              k, op, (unsigned)t, tr.nPartner, tr.amount, tr.nStartHeight, vModel[t].nPartner,
                                              vModel[t].amount, vModel[t].nStart));
            }
        }
        // Capacity at later heights: the node's walk against the model's (every pledge here is its tranches' sum).
        for (int j = 0; j < 4; j++) {
            const int H = std::min(nTop - 1, h + (int)rng.randrange(40000));
            unsigned __int128 nModelCap = 0;
            for (const MTranche& t : vModel) {
                const unsigned __int128 mg = (unsigned __int128)(uint64_t)t.amount * 1000 / nAsk;
                nModelCap += mg * multiple(t.nStart, std::max<int64_t>(house.nProtestHeight, house.nDeferEndedHeight), H);
            }
            CHouseCapital cap;
            TestDamageWatch watch;
            BOOST_REQUIRE(HouseCapitalForChecks(house, H, 0, cap));
            BOOST_REQUIRE(!watch.Seen());
            BOOST_CHECK_MESSAGE((unsigned __int128)cap.nCapacityMg == nModelCap,
                                strprintf("S1X-65 merge replay, house %d at height %d: node capacity %u mg, model %u mg",
                                          k, H, cap.nCapacityMg, (uint64_t)nModelCap));
        }
    }

    // The bounds, at many later heights per merge.
    const uint32_t nPeriod = Params().GetConsensus().GramAt(1).nRampPeriodBlocks;
    int nChecks = 0, nStrict = 0, nCapped = 0;
    for (const Merge& m : vMerge) {
        BOOST_CHECK(m.sOld <= m.sW && m.sW <= m.sNew);
        BOOST_CHECK_MESSAGE(since(m.sOld, m.sNew) < (int64_t)nPeriod, "S1X-65: a merge whose old part was a period old");
        std::vector<int64_t> vX = {0, (int64_t)m.sNew + (int64_t)rng.randrange(20000)};   // no reset; a later protest or suspension end
        std::vector<int64_t> vH;
        for (int j = 0; j < 8; j++) vH.push_back((int64_t)m.sNew + (int64_t)rng.randrange(nTop - m.sNew));
        for (const int64_t s : {(int64_t)m.sOld, (int64_t)m.sW, (int64_t)m.sNew})
            for (int kk = 1; kk <= 5; kk++) {
                const int64_t Hb = firstAtLeast(clk(s) + (int64_t)kk * nPeriod);
                for (const int64_t H : {Hb - 1, Hb, Hb + 1})
                    if (H >= (int64_t)m.sNew && H <= nTop) vH.push_back(H);
            }
        const unsigned __int128 A = (unsigned __int128)(uint64_t)(m.aOld + m.aNew);
        for (const int64_t X : vX)
            for (const int64_t H : vH) {
                const uint64_t mOld = multiple(m.sOld, X, H), mW = multiple(m.sW, X, H), mNew = multiple(m.sNew, X, H);
                const unsigned __int128 merged = A * mW;
                BOOST_CHECK_MESSAGE(A * mNew <= merged && merged <= A * mOld,
                                    strprintf("S1X-65 bound 1 at height %d: m(s_new) %u <= m(s_w) %u <= m(s_old) %u fails "
                                              "(starts %u, %u, %u; reset %d)", H, mNew, mW, mOld, m.sNew, m.sW, m.sOld, X));
                const unsigned __int128 b2 = (unsigned __int128)(uint64_t)m.aOld * mOld + (unsigned __int128)(uint64_t)m.aNew * 2 * mNew;
                BOOST_CHECK_MESSAGE(merged <= b2, strprintf("S1X-65 bound 2 at height %d: merged above a_old m(s_old) + 2 a_new "
                                                            "m(s_new) (m %u, %u, %u)", H, mOld, mW, mNew));
                if (merged > (unsigned __int128)(uint64_t)m.aOld * mOld + (unsigned __int128)(uint64_t)m.aNew * mNew) nStrict++;
                if (mOld == std::max<uint64_t>(1, 10000 / std::max<uint32_t>(1, Params().GetConsensus().GramAt((int)H).nCapitalMinBps))) nCapped++;
                nChecks++;
            }
    }
    BOOST_TEST_MESSAGE(strprintf("S1X-65 merge replay: %u merges (%d chained onto a merged start), %d new tranches, %d refusals "
                                 "checked; bounds checked at %d (merge, height, reset) points, %d at the cap; \"a merge never "
                                 "raises capacity\" broken at %d of them (security's accepted loosening)",
                                 (unsigned)vMerge.size(), nChained, nNew, nRefusals, nChecks, nCapped, nStrict));
    BOOST_CHECK_MESSAGE(vMerge.size() >= 100 && nChained >= 20 && nNew >= 50 && nCapped > 0,
                        "S1X-65 merge replay: the replay covers too little (merges, chains, new tranches or the cap)");

    g_fnCapitalForChecksTestOverride = fnCapPrev;
    g_nHouseRateTestOverride = nRatePrev;
    g_fClockIsHeightForTests = fClockPrev;
    UpdateClockIsHeight(fParamsClockPrev);
}

// ===========================================================================
// testing (2026-11-29): S1X-65's till reader (mb/r7-batch 3a19fc2a, HouseTillMgForChecks) now feeds SWAP's spread and
// REDEEM's brassage (GoldTillRatioBps) and NET's eligibility (GoldParEligible) without the ramp walk. An independent check
// on 300 random houses on a real clock: N (sometimes 0), owed outside notes (pending swaps, a live shortfall; sometimes 0),
// an attested till (sometimes 0, sometimes stale), Open or Stressed (a live protest), the rate hook random or off with no
// rate posted (HouseCapitalForChecks' verdict false). The model:
//   till_mg = floor(till x 1000 / A30), the till counted only while the attestation is fresh (clock blocks since it at
//   most HOUSE_ATTEST_STALENESS);
//   GoldTillRatioBps = 10000 when N + owed is 0; else 0 when there is no verdict; else min(10000, till_mg x 10000 / (N + owed));
//   GoldParEligible = Open && verdict && till_mg x 10000 >= (N + owed) x nTillMinBps.
// Passes on 99ba92c9 and must pass on 3a19fc2a.
// ===========================================================================
BOOST_AUTO_TEST_CASE(s1x65_till_ratio_and_par_match_an_independent_model)
{
    const auto fnCapPrev = g_fnCapitalForChecksTestOverride;
    const uint64_t nRatePrev = g_nHouseRateTestOverride;
    const bool fClockPrev = g_fClockIsHeightForTests;
    const bool fParamsClockPrev = Params().GetConsensus().fClockIsHeight;
    g_fnCapitalForChecksTestOverride = nullptr;
    g_fClockIsHeightForTests = false;
    UpdateClockIsHeight(false);

    FastRandomContext rng(uint256S("51650004"));
    const int H = 30000;
    std::vector<int64_t> vActive(H + 1, 0);
    {
        int64_t t = 4000000;
        for (int h = 1; h <= H; h++) {
            const uint32_t r = rng.randrange(100);
            t += r < 10 ? 0 : r < 20 ? 300 : r < 85 ? 600 : r < 97 ? 1800 : 600 * (int64_t)(10 + rng.randrange(100));
            vActive[h] = t;
        }
    }
    auto clk = [&](int64_t h) -> int64_t { return h <= 1 ? 0 : vActive[h - 1] / 600; };
    const Consensus::GramParams& gp = Params().GetConsensus().GramAt(H);
    CUnitsView units(nullptr);   // one clock for every house; each house's swaps and shortfalls under its own id
    for (int x = 1; x <= H; x++) {
        CClockAt at;
        at.nActive = at.nMono = vActive[x];
        units.Put(ClockAtKey((uint32_t)x), at);
    }
    CChainClock clock;
    clock.nHeight = (uint32_t)(H - 1);
    clock.nMonoTime = clock.nActiveTime = vActive[H - 1];
    units.Put(ChainClockKey(), clock);
    ReadViewScope scope(&units);
    int nCases[6] = {0, 0, 0, 0, 0, 0};   // nothing owed, no verdict, stale till, ratio < 10000, par true, par false
    for (int k = 0; k < 300; k++) {
        const bool fNoRate = rng.randrange(6) == 0;
        const uint64_t nAsk = 50000 + rng.randrange(150000);
        g_nHouseRateTestOverride = fNoRate ? 0 : nAsk;   // off, with no rate posted: HouseCapitalForChecks fails

        CHouse h;
        h.nHouseID = 900 + k;
        h.houseID = GetRandHash();
        h.nTier = HOUSE_TIER_MULTI_PARTNER;
        h.nThresholdM = 1;
        h.status = HOUSE_STATUS_OPEN;
        h.nRegisteredHeight = 1 + (uint32_t)rng.randrange(10000);
        HousePartner p;
        p.vchPubKey = std::vector<unsigned char>(33, 0x02);
        p.status = HOUSE_PARTNER_ACTIVE;
        p.amountPledge = HOUSE_MIN_PLEDGE + (CAmount)rng.randrange(50 * COIN);
        h.vPartner.Add(p);
        h.vEscrowTranche.Edit().emplace_back(0u, p.amountPledge, h.nRegisteredHeight);
        h.nMintedUnits = rng.randrange(4) == 0 ? 0 : rng.randrange(200000000);
        const bool fStale = rng.randrange(5) == 0;
        h.nLastAttestHeight = fStale ? (uint32_t)(H - 2000 - (int)rng.randrange(5000)) : (uint32_t)(H - 1 - (int)rng.randrange(5));
        h.amountLastAttestReserves = rng.randrange(5) == 0 ? 0 : (CAmount)rng.randrange(20 * COIN);
        const bool fStressed = rng.randrange(4) == 0;
        if (fStressed) { h.nProtestOpen = 1; h.nProtestHeight = (uint32_t)(H - 3); h.nProtestDemandHeight = (uint32_t)(H - 40); }
        const uint64_t nPending = rng.randrange(3) == 0 ? 0 : rng.randrange(10000000);
        const uint64_t nShortfall = rng.randrange(3) == 0 ? rng.randrange(10000000) : 0;

        if (nPending) units.Put(SwapPendingKey(h.nHouseID), nPending);
        if (nShortfall) {
            CShortfallLedger led;
            led.vEntry.push_back(std::make_pair(clk(H) - 1, nShortfall));
            units.Put(ShortfallLedgerKey(h.nHouseID), led);
        }
        const char chEff = HouseEffectiveStatus(h, H);
        BOOST_REQUIRE(chEff == (fStressed ? HOUSE_STATUS_STRESSED : HOUSE_STATUS_OPEN));

        // The model.
        const unsigned __int128 nOwed = (unsigned __int128)h.nMintedUnits + nPending + nShortfall;
        const bool fFresh = h.nLastAttestHeight != 0 && H > (int)h.nLastAttestHeight &&
                            std::max<int64_t>(0, clk(H) - clk(h.nLastAttestHeight)) <= (int64_t)HOUSE_ATTEST_STALENESS;
        const CAmount nTillSats = fFresh ? h.amountLastAttestReserves : 0;
        const bool fVerdict = !fNoRate;
        const uint64_t nTillMg = fVerdict && nTillSats > 0 ? (uint64_t)std::min<unsigned __int128>(
                                     (unsigned __int128)(uint64_t)nTillSats * 1000 / nAsk, (unsigned __int128)MAX_MONEY) : 0;
        uint32_t nWantRatio;
        if (nOwed == 0) nWantRatio = 10000;
        else if (!fVerdict) nWantRatio = 0;
        else nWantRatio = (uint32_t)std::min<unsigned __int128>(10000, (unsigned __int128)nTillMg * 10000 / nOwed);
        const bool fWantPar = !fStressed && fVerdict && (unsigned __int128)nTillMg * 10000 >= nOwed * gp.nTillMinBps;

        const uint32_t nRatio = GoldTillRatioBps(h, H);
        const bool fPar = GoldParEligible(h, H);
        const std::string strCase = strprintf("house %d: N %u, owed outside %u, till %d sats (%s), A30 %s, %s", k,
                                              h.nMintedUnits, nPending + nShortfall, h.amountLastAttestReserves,
                                              fFresh ? "fresh" : "stale", fNoRate ? "none" : std::to_string(nAsk),
                                              fStressed ? "Stressed" : "Open");
        BOOST_CHECK_MESSAGE(nRatio == nWantRatio, strprintf("S1X-65 till: GoldTillRatioBps %u, the model %u: %s", nRatio,
                                                            nWantRatio, strCase));
        BOOST_CHECK_MESSAGE(fPar == fWantPar, strprintf("S1X-65 till: GoldParEligible %d, the model %d: %s", fPar, fWantPar,
                                                        strCase));
        if (nOwed == 0) nCases[0]++;
        else if (!fVerdict) nCases[1]++;
        if (!fFresh && h.amountLastAttestReserves > 0) nCases[2]++;
        if (nWantRatio < 10000) nCases[3]++;
        (fWantPar ? nCases[4] : nCases[5])++;
    }
    BOOST_TEST_MESSAGE(strprintf("S1X-65 till: 300 houses; nothing owed %d, no verdict %d, stale till %d, ratio below 10000 %d, "
                                 "par eligible %d, not %d", nCases[0], nCases[1], nCases[2], nCases[3], nCases[4], nCases[5]));
    for (int j = 0; j < 6; j++)
        BOOST_CHECK_MESSAGE(nCases[j] > 0, strprintf("S1X-65 till: case class %d never drawn", j));

    g_fnCapitalForChecksTestOverride = fnCapPrev;
    g_nHouseRateTestOverride = nRatePrev;
    g_fClockIsHeightForTests = fClockPrev;
    UpdateClockIsHeight(fParamsClockPrev);
}

// GU-1 (D-2026-12-23-3, draft 4 B): v18 adds the two token-choice counts. A v16 record reads at its own layout with both
// 0; a v18 record round-trips them; the count saturates.
BOOST_AUTO_TEST_CASE(gu_house_v18_choice_counts)
{
    CHouse h;
    h.nHouseID = 7;
    h.strClassID = "gu1";
    h.nMintedUnits = 4242;
    h.nEpisodeEndHeight = 77;   // the last v15 field, which a v16 record ends with
    CDataStream ss(SER_DISK, CLIENT_VERSION);
    ss << h;
    std::vector<char> b(ss.begin(), ss.end());
    BOOST_REQUIRE_EQUAL((uint8_t)b[0], (uint8_t)20);
    // A v16 record: stamp 16 and drop the zero counts (v18's two, R5-9's v19 two, then v20's lapse) and, before them,
    // v17's empty token list.
    const size_t nCounts = 5 * sizeof(uint32_t);
    BOOST_REQUIRE_EQUAL(b[b.size() - nCounts - 1], 0);
    b[0] = (char)16;
    b.resize(b.size() - nCounts - 1);
    {
        CDataStream s16(b, SER_DISK, CLIENT_VERSION);
        CHouse r;
        s16 >> r;
        BOOST_CHECK(s16.empty());
        BOOST_CHECK_EQUAL(r.nEpisodeEndHeight, 77U);
        BOOST_CHECK_EQUAL(r.nMintedUnits, 4242U);
        BOOST_CHECK_EQUAL(r.nGoldChoicePaidShort, 0U);
        BOOST_CHECK_EQUAL(r.nUsdChoicePaidShort, 0U);
    }
    h.CountChoicePaidShort(false);
    h.CountChoicePaidShort(true);
    h.CountChoicePaidShort(true);
    BOOST_CHECK_EQUAL(h.nGoldChoicePaidShort, 1U);
    BOOST_CHECK_EQUAL(h.nUsdChoicePaidShort, 2U);
    CDataStream s18(SER_DISK, CLIENT_VERSION);
    s18 << h;
    CHouse r18;
    s18 >> r18;
    BOOST_CHECK_EQUAL(r18.nGoldChoicePaidShort, 1U);
    BOOST_CHECK_EQUAL(r18.nUsdChoicePaidShort, 2U);
    h.nGoldChoicePaidShort = std::numeric_limits<uint32_t>::max();
    h.CountChoicePaidShort(false);
    BOOST_CHECK_EQUAL(h.nGoldChoicePaidShort, std::numeric_limits<uint32_t>::max());
    // getsidedbhashes' house bytes: unchanged while both are 0, and moved by either.
    CHouse z = h;
    z.nGoldChoicePaidShort = z.nUsdChoicePaidShort = 0;
    CHouse g = z;
    g.nGoldChoicePaidShort = 1;
    CHouse u = z;
    u.nUsdChoicePaidShort = 1;
    BOOST_CHECK(SerializeHouseMasterV15(g) != SerializeHouseMasterV15(z));
    BOOST_CHECK(SerializeHouseMasterV15(u) != SerializeHouseMasterV15(g));
}

namespace {
/** The family rules' switch at nHeight for one scope; never again after it. */
struct FamilyRuleHeight {
    explicit FamilyRuleHeight(int nHeight) { UpdateFamilyRuleHeight(nHeight); }
    ~FamilyRuleHeight() { UpdateFamilyRuleHeight(Consensus::FAMILY_RULE_HEIGHT_NEVER); }
};
} // namespace

// FR-1 package 1, ARITH step A2, HR1-10: the till floor a suspended house's ATTEST must reach to lift its deferral
// rounds up from the family rules' switch. A house owing N mg with N x the floor's bps under 10,000 has a floor of 0
// below the switch, so an empty till lifts the deferral; from the switch the floor is 1 mg, and the house stays
// suspended.
BOOST_AUTO_TEST_CASE(hr1_10_the_recovery_floor_rounds_up)
{
    const uint32_t B = 20000;
    const int H = (int)B + 1300;
    const Consensus::GramParams& gp = Params().GetConsensus().GramAt(H);
    BOOST_REQUIRE(gp.nTillMinBps > 1 && gp.nTillMinBps < 10000);
    const uint64_t N = (10000 - 1) / gp.nTillMinBps;   // N x bps < 10,000: a floor under a mg
    BOOST_REQUIRE(N > 0 && N * gp.nTillMinBps % 10000 != 0);

    CKey keyPartner;
    keyPartner.MakeNewKey(true);
    const CPubKey pubPartner = keyPartner.GetPubKey();
    // The S1X-3 house: stressed at B+1100, deferred at B+1200 with its till locked, last attested at B+1195.
    CHouse house = MakeGuardHouse();
    house.vPartner.Edit(0).vchPubKey = std::vector<unsigned char>(pubPartner.begin(), pubPartner.end());
    house.nMintedUnits = N;
    house.amountLastAttestReserves = 0;
    house.nStressSinceHeight = B + 1100;
    house.nDeferInvokedHeight = B + 1200;
    house.nDeferActivations = 1;
    house.nDeferLastActivation = B + 1200;
    house.nLastAttestHeight = B + 1195;
    house.EscrowListAdd(HOUSE_ESCROW_LIST_RESERVE, COutPoint(uint256S("10c4"), 0));
    BOOST_REQUIRE_EQUAL(HouseEffectiveStatus(house, H), HOUSE_STATUS_DEFERRED);

    auto fnAfter = [&]() {
        S1X3Scope scope(house.nHouseID, /*nTillMg=*/0, 0, 0, 0);
        CHouse h = house;
        const std::string strAttest = URX12Run(h, URX12Attest(house, H, keyPartner), H);
        BOOST_REQUIRE_MESSAGE(strAttest.empty(), "HR1-10 setup: the ATTEST was refused: " + strAttest);
        return HouseEffectiveStatus(h, H + 1);
    };
    BOOST_CHECK_MESSAGE(fnAfter() == HOUSE_STATUS_OPEN, "HR1-10 below the switch: an empty till at a floor under a mg "
                        "lifts the deferral (today's)");
    FamilyRuleHeight sw(H);
    BOOST_CHECK_MESSAGE(fnAfter() == HOUSE_STATUS_DEFERRED, "HR1-10 from the switch: an empty till short of the 1 mg "
                        "floor still lifted the deferral");
}

// ===========================================================================
// FR-1 RULE-A S4 (gateway docs/freebank/fr1/rulea_ban.md 3.1.5, 3.1.6): the house and member arms' stages. Each arm
// decodes in BYTES, reads the house and verifies its authorizer in AUTH, reads status, clock and records in GUARD, and
// walks state in WORK, so a check that read the house's status, the clock, the pending swaps or the member count before
// the authorizer now comes after it. Verdicts don't change; a tx failing two checks now reports the first in the new
// order. One double-failure tx per moved reason, on the block and the mempool path: the reason, the stage it is refused
// in, its score (the reason's own in a block, 0 on the mempool's path), and no index or scan read before AUTH ends; both
// reasons' wallet classes are named here and asserted in wallet_tests' rulea_s4_moved_pairs_wallet_classes. The stage
// gate asserts every read's stage in the unit tests, so each call also proves its arm reads nothing out of stage.
// ===========================================================================
namespace {
struct S4Verdict {
    std::string strReason;
    int nDoS = 0;
    OpStageCounts counts = {};
};
bool S4NoCoin(const COutPoint&, Coin&) { return false; }
bool S4Block(uint32_t, uint256& hash)
{
    hash = uint256S("b4");
    return true;
}
const std::vector<unsigned char> S4_JUNK(70, 0x30);
const int S4_H = 2000;

S4Verdict S4Run(const CMutableTransaction& mtx, const CHouse& house, OpPath path)
{
    auto fnGetHouse = [&house](uint32_t id, CHouse& out) {
        if (id != house.nHouseID) return false;
        out = house;
        return true;
    };
    CValidationState state;
    CHouse houseOut;
    S4Verdict v;
    const bool fOk = CheckHouseOperation(CTransaction(mtx), state, S4_H, fnGetHouse, GuardNoHash, GuardNoClass, S4NoCoin,
                                         S4Block, houseOut, path);
    v.strReason = fOk ? "" : state.GetRejectReason();
    state.IsInvalid(v.nDoS);
    v.counts = OpStageLast();
    return v;
}

const char* S4StageName(OpStage s)
{
    static const char* const NAME[] = {"OUTSIDE", "BYTES", "AUTH", "GUARD", "WORK"};
    return NAME[(int)s];
}

/** The verdict's checks: refused with strReason in stage, scoring nBlockDoS in a block and 0 on the mempool's path,
 *  with no index or scan read before AUTH ended. */
void S4Expect(const std::string& strWhere, const S4Verdict& v, OpPath path, const std::string& strReason, OpStage stage,
              int nBlockDoS, const std::string& strNote)
{
    BOOST_CHECK_MESSAGE(v.strReason == strReason, strWhere + ": refused " + v.strReason + ", want " + strReason + strNote);
    BOOST_CHECK_MESSAGE(v.counts.refusedAt == stage, strWhere + ": refused in " + S4StageName(v.counts.refusedAt) +
                        ", want " + S4StageName(stage));
    const int nWant = path == OpPath::BLOCK ? nBlockDoS : 0;
    BOOST_CHECK_MESSAGE(v.nDoS == nWant, strWhere + strprintf(": score %d, want %d", v.nDoS, nWant));
    for (const OpStage s : {OpStage::BYTES, OpStage::AUTH})
        for (const OpReadKind k : {OpReadKind::INDEX, OpReadKind::SCAN})
            BOOST_CHECK_MESSAGE(v.counts.n[(int)s][(int)k] == 0, strWhere + ": an index or scan read in " + S4StageName(s));
}

/** One moved pair: mtxBoth fails both checks and mtxSecond only the displaced one. Before S4 mtxBoth was refused with
 *  strDisplaced; now with strFirst, on both paths. pszClasses names both reasons' wallet classes. */
void S4Pair(const std::string& strCase, const char* pszClasses, const CMutableTransaction& mtxBoth,
            const CMutableTransaction& mtxSecond, const CHouse& house, const std::string& strFirst, OpStage stageFirst,
            int nBlockDoS, const std::string& strDisplaced)
{
    for (const OpPath path : {OpPath::BLOCK, OpPath::ATMP}) {
        const std::string strWhere = "S4 " + strCase + (path == OpPath::BLOCK ? " (block)" : " (mempool)");
        S4Expect(strWhere, S4Run(mtxBoth, house, path), path, strFirst, stageFirst, nBlockDoS,
                 " (before S4: " + strDisplaced + "; " + pszClasses + ")");
    }
    BOOST_CHECK_MESSAGE(S4Run(mtxSecond, house, OpPath::BLOCK).strReason == strDisplaced,
                        "S4 " + strCase + ": the displaced check alone must refuse " + strDisplaced);
}

CKey S4NewKey()
{
    CKey key;
    key.MakeNewKey(true);
    return key;
}
std::vector<unsigned char> S4Pub(const CKey& key)
{
    const CPubKey pub = key.GetPubKey();
    return std::vector<unsigned char>(pub.begin(), pub.end());
}
std::vector<unsigned char> S4Sign(const CKey& key, const uint256& hash)
{
    std::vector<unsigned char> vchSig;
    BOOST_REQUIRE(key.Sign(hash, vchSig));
    return vchSig;
}

/** The guard house (house_op_status_guards') with real keys: partner 0 active (keyActive, the approver at threshold 1),
 *  partner 1 tail (GuardTailKey) and past its unlock, partner 2 active (keySecond, so an exit keeps M active). Open at
 *  S4_H (fresh attestation, no stress), or chStatus. */
CHouse S4House(const CKey& keyActive, const CKey& keySecond, char chStatus)
{
    CHouse house = MakeGuardHouse();
    house.vPartner.Edit(0).vchPubKey = S4Pub(keyActive);
    HousePartner p2 = house.vPartner[0];
    p2.vchPubKey = S4Pub(keySecond);
    p2.vOutPledge = {COutPoint(uint256S("a2"), 0)};
    house.vPartner.Add(p2);
    house.nLastAttestHeight = (uint32_t)S4_H - 10;
    if (chStatus == HOUSE_STATUS_STRESSED)
        house.nStressSinceHeight = (uint32_t)S4_H - 10;
    else if (chStatus == HOUSE_STATUS_DEFERRED)
        house.nDeferInvokedHeight = (uint32_t)S4_H - 10;
    else if (chStatus != HOUSE_STATUS_OPEN)
        house.status = chStatus;
    BOOST_REQUIRE_EQUAL(HouseEffectiveStatus(house, S4_H), chStatus);
    return house;
}

template <typename P>
CMutableTransaction S4Tx(uint8_t nOp, const P& p, const std::vector<CTxOut>& vout)
{
    CMutableTransaction mtx;
    mtx.nVersion = TRANSACTION_HOUSE_VERSION;
    mtx.nHouseOp = nOp;
    mtx.vin.push_back(CTxIn(COutPoint(uint256S("54"), nOp)));
    mtx.vout = vout;
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << p;
    mtx.vchHousePayload.assign(ss.begin(), ss.end());
    return mtx;
}

/** p's approvers (index 0) over fnHash of the finished tx (the digests leave the signatures out), by pKey, or a junk
 *  signature with no key. */
template <typename P>
CMutableTransaction S4Approved(uint8_t nOp, P p, const std::vector<CTxOut>& vout, const CKey* pKey,
                               const std::function<uint256(const CTransaction&)>& fnHash)
{
    p.vApproverIndex = {0};
    p.vApproverSig = {S4_JUNK};
    if (pKey)
        p.vApproverSig = {S4Sign(*pKey, fnHash(CTransaction(S4Tx(nOp, p, vout))))};
    return S4Tx(nOp, p, vout);
}

std::vector<CTxOut> S4PlainOut() { return {CTxOut(1 * COIN, GetScriptForDestination(CKeyID()))}; }
} // namespace

BOOST_AUTO_TEST_CASE(rulea_s4_moved_reasons_follow_the_authorizer)
{
    const CKey keyA = S4NewKey(), keyB = S4NewKey();
    const CHouse open = S4House(keyA, keyB, HOUSE_STATUS_OPEN);
    const CHouse stressed = S4House(keyA, keyB, HOUSE_STATUS_STRESSED);
    const CHouse insolvent = S4House(keyA, keyB, HOUSE_STATUS_INSOLVENT);
    const uint256 id = open.houseID;

    // TOPUP: the partner signature (LASTING) before the status (-closed, LASTING) and the tranche merge (a clock read);
    // the partner index (CURABLE) still before both, so a closed house's TOPUP can sit behind it (the wallet re-reads).
    {
        auto topup = [&](uint32_t nPartner, bool fSign) {
            HouseTopup t;
            t.nHouseID = open.nHouseID;
            t.nPartnerIndex = nPartner;
            t.amountMergePrior = 0;
            t.nMergePriorStart = 0;
            t.vchSig = S4_JUNK;
            const std::vector<CTxOut> vout = {CTxOut(HOUSE_MIN_PLEDGE, HouseEscrowScript(id))};
            if (fSign)
                t.vchSig = S4Sign(keyA, HouseTopupSigHash(CTransaction(S4Tx(HOUSE_OP_TOPUP, t, vout)), id));
            return S4Tx(HOUSE_OP_TOPUP, t, vout);
        };
        S4Pair("TOPUP at a failed house", "LASTING before LASTING", topup(0, false), topup(0, true), insolvent,
               "bad-house-topup-sig", OpStage::AUTH, 100, "bad-house-topup-closed");
        S4Pair("TOPUP, partner index, at a failed house", "CURABLE before LASTING (the wallet re-reads the status)",
               topup(9, false), topup(0, true), insolvent, "bad-house-topup-partner", OpStage::AUTH, 100,
               "bad-house-topup-closed");
        CHouse young = open;   // partner 0's newest tranche is in its first ramp period: a TOPUP must merge into it
        young.vEscrowTranche.Edit().emplace_back(0, HOUSE_MIN_PLEDGE, (uint32_t)S4_H - 1);
        size_t nNewest = 0;
        BOOST_REQUIRE(HouseTopupMergeRequired(young, 0, S4_H, nNewest));
        S4Pair("TOPUP, merge required", "LASTING before CURABLE", topup(0, false), topup(0, true), young,
               "bad-house-topup-sig", OpStage::AUTH, 100, "bad-house-topup-merge-required");
    }

    // EXIT: the partner's signature (LASTING) or the approvers (CURABLE) before the status (-closed, CURABLE).
    {
        auto exitTx = [&](bool fVoluntary, bool fSign) {
            HouseExit e;
            e.nHouseID = open.nHouseID;
            e.nPartnerIndex = 2;
            if (fVoluntary) {
                e.vchPartnerSig = S4_JUNK;
                if (fSign)
                    e.vchPartnerSig = S4Sign(keyB, HouseExitSigHash(CTransaction(S4Tx(HOUSE_OP_EXIT, e, S4PlainOut())), id));
                return S4Tx(HOUSE_OP_EXIT, e, S4PlainOut());
            }
            return S4Approved(HOUSE_OP_EXIT, e, S4PlainOut(), fSign ? &keyA : nullptr,
                              [&](const CTransaction& tx) { return HouseExitSigHash(tx, id); });
        };
        S4Pair("EXIT, voluntary", "LASTING before CURABLE", exitTx(true, false), exitTx(true, true), stressed,
               "bad-house-exit-sig", OpStage::AUTH, 100, "bad-house-exit-closed");
        S4Pair("EXIT, expulsion", "CURABLE before CURABLE", exitTx(false, false), exitTx(false, true), stressed,
               "bad-house-exit-approver", OpStage::AUTH, 100, "bad-house-exit-closed");
    }

    // WINDDOWN: the approvers (CURABLE) before the status and the liabilities (the pending swaps: an index read), both
    // CURABLE. The loan book (a field) stays before the approvers.
    {
        auto wd = [&](bool fSign) {
            HouseWinddown w;
            w.nHouseID = open.nHouseID;
            return S4Approved(HOUSE_OP_WINDDOWN, w, S4PlainOut(), fSign ? &keyA : nullptr,
                              [&](const CTransaction& tx) { return HouseWinddownSigHash(tx, id); });
        };
        S4Pair("WINDDOWN at a stressed house", "CURABLE before CURABLE", wd(false), wd(true), stressed,
               "bad-house-winddown-approver", OpStage::AUTH, 100, "bad-house-winddown-closed");
        CHouse owing = open;
        owing.nMintedUnits = 5;
        S4Pair("WINDDOWN with notes out", "CURABLE before CURABLE", wd(false), wd(true), owing,
               "bad-house-winddown-approver", OpStage::AUTH, 100, "bad-house-winddown-liabilities");
        CHouse booked = stressed;
        booked.nLoanBookFace = 5000;
        S4Pair("WINDDOWN, book open, at a stressed house: nothing moves past the book", "CURABLE before CURABLE",
               wd(true), wd(true), booked, "bad-house-winddown-book-open", OpStage::AUTH, 10,
               "bad-house-winddown-book-open");
    }

    // RECLAIM: the partner's one signature (LASTING; both paths sign the same digest with the same key) before the
    // status read that picks the path: before -stressed, the tail path's -early and the settle's collection gate.
    {
        const COutPoint pledge(uint256S("a1"), 0);
        const CMutableTransaction bad = MakeReclaimTx(open.nHouseID, 1, pledge);
        const CMutableTransaction good = MakeReclaimTx(open.nHouseID, 1, pledge, &id);
        S4Pair("RECLAIM at a stressed house", "LASTING before CURABLE", bad, good, stressed, "bad-house-reclaim-sig",
               OpStage::AUTH, 100, "bad-house-reclaim-stressed");
        CHouse locked = open;
        locked.vPartner.Edit(1).nTailUnlockHeight = (uint32_t)S4_H + 10;
        S4Pair("RECLAIM, tail still locked", "LASTING before CURABLE", bad, good, locked, "bad-house-reclaim-sig",
               OpStage::AUTH, 100, "bad-house-reclaim-early");
        CHouse collecting = insolvent;
        collecting.nInsolventHeight = (uint32_t)S4_H - 100;
        collecting.nLoanBookFace = 5000;   // a bill still in the book, inside the window
        S4Pair("RECLAIM, residual settle while collecting", "LASTING before CURABLE", bad, good, collecting,
               "bad-house-reclaim-sig", OpStage::AUTH, 100, "bad-house-settle-collecting");
    }

    // ATTEST: the approvers (CURABLE) and the as-of height (-future, CURABLE) before the status (-closed, LASTING): the
    // wallet re-reads the status on both.
    {
        auto attest = [&](const CHouse& house, bool fSign, uint32_t nAsOf) {
            HouseAttest a;
            a.nHouseID = house.nHouseID;
            a.nSchemaVersion = 1;
            a.nAsOfHeight = nAsOf;
            a.nPrevLastAttestHeight = house.nLastAttestHeight;
            a.nPrevStressSince = house.nStressSinceHeight;
            a.amountPrevReserves = house.amountLastAttestReserves;
            a.nPrevDeferInvokedHeight = house.nDeferInvokedHeight;
            a.nPrevDeferRenewals = house.nDeferRenewals;
            a.nPrevDeferCumBlocks = house.nDeferCumBlocks;
            a.nPrevDeferEndedHeight = house.nDeferEndedHeight;
            a.nPrevCureLeft = house.nCureLeft;
            a.nPrevEpisodeDeferBlocks = house.nEpisodeDeferBlocks;
            a.nPrevEpisodeFloorUsed = house.fEpisodeFloorUsed;
            a.nPrevDeferInEpisode = house.fDeferInEpisode;
            a.amountReserves = 0;
            return S4Approved(HOUSE_OP_ATTEST, a, {CTxOut(1000, CScript() << OP_TRUE)}, fSign ? &keyA : nullptr,
                              [&](const CTransaction& tx) { return HouseAttestSigHash(tx, id); });
        };
        S4Pair("ATTEST at a failed house", "CURABLE before LASTING (the wallet re-reads the status)",
               attest(insolvent, false, S4_H - 1), attest(insolvent, true, S4_H - 1), insolvent,
               "bad-house-attest-approver", OpStage::AUTH, 100, "bad-house-attest-closed");
        S4Pair("ATTEST ahead, at a failed house", "CURABLE before LASTING (the wallet re-reads the status)",
               attest(insolvent, true, S4_H), attest(insolvent, true, S4_H - 1), insolvent, "bad-house-attest-future",
               OpStage::AUTH, 100, "bad-house-attest-closed");
    }

    // CHARTER, VAULT and a rate SETKEY: the approvers (CURABLE) before the status (-closed, LASTING): the wallet re-reads.
    {
        {
            // The op table holds a native CHARTER (these name chain 0) and every VAULT until the gold and USD switch
            // (CheckOpSwitch, in BYTES, before the stages): these two pairs run with it on.
            struct NativeTokensOnScope {
                const int nBefore = Params().GetConsensus().nNativeTokenHeight;
                NativeTokensOnScope() { UpdateNativeTokenHeight(0); }
                ~NativeTokensOnScope() { UpdateNativeTokenHeight(nBefore); }
            } native;
            auto charter = [&](bool fSign) {
                HouseCharter c;
                c.nHouseID = open.nHouseID;
                c.houseID = id;
                return S4Approved(HOUSE_OP_CHARTER, c, S4PlainOut(), fSign ? &keyA : nullptr,
                                  [](const CTransaction& tx) { return HouseCharterSigHash(tx); });
            };
            S4Pair("CHARTER at a failed house", "CURABLE before LASTING (the wallet re-reads the status)", charter(false),
                   charter(true), insolvent, "bad-house-charter-approver", OpStage::AUTH, 100, "bad-house-charter-closed");
            auto vault = [&](bool fSign) {
                HouseVault v;
                v.nHouseID = open.nHouseID;
                v.houseID = id;
                return S4Approved(HOUSE_OP_VAULT, v, S4PlainOut(), fSign ? &keyA : nullptr,
                                  [](const CTransaction& tx) { return HouseVaultSigHash(tx); });
            };
            S4Pair("VAULT at a failed house", "CURABLE before LASTING (the wallet re-reads the status)", vault(false),
                   vault(true), insolvent, "bad-house-vault-approver", OpStage::AUTH, 100, "bad-house-vault-closed");
        }
        auto rate = [&](uint8_t nKind, bool fSign) {
            HouseRate r;
            r.nHouseID = open.nHouseID;
            r.nKind = nKind;
            r.houseID = id;
            if (nKind == HOUSE_RATE_SETKEY)
                r.vchRatePubKey = S4Pub(keyB);
            return S4Approved(HOUSE_OP_RATE, r, S4PlainOut(), fSign ? &keyA : nullptr,
                              [](const CTransaction& tx) { return HouseRateSigHash(tx); });
        };
        S4Pair("SETKEY at a failed house", "CURABLE before LASTING (the wallet re-reads the status)",
               rate(HOUSE_RATE_SETKEY, false), rate(HOUSE_RATE_SETKEY, true), insolvent, "bad-house-rate-approver",
               OpStage::AUTH, 100, "bad-house-rate-closed");
        // A POST is a NONE form here (its rate-key signature is ConnectIssuedTx's): its status in GUARD, nothing moved.
        for (const OpPath path : {OpPath::BLOCK, OpPath::ATMP})
            S4Expect("S4 POST at a failed house", S4Run(rate(HOUSE_RATE_POST, false), insolvent, path), path,
                     "bad-house-rate-closed", OpStage::GUARD, 100, "");
    }

    // RELEASE: the approvers (CURABLE) before the status (-not-open, CURABLE).
    {
        CHouse locked = stressed;
        locked.EscrowListAdd(HOUSE_ESCROW_LIST_RESERVE, COutPoint(uint256S("a9"), 0));
        auto release = [&](bool fSign) {
            HouseRelease r;
            r.nHouseID = open.nHouseID;
            return S4Approved(HOUSE_OP_RELEASE, r, S4PlainOut(), fSign ? &keyA : nullptr,
                              [&](const CTransaction& tx) { return HouseReleaseSigHash(tx, id); });
        };
        S4Pair("RELEASE at a stressed house", "CURABLE before CURABLE", release(false), release(true), locked,
               "bad-house-release-approver", OpStage::AUTH, 100, "bad-house-release-not-open");
    }

    // ADMIT (a NONE row: both signatures standing): nothing moves; its status is GUARD's, before either verify.
    {
        HouseAdmit a;
        a.nHouseID = open.nHouseID;
        a.vchNewPubKey = S4Pub(S4NewKey());
        a.nExpiryHeight = S4_H + 10;
        a.vchNewSig = S4_JUNK;
        const CMutableTransaction mtx = S4Approved(HOUSE_OP_ADMIT, a, {CTxOut(HOUSE_MIN_PLEDGE, HouseEscrowScript(id))},
                                                   nullptr, [&](const CTransaction&) { return uint256(); });
        for (const OpPath path : {OpPath::BLOCK, OpPath::ATMP})
            S4Expect("S4 ADMIT at a stressed house", S4Run(mtx, stressed, path), path, "bad-house-admit-closed",
                     OpStage::GUARD, 100, "");
    }
}

// The member ops: the approvers (CURABLE) before the count prior (an index read, CURABLE).
BOOST_AUTO_TEST_CASE(rulea_s4_member_count_follows_the_approvers)
{
    const CKey keyA = S4NewKey(), keyB = S4NewKey();
    CHouse house = S4House(keyA, keyB, HOUSE_STATUS_OPEN);
    house.nFlags = HOUSE_FLAG_MEMBERS_ONLY;
    auto fnGetHouse = [&house](uint32_t id, CHouse& out) {
        if (id != house.nHouseID) return false;
        out = house;
        return true;
    };
    auto fnGetMember = [](uint32_t, const uint160&, CHouseMember&) { return false; };
    auto fnGetCount = [](uint32_t) { return (uint32_t)3; };
    auto member = [&](bool fSign) {
        HouseMemberOp op;
        op.nHouseID = house.nHouseID;
        op.vKeyID = {uint160(std::vector<unsigned char>(20, 0x54))};
        op.vPrior = {HouseMemberPrior()};
        op.nPrevCount = 2;   // stale: the count is 3
        return S4Approved(HOUSE_OP_MEMBER_ADD, op, S4PlainOut(), fSign ? &keyA : nullptr,
                          [&](const CTransaction& tx) { return HouseMemberSigHash(tx, house.houseID); });
    };
    auto run = [&](const CMutableTransaction& mtx, OpPath path) {
        CValidationState state;
        HouseMemberEffects eff;
        S4Verdict v;
        v.strReason = CheckHouseMemberOperation(CTransaction(mtx), state, S4_H, fnGetHouse, fnGetMember, fnGetCount, eff,
                                                path) ? "" : state.GetRejectReason();
        state.IsInvalid(v.nDoS);
        v.counts = OpStageLast();
        return v;
    };
    for (const OpPath path : {OpPath::BLOCK, OpPath::ATMP})
        S4Expect(std::string("S4 MEMBER_ADD, stale count") + (path == OpPath::BLOCK ? " (block)" : " (mempool)"),
                 run(member(false), path), path, "bad-house-member-approver", OpStage::AUTH, 100,
                 " (before S4: bad-house-member-prior-count; CURABLE before CURABLE)");
    const S4Verdict v = run(member(true), OpPath::BLOCK);
    BOOST_CHECK_EQUAL(v.strReason, "bad-house-member-prior-count");
    BOOST_CHECK(v.counts.refusedAt == OpStage::GUARD);
    BOOST_CHECK_EQUAL(v.nDoS, 10);
}

// DEFER's new order (3.1.5): payload, unknown, priors, lock-script, stray-escrow, approver (AUTH), then not-stressed,
// episode-cap, attest-stale (GUARD), then lock-short (WORK). Before S4 it was payload, unknown, not-stressed, priors,
// episode-cap, attest-stale, lock-script, lock-short, stray-escrow, approver. Each check alone refuses with its own reason,
// in its stage; for every pair of them the earlier in the new order is reported. Every reason here is CURABLE except
// priors, lock-script and stray-escrow (LASTING, all before the approver), so no LASTING reason sits behind a CURABLE
// one.
BOOST_AUTO_TEST_CASE(rulea_s4_defer_new_order)
{
    const CKey keyA = S4NewKey(), keyB = S4NewKey();
    const uint256 id = S4House(keyA, keyB, HOUSE_STATUS_OPEN).houseID;
    struct Check {
        const char* pszReason;
        OpStage stage;
    };
    const Check ORDER[] = {
        {"bad-house-defer-priors", OpStage::AUTH},       {"bad-house-defer-lock-script", OpStage::AUTH},
        {"bad-house-defer-stray-escrow", OpStage::AUTH}, {"bad-house-defer-approver", OpStage::AUTH},
        {"bad-house-defer-not-stressed", OpStage::GUARD}, {"bad-house-defer-episode-cap", OpStage::GUARD},
        {"bad-house-defer-attest-stale", OpStage::GUARD}, {"bad-house-defer-lock-short", OpStage::WORK},
    };
    const size_t N = sizeof(ORDER) / sizeof(ORDER[0]);
    // The DEFER and its house with the checks in vBreak failing (indexes into ORDER), the rest passing.
    auto build = [&](const std::set<size_t>& vBreak, CHouse& houseOut) {
        CHouse house = S4House(keyA, keyB, HOUSE_STATUS_STRESSED);
        if (vBreak.count(4))   // suspended: not Stressed (the deferral reads before the stress origin)
            house.nDeferInvokedHeight = (uint32_t)S4_H - 5;
        if (vBreak.count(5)) {   // a live protest's episode that used its 12 months
            house.nProtestOpen = 1;
            house.nProtestHeight = (uint32_t)S4_H - 20;
            house.nEpisodeAnchor = house.nProtestHeight;
            house.nEpisodeDeferBlocks = Params().GetConsensus().nSuspensionCap;
        }
        if (vBreak.count(6))
            house.nLastAttestHeight = (uint32_t)S4_H - HOUSE_ATTEST_CADENCE - 20;
        HouseDefer d;
        d.nHouseID = house.nHouseID;
        d.nPrevLastActivation = house.nDeferLastActivation + (vBreak.count(0) ? 1 : 0);
        d.nPrevEpisodeAnchor = house.nEpisodeAnchor;
        d.nPrevEpisodeDeferBlocks = house.nEpisodeDeferBlocks;
        d.nPrevEpisodeFloorUsed = house.fEpisodeFloorUsed;
        d.nPrevDeferInEpisode = house.fDeferInEpisode;
        std::vector<CTxOut> vout = {CTxOut(house.amountLastAttestReserves, HouseEscrowScript(id)),
                                    CTxOut(1 * COIN, GetScriptForDestination(CKeyID()))};
        if (vBreak.count(1))
            vout[0].scriptPubKey = GetScriptForDestination(CKeyID(uint160(std::vector<unsigned char>(20, 0x41))));
        if (vBreak.count(2))
            vout.push_back(CTxOut(1000, HouseEscrowScript(id)));
        if (vBreak.count(7))
            vout[0].nValue = house.amountLastAttestReserves - 1;
        houseOut = house;
        return S4Approved(HOUSE_OP_DEFER, d, vout, vBreak.count(3) ? nullptr : &keyA,
                          [&](const CTransaction& tx) { return HouseDeferSigHash(tx, id); });
    };
    {
        CHouse house;
        const CMutableTransaction mtx = build({}, house);
        BOOST_CHECK_EQUAL(S4Run(mtx, house, OpPath::BLOCK).strReason, "");
    }
    for (size_t i = 0; i < N; i++) {
        for (size_t j = i; j < N; j++) {
            CHouse house;
            const CMutableTransaction mtx = build({i, j}, house);
            const std::string strCase = i == j ? std::string("DEFER failing ") + ORDER[i].pszReason
                                               : std::string("DEFER failing ") + ORDER[i].pszReason + " and " + ORDER[j].pszReason;
            for (const OpPath path : {OpPath::BLOCK, OpPath::ATMP})
                S4Expect("S4 " + strCase + (path == OpPath::BLOCK ? " (block)" : " (mempool)"), S4Run(mtx, house, path), path,
                         ORDER[i].pszReason, ORDER[i].stage, 100, "");
        }
    }
}

// S4's merge with EC-1 (from the family rules' switch a WINDDOWN spends the lists): EC-1 checks a WINDDOWN's escrow
// inputs before the approvers (the tx's own input coins and the record's pledge lists), and S4 reads the status, the
// liabilities and the shortfall after the approvers, so the escrow check now comes before all three. At a stressed house
// a WINDDOWN spending an escrow coin below the switch reports -escrow-input, and one spending a partner's pledge from the
// switch reports -pledge, where both reported -closed before S4. Both refuse in AUTH, 100 in a block and 0 in the pool.
BOOST_AUTO_TEST_CASE(rulea_s4_winddown_escrow_checks_come_before_the_status)
{
    const CKey keyA = S4NewKey(), keyB = S4NewKey();
    const CHouse stressed = S4House(keyA, keyB, HOUSE_STATUS_STRESSED);
    const uint256 id = stressed.houseID;
    const COutPoint pledge(uint256S("a2"), 0);   // partner 2's pledge (S4House)
    BOOST_REQUIRE(stressed.vPartner[2].vOutPledge == std::vector<COutPoint>{pledge});
    auto fnGetHouse = [&stressed](uint32_t nID, CHouse& out) -> bool {
        if (nID != stressed.nHouseID)
            return false;
        out = stressed;
        return true;
    };
    auto fnGetCoin = [&](const COutPoint& out, Coin& coin) -> bool {
        if (out != pledge)
            return false;
        coin = GuardEscrowCoin(stressed.nHouseID, HOUSE_MIN_PLEDGE);
        return true;
    };
    auto run = [&](const CMutableTransaction& mtx, OpPath path) -> S4Verdict {
        CValidationState state;
        CHouse houseOut;
        S4Verdict v;
        const bool fOk = CheckHouseOperation(CTransaction(mtx), state, S4_H, fnGetHouse, GuardNoHash, GuardNoClass,
                                             fnGetCoin, S4Block, houseOut, path);
        v.strReason = fOk ? "" : state.GetRejectReason();
        state.IsInvalid(v.nDoS);
        v.counts = OpStageLast();
        return v;
    };
    // A WINDDOWN the approver signs (its digest covers the inputs), spending the pledge or not.
    auto wd = [&](bool fSpendPledge, uint32_t nExpiry) -> CMutableTransaction {
        HouseWinddown w;
        w.nHouseID = stressed.nHouseID;
        w.nExpiryHeight = nExpiry;
        w.vApproverIndex = {0};
        w.vApproverSig = {S4_JUNK};
        auto build = [&](const HouseWinddown& p) -> CMutableTransaction {
            CMutableTransaction mtx = S4Tx(HOUSE_OP_WINDDOWN, p, S4PlainOut());
            if (fSpendPledge)
                mtx.vin.push_back(CTxIn(pledge));
            return mtx;
        };
        w.vApproverSig = {S4Sign(keyA, HouseWinddownSigHash(CTransaction(build(w)), id))};
        return build(w);
    };
    auto fnPair = [&](const std::string& strCase, const CMutableTransaction& mtxBoth,
                      const CMutableTransaction& mtxSecond, const std::string& strFirst) {
        for (const OpPath path : {OpPath::BLOCK, OpPath::ATMP})
            S4Expect("S4 " + strCase + (path == OpPath::BLOCK ? " (block)" : " (mempool)"), run(mtxBoth, path), path,
                     strFirst, OpStage::AUTH, 100, " (before S4: bad-house-winddown-closed)");
        BOOST_CHECK_MESSAGE(run(mtxSecond, OpPath::BLOCK).strReason == "bad-house-winddown-closed",
                            "S4 " + strCase + ": the status alone must refuse bad-house-winddown-closed");
    };
    // Below the switch a WINDDOWN may spend no escrow.
    fnPair("WINDDOWN spending an escrow coin below the switch, at a stressed house", wd(true, 0), wd(false, 0),
           "bad-house-winddown-escrow-input");
    // From the switch it spends the lists and never a pledge.
    FamilyRuleHeight sw(S4_H);
    fnPair("WINDDOWN spending a partner's pledge from the switch, at a stressed house", wd(true, S4_H + 10),
           wd(false, S4_H + 10), "bad-house-winddown-pledge");
}

// FR-1 RULE-A S4: the moved pairs the cases above leave out, each with a tx or a house that fails both checks (the new
// reason, its stage and score on the block and mempool paths) and the displaced check alone (the old reason):
// - on the tx: RECLAIM's signature before the tail path's partner status (-not-tail); ATTEST's priors before the
//   status (-closed);
// - on the house: RELEASE's reserve list (-nothing-locked) before the status; WINDDOWN's approvers before the shortfall
//   ledger, and EC-1's escrow inputs (-escrow-input below the switch, -pledge from it) before the liabilities and the
//   shortfall ledger; the residual settle's loan book (-book-open, GUARD) before the pending swaps (WORK).
// The block scores are the checkers' own (the house checker's raw DoS); ConnectBlock scores each reason by its class,
// 100 for both reasons of every pair here.
BOOST_AUTO_TEST_CASE(rulea_s4_the_remaining_moved_pairs)
{
    LOCK(cs_main);   // ReadViewScope asserts it
    const CKey keyA = S4NewKey(), keyB = S4NewKey();
    const CHouse open = S4House(keyA, keyB, HOUSE_STATUS_OPEN);
    const CHouse stressed = S4House(keyA, keyB, HOUSE_STATUS_STRESSED);
    const CHouse insolvent = S4House(keyA, keyB, HOUSE_STATUS_INSOLVENT);
    const uint256 id = open.houseID;
    auto fnBoth = [](const std::string& strCase, const std::function<S4Verdict(OpPath)>& fnRun,
                     const std::string& strFirst, OpStage stage, int nBlockDoS, const std::string& strDisplaced) {
        for (const OpPath path : {OpPath::BLOCK, OpPath::ATMP})
            S4Expect("S4 " + strCase + (path == OpPath::BLOCK ? " (block)" : " (mempool)"), fnRun(path), path, strFirst,
                     stage, nBlockDoS, " (before S4: " + strDisplaced + ")");
    };

    // RECLAIM by partner 0 (active, not a tail) at an Open house: the tail path's -not-tail came first; now the
    // signature does.
    {
        auto reclaim = [&](bool fSign) {
            HouseReclaim rec;
            rec.nHouseID = open.nHouseID;
            rec.nPartnerIndex = 0;
            rec.vchSig = S4_JUNK;
            CMutableTransaction mtx;
            mtx.nVersion = TRANSACTION_HOUSE_VERSION;
            mtx.nHouseOp = HOUSE_OP_RECLAIM;
            mtx.vin.push_back(CTxIn(COutPoint(uint256S("a0"), 0)));
            mtx.vout.push_back(CTxOut(1 * COIN, GetScriptForDestination(CKeyID())));
            if (fSign) {   // the whole tx, the payload with the signature empty (as MakeReclaimTx)
                rec.vchSig.clear();
                CDataStream ss0(SER_NETWORK, PROTOCOL_VERSION);
                ss0 << rec;
                mtx.vchHousePayload.assign(ss0.begin(), ss0.end());
                rec.vchSig = S4Sign(keyA, HouseReclaimSigHash(CTransaction(mtx), id));
            }
            CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
            ss << rec;
            mtx.vchHousePayload.assign(ss.begin(), ss.end());
            return mtx;
        };
        BOOST_REQUIRE(open.vPartner[0].status != HOUSE_PARTNER_TAIL);
        S4Pair("RECLAIM by an active partner", "LASTING before CURABLE", reclaim(false), reclaim(true), open,
               "bad-house-reclaim-sig", OpStage::AUTH, 100, "bad-house-reclaim-not-tail");
    }

    // ATTEST with a stale prior at a failed house: the status came first; now the priors (AUTH, before the approvers).
    {
        auto attest = [&](uint32_t nPrevLastOffset) {
            HouseAttest a;
            a.nHouseID = insolvent.nHouseID;
            a.nSchemaVersion = 1;
            a.nAsOfHeight = S4_H - 1;
            a.nPrevLastAttestHeight = insolvent.nLastAttestHeight + nPrevLastOffset;
            a.nPrevStressSince = insolvent.nStressSinceHeight;
            a.amountPrevReserves = insolvent.amountLastAttestReserves;
            a.nPrevDeferInvokedHeight = insolvent.nDeferInvokedHeight;
            a.nPrevDeferRenewals = insolvent.nDeferRenewals;
            a.nPrevDeferCumBlocks = insolvent.nDeferCumBlocks;
            a.nPrevDeferEndedHeight = insolvent.nDeferEndedHeight;
            a.nPrevCureLeft = insolvent.nCureLeft;
            a.nPrevEpisodeDeferBlocks = insolvent.nEpisodeDeferBlocks;
            a.nPrevEpisodeFloorUsed = insolvent.fEpisodeFloorUsed;
            a.nPrevDeferInEpisode = insolvent.fDeferInEpisode;
            a.amountReserves = 0;
            return S4Approved(HOUSE_OP_ATTEST, a, {CTxOut(1000, CScript() << OP_TRUE)}, &keyA,
                              [&](const CTransaction& tx) { return HouseAttestSigHash(tx, id); });
        };
        S4Pair("ATTEST with a stale prior, at a failed house", "LASTING before LASTING", attest(1), attest(0), insolvent,
               "bad-house-attest-priors", OpStage::AUTH, 100, "bad-house-attest-closed");
    }

    // RELEASE at a stressed house with nothing on the reserve list: the status came first; now the list (AUTH).
    {
        HouseRelease r;
        r.nHouseID = stressed.nHouseID;
        const CMutableTransaction release = S4Approved(HOUSE_OP_RELEASE, r, S4PlainOut(), &keyA,
            [&](const CTransaction& tx) { return HouseReleaseSigHash(tx, id); });
        BOOST_REQUIRE_EQUAL(stressed.EscrowListCount(HOUSE_ESCROW_LIST_RESERVE), 0u);
        CHouse locked = stressed;
        locked.EscrowListAdd(HOUSE_ESCROW_LIST_RESERVE, COutPoint(uint256S("a9"), 0));
        fnBoth("RELEASE at a stressed house, nothing locked", [&](OpPath path) { return S4Run(release, stressed, path); },
               "bad-house-release-nothing-locked", OpStage::AUTH, 100, "bad-house-release-not-open");
        BOOST_CHECK_EQUAL(S4Run(release, locked, OpPath::BLOCK).strReason, "bad-house-release-not-open");
    }

    // WINDDOWN at an Open house that owes notes, or owes a live swap shortfall (paid the block before S4_H): the
    // approvers before the shortfall ledger (WORK), and the escrow inputs (AUTH) before the liabilities and the ledger.
    {
        CHouse owing = open;
        owing.nMintedUnits = 5;
        CUnitsView units(nullptr);
        {
            CShortfallLedger led;
            led.vEntry.push_back(std::make_pair(ClockAtHeight(S4_H - 1).Value(), (uint64_t)2000));
            units.Put(ShortfallLedgerKey(open.nHouseID), led);
        }
        ReadViewScope scope(&units);   // owing shares open's id: it owes it too, but its notes (GUARD) come first
        const int64_t nLapse = (int64_t)Params().GetConsensus().GramAt(S4_H).nShortfallLapseSecs / 600;
        BOOST_REQUIRE(HouseLiveShortfallMgForChecks(ReadView::BlockStart, open.nHouseID, ClockAtHeight(S4_H).Value(),
                                                    nLapse) != 0);
        // open is refused by the ledger, owing by its notes
        BOOST_REQUIRE(open.nMintedUnits == 0 && owing.nMintedUnits != 0);
        const COutPoint pledge(uint256S("a2"), 0);   // partner 2's pledge (S4House)
        BOOST_REQUIRE(open.vPartner[2].vOutPledge == std::vector<COutPoint>{pledge});
        auto wd = [&](bool fSign, bool fSpendPledge, uint32_t nExpiry) -> CMutableTransaction {
            HouseWinddown w;
            w.nHouseID = open.nHouseID;
            w.nExpiryHeight = nExpiry;
            w.vApproverIndex = {0};
            w.vApproverSig = {S4_JUNK};
            auto build = [&](const HouseWinddown& p) -> CMutableTransaction {
                CMutableTransaction mtx = S4Tx(HOUSE_OP_WINDDOWN, p, S4PlainOut());
                if (fSpendPledge)
                    mtx.vin.push_back(CTxIn(pledge));
                return mtx;
            };
            if (fSign)
                w.vApproverSig = {S4Sign(keyA, HouseWinddownSigHash(CTransaction(build(w)), id))};
            return build(w);
        };
        auto run = [&](const CMutableTransaction& mtx, const CHouse& house, OpPath path) -> S4Verdict {
            auto fnGetHouse = [&house](uint32_t nID, CHouse& out) -> bool {
                if (nID != house.nHouseID)
                    return false;
                out = house;
                return true;
            };
            auto fnGetCoin = [&](const COutPoint& out, Coin& coin) -> bool {
                if (out != pledge)
                    return false;
                coin = GuardEscrowCoin(house.nHouseID, HOUSE_MIN_PLEDGE);
                return true;
            };
            CValidationState state;
            CHouse houseOut;
            S4Verdict v;
            const bool fOk = CheckHouseOperation(CTransaction(mtx), state, S4_H, fnGetHouse, GuardNoHash, GuardNoClass,
                                                 fnGetCoin, S4Block, houseOut, path);
            v.strReason = fOk ? "" : state.GetRejectReason();
            state.IsInvalid(v.nDoS);
            v.counts = OpStageLast();
            return v;
        };
        // The approvers before the ledger (the switch never).
        fnBoth("WINDDOWN unsigned, a live shortfall", [&](OpPath path) { return run(wd(false, false, 0), open, path); },
               "bad-house-winddown-approver", OpStage::AUTH, 100, "bad-house-winddown-shortfall");
        BOOST_CHECK_EQUAL(run(wd(true, false, 0), open, OpPath::BLOCK).strReason, "bad-house-winddown-shortfall");
        // Below the switch a WINDDOWN may spend no escrow.
        fnBoth("WINDDOWN spending an escrow coin below the switch, notes out",
               [&](OpPath path) { return run(wd(true, true, 0), owing, path); }, "bad-house-winddown-escrow-input",
               OpStage::AUTH, 100, "bad-house-winddown-liabilities");
        BOOST_CHECK_EQUAL(run(wd(true, false, 0), owing, OpPath::BLOCK).strReason, "bad-house-winddown-liabilities");
        fnBoth("WINDDOWN spending an escrow coin below the switch, a live shortfall",
               [&](OpPath path) { return run(wd(true, true, 0), open, path); }, "bad-house-winddown-escrow-input",
               OpStage::AUTH, 100, "bad-house-winddown-shortfall");
        // From the switch it spends the lists and never a pledge.
        FamilyRuleHeight sw(S4_H);
        fnBoth("WINDDOWN spending a partner's pledge from the switch, notes out",
               [&](OpPath path) { return run(wd(true, true, S4_H + 10), owing, path); }, "bad-house-winddown-pledge",
               OpStage::AUTH, 100, "bad-house-winddown-liabilities");
        BOOST_CHECK_EQUAL(run(wd(true, false, S4_H + 10), owing, OpPath::BLOCK).strReason,
                          "bad-house-winddown-liabilities");
        fnBoth("WINDDOWN spending a partner's pledge from the switch, a live shortfall",
               [&](OpPath path) { return run(wd(true, true, S4_H + 10), open, path); }, "bad-house-winddown-pledge",
               OpStage::AUTH, 100, "bad-house-winddown-shortfall");
        BOOST_CHECK_EQUAL(run(wd(true, false, S4_H + 10), open, OpPath::BLOCK).strReason, "bad-house-winddown-shortfall");
    }

    // The residual settle of a failed house past its collection backstop, a bill still in the book and another
    // holder's swap still pending: the swaps (WORK) came first; now the book (GUARD).
    {
        CHouse booked = S1X5LazyFailedGuardHouse(0);   // failed by the stress path, never materialized, no notes
        const uint32_t E = HouseInsolventSince(booked, 1000000);
        const Consensus::Params& c = Params().GetConsensus();
        const int h = (int)E + c.nCollectWindow + c.nCollectBackstop + 10;
        CHouse empty = booked;
        booked.nLoanBookFace = 5000;
        const CMutableTransaction settle = MakeReclaimTx(booked.nHouseID, 1, COutPoint(uint256S("a1"), 0),
                                                         &booked.houseID);   // the tail partner, signed
        auto run = [&](const CHouse& house, OpPath path) -> S4Verdict {
            CUnitsView units(nullptr);
            S1X5HouseUnits(units, house.nHouseID, E, h, 1);   // the chain clock, and a swap opened at E - 10, pending
            ReadViewScope scope(&units);
            auto fnGetHouse = [&house](uint32_t nID, CHouse& out) -> bool {
                if (nID != house.nHouseID)
                    return false;
                out = house;
                return true;
            };
            CValidationState state;
            CHouse houseOut;
            S4Verdict v;
            const bool fOk = CheckHouseOperation(CTransaction(settle), state, h, fnGetHouse, GuardNoHash, GuardNoClass,
                                                 S4NoCoin, S4Block, houseOut, path);
            v.strReason = fOk ? "" : state.GetRejectReason();
            state.IsInvalid(v.nDoS);
            v.counts = OpStageLast();
            return v;
        };
        // -book-open is read only once the collection is done (else -collecting): past the backstop, as h is.
        fnBoth("residual settle, book open and a swap pending", [&](OpPath path) { return run(booked, path); },
               "bad-house-settle-book-open", OpStage::GUARD, 10, "bad-house-settle-swaps-outstanding");
        BOOST_CHECK_EQUAL(run(empty, OpPath::BLOCK).strReason, "bad-house-settle-swaps-outstanding");
    }
}

// The block's new houses: each lookup (id, hash, class id) finds what a scan of the houses in order finds, for keys
// present and absent, as the houses are added.
BOOST_AUTO_TEST_CASE(block_new_houses_lookups_match_a_scan)
{
    FastRandomContext rng(uint256S("b1e5"));
    BlockNewHouses houseNew;
    std::vector<CHouse> vScan;
    auto fnScanID = [&](uint32_t nID) -> const CHouse* {
        for (const CHouse& h : vScan)
            if (h.nHouseID == nID)
                return &h;
        return nullptr;
    };
    auto fnScanHash = [&](const uint256& hash) {
        for (const CHouse& h : vScan)
            if (h.houseID == hash)
                return true;
        return false;
    };
    auto fnScanClass = [&](const std::string& str) {
        for (const CHouse& h : vScan)
            if (h.strClassID == str)
                return true;
        return false;
    };
    auto fnCheck = [&](uint32_t nID, const uint256& hash, const std::string& strClass) {
        const CHouse* pScan = fnScanID(nID);
        const CHouse* pFound = houseNew.Find(nID);
        BOOST_REQUIRE_EQUAL(pScan != nullptr, pFound != nullptr);
        if (pFound) {
            BOOST_CHECK_EQUAL(pFound->nHouseID, pScan->nHouseID);
            BOOST_CHECK(pFound->houseID == pScan->houseID);
            BOOST_CHECK_EQUAL(pFound->strClassID, pScan->strClassID);
            BOOST_CHECK_EQUAL(pFound->nMintedUnits, pScan->nMintedUnits);
        }
        BOOST_CHECK_EQUAL(houseNew.HaveHash(hash), fnScanHash(hash));
        BOOST_CHECK_EQUAL(houseNew.HaveClass(strClass), fnScanClass(strClass));
    };
    BOOST_CHECK(houseNew.empty());
    fnCheck(1, uint256S("01"), "c1");
    const uint32_t nFirst = 1000;
    for (uint32_t i = 0; i < 300; i++) {
        CHouse h;
        h.nHouseID = nFirst + i;   // dense, as a block assigns them
        h.houseID = rng.rand256();
        h.strClassID = strprintf("class-%u", (unsigned)rng.randrange(1u << 20));
        if (fnScanClass(h.strClassID))
            continue;   // REGISTER refuses a taken class id
        h.nMintedUnits = rng.randrange(1000000);
        houseNew.Add(h);
        vScan.push_back(h);
        BOOST_CHECK_EQUAL(houseNew.size(), vScan.size());
        // present keys: this house and an earlier one
        fnCheck(h.nHouseID, h.houseID, h.strClassID);
        const CHouse& e = vScan[rng.randrange(vScan.size())];
        fnCheck(e.nHouseID, e.houseID, e.strClassID);
        // absent keys: the next id, below the first, a fresh hash and class
        fnCheck(nFirst + i + 1, rng.rand256(), strprintf("absent-%u", i));
        fnCheck(nFirst - 1 - (uint32_t)rng.randrange(nFirst), uint256(), "");
    }
    // Records() is the houses in the order added
    BOOST_REQUIRE_EQUAL(houseNew.Records().size(), vScan.size());
    for (size_t i = 0; i < vScan.size(); i++) {
        BOOST_CHECK_EQUAL(houseNew.Records()[i].nHouseID, vScan[i].nHouseID);
        BOOST_CHECK(houseNew.Records()[i].houseID == vScan[i].houseID);
    }
    // A second house with an id already added (never in a block): the first stays, as a scan finds it
    CHouse dup = vScan[0];
    dup.nMintedUnits = vScan[0].nMintedUnits + 1;
    dup.houseID = rng.rand256();
    dup.strClassID = "dup";
    houseNew.Add(dup);
    vScan.push_back(dup);
    fnCheck(dup.nHouseID, dup.houseID, dup.strClassID);
}

BOOST_AUTO_TEST_SUITE_END()
