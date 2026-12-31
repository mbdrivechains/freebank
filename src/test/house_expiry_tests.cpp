// Copyright (c) 2026 The FreeBank developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// FR-1 package 1, BINDING step B2 (binding_arith.md s3.1, s3.3). HR5-3: from the family rules' switch the approval
// a WINDDOWN, RELEASE, DEFER or expelling EXIT carries names its last valid height (an optional trailer), required from
// the switch and refused below it; a voluntary EXIT carries none at any height (BA-2). HR1-7: from the switch an
// expulsion's approvers don't include the partner expelled. Each rule is checked before the switch (today's verdict)
// and from it.

#include <bill.h>       // validation_credit.h's types
#include <chainparams.h>
#include <coins.h>
#include <consensus/params.h>
#include <consensus/validation.h>
#include <deposit.h>    // validation_credit.h's types
#include <house.h>
#include <issued.h>     // ReadViewScope
#include <key.h>
#include <note.h>
#include <pool.h>       // validation_credit.h's types
#include <script/standard.h>
#include <streams.h>
#include <test/test_bitcoin.h>
#include <units.h>
#include <validation.h>
#include <validation_credit.h>
#include <version.h>

#include <string>
#include <vector>

#include <boost/test/unit_test.hpp>

namespace {

const int H = 20000;   // the switch's height, where a test configures one

/** The family rules' switch at nHeight for one scope; never again after it. */
struct FamilyRuleHeight {
    explicit FamilyRuleHeight(int nHeight) { UpdateFamilyRuleHeight(nHeight); }
    ~FamilyRuleHeight() { UpdateFamilyRuleHeight(Consensus::FAMILY_RULE_HEIGHT_NEVER); }
};

template <typename T>
std::vector<unsigned char> Enc(const T& payload)
{
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << payload;
    return std::vector<unsigned char>(ss.begin(), ss.end());
}

CMutableTransaction HouseTx(uint8_t nOp)
{
    CMutableTransaction mtx;
    mtx.nVersion = TRANSACTION_HOUSE_VERSION;
    mtx.nHouseOp = nOp;
    mtx.vin.push_back(CTxIn(COutPoint(uint256S("01"), 0)));
    mtx.vout.push_back(CTxOut(1 * COIN, GetScriptForDestination(CKeyID())));
    return mtx;
}

/** One of the four ops, its approvals in shape (index 0, a one-byte signature), for a house nobody has: the expiry gate
 *  comes right after the decode, so a payload that passes it is refused next for the unknown house. */
CMutableTransaction GateTx(uint8_t nOp, uint32_t nExpiry, bool fVoluntaryExit = false)
{
    CMutableTransaction mtx = HouseTx(nOp);
    const std::vector<uint32_t> vIndex{0};
    const std::vector<std::vector<unsigned char>> vSig{{0x30}};
    if (nOp == HOUSE_OP_EXIT) {
        HouseExit p;
        p.nHouseID = 7;
        if (fVoluntaryExit) {
            p.vchPartnerSig = {0x30};
        } else {
            p.vApproverIndex = vIndex;
            p.vApproverSig = vSig;
        }
        p.nExpiryHeight = nExpiry;
        mtx.vchHousePayload = Enc(p);
    } else if (nOp == HOUSE_OP_WINDDOWN) {
        HouseWinddown p;
        p.nHouseID = 7; p.vApproverIndex = vIndex; p.vApproverSig = vSig; p.nExpiryHeight = nExpiry;
        mtx.vchHousePayload = Enc(p);
    } else if (nOp == HOUSE_OP_DEFER) {
        HouseDefer p;
        p.nHouseID = 7; p.vApproverIndex = vIndex; p.vApproverSig = vSig; p.nExpiryHeight = nExpiry;
        mtx.vchHousePayload = Enc(p);
    } else {
        HouseRelease p;
        p.nHouseID = 7; p.vApproverIndex = vIndex; p.vApproverSig = vSig; p.nExpiryHeight = nExpiry;
        mtx.vchHousePayload = Enc(p);
    }
    return mtx;
}

bool NoHash(const uint256&) { return false; }
bool NoClass(const std::string&) { return false; }
bool NoBlock(uint32_t, uint256&) { return false; }
bool NoCoin(const COutPoint&, Coin&) { return false; }

/** Shape, then the contextual check at nHeight (pHouse: the one house there is, or none): the refusal ("" when
 *  valid), shape's with "shape: " before it, and its score. */
struct Verdict {
    std::string strReason;
    int nDoS = 0;
};
Verdict Judge(const CMutableTransaction& mtx, const CHouse* pHouse, int nHeight, bool fMempool = false,
              CHouse* pHouseOut = nullptr)
{
    const CTransaction tx(mtx);
    Verdict v;
    CValidationState state;
    if (!CheckHouseTransactionShape(tx, state)) {
        state.IsInvalid(v.nDoS);
        v.strReason = "shape: " + state.GetRejectReason();
        return v;
    }
    CUnitsView units(nullptr);          // no swaps, shortfalls or rates: the house owes nothing outside its notes
    ReadViewScope scope(&units);
    auto fnGetHouse = [&](uint32_t n, CHouse& h) {
        if (!pHouse || n != pHouse->nHouseID)
            return false;
        h = *pHouse;
        return true;
    };
    CHouse houseOut;
    if (!CheckHouseOperation(tx, state, nHeight, fnGetHouse, NoHash, NoClass, NoCoin, NoBlock, houseOut,
                             fMempool ? OpPath::ATMP : OpPath::BLOCK)) {
        state.IsInvalid(v.nDoS);
        v.strReason = state.GetRejectReason();
    }
    if (pHouseOut)
        *pHouseOut = houseOut;
    return v;
}

#define CHECK_VERDICT(v, reason, dos)                                                                            \
    do {                                                                                                         \
        const Verdict vv_ = (v);                                                                                 \
        BOOST_CHECK_MESSAGE(vv_.strReason == (reason) && (std::string(reason).empty() || vv_.nDoS == (dos)),     \
                            strCase + ": got \"" + vv_.strReason + "\" (" + std::to_string(vv_.nDoS) +            \
                                ") , want \"" + std::string(reason) + "\" (" + std::to_string(dos) + ")");      \
    } while (0)

/** A multi-partner house, open from H - 10 to past H + 1008: three active partners with keys, two to approve. */
CHouse MakeHouse(std::vector<CKey>& vKey)
{
    CHouse house;
    house.nHouseID = 7;
    house.houseID = uint256S("f00d");
    house.nTier = HOUSE_TIER_MULTI_PARTNER;
    house.nThresholdM = 2;
    house.strClassID = "expiry";
    house.nDenomMgGold = 1000;
    house.status = HOUSE_STATUS_OPEN;
    house.nRegisteredHeight = 1000;
    house.nLastAttestHeight = H - 10;
    house.amountLastAttestReserves = 100 * COIN;
    vKey.resize(3);
    for (size_t i = 0; i < vKey.size(); i++) {
        vKey[i].MakeNewKey(true);
        const CPubKey pub = vKey[i].GetPubKey();
        HousePartner p;
        p.vchPubKey = std::vector<unsigned char>(pub.begin(), pub.end());
        p.amountPledge = HOUSE_MIN_PLEDGE;
        p.vOutPledge.push_back(COutPoint(uint256S("a0"), (uint32_t)i));
        p.status = HOUSE_PARTNER_ACTIVE;
        house.vPartner.Add(p);
    }
    return house;
}

/** A WINDDOWN of house, its approvers vIndex signing the finished tx with nExpiry in it. */
CMutableTransaction SignedWinddown(const CHouse& house, const std::vector<CKey>& vKey,
                                   const std::vector<uint32_t>& vIndex, uint32_t nExpiry)
{
    CMutableTransaction mtx = HouseTx(HOUSE_OP_WINDDOWN);
    HouseWinddown wd;
    wd.nHouseID = house.nHouseID;
    wd.vApproverIndex = vIndex;
    wd.nExpiryHeight = nExpiry;
    mtx.vchHousePayload = Enc(wd);   // the binding strips the approvals: they sign the rest, the expiry included
    const uint256 sighash = HouseWinddownSigHash(CTransaction(mtx), house.houseID);
    for (uint32_t i : vIndex) {
        std::vector<unsigned char> vchSig;
        BOOST_REQUIRE(vKey[i].Sign(sighash, vchSig));
        wd.vApproverSig.push_back(vchSig);
    }
    mtx.vchHousePayload = Enc(wd);
    return mtx;
}

/** An EXIT of partner nPartner: voluntary (vIndex empty: the partner signs) or an expulsion its approvers vIndex
 *  sign. */
CMutableTransaction SignedExit(const CHouse& house, const std::vector<CKey>& vKey, uint32_t nPartner,
                               const std::vector<uint32_t>& vIndex, uint32_t nExpiry)
{
    CMutableTransaction mtx = HouseTx(HOUSE_OP_EXIT);
    HouseExit ex;
    ex.nHouseID = house.nHouseID;
    ex.nPartnerIndex = nPartner;
    ex.vApproverIndex = vIndex;
    ex.nExpiryHeight = nExpiry;
    mtx.vchHousePayload = Enc(ex);   // the binding strips the signatures: they sign the rest, the expiry included
    const uint256 sighash = HouseExitSigHash(CTransaction(mtx), house.houseID);
    if (vIndex.empty())
        BOOST_REQUIRE(vKey[nPartner].Sign(sighash, ex.vchPartnerSig));
    for (uint32_t i : vIndex) {
        std::vector<unsigned char> vchSig;
        BOOST_REQUIRE(vKey[i].Sign(sighash, vchSig));
        ex.vApproverSig.push_back(vchSig);
    }
    mtx.vchHousePayload = Enc(ex);
    return mtx;
}

const char* OpName(uint8_t nOp)
{
    return nOp == HOUSE_OP_EXIT ? "exit" : nOp == HOUSE_OP_WINDDOWN ? "winddown"
                                         : nOp == HOUSE_OP_DEFER ? "defer" : "release";
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(house_expiry_tests, CsMainTestingSetup)

BOOST_AUTO_TEST_CASE(approval_expiry_refusal)
{
    // The switch never: none needed, a present one early.
    BOOST_CHECK(ApprovalExpiryRefusal(0, H) == nullptr);
    BOOST_CHECK_EQUAL(ApprovalExpiryRefusal(H, H), "trailer-early");
    FamilyRuleHeight sw(H);
    BOOST_CHECK(ApprovalExpiryRefusal(0, H - 1) == nullptr);
    BOOST_CHECK_EQUAL(ApprovalExpiryRefusal(H + 5, H - 1), "trailer-early");
    BOOST_CHECK_EQUAL(ApprovalExpiryRefusal(0, H), "no-expiry");
    BOOST_CHECK(ApprovalExpiryRefusal(H, H) == nullptr);                                   // its last valid height
    BOOST_CHECK_EQUAL(ApprovalExpiryRefusal(H, H + 1), "expired");
    BOOST_CHECK(ApprovalExpiryRefusal(H + CREDIT_APPROVAL_MAX_BLOCKS, H) == nullptr);     // the farthest it may name
    BOOST_CHECK_EQUAL(ApprovalExpiryRefusal(H + CREDIT_APPROVAL_MAX_BLOCKS + 1, H), "expiry-far");
    BOOST_CHECK_EQUAL(ApprovalExpiryRefusal(0xffffffff, H), "expiry-far");
    BOOST_CHECK_EQUAL(ApprovalExpiryRefusal(1, 0x7fffffff), "expired");
}

/** Each op, at each stage: where the expiry is checked (shape, then right after the contextual decode), its reasons and
 *  scores, before the switch and from it. A payload that passes the gate is refused next for the unknown house. */
BOOST_AUTO_TEST_CASE(expiry_gate_per_op)
{
    const std::string strUnknown = "bad-house-unknown";
    for (uint8_t nOp : {(uint8_t)HOUSE_OP_EXIT, (uint8_t)HOUSE_OP_WINDDOWN, (uint8_t)HOUSE_OP_DEFER,
                        (uint8_t)HOUSE_OP_RELEASE}) {
        const std::string strHead = std::string("bad-house-") + OpName(nOp) + "-";
        std::string strCase;
        {   // The switch never (every public network today): today's verdicts, a trailer is trailing bytes.
            strCase = strHead + " never, none";
            CHECK_VERDICT(Judge(GateTx(nOp, 0), nullptr, H), strUnknown, 100);
            strCase = strHead + " never, one";
            CHECK_VERDICT(Judge(GateTx(nOp, H + 10), nullptr, H), "shape: " + strHead + "payload", 100);
            CHECK_VERDICT(Judge(GateTx(nOp, H + 10), nullptr, H, true), "shape: " + strHead + "payload", 100);
        }
        FamilyRuleHeight sw(H);
        strCase = strHead + " below the switch, none";
        CHECK_VERDICT(Judge(GateTx(nOp, 0), nullptr, H - 1), strUnknown, 100);
        strCase = strHead + " below the switch, one";
        CHECK_VERDICT(Judge(GateTx(nOp, H + 10), nullptr, H - 1), strHead + "trailer-early", 100);
        CHECK_VERDICT(Judge(GateTx(nOp, H + 10), nullptr, H - 1, true), strHead + "trailer-early", 0);   // mempool
        strCase = strHead + " from the switch, none";
        CHECK_VERDICT(Judge(GateTx(nOp, 0), nullptr, H), strHead + "no-expiry", 100);
        CHECK_VERDICT(Judge(GateTx(nOp, 0), nullptr, H, true), strHead + "no-expiry", 0);
        strCase = strHead + " from the switch, in its window";
        CHECK_VERDICT(Judge(GateTx(nOp, H), nullptr, H), strUnknown, 100);
        CHECK_VERDICT(Judge(GateTx(nOp, H + CREDIT_APPROVAL_MAX_BLOCKS), nullptr, H), strUnknown, 100);
        strCase = strHead + " from the switch, too far";
        CHECK_VERDICT(Judge(GateTx(nOp, H + CREDIT_APPROVAL_MAX_BLOCKS + 1), nullptr, H), strHead + "expiry-far", 100);
        strCase = strHead + " from the switch, expired";
        CHECK_VERDICT(Judge(GateTx(nOp, H), nullptr, H + 1), strHead + "expired", 100);
        CHECK_VERDICT(Judge(GateTx(nOp, H), nullptr, H + 1, true), strHead + "expired", 0);
    }
}

/** BA-2: a voluntary EXIT (the partner's own signature) carries no expiry at any height, and needs none. */
BOOST_AUTO_TEST_CASE(voluntary_exit_carries_no_expiry)
{
    std::string strCase = "voluntary, never";
    CHECK_VERDICT(Judge(GateTx(HOUSE_OP_EXIT, 0, true), nullptr, H), "bad-house-unknown", 100);
    CHECK_VERDICT(Judge(GateTx(HOUSE_OP_EXIT, H, true), nullptr, H), "shape: bad-house-exit-payload", 100);
    FamilyRuleHeight sw(H);
    for (int nHeight : {H - 1, H, H + 1}) {
        strCase = "voluntary at " + std::to_string(nHeight - H);
        CHECK_VERDICT(Judge(GateTx(HOUSE_OP_EXIT, 0, true), nullptr, nHeight), "bad-house-unknown", 100);
        CHECK_VERDICT(Judge(GateTx(HOUSE_OP_EXIT, nHeight, true), nullptr, nHeight), "shape: bad-house-exit-payload",
                      100);
    }

    // Signed, against a house: valid on both sides of the switch, as the wallet's EXIT builder makes it (no trailer).
    std::vector<CKey> vKey;
    const CHouse house = MakeHouse(vKey);
    const CMutableTransaction mtx = SignedExit(house, vKey, 2, {}, 0);
    for (int nHeight : {H - 1, H, H + 1}) {
        strCase = "signed voluntary at " + std::to_string(nHeight - H);
        BOOST_REQUIRE_EQUAL(HouseEffectiveStatus(house, nHeight), HOUSE_STATUS_OPEN);
        CHouse houseOut;
        CHECK_VERDICT(Judge(mtx, &house, nHeight, false, &houseOut), "", 0);
        BOOST_CHECK(houseOut.vPartner.size() == 3 && houseOut.vPartner[2].status == HOUSE_PARTNER_TAIL);
    }
}

/** The approvers' whole-tx signatures cover the expiry (the binding keeps it): a WINDDOWN signed with one expiry and
 *  sent with another is refused at its signatures. Valid below the switch without one, and from it with one. */
BOOST_AUTO_TEST_CASE(signed_winddown_across_the_switch)
{
    std::vector<CKey> vKey;
    const CHouse house = MakeHouse(vKey);
    std::string strCase = "winddown, never, none";
    CHECK_VERDICT(Judge(SignedWinddown(house, vKey, {0, 1}, 0), &house, H), "", 0);

    FamilyRuleHeight sw(H);
    strCase = "winddown below the switch, none";
    CHECK_VERDICT(Judge(SignedWinddown(house, vKey, {0, 1}, 0), &house, H - 1), "", 0);
    strCase = "winddown from the switch, signed with its expiry";
    CHouse houseOut;
    CHECK_VERDICT(Judge(SignedWinddown(house, vKey, {0, 1}, H + 144), &house, H, false, &houseOut), "", 0);
    BOOST_CHECK_EQUAL(houseOut.status, HOUSE_STATUS_WOUNDDOWN);
    strCase = "winddown from the switch, the expiry changed after the approvers signed";
    CMutableTransaction mtx = SignedWinddown(house, vKey, {0, 1}, H + 144);
    HouseWinddown wd;
    CDataStream(mtx.vchHousePayload, SER_NETWORK, PROTOCOL_VERSION) >> wd;
    wd.nExpiryHeight = H + 145;
    mtx.vchHousePayload = Enc(wd);
    CHECK_VERDICT(Judge(mtx, &house, H), "bad-house-winddown-approver", 100);
}

/** HR1-7: an expulsion its subject approves. Valid before the switch (today); refused from it. Expelling another
 *  partner with the same approvers stays valid. */
BOOST_AUTO_TEST_CASE(expulsion_self_approver)
{
    std::vector<CKey> vKey;
    const CHouse house = MakeHouse(vKey);
    std::string strCase = "expel 1 approved by 0 and 1, never";
    CHECK_VERDICT(Judge(SignedExit(house, vKey, 1, {0, 1}, 0), &house, H), "", 0);
    strCase = "expel 2 approved by 0 and 1, never";
    CHECK_VERDICT(Judge(SignedExit(house, vKey, 2, {0, 1}, 0), &house, H), "", 0);

    FamilyRuleHeight sw(H);
    strCase = "expel 1 approved by 0 and 1, below the switch";
    CHECK_VERDICT(Judge(SignedExit(house, vKey, 1, {0, 1}, 0), &house, H - 1), "", 0);
    strCase = "expel 1 approved by 0 and 1, from the switch";
    CHECK_VERDICT(Judge(SignedExit(house, vKey, 1, {0, 1}, H + 144), &house, H), "bad-house-exit-self-approver", 100);
    CHECK_VERDICT(Judge(SignedExit(house, vKey, 1, {0, 1}, H + 144), &house, H, true), "bad-house-exit-self-approver",
                  0);
    strCase = "expel 2 approved by 0 and 1, from the switch";
    CHouse houseOut;
    CHECK_VERDICT(Judge(SignedExit(house, vKey, 2, {0, 1}, H + 144), &house, H, false, &houseOut), "", 0);
    BOOST_CHECK(houseOut.vPartner.size() == 3 && houseOut.vPartner[2].status == HOUSE_PARTNER_TAIL);
    strCase = "expel 2 approved by 0 and 1, from the switch, no expiry";
    CHECK_VERDICT(Judge(SignedExit(house, vKey, 2, {0, 1}, 0), &house, H), "bad-house-exit-no-expiry", 100);
}

BOOST_AUTO_TEST_SUITE_END()
