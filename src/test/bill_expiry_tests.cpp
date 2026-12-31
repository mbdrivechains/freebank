// Copyright (c) 2026 The FreeBank developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// FR-1 package 1, BINDING step B3 (binding_arith.md s3.1, s3.3). R5-33: from the family rules' switch a bill ISSUE's
// acceptance names its last valid height (an optional trailer), required from the switch and refused below it; with
// one, the drawer and acceptor sign BillIssueSigHashV2, which covers it. Before the switch every verdict is today's.

#include <bill.h>
#include <chainparams.h>
#include <coins.h>
#include <consensus/params.h>
#include <consensus/validation.h>
#include <deposit.h>    // validation_credit.h's types
#include <house.h>
#include <key.h>
#include <note.h>
#include <pool.h>       // validation_credit.h's types
#include <script/standard.h>
#include <streams.h>
#include <test/test_bitcoin.h>
#include <validation.h>
#include <validation_credit.h>
#include <version.h>

#include <string>
#include <vector>

#include <boost/test/unit_test.hpp>

namespace {

const int H = 20000;                       // the switch's height, where a test configures one
const CAmount ESCROW = 75 * COIN / 10;

/** The family rules' switch at nHeight for one scope; never again after it. */
struct FamilyRuleHeight {
    explicit FamilyRuleHeight(int nHeight) { UpdateFamilyRuleHeight(nHeight); }
    ~FamilyRuleHeight() { UpdateFamilyRuleHeight(Consensus::FAMILY_RULE_HEIGHT_NEVER); }
};

CHouse RefHouse()
{
    CHouse house;
    house.nHouseID = 1;
    house.houseID = uint256S("beef");
    return house;
}

struct Keys {
    CKey drawer, acceptor, holder;
    Keys() { drawer.MakeNewKey(true); acceptor.MakeNewKey(true); holder.MakeNewKey(true); }
};

std::vector<unsigned char> Pub(const CKey& k)
{
    const CPubKey pub = k.GetPubKey();
    return std::vector<unsigned char>(pub.begin(), pub.end());
}

/** An ISSUE maturing at H + 500, drawn and accepted over the digest for nSignExpiry (0: the original, else V2 with
 *  it), carrying nExpiry (normally the same). */
CMutableTransaction IssueTx(const Keys& k, uint32_t nExpiry, uint32_t nSignExpiry)
{
    BillIssue issue;
    issue.vchEncryptedBody = std::vector<unsigned char>(64, 0x5a);
    issue.amount = 10 * COIN;
    issue.nMaturityHeight = H + 500;
    issue.nGraceBlocks = DEFAULT_BILL_GRACE_BLOCKS;
    issue.vchDrawerPubKey = Pub(k.drawer);
    issue.vchAcceptorPubKey = Pub(k.acceptor);
    issue.vchHolderPubKey = Pub(k.holder);
    issue.nRefHouseID = 1;
    issue.nExpiryHeight = nSignExpiry;
    const uint256 billID = BillIDFromBody(issue.vchEncryptedBody);
    const uint256 sighash = BillIssueDigest(issue, billID, ESCROW, RefHouse().houseID);
    BOOST_REQUIRE(k.drawer.Sign(sighash, issue.vchDrawerSig));
    BOOST_REQUIRE(k.acceptor.Sign(sighash, issue.vchAcceptorSig));
    issue.nExpiryHeight = nExpiry;

    CMutableTransaction mtx;
    mtx.nVersion = TRANSACTION_BILL_VERSION;
    mtx.nBillOp = BILL_OP_ISSUE;
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << issue;
    mtx.vchBillPayload = std::vector<unsigned char>(ss.begin(), ss.end());
    mtx.vin.push_back(CTxIn(COutPoint(uint256S("01"), 0)));
    mtx.vout.push_back(CTxOut(BILL_TITLE_VALUE, GetScriptForDestination(k.holder.GetPubKey().GetID())));
    mtx.vout.push_back(CTxOut(ESCROW, BillEscrowScript(billID)));
    return mtx;
}

/** Shape, then the contextual check at nHeight: the refusal ("" when valid; shape's with "shape: " before it) and its
 *  score. fDuplicate: the bill's id is taken, so an ISSUE that passes the expiry gate is refused next for that. */
struct Verdict {
    std::string strReason;
    int nDoS = 0;
};
Verdict Judge(const CMutableTransaction& mtx, int nHeight, bool fDuplicate, bool fMempool = false)
{
    const CTransaction tx(mtx);
    Verdict v;
    CValidationState state;
    if (!CheckBillTransactionShape(tx, state)) {
        state.IsInvalid(v.nDoS);
        v.strReason = "shape: " + state.GetRejectReason();
        return v;
    }
    const CHouse ref = RefHouse();
    auto fnGetBill = [](uint32_t, CBill&) { return false; };
    auto fnHaveBillHash = [fDuplicate](const uint256&) { return fDuplicate; };
    auto fnGetHouse = [&ref](uint32_t n, CHouse& h) { if (n != ref.nHouseID) return false; h = ref; return true; };
    auto fnNoCoin = [](const COutPoint&, Coin&) { return false; };
    auto fnNoBlock = [](uint32_t, uint256&) { return false; };
    CBill billOut;
    CHouse houseOut;
    bool fHouseChanged = false;
    if (!CheckBillOperation(tx, state, nHeight, 100000, fnGetBill, fnHaveBillHash, fnGetHouse, fnNoCoin, fnNoBlock,
                            billOut, houseOut, fHouseChanged, fMempool ? OpPath::ATMP : OpPath::BLOCK)) {
        state.IsInvalid(v.nDoS);
        v.strReason = state.GetRejectReason();
    }
    return v;
}

#define CHECK_VERDICT(v, reason, dos)                                                                            \
    do {                                                                                                         \
        const Verdict vv_ = (v);                                                                                 \
        BOOST_CHECK_MESSAGE(vv_.strReason == (reason) && (std::string(reason).empty() || vv_.nDoS == (dos)),     \
                            strCase + ": got \"" + vv_.strReason + "\" (" + std::to_string(vv_.nDoS) +            \
                                "), want \"" + std::string(reason) + "\" (" + std::to_string(dos) + ")");       \
    } while (0)

} // namespace

BOOST_FIXTURE_TEST_SUITE(bill_expiry_tests, BasicTestingSetup)

/** V2 is its own domain and covers the expiry; the chooser takes V2 only with an expiry. */
BOOST_AUTO_TEST_CASE(issue_digest_v2)
{
    const Keys k;
    const std::vector<unsigned char> d = Pub(k.drawer), a = Pub(k.acceptor), h = Pub(k.holder);
    const uint256 id = uint256S("77"), ref = RefHouse().houseID;
    const uint256 v1 = BillIssueSigHash(id, COIN, ESCROW, H + 500, 1008, d, a, h, 1, ref);
    const uint256 v2 = BillIssueSigHashV2(id, COIN, ESCROW, H + 500, 1008, d, a, h, 1, ref, H + 144);
    BOOST_CHECK(v1 != v2);
    BOOST_CHECK(v2 != BillIssueSigHashV2(id, COIN, ESCROW, H + 500, 1008, d, a, h, 1, ref, H + 145));
    BillIssue issue;
    issue.amount = COIN; issue.nMaturityHeight = H + 500; issue.nGraceBlocks = 1008;
    issue.vchDrawerPubKey = d; issue.vchAcceptorPubKey = a; issue.vchHolderPubKey = h; issue.nRefHouseID = 1;
    BOOST_CHECK(BillIssueDigest(issue, id, ESCROW, ref) == v1);
    issue.nExpiryHeight = H + 144;
    BOOST_CHECK(BillIssueDigest(issue, id, ESCROW, ref) == v2);
}

/** Where the expiry is checked (shape, then right after the contextual decode), its reasons and scores, before the
 *  switch and from it. A bill whose id is taken is refused next ("bad-bill-duplicate"): it passed the gate. */
BOOST_AUTO_TEST_CASE(issue_expiry_gate)
{
    const Keys k;
    const std::string strDup = "bad-bill-duplicate";
    std::string strCase = "never, none";
    CHECK_VERDICT(Judge(IssueTx(k, 0, 0), H, true), strDup, 100);
    strCase = "never, one";
    CHECK_VERDICT(Judge(IssueTx(k, H + 10, H + 10), H, true), "shape: bad-bill-issue-payload", 100);

    FamilyRuleHeight sw(H);
    strCase = "below the switch, none";
    CHECK_VERDICT(Judge(IssueTx(k, 0, 0), H - 1, true), strDup, 100);
    strCase = "below the switch, one";
    CHECK_VERDICT(Judge(IssueTx(k, H + 10, H + 10), H - 1, true), "bad-bill-issue-trailer-early", 100);
    CHECK_VERDICT(Judge(IssueTx(k, H + 10, H + 10), H - 1, true, true), "bad-bill-issue-trailer-early", 0);
    strCase = "from the switch, none";
    CHECK_VERDICT(Judge(IssueTx(k, 0, 0), H, true), "bad-bill-issue-no-expiry", 100);
    CHECK_VERDICT(Judge(IssueTx(k, 0, 0), H, true, true), "bad-bill-issue-no-expiry", 0);
    strCase = "from the switch, in its window";
    CHECK_VERDICT(Judge(IssueTx(k, H, H), H, true), strDup, 100);
    const uint32_t nFar = H + CREDIT_APPROVAL_MAX_BLOCKS;
    CHECK_VERDICT(Judge(IssueTx(k, nFar, nFar), H, true), strDup, 100);
    strCase = "from the switch, too far";
    CHECK_VERDICT(Judge(IssueTx(k, nFar + 1, nFar + 1), H, true), "bad-bill-issue-expiry-far", 100);
    strCase = "from the switch, expired";
    CHECK_VERDICT(Judge(IssueTx(k, H, H), H + 1, true), "bad-bill-issue-expired", 100);
}

/** The whole ISSUE, signatures included: the original form is valid before the switch and refused from it; the V2
 *  form is valid from it; a signature over one form never passes as the other, nor over another expiry. */
BOOST_AUTO_TEST_CASE(issue_signed_across_the_switch)
{
    const Keys k;
    std::string strCase = "V1, never";
    CHECK_VERDICT(Judge(IssueTx(k, 0, 0), H, false), "", 0);

    FamilyRuleHeight sw(H);
    strCase = "V1, below the switch";
    CHECK_VERDICT(Judge(IssueTx(k, 0, 0), H - 1, false), "", 0);
    strCase = "V1, from the switch";
    CHECK_VERDICT(Judge(IssueTx(k, 0, 0), H, false), "bad-bill-issue-no-expiry", 100);
    strCase = "V2, from the switch";
    CHECK_VERDICT(Judge(IssueTx(k, H + 144, H + 144), H, false), "", 0);
    CHECK_VERDICT(Judge(IssueTx(k, H + 144, H + 144), H + 144, false), "", 0);   // its last valid height
    strCase = "signed as V1, sent with an expiry";
    CHECK_VERDICT(Judge(IssueTx(k, H + 144, 0), H, false), "bad-bill-issue-drawer-sig", 100);
    strCase = "signed with one expiry, sent with another";
    CHECK_VERDICT(Judge(IssueTx(k, H + 145, H + 144), H, false), "bad-bill-issue-drawer-sig", 100);
}

BOOST_AUTO_TEST_SUITE_END()
