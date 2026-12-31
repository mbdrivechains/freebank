// Copyright (c) 2026 The FreeBank developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// Gold B (D-2026-11-07-1; GOLD_B.md §1): each house's own rate and the chain clock.

#include <refusal_ban.h>   // RefusalBanClass (RULE-A S6)
#include <test/sidechain_test_util.h>   // SideDBScope (RULE-A S6, the sweep's counts)
#include <houserate.h>
#include <house.h>
#include <arith_uint256.h>
#include <note.h>

#include <chainparams.h>
#include <coins.h>
#include <consensus/validation.h>
#include <consensus_ops.h>   // OpMemoScope, OpStages (RULE-A S9)
#include <damage.h>          // DamageScope (RULE-A S9: the clock memo keeps intact values only)
#include <issued.h>       // ConnectIssuedTx (the H2 restore tests)
#include <key.h>
#include <pool.h>   // validation_credit.h names PoolCreate and includes nothing
#include <primitives/transaction.h>
#include <readview.h>
#include <test/test_bitcoin.h>
#include <tinyformat.h>
#include <univalue.h>      // GU-1: the vault typed data parses as JSON
#include <units.h>
#include <validation.h>
#include <validation_credit.h>   // CheckHouseOperation (GU-1 vault approvals)

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <limits>
#include <map>
#include <random>   // testing: run 4 properties (std::mt19937)
#include <bill.h>                 // GU-1 piece 5: validation_credit.h's types
#include <deposit.h>              // GU-1 piece 5: validation_credit.h's types
#include <pool.h>                 // GU-1 piece 5: validation_credit.h's types
#include <token.h>                // GU-1 piece 5: validation_credit.h's types
#include <script/standard.h>      // GU-1 piece 5: the proof coins' P2PKH
#include <validation_credit.h>    // GU-1 piece 5: VerifyReserveProofs
#include <test/sidedb_test_access.h>

/** A chain clock at time t, monotone and active alike (no stall): the clock the charter rules take. */
static CChainClock CharterClock(int64_t t)
{
    CChainClock c;
    c.nMonoTime = t;
    c.nActiveTime = t;
    return c;
}

BOOST_FIXTURE_TEST_SUITE(houserate_tests, CsMainTestingSetup)

static const int64_t DAY = RATE_DAY_SECONDS;

BOOST_AUTO_TEST_CASE(chain_clock_monotone_and_active)
{
    Consensus::GramParams gp;
    CUnitsView units(nullptr);
    CChainClock c;
    BOOST_CHECK(!GetChainClock(units, c));

    AdvanceChainClock(units, 1, 1000000, gp);
    BOOST_CHECK(GetChainClock(units, c));
    BOOST_CHECK_EQUAL(c.nHeight, 1u);
    BOOST_CHECK_EQUAL(c.nMonoTime, 1000000);
    BOOST_CHECK_EQUAL(c.nActiveTime, 0);

    AdvanceChainClock(units, 2, 1000600, gp);          // a 10-minute step counts in full
    GetChainClock(units, c);
    BOOST_CHECK_EQUAL(c.nMonoTime, 1000600);
    BOOST_CHECK_EQUAL(c.nActiveTime, 600);

    AdvanceChainClock(units, 3, 1000500, gp);          // an L1 time that steps back: the clock holds
    GetChainClock(units, c);
    BOOST_CHECK_EQUAL(c.nMonoTime, 1000600);
    BOOST_CHECK_EQUAL(c.nActiveTime, 600);

    AdvanceChainClock(units, 4, 1000600 + 36 * 3600, gp);   // a 36 h stall counts one hour of active time
    GetChainClock(units, c);
    BOOST_CHECK_EQUAL(c.nMonoTime, 1000600 + 36 * 3600);
    BOOST_CHECK_EQUAL(c.nActiveTime, 600 + 3600);

    // Each block's active time is kept by height: the windows' clock (GOLD_B §6).
    CClockAt at;
    BOOST_CHECK(units.Get(ClockAtKey(2), at));
    BOOST_CHECK_EQUAL(at.nActive, 600);
    BOOST_CHECK_EQUAL(at.nMono, 1000600);
    BOOST_CHECK(units.Get(ClockAtKey(4), at));
    BOOST_CHECK_EQUAL(at.nActive, 600 + 3600);
}

BOOST_AUTO_TEST_CASE(rate_shape_and_effect)
{
    Consensus::GramParams gp;
    CUnitsView units(nullptr);
    std::string strReject;
    uint64_t nBid = 0, nAsk = 0;

    BOOST_CHECK(HouseRateShapeOK(100000, 102000, gp.nRateSpreadBps));
    BOOST_CHECK(!HouseRateShapeOK(100000, 102001, gp.nRateSpreadBps));   // spread over 2%
    BOOST_CHECK(!HouseRateShapeOK(100000, 99999, gp.nRateSpreadBps));    // ask below bid
    BOOST_CHECK(!HouseRateShapeOK(0, 0, gp.nRateSpreadBps));

    BOOST_CHECK(!ApplyHouseRatePost(units, 7, 100000, 103000, 10, 10 * DAY, gp, strReject));
    BOOST_CHECK_EQUAL(strReject, "bad-house-rate-spread");
    BOOST_CHECK(!units.Have(HouseRateKey(7)));   // a refused posting writes nothing

    BOOST_CHECK(ApplyHouseRatePost(units, 7, 100000, 101000, 10, 10 * DAY, gp, strReject));
    BOOST_CHECK(!HouseRateAt(units, 7, 10, nBid, nAsk));   // takes effect from the next block
    BOOST_CHECK(HouseRateAt(units, 7, 11, nBid, nAsk));
    BOOST_CHECK_EQUAL(nBid, 100000u);
    BOOST_CHECK_EQUAL(nAsk, 101000u);

    BOOST_CHECK(!ApplyHouseRatePost(units, 7, 90000, 90000, 10, 10 * DAY + 60, gp, strReject));
    BOOST_CHECK_EQUAL(strReject, "bad-house-rate-same-block");

    BOOST_CHECK(ApplyHouseRatePost(units, 7, 90000, 90000, 12, 10 * DAY + 600, gp, strReject));   // falls: no cap
    BOOST_CHECK(HouseRateAt(units, 7, 12, nBid, nAsk));    // the block it is posted in: the previous rate
    BOOST_CHECK_EQUAL(nBid, 100000u);
    BOOST_CHECK(HouseRateAt(units, 7, 13, nBid, nAsk));
    BOOST_CHECK_EQUAL(nBid, 90000u);

    BOOST_CHECK(HouseRateFresh(units, 7, 13, 11 * DAY + 600, gp.nRateRefreshSecs));
    BOOST_CHECK(!HouseRateFresh(units, 7, 13, 11 * DAY + 601, gp.nRateRefreshSecs));
    BOOST_CHECK(!HouseRateFresh(units, 8, 13, 10 * DAY, gp.nRateRefreshSecs));   // never posted

    // D-2026-11-11-3 (RS-1): freshness goes with the price. In the POST's own block (12) the posting in effect is the
    // one from block 10 (10 * DAY), so a day and a second later the house is stale there, though the block-12 POST
    // (10 * DAY + 600) would be fresh: a stale house can't POST and issue in one block. From block 13 it counts.
    BOOST_CHECK(!HouseRateFresh(units, 7, 12, 11 * DAY + 1, gp.nRateRefreshSecs));
    BOOST_CHECK(HouseRateFresh(units, 7, 13, 11 * DAY + 1, gp.nRateRefreshSecs));
    // A first posting has no rate in effect in its own block: not fresh there, fresh from the next.
    BOOST_CHECK(ApplyHouseRatePost(units, 9, 100000, 101000, 20, 20 * DAY, gp, strReject));
    BOOST_CHECK(!HouseRateFresh(units, 9, 20, 20 * DAY, gp.nRateRefreshSecs));
    BOOST_CHECK(HouseRateFresh(units, 9, 21, 20 * DAY, gp.nRateRefreshSecs));
}

BOOST_AUTO_TEST_CASE(rate_rise_cap)
{
    Consensus::GramParams gp;
    CUnitsView units(nullptr);
    std::string strReject;
    const int64_t t0 = 100 * DAY;
    BOOST_CHECK(ApplyHouseRatePost(units, 1, 100000, 100000, 1, t0, gp, strReject));
    // Within 24 h of the window's start the bid may reach 125% of its base, not more, and not by steps either.
    BOOST_CHECK(!ApplyHouseRatePost(units, 1, 125001, 125001, 2, t0 + 3600, gp, strReject));
    BOOST_CHECK_EQUAL(strReject, "bad-house-rate-rise");
    BOOST_CHECK(ApplyHouseRatePost(units, 1, 120000, 120000, 3, t0 + 3600, gp, strReject));
    BOOST_CHECK(ApplyHouseRatePost(units, 1, 125000, 125000, 4, t0 + 7200, gp, strReject));
    BOOST_CHECK(!ApplyHouseRatePost(units, 1, 130000, 130000, 5, t0 + 7300, gp, strReject));
    // UR1-5 (switch-on): 24 h after the window started, the bound still counts the lowest bid in effect over the last
    // 24 h (100,000 until t0 + 3600), so 156,250 (+25% on +25%) is refused; 125,000 is the most.
    BOOST_CHECK(!ApplyHouseRatePost(units, 1, 156250, 156250, 6, t0 + DAY, gp, strReject));
    BOOST_CHECK_EQUAL(strReject, "bad-house-rate-rise");
    BOOST_CHECK(ApplyHouseRatePost(units, 1, 125000, 125000, 6, t0 + DAY, gp, strReject));
    // Once 125,000 has been the lowest bid in effect for a full window, 156,250 is allowed.
    BOOST_CHECK(ApplyHouseRatePost(units, 1, 156250, 156250, 7, t0 + 3 * DAY, gp, strReject));
    BOOST_CHECK(!ApplyHouseRatePost(units, 1, 200000, 200000, 8, t0 + 3 * DAY + 60, gp, strReject));
}

BOOST_AUTO_TEST_CASE(rate_window_max)
{
    Consensus::GramParams gp;
    CUnitsView units(nullptr);
    std::string strReject;
    uint64_t nMaxBid = 0, nMaxAsk = 0;

    BOOST_CHECK(!HouseRateWindowMax(units, 3, 1, 10 * DAY, 30, nMaxBid, nMaxAsk));
    BOOST_CHECK(ApplyHouseRatePost(units, 3, 100000, 101000, 1, 10 * DAY + 5, gp, strReject));
    // Day 20: 90. Days 11-19 had 100 in effect unposted; the posting fills them.
    BOOST_CHECK(ApplyHouseRatePost(units, 3, 90000, 90000, 2, 20 * DAY + 5, gp, strReject));
    BOOST_CHECK(HouseRateWindowMax(units, 3, 3, 20 * DAY + 10, 5, nMaxBid, nMaxAsk));
    BOOST_CHECK_EQUAL(nMaxBid, 100000u);
    BOOST_CHECK_EQUAL(nMaxAsk, 101000u);
    BOOST_CHECK(HouseRateWindowMax(units, 3, 3, 20 * DAY + 10, 0, nMaxBid, nMaxAsk));   // no window: the rate now
    BOOST_CHECK_EQUAL(nMaxBid, 90000u);
    // Day 40: 80. Day 40 itself had 90 until the posting.
    BOOST_CHECK(ApplyHouseRatePost(units, 3, 80000, 80000, 4, 40 * DAY + 5, gp, strReject));
    // S1X-22: read at the start of day 50 the 30-day window is today plus the 30 whole days before (days 20-50), and
    // 100 was in effect on day 20 until 20 * DAY + 5, 30 days less 5 s ago: it counts (it dropped out before).
    BOOST_CHECK(HouseRateWindowMax(units, 3, 5, 50 * DAY, 30, nMaxBid, nMaxAsk));
    BOOST_CHECK_EQUAL(nMaxBid, 100000u);
    // A day later only 90 (days 21-51).
    BOOST_CHECK(HouseRateWindowMax(units, 3, 5, 51 * DAY, 30, nMaxBid, nMaxAsk));
    BOOST_CHECK_EQUAL(nMaxBid, 90000u);
    // Day 75: the 30-day window (days 46-75) saw only 80, which is the rate in effect, recorded or not.
    BOOST_CHECK(HouseRateWindowMax(units, 3, 5, 75 * DAY, 30, nMaxBid, nMaxAsk));
    BOOST_CHECK_EQUAL(nMaxBid, 80000u);
    BOOST_CHECK_EQUAL(nMaxAsk, 80000u);
}

BOOST_AUTO_TEST_CASE(rate_payload_shape)
{
    CKey key;
    key.MakeNewKey(true);
    const CPubKey pub = key.GetPubKey();
    CMutableTransaction mtx;
    mtx.nVersion = TRANSACTION_HOUSE_VERSION;
    mtx.nHouseOp = HOUSE_OP_RATE;
    mtx.vin.resize(1);
    mtx.vin[0].prevout = COutPoint(uint256S("01"), 0);   // not a coinbase
    mtx.vout.resize(1);
    mtx.vout[0].nValue = 1000;

    HouseRate r;
    r.nHouseID = 4;
    r.nKind = HOUSE_RATE_POST;
    r.nBid = 100000;
    r.nAsk = 101000;
    r.vchRateSig.assign(71, 0x30);
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << r;
    mtx.vchHousePayload.assign(ss.begin(), ss.end());
    CValidationState state;
    BOOST_CHECK(CheckHouseTransactionShape(CTransaction(mtx), state));

    r.vchRatePubKey.assign(pub.begin(), pub.end());   // a POST carries no key
    ss.clear();
    ss << r;
    mtx.vchHousePayload.assign(ss.begin(), ss.end());
    BOOST_CHECK(!CheckHouseTransactionShape(CTransaction(mtx), state));
    BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-house-rate-post");

    HouseRate k;
    k.nHouseID = 4;
    k.nKind = HOUSE_RATE_SETKEY;
    k.vchRatePubKey.assign(pub.begin(), pub.end());
    k.vApproverIndex.push_back(0);
    k.vApproverSig.push_back(std::vector<unsigned char>(71, 0x30));
    ss.clear();
    ss << k;
    mtx.vchHousePayload.assign(ss.begin(), ss.end());
    CValidationState state2;
    BOOST_CHECK_MESSAGE(CheckHouseTransactionShape(CTransaction(mtx), state2), state2.GetRejectReason());

    k.nBid = 1;   // a SETKEY carries no rate
    ss.clear();
    ss << k;
    mtx.vchHousePayload.assign(ss.begin(), ss.end());
    CValidationState state3;
    BOOST_CHECK(!CheckHouseTransactionShape(CTransaction(mtx), state3));
    BOOST_CHECK_EQUAL(state3.GetRejectReason(), "bad-house-rate-setkey");
}

BOOST_AUTO_TEST_CASE(charter_add_remove_related)
{
    Consensus::GramParams gp;
    CUnitsView units(nullptr);
    std::string strReject;
    const int64_t t0 = 200 * DAY;
    HouseCharter add;
    add.nHouseID = 5;
    add.nKind = HOUSE_CHARTER_ADD;
    add.nChainID = 1;
    add.vchContract.assign(20, 0x45);   // PAXG-like
    add.nDecimals = 18;
    add.nGramsNum = 311034768;
    add.nGramsDen = 10000000;
    add.nRelated = HOUSE_RELATED_NO;
    BOOST_CHECK(ApplyHouseCharter(units, add, 10, CharterClock(t0), gp, strReject));
    BOOST_CHECK(!ApplyHouseCharter(units, add, 11, CharterClock(t0 + 60), gp, strReject));
    BOOST_CHECK_EQUAL(strReject, "bad-house-charter-duplicate");
    CCharterToken tok;
    BOOST_CHECK(HouseCharterTokenAt(units, 5, 1, add.vchContract, CharterClock(t0), tok));
    BOOST_CHECK_EQUAL(tok.nRelated, HOUSE_RELATED_NO);

    // The last entry can't be removed; with a second one it can, 30 days on.
    HouseCharter rem;
    rem.nHouseID = 5;
    rem.nKind = HOUSE_CHARTER_REMOVE;
    rem.nIndex = 0;
    rem.nChainID = add.nChainID;              // UR1-1: the op names the token at its index
    rem.vchContract = add.vchContract;
    BOOST_CHECK(!ApplyHouseCharter(units, rem, 12, CharterClock(t0 + 120), gp, strReject));
    BOOST_CHECK_EQUAL(strReject, "bad-house-charter-last");
    HouseCharter add2 = add;
    add2.vchContract.assign(20, 0x68);   // XAUT-like
    add2.nDecimals = 6;
    BOOST_CHECK(ApplyHouseCharter(units, add2, 13, CharterClock(t0 + 180), gp, strReject));
    BOOST_CHECK(ApplyHouseCharter(units, rem, 14, CharterClock(t0 + 240), gp, strReject));
    BOOST_CHECK(HouseCharterTokenAt(units, 5, 1, add.vchContract, CharterClock(t0 + 240 + gp.nCharterRemovalSecs - 1), tok));
    BOOST_CHECK(!HouseCharterTokenAt(units, 5, 1, add.vchContract, CharterClock(t0 + 240 + gp.nCharterRemovalSecs), tok));
    // Now the second entry is the house's last one not being removed.
    rem.nIndex = 1;
    rem.vchContract = add2.vchContract;
    BOOST_CHECK(!ApplyHouseCharter(units, rem, 15, CharterClock(t0 + 300), gp, strReject));
    BOOST_CHECK_EQUAL(strReject, "bad-house-charter-last");

    // RELATED restates the declaration; a removed entry can't be restated once its removal took effect.
    HouseCharter rel;
    rel.nHouseID = 5;
    rel.nKind = HOUSE_CHARTER_RELATED;
    rel.nIndex = 1;
    rel.nChainID = add2.nChainID;             // UR1-1
    rel.vchContract = add2.vchContract;
    rel.nRelated = HOUSE_RELATED_YES;
    BOOST_CHECK(ApplyHouseCharter(units, rel, 16, CharterClock(t0 + 360), gp, strReject));
    BOOST_CHECK(HouseCharterTokenAt(units, 5, 1, add2.vchContract, CharterClock(t0 + 360), tok));
    BOOST_CHECK_EQUAL(tok.nRelated, HOUSE_RELATED_YES);
    BOOST_CHECK_EQUAL(tok.nRelatedHeight, 16u);
    rel.nIndex = 0;
    rel.vchContract = add.vchContract;
    BOOST_CHECK(!ApplyHouseCharter(units, rel, 17, CharterClock(t0 + 240 + gp.nCharterRemovalSecs), gp, strReject));
    BOOST_CHECK_EQUAL(strReject, "bad-house-charter-index");
    // UR1-1: naming a different token than the one at the index is refused
    rel.nIndex = 1;
    rel.vchContract = add.vchContract;        // index 1 is add2's token, not add's
    BOOST_CHECK(!ApplyHouseCharter(units, rel, 18, CharterClock(t0 + 400), gp, strReject));
    BOOST_CHECK_EQUAL(strReject, "bad-house-charter-mismatch");
}

BOOST_AUTO_TEST_CASE(swap_rate_shortfall_and_pending)
{
    CSwapRecord r;
    r.nHouseID = 9;
    r.nUnits = 20000;            // 20 g
    r.nBid0 = 100000;            // sats per gram at the demand
    r.nDeadlineActive = 5000;
    // Before the deadline a payment is at the demand's bid; after it, at the lower of that and the bid then.
    BOOST_CHECK_EQUAL(SwapPayRate(r, 80000, 4999), 100000u);
    BOOST_CHECK_EQUAL(SwapPayRate(r, 80000, 5000), 80000u);
    BOOST_CHECK_EQUAL(SwapPayRate(r, 120000, 6000), 100000u);   // a higher bid at T_f is no free option
    // Once the bid at T_f is fixed, a later, lower bid doesn't lower the payment (the house can't time it).
    CSwapRecord rT = r;
    rT.nBidT = 90000;
    BOOST_CHECK_EQUAL(SwapPayRate(rT, 70000, 9000), 90000u);
    // The shortfall in mg: units x (1 - rate / bid0), rounded up; none at or above bid0.
    BOOST_CHECK_EQUAL(SwapShortfallMg(r, 80000), 4000u);
    BOOST_CHECK_EQUAL(SwapShortfallMg(r, 100000), 0u);
    BOOST_CHECK_EQUAL(SwapShortfallMg(r, 99999), 1u);

    CUnitsView units(nullptr);
    const uint256 h1 = uint256S("11"), h2 = uint256S("22");
    SwapOpen(units, h1, r);
    CSwapRecord r2 = r;
    r2.nUnits = 15000;
    SwapOpen(units, h2, r2);
    BOOST_CHECK_EQUAL(HousePendingSwapUnits(units, 9), 35000u);
    SwapMarkProtested(units, h2);
    CSwapRecord got;
    BOOST_REQUIRE(units.Get(SwapKey(h2), got));
    BOOST_CHECK_EQUAL(got.nStatus, SWAP_PROTESTED);
    BOOST_CHECK(got.Open());
    SwapSettle(units, h1, SWAP_DONE, 0, 777);
    BOOST_CHECK_EQUAL(HousePendingSwapUnits(units, 9), 15000u);
    SwapSettle(units, h2, SWAP_PAID, 80000, 888);
    BOOST_CHECK_EQUAL(HousePendingSwapUnits(units, 9), 0u);
    BOOST_REQUIRE(units.Get(SwapKey(h2), got));
    BOOST_CHECK_EQUAL(got.nStatus, SWAP_PAID);
    BOOST_CHECK(!got.Open());
    BOOST_CHECK_EQUAL(got.nShortfallMg, 3000u);
    BOOST_CHECK_EQUAL(got.nSettleTime, 888);
}

BOOST_AUTO_TEST_CASE(bid_at_deadline_from_postings)
{
    // The bid at T_f is the HIGHEST bid in effect in the day before it (review 2026-11-07: a dip posted just before T_f
    // and restored after it counts nothing); when the record's two postings can't show the whole day, the fallback (the
    // bid at demand) stands.
    Consensus::GramParams gp;
    CUnitsView units(nullptr);
    std::string strReject;
    const int64_t A = 1000;   // active time of the first posting
    BOOST_CHECK(ApplyHouseRatePost(units, 2, 100000, 100000, 1, 10 * DAY, gp, strReject, A));
    BOOST_CHECK_EQUAL(HouseBidAtActive(units, 2, A + DAY, 7, DAY), 100000u);           // only it in the day
    BOOST_CHECK(ApplyHouseRatePost(units, 2, 90000, 90000, 2, 12 * DAY, gp, strReject, A + 2 * DAY));
    BOOST_CHECK_EQUAL(HouseBidAtActive(units, 2, A + DAY, 7, DAY), 100000u);           // T_f before the cut
    BOOST_CHECK_EQUAL(HouseBidAtActive(units, 2, A + 2 * DAY + 100, 7, DAY), 100000u); // the cut came within the day: the high
    BOOST_CHECK_EQUAL(HouseBidAtActive(units, 2, A + 3 * DAY + 1, 7, DAY), 90000u);    // a day later only the cut
    BOOST_CHECK(ApplyHouseRatePost(units, 2, 80000, 80000, 3, 12 * DAY + 600, gp, strReject, A + 2 * DAY + 600));
    BOOST_CHECK_EQUAL(HouseBidAtActive(units, 2, A + 2 * DAY + 700, 7, DAY), 7u);      // two postings in the day: the fallback
    BOOST_CHECK_EQUAL(HouseBidAtActive(units, 9, A + DAY, 7, DAY), 7u);                // never posted
}

// S1X-19 (security: Low; Michael 11-25 yes): a posting counts from its own block's clock (RS-1: it takes effect the
// block after), not from the parent's clock it was connected under. At the exact boundary - the window starting at the
// parent's active time of the cut's block - the old high bid was still in force for that block, so it counts.
BOOST_AUTO_TEST_CASE(s1x_19_post_dated_from_its_own_block)
{
    Consensus::GramParams gp;
    CUnitsView units(nullptr);
    std::string strReject;
    const int64_t A = 1000;
    auto clockAt = [&](uint32_t h, int64_t nActive) { CClockAt at; at.nActive = nActive; at.nMono = nActive; units.Put(ClockAtKey(h), at); };
    BOOST_CHECK(ApplyHouseRatePost(units, 2, 100000, 100000, 1, 10 * DAY, gp, strReject, A));   // P, connected under A
    clockAt(1, A + 600);                                                                     // block 1's own clock
    const int64_t PA = A + 2 * DAY;                                                          // the cut's parent clock
    BOOST_CHECK(ApplyHouseRatePost(units, 2, 90000, 90000, 50, 12 * DAY, gp, strReject, PA));  // C, connected under PA
    clockAt(50, PA + 600);                                                                   // block 50's own clock
    // The window [PA, PA + DAY]: the old bid was in force for block 50, so the high counts (it read 90000 before).
    BOOST_CHECK_EQUAL(HouseBidAtActive(units, 2, PA + DAY, 7, DAY), 100000u);
    // From the cut's own clock on, the window holds the cut alone.
    BOOST_CHECK_EQUAL(HouseBidAtActive(units, 2, PA + 600 + DAY, 7, DAY), 90000u);
    BOOST_CHECK_EQUAL(HouseBidAtActive(units, 2, PA + 599 + DAY, 7, DAY), 100000u);
    // Read in the posting block itself (nHeight 50: its clock record would not exist yet) the current posting is the
    // one before (D-2026-11-20-2), dated from block 1's clock. S1X-40: the record at the block's start had that posting
    // alone (none before it), so it is the answer either side of its own date, as a read before the POST gives.
    BOOST_CHECK_EQUAL(HouseBidAtActive(units, 2, A + 600 + DAY, 7, DAY, 50), 100000u);
    BOOST_CHECK_EQUAL(HouseBidAtActive(units, 2, A + 599 + DAY, 7, DAY, 50), 100000u);
}

BOOST_AUTO_TEST_CASE(swap_payload_shape)
{
    CKey key;
    key.MakeNewKey(true);
    const CPubKey pub = key.GetPubKey();
    CMutableTransaction mtx;
    mtx.nVersion = TRANSACTION_NOTE_VERSION;
    mtx.nNoteOp = NOTE_OP_SWAP;
    mtx.vin.resize(1);
    mtx.vin[0].prevout = COutPoint(uint256S("01"), 0);
    mtx.vout.resize(1);
    mtx.vout[0].nValue = 1000;
    NoteSwap sw;
    sw.nHouseID = 3;
    sw.nUnits = 10000;
    sw.vchHolderPubKey.assign(pub.begin(), pub.end());
    sw.vchHolderSig.assign(71, 0x30);
    sw.nChainID = 1;
    sw.vchContract.assign(20, 0x45);
    sw.vchEthAddress.assign(20, 0x77);
    sw.hashLock = uint256S("aa");
    sw.vchPayoutScript = {0x51};
    const auto fnShape = [&](const NoteSwap& s) {
        CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
        ss << s;
        mtx.vchNotePayload.assign(ss.begin(), ss.end());
        CValidationState state;
        return CheckNoteTransactionShape(CTransaction(mtx), state) ? std::string("") : state.GetRejectReason();
    };
    BOOST_CHECK_EQUAL(fnShape(sw), "");
    NoteSwap small = sw;
    small.nUnits = NOTE_SWAP_MIN_MG - 1;   // under 10 g
    BOOST_CHECK_EQUAL(fnShape(small), "bad-note-swap-payload");
    NoteSwap noaddr = sw;
    noaddr.vchEthAddress.assign(20, 0);
    BOOST_CHECK_EQUAL(fnShape(noaddr), "bad-note-swap-payload");
    NoteSwap nolock = sw;
    nolock.hashLock.SetNull();
    BOOST_CHECK_EQUAL(fnShape(nolock), "bad-note-swap-payload");
}

// Gold B waterfall (GOLD_B.md §6): a failed swap paid below its bid at demand keeps its shortfall in the house's ledger
// for the lapse; a claim from a failed house takes a pending swap out of the pending count.
BOOST_AUTO_TEST_CASE(swap_claim_and_shortfall_ledger)
{
    CUnitsView units(nullptr);
    CSwapRecord rec;
    rec.nHouseID = 3;
    rec.nUnits = 20000;
    rec.nBid0 = 1000;
    rec.vchPayoutScript = {0x51};
    const uint256 h1 = uint256S("01"), h2 = uint256S("02");
    SwapOpen(units, h1, rec);
    SwapOpen(units, h2, rec);
    BOOST_CHECK_EQUAL(HousePendingSwapUnits(units, 3), 40000u);
    // h2 paid at 800 after its deadline, at clock 500: its shortfall goes in the ledger.
    SwapSettle(units, h2, SWAP_PAID, 800, 0, 500, 12960);
    CSwapRecord r2;
    BOOST_REQUIRE(units.Get(SwapKey(h2), r2));
    BOOST_CHECK_EQUAL(r2.nShortfallMg, SwapShortfallMg(rec, 800));
    BOOST_CHECK(r2.nShortfallMg > 0);
    BOOST_CHECK_EQUAL(r2.nSettleClock, 500);
    BOOST_CHECK_EQUAL(HouseLiveShortfallMg(units, 3, 600, 12960), r2.nShortfallMg);
    BOOST_CHECK_EQUAL(HouseLiveShortfallMg(units, 3, 500 + 12961, 12960), 0u);   // lapsed
    BOOST_CHECK_EQUAL(HouseLiveShortfallMg(units, 3, 499, 12960), 0u);           // not paid yet at that clock
    BOOST_CHECK_EQUAL(HousePendingSwapUnits(units, 3), 20000u);
    // h1 claimed from the failed house: it leaves the pending count.
    SwapClaim(units, h1);
    CSwapRecord r1;
    BOOST_REQUIRE(units.Get(SwapKey(h1), r1));
    BOOST_CHECK_EQUAL(r1.nStatus, SWAP_CLAIMED);
    BOOST_CHECK(!r1.Open());
    BOOST_CHECK_EQUAL(HousePendingSwapUnits(units, 3), 0u);
}

namespace {
/** The house's shortfall ledger as (clock -> the mg its entries there hold): what every reader sums from. */
std::map<int64_t, unsigned __int128> LedgerClockSums(const CUnitsView& units, uint32_t nHouseID,
                                                     size_t* pnEntries = nullptr)
{
    CShortfallLedger led;
    units.Get(ShortfallLedgerKey(nHouseID), led);
    std::map<int64_t, unsigned __int128> m;
    for (const auto& e : led.vEntry)
        m[e.first] += e.second;
    if (pnEntries)
        *pnEntries = led.vEntry.size();
    return m;
}
CSwapRecord LedgerSwap(uint32_t nHouseID, uint64_t nUnits)
{
    CSwapRecord rec;
    rec.nHouseID = nHouseID;
    rec.nUnits = nUnits;
    rec.nBid0 = 1200;
    rec.vchPayoutScript = {0x51};
    return rec;
}
} // namespace

// The shortfall ledger from the family switch (fMergeClock): shortfalls paid at one clock value share its entry, and a
// claim takes its mg from its clock's entries. Two ledgers take the same payments and claims, one with the switch and
// one without. The switched one never holds two entries at a clock, nor more than the window's clock values; each
// clock's sum (so every reader's sum, at each anchor across the window's edges) is the same in both; and a claim takes
// exactly its own mg from the live sum, none once it has lapsed.
BOOST_AUTO_TEST_CASE(shortfall_ledger_one_entry_a_clock)
{
    const uint32_t H = 5;
    const int64_t L = 40;   // the lapse in clock blocks, short so the window turns over many times
    CUnitsView merged(nullptr), flat(nullptr);
    std::mt19937 rng(20261225);
    int64_t nClock = 1000;
    std::vector<std::pair<uint256, uint64_t>> vPaid;   // paid short, not yet claimed: (lock, its shortfall)
    size_t nMaxEntries = 0, nClaimsLive = 0, nClaimsLapsed = 0;
    for (int i = 0; i < 3000; i++) {
        const uint32_t nRoll = rng() % 100;
        if (nRoll < 4)
            nClock += L + 1 + rng() % 5;   // everything lapses
        else if (nRoll < 40)
            nClock += 1 + rng() % 3;       // the next clock values (a block's pays share one)
        if (nRoll % 5 == 0 && !vPaid.empty()) {
            // half the claims from the last few payments (mostly live), half from all (mostly lapsed)
            const size_t k = rng() % 2 ? vPaid.size() - 1 - rng() % std::min<size_t>(vPaid.size(), 4)
                                       : rng() % vPaid.size();
            const uint256 lock = vPaid[k].first;
            const uint64_t nMg = vPaid[k].second;
            CSwapRecord r;
            BOOST_REQUIRE(merged.Get(SwapKey(lock), r));
            const uint64_t nBefore = HouseLiveShortfallMg(merged, H, nClock, L);
            SwapClaim(merged, lock, true);
            SwapClaim(flat, lock, false);
            const uint64_t nAfter = HouseLiveShortfallMg(merged, H, nClock, L);
            const bool fLive = r.nSettleClock + L >= nClock;
            BOOST_CHECK_EQUAL(nBefore - nAfter, fLive ? nMg : 0);
            (fLive ? nClaimsLive : nClaimsLapsed)++;
            vPaid.erase(vPaid.begin() + k);
        } else {
            const uint256 lock = ArithToUint256(arith_uint256(0x5f000 + i));
            const CSwapRecord rec = LedgerSwap(H, 10000 + (rng() % 50) * 1000);
            const uint64_t nRate = (rng() % 4 == 0) ? 1200 : 700 + rng() % 500;   // some at the bid: no shortfall
            SwapOpen(merged, lock, rec);
            SwapOpen(flat, lock, rec);
            SwapSettle(merged, lock, SWAP_PAID, nRate, 0, nClock, L, true);
            SwapSettle(flat, lock, SWAP_PAID, nRate, 0, nClock, L, false);
            if (SwapShortfallMg(rec, nRate) > 0)
                vPaid.emplace_back(lock, SwapShortfallMg(rec, nRate));
        }
        size_t nEntries = 0;
        const std::map<int64_t, unsigned __int128> mMerged = LedgerClockSums(merged, H, &nEntries);
        BOOST_REQUIRE(mMerged == LedgerClockSums(flat, H));
        BOOST_REQUIRE_EQUAL(nEntries, mMerged.size());           // one entry a clock value
        BOOST_REQUIRE(nEntries <= (size_t)L + 1);                // at most the window's clock values
        nMaxEntries = std::max(nMaxEntries, nEntries);
        for (int64_t a = nClock - L - 3; a <= nClock + L + 3; a++)
            BOOST_REQUIRE_EQUAL(HouseLiveShortfallMg(merged, H, a, L), HouseLiveShortfallMg(flat, H, a, L));
        BOOST_REQUIRE_EQUAL(merged.Have(ShortfallLedgerKey(H)), flat.Have(ShortfallLedgerKey(H)));
    }
    BOOST_TEST_MESSAGE("shortfall ledger: at most " << nMaxEntries << " entries; claims " << nClaimsLive << " live, "
                       << nClaimsLapsed << " lapsed");
    BOOST_CHECK(nMaxEntries > 10 && nClaimsLive > 100 && nClaimsLapsed > 10);   // the walk reached every case
    // Every remaining claim, then nothing is left (the record goes, as before the switch)
    for (const auto& p : vPaid) {
        SwapClaim(merged, p.first, true);
        SwapClaim(flat, p.first, false);
    }
    BOOST_CHECK(LedgerClockSums(merged, H) == LedgerClockSums(flat, H));
}

// From the family switch, shortfalls paid at one clock value that sum to MAX_MONEY mg (the most a house's book holds:
// HouseIssueFitsMoneyRange) share one entry; an earlier clock's entry stays apart; the live sum at the earlier clock is
// its entry, and at the later one both, as the readers take it (at most MAX_MONEY).
BOOST_AUTO_TEST_CASE(shortfall_ledger_merge_at_max_money)
{
    const uint32_t H = 6;
    const int64_t L = 12960, nClock = 5000;
    CUnitsView units(nullptr);
    const uint256 lockEarlier = ArithToUint256(arith_uint256(0x6e000));
    SwapOpen(units, lockEarlier, LedgerSwap(H, 1000));
    SwapSettle(units, lockEarlier, SWAP_PAID, 0, 0, nClock - 1, L, true);   // paid at rate 0: all of it short
    const uint64_t nMax = (uint64_t)MAX_MONEY;
    const std::vector<uint64_t> vUnits = {nMax / 2, nMax / 4, nMax / 8, nMax - nMax / 2 - nMax / 4 - nMax / 8};
    for (size_t i = 0; i < vUnits.size(); i++) {
        const uint256 lock = ArithToUint256(arith_uint256(0x6e100 + i));
        const CSwapRecord rec = LedgerSwap(H, vUnits[i]);
        BOOST_REQUIRE_EQUAL(SwapShortfallMg(rec, 0), vUnits[i]);
        SwapOpen(units, lock, rec);
        SwapSettle(units, lock, SWAP_PAID, 0, 0, nClock, L, true);
    }
    CShortfallLedger led;
    BOOST_REQUIRE(units.Get(ShortfallLedgerKey(H), led));
    BOOST_REQUIRE_EQUAL(led.vEntry.size(), 2U);
    BOOST_CHECK(led.vEntry[0] == std::make_pair(nClock - 1, (uint64_t)1000));
    BOOST_CHECK(led.vEntry[1] == std::make_pair(nClock, nMax));
    BOOST_CHECK_EQUAL(HouseLiveShortfallMg(units, H, nClock - 1, L), 1000U);   // the earlier entry alone
    BOOST_CHECK_EQUAL(HouseLiveShortfallMg(units, H, nClock, L), nMax);        // both: the readers' sum stops at MAX_MONEY
    BOOST_CHECK(nMax < std::numeric_limits<uint64_t>::max() / 8000);
}

// ConnectBlock's block-start ledgers: while a ShortfallLedgerBlockScope is open, a block-start read takes each house's
// ledger once and sums from that copy (the same values as reading the view); the block's own writes (the so-far view)
// never reach a block-start read; so-far reads and reads outside the scope are as before; a read through another
// block-start view than the one the copy was read from isn't served from it.
BOOST_AUTO_TEST_CASE(shortfall_ledger_block_scope)
{
    LOCK(cs_main);
    const int64_t L = 60;
    CUnitsView start(nullptr), sofar(nullptr);
    CShortfallLedger led;
    led.vEntry = {{100, 5}, {150, 7}, {200, 11}};
    start.Put(ShortfallLedgerKey(7), led);
    sofar.Put(ShortfallLedgerKey(7), led);
    ReadViewScope views(&sofar, &start);
    BOOST_CHECK(ShortfallLedgerBlockScope::BlockStart(7) == nullptr);   // none open
    BOOST_CHECK_EQUAL(HouseLiveShortfallMgForChecks(ReadView::BlockStart, 7, 200, L), 18U);
    {
        ShortfallLedgerBlockScope block;
        BOOST_CHECK(ShortfallLedgerBlockScope::HousesRead().empty());
        for (int64_t a = 90; a <= 270; a++)
            BOOST_CHECK_EQUAL(HouseLiveShortfallMgForChecks(ReadView::BlockStart, 7, a, L),
                              HouseLiveShortfallMg(start, 7, a, L));
        BOOST_CHECK(ShortfallLedgerBlockScope::HousesRead() == std::vector<uint32_t>{7});
        CShortfallLedger more = led;   // a write earlier in the block
        more.vEntry.emplace_back(210, 1000);
        sofar.Put(ShortfallLedgerKey(7), more);
        BOOST_CHECK_EQUAL(HouseLiveShortfallMgForChecks(ReadView::BlockStart, 7, 210, L), 18U);
        BOOST_CHECK_EQUAL(HouseLiveShortfallMgForChecks(ReadView::SoFar, 7, 210, L), 1018U);
        BOOST_CHECK_EQUAL(HouseLiveShortfallMgForChecks(ReadView::BlockStart, 8, 210, L), 0U);   // none stored
        BOOST_CHECK(ShortfallLedgerBlockScope::HousesRead() == (std::vector<uint32_t>{7, 8}));
        // Another block-start view (a nested scope): not served from the copy, read through that view
        CUnitsView other(nullptr);
        CShortfallLedger ledOther;
        ledOther.vEntry = {{200, 3}};
        other.Put(ShortfallLedgerKey(7), ledOther);
        {
            ReadViewScope nested(&other, &other);
            BOOST_CHECK(ShortfallLedgerBlockScope::BlockStart(7) == nullptr);
            BOOST_CHECK_EQUAL(HouseLiveShortfallMgForChecks(ReadView::BlockStart, 7, 200, L), 3U);
        }
        BOOST_CHECK_EQUAL(HouseLiveShortfallMgForChecks(ReadView::BlockStart, 7, 200, L), 18U);
    }
    BOOST_CHECK(ShortfallLedgerBlockScope::HousesRead().empty());
    BOOST_CHECK(ShortfallLedgerBlockScope::BlockStart(7) == nullptr);
}

// The scope keeps intact values only: a ledger record that doesn't decode is never kept (each read reads it again and
// records the damage again), and nothing is kept while the innermost damage scope already holds damage.
BOOST_AUTO_TEST_CASE(shortfall_ledger_block_scope_keeps_intact_values_only)
{
    LOCK(cs_main);
    const int64_t L = 60;
    CUnitsView start(nullptr), sofar(nullptr);
    start.PutRaw(ShortfallLedgerKey(9), UnitsValue{0xfd, 0x01});   // a count with no entries after it
    CShortfallLedger led;
    led.vEntry = {{100, 5}};
    start.Put(ShortfallLedgerKey(10), led);
    ReadViewScope views(&sofar, &start);
    ShortfallLedgerBlockScope block;
    for (int i = 0; i < 2; i++) {
        DamageScope scope(DamagePath::Block);
        BOOST_CHECK(ShortfallLedgerBlockScope::BlockStart(9) == nullptr);
        BOOST_CHECK_EQUAL(HouseLiveShortfallMgForChecks(ReadView::BlockStart, 9, 100, L), 0U);
        BOOST_CHECK(scope.Damaged());   // recorded on each read, the second too
        // While the scope holds damage, nothing new is kept
        BOOST_CHECK(ShortfallLedgerBlockScope::BlockStart(10) == nullptr);
        BOOST_CHECK_EQUAL(HouseLiveShortfallMgForChecks(ReadView::BlockStart, 10, 100, L), 5U);
    }
    BOOST_CHECK(ShortfallLedgerBlockScope::HousesRead().empty());
    {
        DamageScope scope(DamagePath::Block);
        BOOST_CHECK(ShortfallLedgerBlockScope::BlockStart(10) != nullptr);
        BOOST_CHECK(!scope.Damaged());
    }
    BOOST_CHECK(ShortfallLedgerBlockScope::HousesRead() == std::vector<uint32_t>{10});
}

// ShortfallLedgerSums against the walk (HouseLiveShortfallMg): random ledgers (clocks out of order, repeated clocks,
// large mg that pass MAX_MONEY together), every anchor around them, the window's edges, a lapse of 0, a negative lapse
// and clocks at the int64 edge (both walked).
BOOST_AUTO_TEST_CASE(shortfall_ledger_sums_equal_the_walk)
{
    std::mt19937 rng(20261225);
    for (int t = 0; t < 300; t++) {
        CShortfallLedger led;
        const int n = (int)(rng() % 40);
        for (int i = 0; i < n; i++) {
            const int64_t c = 1000 + (int64_t)(rng() % 60);
            const uint64_t mg = rng() % 4 == 0 ? (uint64_t)MAX_MONEY / 3 + rng() : (uint64_t)(rng() % 5000);
            led.vEntry.emplace_back(c, mg);
        }
        if (t % 3 == 0)
            std::sort(led.vEntry.begin(), led.vEntry.end());
        CUnitsView units(nullptr);
        units.Put(ShortfallLedgerKey(1), led);
        const ShortfallLedgerSums sums(led);
        BOOST_CHECK_EQUAL(sums.Entries(), led.vEntry.size());
        for (int64_t L : {(int64_t)0, (int64_t)1, (int64_t)7, (int64_t)25, (int64_t)100, (int64_t)-3}) {
            for (int64_t a = 990; a <= 1170; a++)
                BOOST_CHECK_EQUAL(sums.LiveMg(a, L), HouseLiveShortfallMg(units, 1, a, L));
        }
    }
    // The int64 edge: walked, and equal
    CShortfallLedger edge;
    edge.vEntry = {{std::numeric_limits<int64_t>::max() - 5, 9}, {std::numeric_limits<int64_t>::max() - 1, 4}};
    CUnitsView units(nullptr);
    units.Put(ShortfallLedgerKey(1), edge);
    const ShortfallLedgerSums sums(edge);
    for (int64_t d = 0; d <= 8; d++) {
        const int64_t a = std::numeric_limits<int64_t>::max() - d;
        BOOST_CHECK_EQUAL(sums.LiveMg(a, 3), HouseLiveShortfallMg(units, 1, a, 3));
    }
    BOOST_CHECK_EQUAL(ShortfallLedgerSums().LiveMg(5, 5), 0U);
}

// A ledger written before the switch can hold several entries at one clock (each its own payment). After the switch a
// payment at that clock adds to the last of them, and each claim takes exactly its mg from that clock's entries, in
// order and none below zero, until the record goes. Before the switch nothing changes: an entry a payment, and a claim
// takes the entry holding its own mg. An entry that can't take a payment's mg gets a second one at its clock.
BOOST_AUTO_TEST_CASE(shortfall_ledger_switch_crossing)
{
    const uint32_t H = 6;
    const int64_t L = 12960, C = 200;
    const uint256 a = uint256S("a1"), b = uint256S("b1"), c = uint256S("c1"), d = uint256S("d1");
    // Before the switch: three entries at one clock
    auto fnBefore = [&](CUnitsView& v) {
        SwapOpen(v, a, LedgerSwap(H, 12000));   // 2,000 mg short at 1,000
        SwapOpen(v, b, LedgerSwap(H, 30000));   // 5,000 mg
        SwapOpen(v, c, LedgerSwap(H, 12000));   // 2,000 mg, as a's
        SwapOpen(v, d, LedgerSwap(H, 6000));    // 1,000 mg
        SwapSettle(v, a, SWAP_PAID, 1000, 0, C, L, false);
        SwapSettle(v, b, SWAP_PAID, 1000, 0, C, L, false);
        SwapSettle(v, c, SWAP_PAID, 1000, 0, C, L, false);
    };
    CUnitsView units(nullptr);
    fnBefore(units);
    CShortfallLedger led;
    BOOST_REQUIRE(units.Get(ShortfallLedgerKey(H), led));
    BOOST_REQUIRE_EQUAL(led.vEntry.size(), 3U);
    BOOST_CHECK_EQUAL(HouseLiveShortfallMg(units, H, C, L), 9000U);
    {
        CUnitsView before(nullptr);   // below the switch, b's claim takes the entry holding its own 5,000
        fnBefore(before);
        SwapClaim(before, b, false);
        CShortfallLedger l2;
        BOOST_REQUIRE(before.Get(ShortfallLedgerKey(H), l2));
        BOOST_REQUIRE_EQUAL(l2.vEntry.size(), 2U);
        BOOST_CHECK(l2.vEntry[0] == std::make_pair(C, (uint64_t)2000));
        BOOST_CHECK(l2.vEntry[1] == std::make_pair(C, (uint64_t)2000));
    }
    // After the switch: d adds to the last entry at C
    SwapSettle(units, d, SWAP_PAID, 1000, 0, C, L, true);
    BOOST_REQUIRE(units.Get(ShortfallLedgerKey(H), led));
    BOOST_REQUIRE_EQUAL(led.vEntry.size(), 3U);
    BOOST_CHECK(led.vEntry[2] == std::make_pair(C, (uint64_t)3000));
    BOOST_CHECK_EQUAL(HouseLiveShortfallMg(units, H, C, L), 10000U);
    // b's claim (5,000) takes from the entries at C in order: all of the first (2,000), then 3,000 of the second
    SwapClaim(units, b, true);
    BOOST_REQUIRE(units.Get(ShortfallLedgerKey(H), led));
    BOOST_REQUIRE_EQUAL(led.vEntry.size(), 2U);
    BOOST_CHECK(led.vEntry[0] == std::make_pair(C, (uint64_t)2000));
    BOOST_CHECK(led.vEntry[1] == std::make_pair(C, (uint64_t)3000));
    BOOST_CHECK_EQUAL(HouseLiveShortfallMg(units, H, C, L), 5000U);
    SwapClaim(units, a, true);
    BOOST_CHECK_EQUAL(HouseLiveShortfallMg(units, H, C, L), 3000U);
    SwapClaim(units, c, true);
    BOOST_CHECK_EQUAL(HouseLiveShortfallMg(units, H, C, L), 1000U);
    SwapClaim(units, d, true);
    BOOST_CHECK_EQUAL(HouseLiveShortfallMg(units, H, C, L), 0U);
    BOOST_CHECK(!units.Have(ShortfallLedgerKey(H)));

    // An entry that can't take the sum: a second entry at its clock, and a claim takes from them in order
    CUnitsView big(nullptr);
    CShortfallLedger full;
    full.vEntry.emplace_back(C, std::numeric_limits<uint64_t>::max() - 5);
    big.Put(ShortfallLedgerKey(H), full);
    const uint256 e = uint256S("e1");
    CSwapRecord rec = LedgerSwap(H, 100);
    rec.nBid0 = 1000;
    SwapOpen(big, e, rec);
    SwapSettle(big, e, SWAP_PAID, 900, 0, C, L, true);   // 10 mg short
    BOOST_REQUIRE(big.Get(ShortfallLedgerKey(H), led));
    BOOST_REQUIRE_EQUAL(led.vEntry.size(), 2U);
    BOOST_CHECK(led.vEntry[1] == std::make_pair(C, (uint64_t)10));
    BOOST_CHECK(LedgerClockSums(big, H)[C] == (unsigned __int128)std::numeric_limits<uint64_t>::max() + 5);
    SwapClaim(big, e, true);
    BOOST_CHECK(LedgerClockSums(big, H)[C] == (unsigned __int128)std::numeric_limits<uint64_t>::max() - 5);
}

// Review 2026-11-07: a formal demand fixes the rate at the demand - the bid in effect at its block is recorded once and a
// later cut doesn't change it; and a failed house's windows end at its failure (the window as of then keeps the highs).
BOOST_AUTO_TEST_CASE(demand_bid_and_anchored_window)
{
    Consensus::GramParams gp;
    CUnitsView units(nullptr);
    std::string strReject;
    BOOST_CHECK(ApplyHouseRatePost(units, 4, 100000, 101000, 1, 10 * DAY, gp, strReject));
    RecordDemandBid(units, 4, 5);                 // a demand at block 5: the bid then is 100000
    uint64_t nRec = 0;
    BOOST_CHECK(units.Get(DemandBidKey(4, 5), nRec));
    BOOST_CHECK_EQUAL(nRec, 100000u);
    BOOST_CHECK(ApplyHouseRatePost(units, 4, 1, 1, 6, 10 * DAY + 60, gp, strReject));   // the house cuts to 1 sat/g
    RecordDemandBid(units, 4, 5);                 // recorded once: not overwritten
    BOOST_CHECK(units.Get(DemandBidKey(4, 5), nRec));
    BOOST_CHECK_EQUAL(nRec, 100000u);
    // The window as of the failure (day 10) holds the high; run on to day 200 it would have lost it.
    uint64_t nMaxBid = 0, nMaxAsk = 0;
    BOOST_CHECK(HouseRateWindowMax(units, 4, 7, 10 * DAY + 120, 90, nMaxBid, nMaxAsk));
    BOOST_CHECK_EQUAL(nMaxBid, 100000u);
    BOOST_CHECK(HouseRateWindowMax(units, 4, 7, 200 * DAY, 90, nMaxBid, nMaxAsk));
    BOOST_CHECK_EQUAL(nMaxBid, 1u);
}

// testing (2026-11-10), ultra s1 UR1-5 = security stage A H2. The rise cap measures a bid against the bid in effect
// when the window last RESTARTED, and the window restarts from whatever was posted last. So 125% just before the window
// ends and 125% of THAT just after it both pass: 56% over the bid in effect a minute earlier, which is what the cap
// exists to stop a stolen rate key doing. FAILS on v1.2.1; passes with a rolling-window bound. (rate_rise_cap's
// "restarts from the bid then in effect" assertion encodes the old behaviour and flips with the fix.)
BOOST_AUTO_TEST_CASE(testing_ur1_5_rate_rise_window_edge)
{
    Consensus::GramParams gp;
    CUnitsView units(nullptr);
    std::string strReject;
    const int64_t t0 = 300 * DAY;
    const int64_t W = gp.nRateRiseWindowSecs;
    BOOST_REQUIRE(ApplyHouseRatePost(units, 2, 100000, 100000, 1, t0, gp, strReject));
    // 25% one minute before the window ends: allowed (100,000 was in effect the whole window)
    BOOST_CHECK(ApplyHouseRatePost(units, 2, 125000, 125000, 2, t0 + W - 60, gp, strReject));
    // one minute later: 156,250 is 156% of the bid in effect 60 s before - must be refused
    BOOST_CHECK_MESSAGE(!ApplyHouseRatePost(units, 2, 156250, 156250, 3, t0 + W, gp, strReject),
                        "a 56% bid rise in two posts 60 s apart was accepted (UR1-5 / stage A H2)");
}

// testing (2026-11-10), ultra s1 UR1-1. A charter REMOVE (and RELATED) names its target by INDEX, and the approvers'
// sighash binds only the index (the shape rule forces nChainID 0 and an empty contract on these kinds). An ADD prunes
// entries whose removal took effect and renumbers the list. So a REMOVE signed for one token lands on another if an
// unrelated ADD confirms first. Whatever the fix (bind the token's identity, or tombstones), the token the partners
// did NOT name must never be removed. FAILS on v1.2.1 (it removes C); passes once the op is bound to the token.
BOOST_AUTO_TEST_CASE(testing_ur1_1_charter_remove_after_renumber)
{
    Consensus::GramParams gp;
    CUnitsView units(nullptr);
    std::string strReject;
    const int64_t t0 = 400 * DAY;
    auto tok = [](unsigned char c) { return std::vector<unsigned char>(20, c); };
    auto add = [&](unsigned char c, uint32_t h, int64_t t) {
        HouseCharter op;
        op.nHouseID = 6;
        op.nKind = HOUSE_CHARTER_ADD;
        op.nChainID = 1;
        op.vchContract = tok(c);
        op.nDecimals = 18;
        op.nGramsNum = 311034768;
        op.nGramsDen = 10000000;
        op.nRelated = HOUSE_RELATED_NO;
        return ApplyHouseCharter(units, op, h, CharterClock(t), gp, strReject);
    };
    BOOST_REQUIRE(add(0x41, 10, t0));        // A, index 0
    BOOST_REQUIRE(add(0x42, 11, t0 + 60));   // B, index 1  <- the token the partners mean to remove
    BOOST_REQUIRE(add(0x43, 12, t0 + 120));  // C, index 2
    BOOST_REQUIRE(add(0x44, 13, t0 + 180));  // D, index 3
    HouseCharter remA;
    remA.nHouseID = 6;
    remA.nKind = HOUSE_CHARTER_REMOVE;
    remA.nIndex = 0;
    remA.nChainID = 1;                 // the fix (UR1-1): the op names its token
    remA.vchContract = tok(0x41);
    BOOST_REQUIRE(ApplyHouseCharter(units, remA, 14, CharterClock(t0 + 240), gp, strReject));   // A leaves 30 days on

    // Past A's removal: A is dead but still at index 0, so B is still at index 1 - the partners sign "REMOVE 1" for B.
    const int64_t t2 = t0 + 240 + gp.nCharterRemovalSecs + 1;
    CCharterToken got;
    BOOST_REQUIRE(!HouseCharterTokenAt(units, 6, 1, tok(0x41), CharterClock(t2), got));   // A dead
    // An unrelated ADD confirms first: it prunes A and renumbers to [B, C, D, E].
    BOOST_REQUIRE(add(0x45, 15, t2));
    // The signed REMOVE for B (its identity filled in, which v1.2.1 ignores for this kind).
    HouseCharter remB;
    remB.nHouseID = 6;
    remB.nKind = HOUSE_CHARTER_REMOVE;
    remB.nIndex = 1;
    remB.nChainID = 1;
    remB.vchContract = tok(0x42);
    ApplyHouseCharter(units, remB, 16, CharterClock(t2 + 60), gp, strReject);   // the fix may apply it to B or refuse it: either is fine
    const int64_t tAfter = t2 + 60 + gp.nCharterRemovalSecs;
    BOOST_CHECK_MESSAGE(HouseCharterTokenAt(units, 6, 1, tok(0x43), CharterClock(tAfter), got),
                        "a REMOVE signed for token B removed token C after an ADD renumbered the charter (UR1-1)");
    BOOST_CHECK(HouseCharterTokenAt(units, 6, 1, tok(0x44), CharterClock(tAfter), got));   // D untouched either way
    BOOST_CHECK(HouseCharterTokenAt(units, 6, 1, tok(0x45), CharterClock(tAfter), got));   // E untouched either way
}

// ===========================================================================
// testing (2026-11-10): item 2 of Michael's sign-off (UR1-5 + stage A H2, freebank
// docs-local/CONSENSUS_SIGNOFF_2026-11-10.md), H2's second half. A thief holding the rate key cuts the bid to 1; the
// rise cap then makes the house climb back in 25% steps (about 52 days from 1 to 100,000) even after its partners
// SETKEY a new key. freebankd's fix (2026-11-10): a partners' SETKEY arms a one-shot restore - the house's first post
// within W (24 h) of it may go up to the highest bid in effect over the last 30 days, never above; any post clears it.
// Every op here runs through ConnectIssuedTx over an in-memory units DB, one block per op, each block journaled, so
// the tests read the same path a block does and can undo it.
// FAIL on master a00fb05 (no restore: the post at the 30-day max is refused); pass once the restore lands. The undo case
// is security's invariant-E check of the same change: SETKEY and a restore-level POST, disconnected, leave the units
// state byte-exact.
// ===========================================================================
namespace {
const uint32_t H2_HOUSE = 2;

CMutableTransaction H2RateTx(const HouseRate& rate, uint32_t nSeq)
{
    CMutableTransaction mtx;
    mtx.nVersion = TRANSACTION_HOUSE_VERSION;
    mtx.nHouseOp = HOUSE_OP_RATE;
    mtx.vin.push_back(CTxIn(COutPoint(uint256S("4832"), nSeq)));
    mtx.vout.push_back(CTxOut(1000, CScript() << OP_TRUE));
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << rate;
    mtx.vchHousePayload.assign(ss.begin(), ss.end());
    return mtx;
}

// A short chain over one in-memory units DB: each Block() advances the chain clock, connects its rate ops through
// ConnectIssuedTx and writes the block with its undo record.
struct H2Chain {
    CUnitsDB db;
    CCoinsView coinsBase;
    CCoinsViewCache coins;
    std::vector<uint256> vHash;
    uint32_t nSeq;
    H2Chain() : db(1 << 20, true, true), coins(&coinsBase), nSeq(0) {}

    // R5-6: a SETKEY names the key count, a POST the post count, read at the tip as the wallet does.
    uint64_t RateSeq(bool fKey)
    {
        CUnitsView v(&db);
        uint64_t n = 0;
        v.Get(fKey ? HouseRateKeySeqKey(H2_HOUSE) : HouseRatePostSeqKey(H2_HOUSE), n);
        return n;
    }

    CMutableTransaction SetKey(const CKey& key)
    {
        HouseRate r;
        r.nHouseID = H2_HOUSE;
        r.nKind = HOUSE_RATE_SETKEY;
        const CPubKey pub = key.GetPubKey();
        r.vchRatePubKey.assign(pub.begin(), pub.end());
        r.nPrevSeq = RateSeq(true);
        return H2RateTx(r, nSeq++);
    }
    CMutableTransaction Post(const CKey& key, uint64_t nBid)
    {
        HouseRate r;
        r.nHouseID = H2_HOUSE;
        r.nKind = HOUSE_RATE_POST;
        r.nBid = r.nAsk = nBid;
        r.nPrevSeq = RateSeq(false);
        CMutableTransaction mtx = H2RateTx(r, nSeq++);
        BOOST_REQUIRE(key.Sign(HouseRateSigHash(CTransaction(mtx)), r.vchRateSig));
        CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
        ss << r;
        mtx.vchHousePayload.assign(ss.begin(), ss.end());
        return mtx;
    }
    // GU-1 piece 4: a POST that also posts the USD rate (cents per gram); nUsdAsk 0 = the bid.
    CMutableTransaction PostUsd(const CKey& key, uint64_t nBid, uint64_t nUsdBid, uint64_t nUsdAsk = 0)
    {
        HouseRate r;
        r.nHouseID = H2_HOUSE;
        r.nKind = HOUSE_RATE_POST_USD;
        r.nBid = r.nAsk = nBid;
        r.nUsdBid = nUsdBid;
        r.nUsdAsk = nUsdAsk ? nUsdAsk : nUsdBid;
        r.nPrevSeq = RateSeq(false);
        CMutableTransaction mtx = H2RateTx(r, nSeq++);
        BOOST_REQUIRE(key.Sign(HouseRateSigHash(CTransaction(mtx)), r.vchRateSig));
        CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
        ss << r;
        mtx.vchHousePayload.assign(ss.begin(), ss.end());
        return mtx;
    }
    // One block at nTime holding one op; "" if it connected, else the reason.
    std::string Block(int64_t nTime, const CMutableTransaction& mtx)
    {
        const uint32_t nHeight = vHash.size() + 1;
        CUnitsView view(&db);
        AdvanceChainClock(view, nHeight, nTime, Params().GetConsensus().GramAt(nHeight));
        CValidationState state;
        const bool fOk = ConnectIssuedTx(CTransaction(mtx), coins, view, (int)nHeight, state, OpPath::BLOCK);
        std::map<UnitsKey, UnitsSlot> mapChange, mapBefore;
        view.GetChanges(mapChange, mapBefore);
        const uint256 hash = uint256S(strprintf("%x", 0x48000 + nHeight));
        BOOST_REQUIRE(SideDBTestAccess::WriteBlock(db, mapChange, mapBefore, hash));
        vHash.push_back(hash);
        return fOk ? std::string() : (state.GetRejectReason().empty() ? std::string("(refused)") : state.GetRejectReason());
    }
    void Undo()
    {
        const uint256 hash = vHash.back();
        vHash.pop_back();
        BOOST_REQUIRE(SideDBTestAccess::UndoBlock(db, hash, vHash.empty() ? uint256S("00") : vHash.back()));
    }
};

const int64_t H2_T0 = 300 * DAY;
// The partners' SETKEY, two days after the thief's cut: the cut's own rise window (which on master still allows 125% of
// the pre-cut bid) has closed, so the climb back is H2's 25% steps from 1.
const int64_t H2_TKEY = H2_T0 + 12 * DAY;

// Key A posts 100,000 at T0; ten days later a thief holding A cuts the bid to 1.
void H2Setup(H2Chain& c, const CKey& keyA)
{
    BOOST_REQUIRE(c.Block(H2_T0 - 600, c.SetKey(keyA)).empty());
    BOOST_REQUIRE(c.Block(H2_T0, c.Post(keyA, 100000)).empty());
    BOOST_REQUIRE(c.Block(H2_T0 + 10 * DAY, c.Post(keyA, 1)).empty());   // the thief's cut (cuts are never capped)
}

std::string H2Show(const std::string& s) { return s.empty() ? std::string("accepted") : "refused (" + s + ")"; }
} // namespace

// S1X-11 (security's counter, adopted; Michael 11-25 yes): the partners' SETKEY restore survives their routine re-post
// (or an in-bound rise) and is still there for the restore itself; a CUT clears it, so the rate key alone can't cut and
// snap back within W.
BOOST_AUTO_TEST_CASE(s1x_11_restore_survives_a_repost_not_a_cut)
{
    CKey keyA, keyB;
    keyA.MakeNewKey(true);
    keyB.MakeNewKey(true);
    {   // a re-post of the current bid keeps the restore
        H2Chain c;
        H2Setup(c, keyA);                                            // 100,000, then the thief's cut to 1
        BOOST_REQUIRE(c.Block(H2_TKEY, c.SetKey(keyB)).empty());
        BOOST_CHECK(c.Block(H2_TKEY + 600, c.Post(keyB, 1)).empty());   // the ticker re-posts the current bid
        const std::string str = c.Block(H2_TKEY + 1200, c.Post(keyB, 100000));
        BOOST_CHECK_MESSAGE(str.empty(), "S1X-11: the restore after a re-post was " + H2Show(str));
    }
    {   // a cut clears it
        H2Chain c;
        BOOST_REQUIRE(c.Block(H2_T0 - 600, c.SetKey(keyA)).empty());
        BOOST_REQUIRE(c.Block(H2_T0, c.Post(keyA, 100000)).empty());
        BOOST_REQUIRE(c.Block(H2_T0 + 10 * DAY, c.Post(keyA, 80000)).empty());   // a cut by the old key
        BOOST_REQUIRE(c.Block(H2_TKEY, c.SetKey(keyB)).empty());
        BOOST_CHECK(c.Block(H2_TKEY + 600, c.Post(keyB, 80000)).empty());          // a re-post keeps it ...
        BOOST_CHECK(c.Block(H2_TKEY + 1200, c.Post(keyB, 70000)).empty());         // ... a cut clears it
        const std::string str = c.Block(H2_TKEY + 1800, c.Post(keyB, 100000));
        BOOST_CHECK_MESSAGE(str == "bad-house-rate-rise", "S1X-11: a snap-back after a cut was " + H2Show(str));
    }
}

BOOST_AUTO_TEST_CASE(testing_h2_setkey_arms_a_restore)
{
    const int64_t W = Params().GetConsensus().GramAt(1).nRateRiseWindowSecs;
    CKey keyA, keyB, keyC;
    keyA.MakeNewKey(true);
    keyB.MakeNewKey(true);
    keyC.MakeNewKey(true);

    // (a) After the SETKEY: one above the 30-day max is refused; the max itself is accepted. (d) Then +25% over the
    // restored bid waits until the restored bid has been in effect for a full W (security 11-10, SW-1: a restore that
    // reset the rise windows let SETKEY + re-post + 25% climb 25% every few blocks, past item 2's "1.25x the lowest bid
    // of the last 24 h"). testing's first (d) asserted the reset; this replaces it.
    {
        H2Chain c;
        H2Setup(c, keyA);
        BOOST_REQUIRE(c.Block(H2_TKEY, c.SetKey(keyB)).empty());
        const std::string strOver = c.Block(H2_TKEY + 600, c.Post(keyB, 100001));
        BOOST_CHECK_MESSAGE(strOver == "bad-house-rate-rise", "H2 (a): a post one above the 30-day max after the "
                            "SETKEY was " + H2Show(strOver) + ", want bad-house-rate-rise");
        const std::string strMax = c.Block(H2_TKEY + 1200, c.Post(keyB, 100000));
        BOOST_CHECK_MESSAGE(strMax.empty(), "H2 (a): after a cut to 1 and a partners' SETKEY, a post at the 30-day "
                            "max (100,000) within W was " + H2Show(strMax));
        // (d), as fixed for security's SW-1 (switch-on review): for a full W after the restore nothing above the
        // restored bid R; R itself can be re-posted; after R has been in effect for W, the normal 25% applies from R.
        const std::string strRise = c.Block(H2_TKEY + 1800, c.Post(keyB, 125000));
        BOOST_CHECK_MESSAGE(strRise == "bad-house-rate-rise", "H2 (d): 25% over the restored bid within W was " +
                            H2Show(strRise) + " (SW-1: nothing above R for a full W)");
        const std::string strRepost = c.Block(H2_TKEY + 2400, c.Post(keyB, 100000));
        BOOST_CHECK_MESSAGE(strRepost.empty(), "H2 (d): re-posting the restored bid was " + H2Show(strRepost));
        const std::string strNormal = c.Block(H2_TKEY + 1200 + W + 600, c.Post(keyB, 125000));
        BOOST_CHECK_MESSAGE(strNormal.empty(), "H2 (d): 25% over the restored bid once it had been in effect for W was " +
                            H2Show(strNormal));
    }
    // (e) Security's SW-1 cycle: SETKEY, restore (or re-post) and post, over and over inside one W, never passes the
    // 30-day high (100,000).
    {
        H2Chain c;
        H2Setup(c, keyA);
        int64_t t = H2_TKEY;
        uint64_t nHigh = 0;
        for (int i = 0; i < 6; i++) {
            const CKey& k = (i % 2 == 0) ? keyB : keyC;
            BOOST_REQUIRE(c.Block(t, c.SetKey(k)).empty());
            t += 600;
            for (uint64_t nTry : {125000, 100001, 100000}) {
                if (c.Block(t, c.Post(k, nTry)).empty()) {
                    nHigh = std::max(nHigh, nTry);
                    break;
                }
            }
            t += 600;
        }
        BOOST_CHECK_MESSAGE(nHigh <= 100000, "H2 (e): repeated SETKEY / restore cycles inside one W reached " +
                            std::to_string(nHigh) + ", above the 30-day high 100,000 (SW-1 ratchet)");
    }
    // (b) A second SETKEY right after the first doesn't let the restore go higher.
    {
        H2Chain c;
        H2Setup(c, keyA);
        BOOST_REQUIRE(c.Block(H2_TKEY, c.SetKey(keyB)).empty());
        BOOST_REQUIRE(c.Block(H2_TKEY + 600, c.SetKey(keyC)).empty());
        const std::string strOver = c.Block(H2_TKEY + 1200, c.Post(keyC, 100001));
        BOOST_CHECK_MESSAGE(strOver == "bad-house-rate-rise", "H2 (b): after two SETKEYs, one above the 30-day max "
                            "was " + H2Show(strOver));
        const std::string strMax = c.Block(H2_TKEY + 1800, c.Post(keyC, 100000));
        BOOST_CHECK_MESSAGE(strMax.empty(), "H2 (b): after two SETKEYs, the 30-day max was " + H2Show(strMax));
    }
    // (c) A first post more than W after the SETKEY gets no restore.
    {
        H2Chain c;
        H2Setup(c, keyA);
        BOOST_REQUIRE(c.Block(H2_TKEY, c.SetKey(keyB)).empty());
        const std::string strLate = c.Block(H2_TKEY + W + 600, c.Post(keyB, 100000));
        BOOST_CHECK_MESSAGE(strLate == "bad-house-rate-rise", "H2 (c): a first post W + 10 min after the SETKEY, at "
                            "the 30-day max, was " + H2Show(strLate) + ": the restore should have lapsed");
    }
}

// Security 11-10 (SW-1): the restore must not reset the rise windows, or SETKEY + re-post + 25% climbs without limit.
// Each round below is a SETKEY (keys alternate), a re-post of the bid in effect (round 1 of the cut case restores to the
// 30-day high), then +25%, a block each, ten minutes apart, so every round of a case falls inside one W. Returns the
// highest bid any accepted post reached.
namespace {
uint64_t H2Cycle(H2Chain& c, int64_t& t, uint64_t nBid, const std::vector<CKey>& vKey, int nRounds, uint64_t nRestoreTo)
{
    uint64_t nHigh = 0;
    for (int i = 0; i < nRounds; i++) {
        const CKey& k = vKey[i % vKey.size()];
        BOOST_REQUIRE(c.Block(t, c.SetKey(k)).empty());
        t += 600;
        const uint64_t nRe = (i == 0 && nRestoreTo) ? nRestoreTo : nBid;
        if (c.Block(t, c.Post(k, nRe)).empty()) {
            nBid = nRe;
            nHigh = std::max(nHigh, nRe);
        }
        t += 600;
        const uint64_t nUp = nBid + nBid / 4;
        if (c.Block(t, c.Post(k, nUp)).empty()) {
            nBid = nUp;
            nHigh = std::max(nHigh, nUp);
        }
        t += 600;
    }
    return nHigh;
}
} // namespace

BOOST_AUTO_TEST_CASE(testing_h2_setkey_cycles_cannot_climb)
{
    CKey keyA, keyB, keyC;
    keyA.MakeNewKey(true);
    keyB.MakeNewKey(true);
    keyC.MakeNewKey(true);
    const std::vector<CKey> vKey = {keyB, keyC};

    // (1) After the thief's cut: five rounds inside one W never take the bid past the 30-day high (100,000).
    {
        H2Chain c;
        H2Setup(c, keyA);
        int64_t t = H2_TKEY;
        const uint64_t nHigh = H2Cycle(c, t, 1, vKey, 5, 100000);
        BOOST_CHECK_MESSAGE(nHigh <= 100000, "H2 cycle (cut): SETKEY + restore + 25% rounds inside one W took the bid "
                            "to " + std::to_string(nHigh) + ", past the 30-day high 100,000");
    }
    // (2) No cut: 100,000 in effect for ten days. Five rounds of SETKEY, re-post of the current bid, +25% inside one W:
    // the normal bound allows one +25% (to 125,000) and no more.
    {
        H2Chain c;
        BOOST_REQUIRE(c.Block(H2_T0 - 600, c.SetKey(keyA)).empty());
        BOOST_REQUIRE(c.Block(H2_T0, c.Post(keyA, 100000)).empty());
        int64_t t = H2_T0 + 10 * DAY;
        const uint64_t nHigh = H2Cycle(c, t, 100000, vKey, 5, 0);
        BOOST_CHECK_MESSAGE(nHigh <= 125000, "H2 cycle (no cut): SETKEY + re-post + 25% rounds inside one W took the bid "
                            "to " + std::to_string(nHigh) + ", past 1.25 x the lowest bid of the last 24 h (125,000)");
    }
    // (3) A post at or below the normal bound right after a SETKEY resets nothing. 120,000 for two days, then the house's
    // own cut to 100,000, in effect for eight; a SETKEY, then 110,000 (under both the normal bound 125,000 and the 30-day
    // high 120,000), then 137,500 = 1.25 x 110,000: refused, the lowest bid of the last 24 h is still 100,000.
    {
        H2Chain c;
        BOOST_REQUIRE(c.Block(H2_T0 - 600, c.SetKey(keyA)).empty());
        BOOST_REQUIRE(c.Block(H2_T0, c.Post(keyA, 120000)).empty());
        BOOST_REQUIRE(c.Block(H2_T0 + 2 * DAY, c.Post(keyA, 100000)).empty());
        const int64_t t = H2_T0 + 10 * DAY;
        BOOST_REQUIRE(c.Block(t, c.SetKey(keyB)).empty());
        const std::string strMid = c.Block(t + 600, c.Post(keyB, 110000));
        BOOST_CHECK_MESSAGE(strMid.empty(), "H2 (3): 110,000 after the SETKEY (within the normal bound) was " +
                            H2Show(strMid));
        const std::string strUp = c.Block(t + 1200, c.Post(keyB, 137500));
        BOOST_CHECK_MESSAGE(strUp == "bad-house-rate-rise", "H2 (3): 1.25 x 110,000 ten minutes later was " + H2Show(strUp) +
                            ": the post after the SETKEY reset the rise windows (the lowest bid of the last 24 h is "
                            "100,000)");
    }
}

// Security's invariant-E check: a SETKEY and a restore-level POST in the next block, both disconnected, leave every
// units key (the rate record with its rise and restore fields, the rate key, the day records, the clock) as it was.
BOOST_AUTO_TEST_CASE(testing_h2_setkey_restore_undoes_exactly)
{
    CKey keyA, keyB;
    keyA.MakeNewKey(true);
    keyB.MakeNewKey(true);
    H2Chain c;
    H2Setup(c, keyA);
    const std::vector<std::pair<UnitsKey, UnitsValue>> vBefore = c.db.Scan(UnitsKey(), UnitsKey(), SIZE_MAX);
    BOOST_REQUIRE(!vBefore.empty());

    BOOST_REQUIRE(c.Block(H2_TKEY, c.SetKey(keyB)).empty());
    const std::string strRestore = c.Block(H2_TKEY + 600, c.Post(keyB, 100000));
    BOOST_CHECK_MESSAGE(strRestore.empty(), "H2 undo: the restore-level POST was " + H2Show(strRestore) +
                        " (no restore on this tree, so the undo below checks less than it should)");
    BOOST_CHECK(c.db.Scan(UnitsKey(), UnitsKey(), SIZE_MAX) != vBefore);   // the two blocks changed something

    c.Undo();
    c.Undo();
    const std::vector<std::pair<UnitsKey, UnitsValue>> vAfter = c.db.Scan(UnitsKey(), UnitsKey(), SIZE_MAX);
    size_t nDiff = 0;
    std::map<UnitsKey, UnitsValue> mapB(vBefore.begin(), vBefore.end()), mapA(vAfter.begin(), vAfter.end());
    for (const auto& p : mapB)
        if (!mapA.count(p.first) || mapA[p.first] != p.second)
            nDiff++;
    for (const auto& p : mapA)
        if (!mapB.count(p.first))
            nDiff++;
    BOOST_CHECK_MESSAGE(nDiff == 0, "H2 undo: after disconnecting the SETKEY and the restore POST, " +
                        std::to_string(nDiff) + " units key(s) differ from before them (invariant E)");
}

// testing (2026-11-10): stage A SA-H3 (security 11-08; consensus, on freebankd's second sign-off list for Michael).
// ClockBlocksForChecks judges block h on the clock record of h - 1. When that record is missing it extrapolates from the
// chain clock's tip - right for a height past the tip (the mempool's next block, a wallet's margin), wrong for a PAST
// height, where a missing record means a damaged units DB and any window judged on a made-up clock can come out either
// way. freebankd's contract (2026-11-10): a missing record at or below the clock's tip returns -1, ClockAtHeight /
// ClockSince / ClockDeadlineHeight propagate it, the mempool refuses with bad-clock-record-missing and connect treats it
// as a node-data error. Heights past the tip keep extrapolating. FAILS on master a00fb05 (the past height extrapolates).
BOOST_AUTO_TEST_CASE(testing_sa_h3_missing_past_clock_record_fails_closed)
{
    const bool fClockWas = g_fClockIsHeightForTests;
    g_fClockIsHeightForTests = false;                       // the real clock (unit tests count blocks by default)
    BOOST_REQUIRE(!Params().GetConsensus().fClockIsHeight);  // the unit tests' network keeps time
    const Consensus::GramParams gp = Params().GetConsensus().GramAt(1);
    CUnitsView units(nullptr);
    const int64_t t0 = 300 * DAY;
    for (uint32_t h = 1; h <= 10; h++)
        AdvanceChainClock(units, h, t0 + (int64_t)h * 600, gp);
    units.Erase(ClockAtKey(5));                              // one past record lost
    {
        ReadViewScope scope(&units);
        // Control: a present record is read as it is.
        CClockAt at4;
        BOOST_REQUIRE(units.Get(ClockAtKey(4), at4));
        BOOST_CHECK_EQUAL(ClockBlocksForChecks(ReadView::SoFar, 5).Value(), at4.nActive / 600);
        // (a) The missing past record (block 6 reads the record of 5; the tip is 10) fails closed: Unknown.
        const Readout<int64_t> r6 = ClockBlocksForChecks(ReadView::SoFar, 6);
        BOOST_CHECK_MESSAGE(!r6.IsKnown(), "SA-H3: block 6's clock, whose record (height 5, below the tip 10) is "
                            "missing, was extrapolated to " + std::to_string(r6.ValueOr(0)) + " instead of failing");
        const Readout<int64_t> rAt6 = ClockAtHeight(6);
        BOOST_CHECK_MESSAGE(!rAt6.IsKnown(), "SA-H3: ClockAtHeight(6) doesn't carry the failure (" +
                            std::to_string(rAt6.ValueOr(0)) + ")");
        // (b) Past the tip it still extrapolates, one clock block per block from the tip's clock.
        CChainClock clock;
        BOOST_REQUIRE(GetChainClock(units, clock));
        BOOST_CHECK_EQUAL(ClockBlocksForChecks(ReadView::SoFar, 15).Value(),
                          (clock.nActiveTime + (14 - (int64_t)clock.nHeight) * 600) / 600);
    }
    g_fClockIsHeightForTests = fClockWas;
}

// RULE-A S9 (R7-23): the clock reads are memoized for one OpMemoScope (an outermost OpStages scope, ConnectBlock's tx loop,
// one mempool sweep), keyed on the units view the read goes through (ReadViewScope::Units(v)) and the height. Outside
// every scope each call reads, as before. Only intact values are kept (security's S9 review, READ-VIEW D2-D4): a missing
// past record is Unknown and never kept, so each scope that reads it records the damage, and nothing read while the scope
// holds damage is kept either.
BOOST_AUTO_TEST_CASE(rulea_s9_clock_reads_memoized_per_scope)
{
    LOCK(cs_main);   // a memo hit asserts it, as every memo scope in the node runs under it
    const bool fClockWas = g_fClockIsHeightForTests;
    g_fClockIsHeightForTests = false;                       // the real clock
    BOOST_REQUIRE(!Params().GetConsensus().fClockIsHeight);
    const Consensus::GramParams gp = Params().GetConsensus().GramAt(1);
    CUnitsView units(nullptr), units2(nullptr);
    const int64_t t0 = 300 * DAY;
    for (uint32_t h = 1; h <= 40; h++) {
        AdvanceChainClock(units, h, t0 + (int64_t)h * 600, gp);
        AdvanceChainClock(units2, h, t0 + (int64_t)h * 1200, gp);   // another view, a faster clock
    }
    auto fnReads = []() { return ClockRecordReadsForTest(); };
    auto fnClock = [](int nHeight) { return ClockAtHeight(nHeight).Value(); };
    BOOST_REQUIRE_EQUAL(OpMemoGeneration(), 0u);
    int64_t c20 = 0;
    {
        ReadViewScope scope(&units);
        // Outside every memo scope: a read per call.
        uint64_t n0 = fnReads();
        c20 = fnClock(20);
        for (int k = 0; k < 4; k++)
            BOOST_CHECK_EQUAL(fnClock(20), c20);
        BOOST_CHECK_EQUAL(fnReads() - n0, 5u);
        uint64_t nGenFirst = 0;
        {
            OpMemoScope memo;
            nGenFirst = OpMemoGeneration();
            BOOST_CHECK(nGenFirst != 0);
            // One read per distinct height.
            n0 = fnReads();
            for (int k = 0; k < 5; k++)
                BOOST_CHECK_EQUAL(fnClock(20), c20);
            BOOST_CHECK_EQUAL(fnReads() - n0, 1u);
            // A deadline search asks a run of heights; asked again, it reads nothing.
            n0 = fnReads();
            const uint32_t d1 = ClockDeadlineHeight(5, 12, 40).Value();
            const uint64_t nFirst = fnReads() - n0;
            BOOST_CHECK(nFirst >= 3);
            BOOST_CHECK_EQUAL(ClockDeadlineHeight(5, 12, 40).Value(), d1);
            BOOST_CHECK_EQUAL(fnReads() - n0, nFirst);
            // Another view inside the same memo scope: its own values, read once (the key holds the view).
            {
                ReadViewScope scope2(&units2);
                n0 = fnReads();
                const int64_t c20b = fnClock(20);
                BOOST_CHECK(c20b != c20);
                BOOST_CHECK_EQUAL(fnClock(20), c20b);
                BOOST_CHECK_EQUAL(fnReads() - n0, 1u);
            }
            BOOST_CHECK_EQUAL(fnClock(20), c20);   // the first view's value still
            // A nested scope (a checker's OpStages inside the tx loop) shares the generation and the values.
            {
                OpMemoScope inner;
                BOOST_CHECK_EQUAL(OpMemoGeneration(), nGenFirst);
                n0 = fnReads();
                BOOST_CHECK_EQUAL(fnClock(20), c20);
                BOOST_CHECK_EQUAL(fnReads() - n0, 0u);
            }
            BOOST_CHECK_EQUAL(OpMemoGeneration(), nGenFirst);
            // Close() ends it early (ConnectBlock's, after the tx loop); the destructor then does nothing more.
            memo.Close();
            BOOST_CHECK_EQUAL(OpMemoGeneration(), 0u);
            n0 = fnReads();
            (void)fnClock(20);
            BOOST_CHECK_EQUAL(fnReads() - n0, 1u);
        }
        BOOST_CHECK_EQUAL(OpMemoGeneration(), 0u);
        // A new scope is a new generation: nothing carried over.
        {
            OpMemoScope memo;
            BOOST_CHECK(OpMemoGeneration() != 0 && OpMemoGeneration() != nGenFirst);
            n0 = fnReads();
            BOOST_CHECK_EQUAL(fnClock(20), c20);
            BOOST_CHECK_EQUAL(fnReads() - n0, 1u);
        }
    }
    // The key is the view a read goes through (ReadViewScope::Units(v)): in one scope with two views, the block-start
    // view and the so-far view keep their own values, each read once.
    {
        ReadViewScope both(&units, &units2);
        OpMemoScope memo;
        const uint64_t n0 = fnReads();
        const int64_t cSoFar = ClockBlocksForChecks(ReadView::SoFar, 20).Value();
        const int64_t cStart = ClockBlocksForChecks(ReadView::BlockStart, 20).Value();
        BOOST_CHECK_EQUAL(cSoFar, c20);
        BOOST_CHECK(cStart != c20);
        BOOST_CHECK_EQUAL(ClockBlocksForChecks(ReadView::BlockStart, 20).Value(), cStart);
        BOOST_CHECK_EQUAL(ClockBlocksForChecks(ReadView::SoFar, 20).Value(), cSoFar);
        BOOST_CHECK_EQUAL(fnReads() - n0, 2u);
    }
    // A missing past record is never memoized: one damaged read, made in two damage scopes inside one memo scope and
    // then in two memo scopes, is reported damaged in every one, and read each time.
    units.Erase(ClockAtKey(9));
    {
        ReadViewScope scope(&units);
        OpMemoScope memo;
        for (int k = 0; k < 2; k++) {
            DamageScope damage(DamagePath::Mempool);
            const uint64_t n0 = fnReads();
            BOOST_CHECK(!ClockAtHeight(10).IsKnown());
            BOOST_CHECK_EQUAL(fnReads() - n0, 1u);
            BOOST_CHECK_MESSAGE(damage.Damaged(), "a damaged clock read in memo scope 1, damage scope " +
                                std::to_string(k + 1) + ", was not reported damaged");
        }
    }
    for (int k = 0; k < 2; k++) {
        ReadViewScope scope(&units);
        OpMemoScope memo;
        DamageScope damage(DamagePath::Mempool);
        BOOST_CHECK(!ClockAtHeight(10).IsKnown());
        BOOST_CHECK_MESSAGE(damage.Damaged(), "a damaged clock read in memo scope " + std::to_string(k + 1) +
                            " was not reported damaged");
    }
    // Nor is an intact value read while the scope holds damage: the next clean scope reads it again, then keeps it.
    {
        ReadViewScope scope(&units);
        OpMemoScope memo;
        {
            DamageScope damage(DamagePath::Mempool);
            BOOST_CHECK(!ClockAtHeight(10).IsKnown());
            BOOST_CHECK_EQUAL(fnClock(20), c20);
            BOOST_CHECK(damage.Damaged());
        }
        DamageScope clean(DamagePath::Mempool);
        const uint64_t n0 = fnReads();
        BOOST_CHECK_EQUAL(fnClock(20), c20);
        BOOST_CHECK_EQUAL(fnClock(20), c20);
        BOOST_CHECK_EQUAL(fnReads() - n0, 1u);
        BOOST_CHECK(!clean.Damaged());
    }
    // An outermost OpStages scope is a memo scope; an inner one shares it.
    {
        const CTransaction txPlain{CMutableTransaction()};
        OpStages stages(txPlain, OpPath::ATMP);
        const uint64_t nGen = OpMemoGeneration();
        BOOST_CHECK(nGen != 0);
        {
            OpStages inner(txPlain, OpPath::ATMP);
            BOOST_CHECK_EQUAL(OpMemoGeneration(), nGen);
        }
        BOOST_CHECK_EQUAL(OpMemoGeneration(), nGen);
    }
    BOOST_CHECK_EQUAL(OpMemoGeneration(), 0u);
    g_fClockIsHeightForTests = fClockWas;
}

// D-2026-11-20-2 (S1X-4; security 11-20 on 39f2ffd): the swap's bid at the deadline, read at height h, takes the posting
// before a post made at h; from h+1 the new one. Where the dropped posting could matter, the fallback stands.
BOOST_AUTO_TEST_CASE(s1x_4_bid_at_deadline_skips_a_post_at_the_height_read)
{
    Consensus::GramParams gp;
    CUnitsView units(nullptr);
    std::string strReject;
    const int64_t A = 1000;   // active time of the first posting
    BOOST_REQUIRE(ApplyHouseRatePost(units, 2, 100000, 100000, 1, 10 * DAY, gp, strReject, A));
    BOOST_REQUIRE_MESSAGE(ApplyHouseRatePost(units, 2, 120000, 120000, 50, 15 * DAY, gp, strReject, A + 5 * DAY),
                          "setup: the second post was refused: " + strReject);
    const int64_t nActive = A + 6 * DAY + 1;   // the new posting has been in effect for the whole day before
    BOOST_CHECK_EQUAL(HouseBidAtActive(units, 2, nActive, 7, DAY, 51), 120000u);   // h+1: the new posting
    BOOST_CHECK_EQUAL(HouseBidAtActive(units, 2, nActive, 7, DAY), 120000u);       // no height: the new posting
    BOOST_CHECK_EQUAL(HouseBidAtActive(units, 2, nActive, 7, DAY, 50), 100000u);   // h: the posting before it
    // At h with T_f inside the day after the earlier posting: S1X-40 keeps the record as at the block's start (that
    // posting alone), so the answer is the one a read before the POST gives, not the fallback.
    BOOST_CHECK_EQUAL(HouseBidAtActive(units, 2, A + DAY / 2, 7, DAY, 50), 100000u);
}

// S1X-40 (testing: Low; security 11-26: Medium; Michael 2026-11-26 "Yes, build all 6"): the swap's bid at the deadline
// doesn't depend on where a POST sits in its block. Run 4 #5's case: demanded at 100,000 (the fallback); the house cut to
// 80,000 2.5 days before T_f and re-posted 80,000 12 h before it; after T_f, block h carries its next POST and the swap's
// EXPIRE. Before: [EXPIRE, POST] gave 80,000 and [POST, EXPIRE] the fallback 100,000.
BOOST_AUTO_TEST_CASE(s1x_40_bid_at_deadline_is_the_same_either_side_of_a_post_in_the_block)
{
    Consensus::GramParams gp;
    CUnitsView units(nullptr);
    std::string strReject;
    const int64_t Tf = 40 * DAY;
    BOOST_REQUIRE(ApplyHouseRatePost(units, 2, 100000, 100000, 1, 10 * DAY, gp, strReject, 10 * DAY));
    BOOST_REQUIRE_MESSAGE(ApplyHouseRatePost(units, 2, 80000, 80000, 10, Tf - 5 * DAY / 2, gp, strReject, Tf - 5 * DAY / 2),
                          "setup: the cut was refused: " + strReject);
    BOOST_REQUIRE_MESSAGE(ApplyHouseRatePost(units, 2, 80000, 80000, 20, Tf - DAY / 2, gp, strReject, Tf - DAY / 2),
                          "setup: the re-post was refused: " + strReject);
    const uint32_t h = 30;
    const uint64_t nBefore = HouseBidAtActive(units, 2, Tf, 100000, DAY, h);   // [EXPIRE, POST]: read before the POST
    BOOST_CHECK_EQUAL(nBefore, 80000u);
    BOOST_REQUIRE_MESSAGE(ApplyHouseRatePost(units, 2, 80000, 80000, h, Tf + 100, gp, strReject, Tf + 100),
                          "setup: the post at h was refused: " + strReject);
    BOOST_CHECK_EQUAL(HouseBidAtActive(units, 2, Tf, 100000, DAY, h), nBefore);   // [POST, EXPIRE]: the same
    // From h+1 the record's current posting came after T_f and the one before it inside the day, so the rule's
    // fallback stands (D-2026-11-20-2 rule 2).
    BOOST_CHECK_EQUAL(HouseBidAtActive(units, 2, Tf, 100000, DAY, h + 1), 100000u);
}

// Security 11-20 (freebankd's audit, a spot covered only by an equality): RETIRE, RECOURSE and ops 7, 9 and 10 read the
// reference house's in-block status (RefHouseAnchor), so a no-cure PROTEST that fails it at h moves the price to the
// window anchored at h. That must price exactly as the plain window at h, or a repayment priced at the tip fails after
// the PROTEST in the same block. Neither counts a post made at h (D-2026-11-20-2); from h+1 it counts.
BOOST_AUTO_TEST_CASE(refhouse_anchor_at_h_prices_as_the_plain_window)
{
    Consensus::GramParams gp;
    CUnitsView units(nullptr);
    std::string strReject;
    const int64_t T = 400 * DAY;
    const uint32_t H = 500;
    AdvanceChainClock(units, H - 20, T - 3 * DAY, gp);
    BOOST_REQUIRE(ApplyHouseRatePost(units, 4, 100000, 101000, H - 20, T - 3 * DAY, gp, strReject));
    AdvanceChainClock(units, H - 10, T - DAY, gp);
    BOOST_REQUIRE_MESSAGE(ApplyHouseRatePost(units, 4, 110000, 111100, H - 10, T - DAY, gp, strReject),
                          "setup: the second post was refused: " + strReject);
    AdvanceChainClock(units, H - 1, T, gp);
    BOOST_REQUIRE_MESSAGE(ApplyHouseRatePost(units, 4, 120000, 121200, H, T, gp, strReject),
                          "setup: the post at H was refused: " + strReject);
    const uint64_t nOverridePrev = g_nHouseRateTestOverride;
    g_nHouseRateTestOverride = 0;
    {
        ReadViewScope scope(&units);
        uint64_t nBidPlain = 0, nAskPlain = 0, nBidAnchored = 0, nAskAnchored = 0;
        BOOST_REQUIRE(HouseRateMaxForChecks(ReadView::SoFar, 4, H, 30, nBidPlain, nAskPlain));
        BOOST_REQUIRE(HouseRateMaxAtForChecks(ReadView::SoFar, 4, H, 30, nBidAnchored, nAskAnchored).ValueOr(false));
        BOOST_CHECK_EQUAL(nAskAnchored, nAskPlain);
        BOOST_CHECK_EQUAL(nBidAnchored, nBidPlain);
        BOOST_CHECK_EQUAL(nAskPlain, 111100u);   // the post at H counts in neither
        uint64_t nBidNext = 0, nAskNext = 0;
        BOOST_REQUIRE(HouseRateMaxForChecks(ReadView::SoFar, 4, H + 1, 30, nBidNext, nAskNext));
        BOOST_CHECK_EQUAL(nAskNext, 121200u);    // from H+1 it does
    }
    g_nHouseRateTestOverride = nOverridePrev;
}

// ===========================================================================
// testing (2026-11-26): S1X-22 and S1X-40 (S1X-40 is Claude max run 4 on v1.2.5 #5; S1X-22 is GPT-6.1's round 12
// window finding; security 11-26: S1X-22 Low, S1X-40 Medium; fixed in consensus batch 2, Michael 2026-11-26 "Yes,
// build all 6"). Written from the findings and the signed rules, not from freebankd's cases: random posting histories,
// checked against an oracle (S1X-22) and against the block-start read (S1X-40). Each case reports its first
// counterexample. FAIL on master 7f65d2e (src = c53f2e6); pass on mb/consensus-batch-2.
// ===========================================================================
namespace {
struct Run4Post { uint32_t nHeight; int64_t nTime; uint64_t nBid; uint64_t nAsk; };

// The highest bid and ask in effect at any instant of [nFrom, nTo]: each accepted posting is in effect from its time
// until the next one's.
void Run4OracleMax(const std::vector<Run4Post>& v, int64_t nFrom, int64_t nTo, uint64_t& nBid, uint64_t& nAsk)
{
    nBid = nAsk = 0;
    for (size_t i = 0; i < v.size(); i++) {
        const int64_t nStart = v[i].nTime;
        const int64_t nEnd = i + 1 < v.size() ? v[i + 1].nTime : std::numeric_limits<int64_t>::max();
        if (nStart <= nTo && nEnd > nFrom) {
            nBid = std::max(nBid, v[i].nBid);
            nAsk = std::max(nAsk, v[i].nAsk);
        }
    }
}

// Plays a random history of postings for house 4 (heights strictly rising, times rising, gaps under RATE_DAY_FILL_MAX
// days; moves from -35% to +25%; a refused post writes nothing and is left out). Returns the accepted ones.
std::vector<Run4Post> Run4History(CUnitsView& units, std::mt19937& rng, int nPosts, int64_t nStart, int64_t nMaxGap)
{
    Consensus::GramParams gp;
    std::vector<Run4Post> v;
    uint32_t h = 10;
    int64_t t = nStart;
    uint64_t bid = 100000;
    for (int i = 0; i < nPosts; i++) {
        h += 1 + rng() % 50;
        t += 1 + (int64_t)(rng() % (uint64_t)nMaxGap);
        const int64_t nMove = (int64_t)(rng() % 61) - 35;
        const uint64_t nBid = (uint64_t)std::max<int64_t>(1000, (int64_t)bid + (int64_t)bid * nMove / 100);
        const uint64_t nAsk = nBid + nBid * (rng() % 21) / 1000;   // spread 0 .. 2%
        std::string strReject;
        if (ApplyHouseRatePost(units, 4, nBid, nAsk, h, t, gp, strReject, t)) {
            v.push_back(Run4Post{h, t, nBid, nAsk});
            bid = nBid;
        }
    }
    return v;
}
} // namespace

// S1X-22: the "N-day" highest bid and ask (ASK30 for RETIRE, RECOURSE and HRETIRE; the 90-day high) include every rate
// in effect at any instant of the last N days. Master counted today plus the previous N - 1 days, so a rate in effect
// only N - 1 days and some hours ago dropped out. Also checked: the window never reaches past today plus the N whole
// days before it (the fix's own statement).
BOOST_AUTO_TEST_CASE(s1x_22_window_max_covers_every_instant_of_the_last_n_days)
{
    std::mt19937 rng(20261126);
    const std::vector<uint32_t> vDays = {1, 7, 30, 90};
    int nChecks = 0, nLow = 0, nHigh = 0;
    std::string strFirstLow, strFirstHigh;
    for (int trial = 0; trial < 400; trial++) {
        CUnitsView units(nullptr);
        const std::vector<Run4Post> v = Run4History(units, rng, 3 + (int)(rng() % 10), 100 * DAY + (int64_t)(rng() % DAY),
                                                    rng() % 2 ? 3 * DAY : 20 * DAY);
        if (v.empty())
            continue;
        for (int r = 0; r < 6; r++) {
            const uint32_t nDays = vDays[rng() % vDays.size()];
            const int64_t nNow = v.back().nTime + (int64_t)(rng() % (uint64_t)(40 * DAY));
            uint64_t nMaxBid = 0, nMaxAsk = 0;
            BOOST_REQUIRE(HouseRateWindowMax(units, 4, v.back().nHeight + 1, nNow, nDays, nMaxBid, nMaxAsk));
            uint64_t nWantBid, nWantAsk, nCapBid, nCapAsk;
            Run4OracleMax(v, nNow - (int64_t)nDays * DAY, nNow, nWantBid, nWantAsk);
            Run4OracleMax(v, ((int64_t)RateDayOf(nNow) - (int64_t)nDays) * DAY, nNow, nCapBid, nCapAsk);
            nChecks++;
            if ((nMaxBid < nWantBid || nMaxAsk < nWantAsk) && nLow++ == 0)
                strFirstLow = strprintf("trial %d: N=%u, now=%d: window max bid %u ask %u, but bid %u / ask %u was in "
                                        "effect within the last N days (%u postings, the last at %d)",
                                        trial, nDays, nNow, nMaxBid, nMaxAsk, nWantBid, nWantAsk, v.size(), v.back().nTime);
            if ((nMaxBid > nCapBid || nMaxAsk > nCapAsk) && nHigh++ == 0)
                strFirstHigh = strprintf("trial %d: N=%u, now=%d: window max bid %u ask %u exceeds the highest in effect "
                                         "since the start of day today-N (bid %u ask %u)",
                                         trial, nDays, nNow, nMaxBid, nMaxAsk, nCapBid, nCapAsk);
        }
    }
    BOOST_REQUIRE_GT(nChecks, 1000);
    BOOST_CHECK_MESSAGE(nLow == 0, strprintf("S1X-22: %d of %d window reads missed a rate in effect within the last N "
                                             "days. First: %s", nLow, nChecks, strFirstLow));
    BOOST_CHECK_MESSAGE(nHigh == 0, strprintf("S1X-22: %d of %d window reads counted a rate from before today-N. "
                                              "First: %s", nHigh, nChecks, strFirstHigh));
}

// S1X-40 (D-2026-11-20-2's promise, houserate.cpp and miner.cpp: a POST's place in its block doesn't matter): the bid at a
// swap's deadline read at height h is the same before and after a POST at h is applied, so the answer a swap op gets
// doesn't depend on whether the house's POST sits before or after it in the block. Master's shifted branch returned the
// fallback where the block-start record gave a posting.
BOOST_AUTO_TEST_CASE(s1x_40_bid_at_active_ignores_a_same_block_post)
{
    std::mt19937 rng(20261140);
    const uint64_t FALLBACK = 7;
    Consensus::GramParams gp;
    int nChecks = 0, nDiff = 0;
    std::string strFirst;
    for (int trial = 0; trial < 400; trial++) {
        CUnitsView units(nullptr);
        const std::vector<Run4Post> v = Run4History(units, rng, 1 + (int)(rng() % 6), 100 * DAY,
                                                    rng() % 2 ? DAY / 2 : 3 * DAY);
        if (v.empty())
            continue;
        // Deadlines T_f anywhere from a day before the first posting to two days after the last.
        std::vector<int64_t> vActive;
        for (int r = 0; r < 12; r++)
            vActive.push_back(v.front().nTime - DAY +
                              (int64_t)(rng() % (uint64_t)(v.back().nTime - v.front().nTime + 3 * DAY)));
        const uint32_t h = v.back().nHeight + 1 + (uint32_t)(rng() % 5);
        std::vector<uint64_t> vBefore;
        for (const int64_t a : vActive)
            vBefore.push_back(HouseBidAtActive(units, 4, a, FALLBACK, DAY, h));
        // The house's POST at h: a re-post, a cut or a small rise.
        const int64_t nMove = (int64_t)(rng() % 41) - 20;
        const uint64_t nBid = (uint64_t)std::max<int64_t>(1000, (int64_t)v.back().nBid + (int64_t)v.back().nBid * nMove / 100);
        const int64_t t = v.back().nTime + 1 + (int64_t)(rng() % (uint64_t)DAY);
        std::string strReject;
        if (!ApplyHouseRatePost(units, 4, nBid, nBid, h, t, gp, strReject, t))
            continue;
        for (size_t i = 0; i < vActive.size(); i++) {
            const uint64_t nAfter = HouseBidAtActive(units, 4, vActive[i], FALLBACK, DAY, h);
            nChecks++;
            if (nAfter != vBefore[i] && nDiff++ == 0)
                strFirst = strprintf("trial %d: %u postings (the last bid %u at %d, the one before %u), T_f %d, read at "
                                     "h=%u: %u before the POST at h, %u after it",
                                     trial, v.size(), v.back().nBid, v.back().nTime,
                                     v.size() > 1 ? v[v.size() - 2].nBid : (uint64_t)0, vActive[i], h, vBefore[i], nAfter);
        }
    }
    BOOST_REQUIRE_GT(nChecks, 1000);
    BOOST_CHECK_MESSAGE(nDiff == 0, strprintf("S1X-40: %d of %d reads at a POST's height changed when the POST was "
                                              "applied first. First: %s", nDiff, nChecks, strFirst));
}

// ===========================================================================
// testing (2026-12-02): S1X-59 (outside sample on v1.2.8; security 11-28: Low, upper end, consensus). A rate POST fills the replaced posting's day records (what ASK30 reads) through the clock day its block's
// transactions see, which is the PARENT's: ConnectBlock connects a block's transactions before AdvanceChainClock steps
// the clock to the block. When the POST sits in a block whose clock is k days past its parent's (the catch-up block
// after a stall; k = 1 at an ordinary midnight), the replaced posting is missing from the day records of the k days up
// to the block's own day, although it was the rate in effect until that block. These blocks follow ConnectBlock's order
// (the op at the parent's clock, then the clock steps), unlike H2Chain::Block. The fix (OPEN.md, security's wording):
// fill through the block's own clock day; consensus, so Michael's yes before it is built. The control (k = 0: the POST
// in a block of the same day) passes on master; k = 1, 2 and 10 FAIL on master 8ae5976e. The gate
// rate_catchup_day_roundtrip.sh shows the same on a real chain (median time past, BMM).
// ===========================================================================
namespace {
struct S59Chain : H2Chain {
    // One block in ConnectBlock's order: its op (if any) at the parent's clock, then the clock steps to nTime.
    std::string BlockAsConnect(int64_t nTime, const CMutableTransaction* pmtx)
    {
        const uint32_t nHeight = vHash.size() + 1;
        CUnitsView view(&db);
        CValidationState state;
        const bool fOk = !pmtx || ConnectIssuedTx(CTransaction(*pmtx), coins, view, (int)nHeight, state, OpPath::BLOCK);
        AdvanceChainClock(view, nHeight, nTime, Params().GetConsensus().GramAt(nHeight));
        std::map<UnitsKey, UnitsSlot> mapChange, mapBefore;
        view.GetChanges(mapChange, mapBefore);
        const uint256 hash = uint256S(strprintf("%x", 0x59000 + nHeight));
        BOOST_REQUIRE(SideDBTestAccess::WriteBlock(db, mapChange, mapBefore, hash));
        vHash.push_back(hash);
        return fOk ? std::string() : (state.GetRejectReason().empty() ? std::string("(refused)") : state.GetRejectReason());
    }
    CMutableTransaction PostBidAsk(const CKey& key, uint64_t nBid, uint64_t nAsk)
    {
        HouseRate r;
        r.nHouseID = H2_HOUSE;
        r.nKind = HOUSE_RATE_POST;
        r.nBid = nBid;
        r.nAsk = nAsk;
        r.nPrevSeq = RateSeq(false);
        CMutableTransaction mtx = H2RateTx(r, nSeq++);
        BOOST_REQUIRE(key.Sign(HouseRateSigHash(CTransaction(mtx)), r.vchRateSig));
        CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
        ss << r;
        mtx.vchHousePayload.assign(ss.begin(), ss.end());
        return mtx;
    }
    CChainClock Clock()
    {
        CUnitsView view(&db);
        CChainClock clock;
        BOOST_REQUIRE(GetChainClock(view, clock));
        return clock;
    }
    // ASK30 as the next block's checks read it: HouseRateMaxForChecks' body, without the unit tests' rate override.
    uint64_t Ask30()
    {
        CUnitsView view(&db);
        uint64_t nBid = 0, nAsk = 0;
        BOOST_REQUIRE(HouseRateWindowMax(view, H2_HOUSE, vHash.size() + 1, Clock().nMonoTime, 30, nBid, nAsk));
        return nAsk;
    }
};
} // namespace

BOOST_AUTO_TEST_CASE(s1x_59_a_post_in_a_catch_up_block_keeps_the_replaced_ask_through_its_own_day)
{
    const int64_t T0 = 300 * DAY + DAY / 2;   // midday: the setup blocks share day D0
    // k: the POST's block's clock is k days past its parent's. s: the 30-day window read later starts at day D0 + s
    // (s = k: the POST block's own day, the window's edge; and for k = 10 also s = 5, its middle).
    const std::pair<int, int> cases[] = {{0, 0}, {1, 1}, {2, 2}, {10, 10}, {10, 5}};
    for (const std::pair<int, int>& ks : cases) {
        const int k = ks.first, s = ks.second;
        S59Chain c;
        CKey keyA;
        keyA.MakeNewKey(true);
        BOOST_REQUIRE(c.BlockAsConnect(T0 - 1800, nullptr).empty());
        const CMutableTransaction setkey = c.SetKey(keyA);
        BOOST_REQUIRE(c.BlockAsConnect(T0 - 1200, &setkey).empty());
        const CMutableTransaction high = c.PostBidAsk(keyA, 100000, 102000);   // ask at the 2% spread's top
        BOOST_REQUIRE_EQUAL(c.BlockAsConnect(T0 - 600, &high), "");
        BOOST_REQUIRE(c.BlockAsConnect(T0, nullptr).empty());
        const uint32_t nD0 = RateDayOf(c.Clock().nMonoTime);
        BOOST_REQUIRE_EQUAL(nD0, RateDayOf(T0 - 1800));
        BOOST_REQUIRE_EQUAL(c.Ask30(), 102000u);
        // The POST of ask 100,000, in a block whose clock is k days past its parent's (T0).
        const CMutableTransaction low = c.PostBidAsk(keyA, 100000, 100000);
        BOOST_REQUIRE_EQUAL(c.BlockAsConnect(T0 + k * DAY + 600, &low), "");
        BOOST_REQUIRE_EQUAL(RateDayOf(c.Clock().nMonoTime), nD0 + k);
        BOOST_REQUIRE(c.BlockAsConnect(T0 + k * DAY + 1200, nullptr).empty());   // the low post in effect
        // Later, the window [D0 + s, D0 + s + 30]: the high ask was the rate in effect on day D0 + s (until the POST's
        // block, whose own day is D0 + k >= D0 + s), so ASK30 must still be 102,000.
        BOOST_REQUIRE(c.BlockAsConnect((int64_t)(nD0 + s + 30) * DAY + DAY / 2, nullptr).empty());
        BOOST_REQUIRE_EQUAL(RateDayOf(c.Clock().nMonoTime), nD0 + s + 30);
        const uint64_t nAsk30 = c.Ask30();
        BOOST_CHECK_MESSAGE(nAsk30 == 102000u,
                            strprintf("S1X-59 (POST block %d day(s) past its parent's clock, window from the POST's day "
                                      "%s): ASK30 is %u, want 102000 (the replaced ask was in effect until the POST's "
                                      "block, day D0+%d; its day records were filled only through the parent's day D0)",
                                      k, s == k ? "D0+k (its own day)" : strprintf("D0+%d", s), nAsk30, k));
    }
}

BOOST_AUTO_TEST_CASE(s1x_59_a_raised_ask_from_a_catch_up_block_enters_the_day_records_from_its_own_day)
{
    // The other end of the interval: a POST in a catch-up block is in effect from its own block's day (D0 + k), not
    // from its parent's (D0), so when the next POST replaces it, its ask is filled into the day records from D0 + k
    // only. Days D0 .. D0 + k - 1 keep the replaced rate's ask, and a window that ends before D0 + k never sees it.
    const int64_t T0 = 300 * DAY + DAY / 2;
    for (const int k : {0, 1, 3}) {
        S59Chain c;
        CKey keyA;
        keyA.MakeNewKey(true);
        BOOST_REQUIRE(c.BlockAsConnect(T0 - 1800, nullptr).empty());
        const CMutableTransaction setkey = c.SetKey(keyA);
        BOOST_REQUIRE(c.BlockAsConnect(T0 - 1200, &setkey).empty());
        const CMutableTransaction flat = c.PostBidAsk(keyA, 100000, 100000);
        BOOST_REQUIRE_EQUAL(c.BlockAsConnect(T0 - 600, &flat), "");
        BOOST_REQUIRE(c.BlockAsConnect(T0, nullptr).empty());
        const uint32_t nD0 = RateDayOf(c.Clock().nMonoTime);
        // The raise to ask 102,000 (bid unchanged), in a block whose clock is k days past its parent's (T0).
        const CMutableTransaction raise = c.PostBidAsk(keyA, 100000, 102000);
        BOOST_REQUIRE_EQUAL(c.BlockAsConnect(T0 + k * DAY + 600, &raise), "");
        BOOST_REQUIRE_EQUAL(RateDayOf(c.Clock().nMonoTime), nD0 + k);
        BOOST_REQUIRE(c.BlockAsConnect(T0 + k * DAY + 1200, nullptr).empty());
        // Back to ask 100,000 in an ordinary block the same day: the raise's day records are written now.
        const CMutableTransaction back = c.PostBidAsk(keyA, 100000, 100000);
        BOOST_REQUIRE_EQUAL(c.BlockAsConnect(T0 + k * DAY + 1800, &back), "");
        BOOST_REQUIRE_EQUAL(RateDayOf(c.Clock().nMonoTime), nD0 + k);
        BOOST_REQUIRE(c.BlockAsConnect(T0 + k * DAY + 2400, nullptr).empty());
        CUnitsView view(&c.db);
        for (uint32_t d = nD0; d <= nD0 + k; d++) {
            CRateDay day;
            BOOST_REQUIRE_MESSAGE(view.Get(RateDayKey(H2_HOUSE, d), day),
                                  strprintf("k=%d: no record for day D0+%u", k, d - nD0));
            const uint64_t nWant = d < nD0 + k ? 100000u : 102000u;
            BOOST_CHECK_MESSAGE(day.nMaxAsk == nWant,
                                strprintf("S1X-59 start day (raise in a block %d day(s) past its parent's clock): day "
                                          "D0+%u holds ask %u, want %u (the raise was in effect from day D0+%d)",
                                          k, d - nD0, day.nMaxAsk, nWant, k));
        }
        // A window that ends on the parent's day (read at the tip, which holds the later ask) excludes the raise;
        // the window that reaches D0 + k counts it.
        const uint32_t nNext = c.vHash.size() + 1;
        uint64_t nBid = 0, nAsk = 0;
        BOOST_REQUIRE(HouseRateWindowMax(view, H2_HOUSE, nNext, T0, 3, nBid, nAsk));
        BOOST_CHECK_EQUAL(nAsk, k == 0 ? 102000u : 100000u);
        BOOST_CHECK_EQUAL(c.Ask30(), 102000u);
    }
}

// GU-1 piece 3 (D-2026-12-23-3): a charter entry may name a FreeBank gold or USD token by its id, from the switch.
static std::string CharterShapeReason(const HouseCharter& ch)
{
    CMutableTransaction mtx;
    mtx.nVersion = TRANSACTION_HOUSE_VERSION;
    mtx.nHouseOp = HOUSE_OP_CHARTER;
    mtx.vin.resize(1);
    mtx.vin[0].prevout = COutPoint(uint256S("01"), 0);
    mtx.vout.resize(1);
    mtx.vout[0].nValue = 1000;
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << ch;
    mtx.vchHousePayload.assign(ss.begin(), ss.end());
    CValidationState state;
    CheckHouseTransactionShape(CTransaction(mtx), state);
    return state.GetRejectReason();
}

BOOST_AUTO_TEST_CASE(gu3_native_charter_entries)
{
    Consensus::GramParams gp;
    CUnitsView units(nullptr);
    std::string strReject;
    const int64_t t0 = 200 * DAY;
    const int nBefore = Params().GetConsensus().nNativeTokenHeight;
    // Three FreeBank tokens: gold, USD and general.
    const uint256 gold = uint256S("a1"), usd = uint256S("a2"), gen = uint256S("a3"), lp = uint256S("a4");
    for (const auto& k : std::vector<std::pair<uint256, uint8_t>>{{gold, ISSUED_KIND_GOLD_MG}, {usd, ISSUED_KIND_USD_CENTS},
                                                                 {gen, ISSUED_KIND_GENERAL}, {lp, ISSUED_KIND_POOL_LP}}) {
        CIssuedToken t;
        t.tokenID = k.first;
        t.nKind = k.second;
        units.Put(IssuedTokenKey(k.first), t);
    }
    const auto fnNative = [](const uint256& id) {
        HouseCharter ch;
        ch.nHouseID = 5;
        ch.nKind = HOUSE_CHARTER_ADD;
        ch.nChainID = CHARTER_CHAIN_NATIVE;
        ch.vchContract.assign(id.begin(), id.end());
        ch.nRelated = HOUSE_RELATED_NO;
        ch.vApproverIndex = {0};
        ch.vApproverSig = {std::vector<unsigned char>(71, 0x30)};
        return ch;
    };

    // Shape: 32 bytes, nothing declared for the amount (the kind fixes it); an Ethereum entry as before.
    HouseCharter a = fnNative(gold);
    BOOST_CHECK_EQUAL(CharterShapeReason(a), "");
    HouseCharter b = a;
    b.vchContract.resize(20);
    BOOST_CHECK_EQUAL(CharterShapeReason(b), "bad-house-charter-add");
    b = a;
    b.nGramsNum = 1;
    b.nGramsDen = 1;
    BOOST_CHECK_EQUAL(CharterShapeReason(b), "bad-house-charter-add");
    b = a;
    b.nDecimals = 3;
    BOOST_CHECK_EQUAL(CharterShapeReason(b), "bad-house-charter-add");
    b = a;
    b.vchContract.assign(32, 0);
    BOOST_CHECK_EQUAL(CharterShapeReason(b), "bad-house-charter-add");
    HouseCharter eth = a;
    eth.nChainID = 1;
    eth.vchContract.assign(20, 0x45);
    eth.nDecimals = 18;
    eth.nGramsNum = 311034768;
    eth.nGramsDen = 10000000;
    BOOST_CHECK_EQUAL(CharterShapeReason(eth), "");
    eth.vchContract.resize(32, 0x45);   // an Ethereum contract is 20 bytes
    BOOST_CHECK_EQUAL(CharterShapeReason(eth), "bad-house-charter-add");
    HouseCharter remShape = a;
    remShape.nKind = HOUSE_CHARTER_REMOVE;
    remShape.nRelated = 0;
    BOOST_CHECK_EQUAL(CharterShapeReason(remShape), "");
    remShape.vchContract.resize(20);
    BOOST_CHECK_EQUAL(CharterShapeReason(remShape), "bad-house-charter-index-op");

    // Before the switch: refused.
    BOOST_CHECK(!ApplyHouseCharter(units, a, 10, CharterClock(t0), gp, strReject));
    BOOST_CHECK_EQUAL(strReject, "bad-house-charter-not-yet");
    UpdateNativeTokenHeight(0);

    // Gold and USD tokens only, and only tokens that exist.
    BOOST_CHECK(!ApplyHouseCharter(units, fnNative(gen), 10, CharterClock(t0), gp, strReject));
    BOOST_CHECK_EQUAL(strReject, "bad-house-charter-native-kind");
    BOOST_CHECK(!ApplyHouseCharter(units, fnNative(lp), 10, CharterClock(t0), gp, strReject));
    BOOST_CHECK_EQUAL(strReject, "bad-house-charter-native-kind");
    BOOST_CHECK(!ApplyHouseCharter(units, fnNative(uint256S("b9")), 10, CharterClock(t0), gp, strReject));
    BOOST_CHECK_EQUAL(strReject, "bad-house-charter-native-token");
    BOOST_CHECK(ApplyHouseCharter(units, a, 10, CharterClock(t0), gp, strReject));
    BOOST_CHECK(!ApplyHouseCharter(units, a, 11, CharterClock(t0 + 60), gp, strReject));
    BOOST_CHECK_EQUAL(strReject, "bad-house-charter-duplicate");
    BOOST_CHECK(ApplyHouseCharter(units, fnNative(usd), 12, CharterClock(t0 + 120), gp, strReject));
    CHouseCharter charter;
    BOOST_REQUIRE(units.Get(HouseCharterKey(5), charter));
    BOOST_REQUIRE_EQUAL(charter.vToken.size(), 2u);
    BOOST_CHECK_EQUAL(charter.vToken[0].nChainID, CHARTER_CHAIN_NATIVE);
    BOOST_CHECK(uint256(charter.vToken[0].vchContract) == gold);
    BOOST_CHECK_EQUAL(charter.vToken[0].nGramsNum, 0u);
    BOOST_CHECK_EQUAL(charter.vToken[0].nAddedTime, t0);

    // The swap's lookup names an Ethereum chain (never 0), so it never finds a native entry.
    CCharterToken tok;
    BOOST_CHECK(!HouseCharterTokenAt(units, 5, 1, a.vchContract, CharterClock(t0 + 120), tok));

    // Native entries count towards the eight, and REMOVE / RELATED name them by their id.
    for (int i = 0; i < 6; i++) {
        HouseCharter e = eth;
        e.vchContract.assign(20, 0x50 + i);
        BOOST_CHECK_MESSAGE(ApplyHouseCharter(units, e, 13 + i, CharterClock(t0 + 180 + i), gp, strReject), strReject);
    }
    HouseCharter ninth = eth;
    ninth.vchContract.assign(20, 0x70);
    BOOST_CHECK(!ApplyHouseCharter(units, ninth, 20, CharterClock(t0 + 300), gp, strReject));
    BOOST_CHECK_EQUAL(strReject, "bad-house-charter-full");
    HouseCharter rem = a;
    rem.nKind = HOUSE_CHARTER_REMOVE;
    rem.nRelated = 0;
    rem.nIndex = 1;   // index 1 is the USD entry
    BOOST_CHECK(!ApplyHouseCharter(units, rem, 21, CharterClock(t0 + 360), gp, strReject));
    BOOST_CHECK_EQUAL(strReject, "bad-house-charter-mismatch");
    rem.nIndex = 0;
    BOOST_CHECK(ApplyHouseCharter(units, rem, 22, CharterClock(t0 + 420), gp, strReject));
    BOOST_REQUIRE(units.Get(HouseCharterKey(5), charter));
    BOOST_CHECK_EQUAL(charter.vToken[0].nRemoveAt, t0 + 420 + (int64_t)gp.nCharterRemovalSecs);
    HouseCharter rel = fnNative(usd);
    rel.nKind = HOUSE_CHARTER_RELATED;
    rel.nIndex = 1;
    rel.nRelated = HOUSE_RELATED_YES;
    BOOST_CHECK(ApplyHouseCharter(units, rel, 23, CharterClock(t0 + 480), gp, strReject));
    BOOST_REQUIRE(units.Get(HouseCharterKey(5), charter));
    BOOST_CHECK_EQUAL(charter.vToken[1].nRelated, HOUSE_RELATED_YES);

    UpdateNativeTokenHeight(nBefore);
}

// Design's 12-23 answers (D-2026-12-23-3): a native entry's burn minimum is capped; keep-one-entry counts gold only.
BOOST_AUTO_TEST_CASE(gu3b_charter_burnmin_cap_and_gold_keep_one)
{
    Consensus::GramParams gp;
    CUnitsView units(nullptr);
    std::string strReject;
    const int64_t t0 = 200 * DAY;
    struct SwitchOn {   // NativeSwitchGuard is declared further down, with piece 4's tests
        const int nBefore = Params().GetConsensus().nNativeTokenHeight;
        SwitchOn() { UpdateNativeTokenHeight(0); }
        ~SwitchOn() { UpdateNativeTokenHeight(nBefore); }
    } sw;
    const auto fnToken = [&](const uint256& id, uint8_t nKind, uint64_t nBurnMin) {
        CIssuedToken t;
        t.tokenID = id;
        t.nKind = nKind;
        t.nBurnMinUnits = nBurnMin;
        units.Put(IssuedTokenKey(id), t);
    };
    const auto fnAdd = [](uint32_t nHouse, uint64_t nChain, const std::vector<unsigned char>& vch) {
        HouseCharter ch;
        ch.nHouseID = nHouse;
        ch.nKind = HOUSE_CHARTER_ADD;
        ch.nChainID = nChain;
        ch.vchContract = vch;
        ch.nRelated = HOUSE_RELATED_NO;
        if (nChain != CHARTER_CHAIN_NATIVE) {
            ch.nDecimals = 18;
            ch.nGramsNum = 311034768;
            ch.nGramsDen = 10000000;
        }
        return ch;
    };
    const auto fnId = [](const uint256& id) { return std::vector<unsigned char>(id.begin(), id.end()); };
    const auto fnRemove = [](HouseCharter ch, uint32_t nIndex) {
        ch.nKind = HOUSE_CHARTER_REMOVE;
        ch.nRelated = 0;
        ch.nIndex = nIndex;
        return ch;
    };

    // The cap: gold 10,000 mg, USD 100,000 cents, inclusive.
    const uint256 g1 = uint256S("c1"), g2 = uint256S("c2"), u1 = uint256S("c3"), u2 = uint256S("c4");
    fnToken(g1, ISSUED_KIND_GOLD_MG, ISSUED_CHARTER_BURN_MIN_CAP_GOLD_MG);
    fnToken(g2, ISSUED_KIND_GOLD_MG, ISSUED_CHARTER_BURN_MIN_CAP_GOLD_MG + 1);
    fnToken(u1, ISSUED_KIND_USD_CENTS, ISSUED_CHARTER_BURN_MIN_CAP_USD_CENTS);
    fnToken(u2, ISSUED_KIND_USD_CENTS, ISSUED_CHARTER_BURN_MIN_CAP_USD_CENTS + 1);
    BOOST_CHECK(!ApplyHouseCharter(units, fnAdd(6, CHARTER_CHAIN_NATIVE, fnId(g2)), 10, CharterClock(t0), gp, strReject));
    BOOST_CHECK_EQUAL(strReject, "bad-house-charter-native-burnmin");
    BOOST_CHECK(!ApplyHouseCharter(units, fnAdd(6, CHARTER_CHAIN_NATIVE, fnId(u2)), 10, CharterClock(t0), gp, strReject));
    BOOST_CHECK_EQUAL(strReject, "bad-house-charter-native-burnmin");
    const HouseCharter addG1 = fnAdd(6, CHARTER_CHAIN_NATIVE, fnId(g1)), addU1 = fnAdd(6, CHARTER_CHAIN_NATIVE, fnId(u1));
    BOOST_CHECK_MESSAGE(ApplyHouseCharter(units, addG1, 10, CharterClock(t0), gp, strReject), strReject);
    BOOST_CHECK_MESSAGE(ApplyHouseCharter(units, addU1, 11, CharterClock(t0 + 60), gp, strReject), strReject);

    // House 6 holds [gold g1, USD u1]: the USD entry doesn't let it drop its last gold entry; the USD entry may go.
    BOOST_CHECK(!ApplyHouseCharter(units, fnRemove(addG1, 0), 12, CharterClock(t0 + 120), gp, strReject));
    BOOST_CHECK_EQUAL(strReject, "bad-house-charter-last");
    // An Ethereum entry counts as gold: then g1 may go.
    const HouseCharter addEth = fnAdd(6, 1, std::vector<unsigned char>(20, 0x45));
    BOOST_CHECK_MESSAGE(ApplyHouseCharter(units, addEth, 13, CharterClock(t0 + 180), gp, strReject), strReject);
    BOOST_CHECK_MESSAGE(ApplyHouseCharter(units, fnRemove(addG1, 0), 14, CharterClock(t0 + 240), gp, strReject), strReject);
    // ...and then the Ethereum entry is the last gold entry (g1 is leaving).
    BOOST_CHECK(!ApplyHouseCharter(units, fnRemove(addEth, 2), 15, CharterClock(t0 + 300), gp, strReject));
    BOOST_CHECK_EQUAL(strReject, "bad-house-charter-last");
    BOOST_CHECK_MESSAGE(ApplyHouseCharter(units, fnRemove(addU1, 1), 16, CharterClock(t0 + 360), gp, strReject), strReject);

    // House 7 holds one USD entry and no gold: it may remove it.
    const HouseCharter addU7 = fnAdd(7, CHARTER_CHAIN_NATIVE, fnId(u1));
    BOOST_CHECK_MESSAGE(ApplyHouseCharter(units, addU7, 17, CharterClock(t0 + 420), gp, strReject), strReject);
    BOOST_CHECK_MESSAGE(ApplyHouseCharter(units, fnRemove(addU7, 0), 18, CharterClock(t0 + 480), gp, strReject), strReject);

    // Ethereum entries only: the old rule (the last one stays).
    const HouseCharter addE8 = fnAdd(8, 1, std::vector<unsigned char>(20, 0x46));
    BOOST_CHECK_MESSAGE(ApplyHouseCharter(units, addE8, 19, CharterClock(t0 + 540), gp, strReject), strReject);
    BOOST_CHECK(!ApplyHouseCharter(units, fnRemove(addE8, 0), 20, CharterClock(t0 + 600), gp, strReject));
    BOOST_CHECK_EQUAL(strReject, "bad-house-charter-last");
}

// ===========================================================================
// GU-1 piece 4 (D-2026-12-23-3, design M): a house posts a USD bid and ask in cents per gram beside its ECX rate,
// from the gold and USD switch. The USD series meets the same rules (spread, rise cap, restore, day records) under its
// own keys; a POST_USD writes both or neither.
// ===========================================================================
namespace {
struct NativeSwitchGuard {
    const int nBefore;
    explicit NativeSwitchGuard(int nHeight) : nBefore(Params().GetConsensus().nNativeTokenHeight)
    {
        UpdateNativeTokenHeight(nHeight);
    }
    ~NativeSwitchGuard() { UpdateNativeTokenHeight(nBefore); }
};

uint64_t GuBidAt(H2Chain& c, uint32_t nHeight, uint8_t nSeries)
{
    CUnitsView v(&c.db);
    uint64_t nBid = 0, nAsk = 0;
    return HouseRateAt(v, H2_HOUSE, nHeight, nBid, nAsk, nSeries) ? nBid : 0;
}

// The house's rate records, both series (current rates, day records, the post count).
std::vector<std::pair<UnitsKey, UnitsValue>> GuRateRows(H2Chain& c)
{
    std::vector<std::pair<UnitsKey, UnitsValue>> v;
    for (unsigned char ch : {UNITS_HOUSE_RATE, UNITS_HOUSE_RATE_USD, UNITS_RATE_DAY, UNITS_RATE_DAY_USD,
                             UNITS_RATE_POST_SEQ}) {
        const auto rows = c.db.Scan(UnitsKey(ch), UnitsKey(ch), SIZE_MAX);
        v.insert(v.end(), rows.begin(), rows.end());
    }
    return v;
}
} // namespace

BOOST_AUTO_TEST_CASE(gu4_usd_rate_payload_shape)
{
    CMutableTransaction mtx;
    mtx.nVersion = TRANSACTION_HOUSE_VERSION;
    mtx.nHouseOp = HOUSE_OP_RATE;
    mtx.vin.resize(1);
    mtx.vin[0].prevout = COutPoint(uint256S("01"), 0);
    mtx.vout.resize(1);
    mtx.vout[0].nValue = 1000;
    auto fnShape = [&](const HouseRate& r) {
        CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
        ss << r;
        mtx.vchHousePayload.assign(ss.begin(), ss.end());
        CValidationState state;
        return CheckHouseTransactionShape(CTransaction(mtx), state) ? std::string() : state.GetRejectReason();
    };
    HouseRate r;
    r.nHouseID = 4;
    r.nKind = HOUSE_RATE_POST;
    r.nBid = r.nAsk = 100000;
    r.vchRateSig.assign(71, 0x30);
    CDataStream ssPost(SER_NETWORK, PROTOCOL_VERSION);
    ssPost << r;
    r.nUsdBid = r.nUsdAsk = 7500;   // a plain POST doesn't carry them: the same bytes as before
    CDataStream ssPostUsd(SER_NETWORK, PROTOCOL_VERSION);
    ssPostUsd << r;
    BOOST_CHECK(ssPost.str() == ssPostUsd.str());

    r.nKind = HOUSE_RATE_POST_USD;
    BOOST_CHECK_EQUAL(fnShape(r), "");
    CDataStream ssUsd(SER_NETWORK, PROTOCOL_VERSION);
    ssUsd << r;
    BOOST_CHECK_EQUAL(ssUsd.size(), ssPost.size() + 16);   // the two USD fields follow the kind
    HouseRate back;
    ssUsd >> back;
    BOOST_CHECK_EQUAL(back.nUsdBid, 7500U);
    BOOST_CHECK_EQUAL(back.nUsdAsk, 7500U);

    r.nUsdBid = 0;
    BOOST_CHECK_EQUAL(fnShape(r), "bad-house-rate-post");
    r.nUsdBid = 7600;   // ask below bid
    BOOST_CHECK_EQUAL(fnShape(r), "bad-house-rate-post");
    r.nUsdBid = 7500;
    r.nKind = 3;   // no such kind
    BOOST_CHECK_EQUAL(fnShape(r), "bad-house-rate-kind");
}

BOOST_AUTO_TEST_CASE(gu4_for_checks_readers_keep_the_series)
{
    // Each ...ForChecks reader reads the series it is asked for, the test override off: a USD read must never return
    // the ECX rate (sats per gram) as cents per gram.
    struct OverrideOff {   // the test setup sets the ECX override (1000): read the records instead
        const uint64_t nPrev = g_nHouseRateTestOverride;
        OverrideOff() { g_nHouseRateTestOverride = 0; }
        ~OverrideOff() { g_nHouseRateTestOverride = nPrev; }
    } off;
    CUnitsView units(nullptr);
    const ReadViewScope scope(&units, &units);
    CChainClock clock;
    clock.nHeight = 9;
    clock.nMonoTime = 5000;
    clock.nActiveTime = 5000;
    units.Put(ChainClockKey(), clock);
    CHouseRate ecx;
    ecx.nBid = 90000;
    ecx.nAsk = 100000;
    ecx.nPostHeight = 1;
    ecx.nPostTime = 100;
    units.Put(HouseRateKey(7, RATE_SERIES_ECX), ecx);
    CHouseRate usd;
    usd.nBid = 7000;
    usd.nAsk = 7500;
    usd.nPostHeight = 1;
    usd.nPostTime = 100;
    units.Put(HouseRateKey(7, RATE_SERIES_USD), usd);
    uint64_t nBid = 0, nAsk = 0;
    BOOST_CHECK(HouseRateForChecks(ReadView::SoFar, 7, 10, nBid, nAsk, RATE_SERIES_USD));
    BOOST_CHECK_EQUAL(nBid, 7000U);
    BOOST_CHECK_EQUAL(nAsk, 7500U);
    BOOST_CHECK(HouseRateForChecks(ReadView::SoFar, 7, 10, nBid, nAsk));
    BOOST_CHECK_EQUAL(nBid, 90000U);
    BOOST_CHECK_EQUAL(nAsk, 100000U);
    BOOST_CHECK(HouseRateMaxForChecks(ReadView::SoFar, 7, 10, 30, nBid, nAsk, RATE_SERIES_USD));
    BOOST_CHECK_EQUAL(nBid, 7000U);
    BOOST_CHECK_EQUAL(nAsk, 7500U);
    BOOST_CHECK(HouseRateMaxForChecks(ReadView::SoFar, 7, 10, 30, nBid, nAsk));
    BOOST_CHECK_EQUAL(nBid, 90000U);
    BOOST_CHECK_EQUAL(nAsk, 100000U);
}

BOOST_AUTO_TEST_CASE(gu4_house_usd_rate)
{
    CKey keyA, keyB;
    keyA.MakeNewKey(true);
    keyB.MakeNewKey(true);
    const uint32_t nSpread = Params().GetConsensus().GramAt(1).nRateSpreadBps;

    {   // before the switch: refused, and neither rate is written
        NativeSwitchGuard sw(Consensus::NATIVE_TOKEN_HEIGHT_NEVER);
        H2Chain c;
        BOOST_REQUIRE(c.Block(H2_T0 - 600, c.SetKey(keyA)).empty());
        BOOST_CHECK_EQUAL(c.Block(H2_T0, c.PostUsd(keyA, 100000, 7500)), "bad-house-rate-not-yet");
        CUnitsView v(&c.db);
        BOOST_CHECK(!v.Have(HouseRateKey(H2_HOUSE)));
        BOOST_CHECK(!v.Have(HouseRateKey(H2_HOUSE, RATE_SERIES_USD)));
    }
    NativeSwitchGuard sw(0);
    {   // from the switch: both rates, each from the next block; a plain POST leaves the USD rate alone
        H2Chain c;
        BOOST_REQUIRE(c.Block(H2_T0 - 600, c.SetKey(keyA)).empty());       // height 1
        BOOST_CHECK_EQUAL(c.Block(H2_T0, c.PostUsd(keyA, 100000, 7500)), "");   // height 2
        BOOST_CHECK_EQUAL(GuBidAt(c, 2, RATE_SERIES_USD), 0U);             // not in its own block
        BOOST_CHECK_EQUAL(GuBidAt(c, 3, RATE_SERIES_USD), 7500U);
        BOOST_CHECK_EQUAL(GuBidAt(c, 3, RATE_SERIES_ECX), 100000U);
        BOOST_CHECK_EQUAL(c.Block(H2_T0 + DAY, c.Post(keyA, 110000)), "");   // height 3
        BOOST_CHECK_EQUAL(GuBidAt(c, 4, RATE_SERIES_USD), 7500U);
        BOOST_CHECK_EQUAL(GuBidAt(c, 4, RATE_SERIES_ECX), 110000U);
    }
    {   // each series has its own rise cap and spread; a refusal in either writes neither
        H2Chain c;
        BOOST_REQUIRE(c.Block(H2_T0 - 600, c.SetKey(keyA)).empty());
        BOOST_REQUIRE(c.Block(H2_T0, c.PostUsd(keyA, 100000, 7500)).empty());
        const auto vRows = GuRateRows(c);
        const int64_t t = H2_T0 + 10 * DAY;
        BOOST_CHECK_EQUAL(c.Block(t, c.PostUsd(keyA, 100000, 9750)), "bad-house-rate-usd-rise");   // USD +30%
        BOOST_CHECK_EQUAL(c.Block(t + 600, c.PostUsd(keyA, 130000, 7500)), "bad-house-rate-rise");   // ECX +30%
        const uint64_t nWide = 7500 + 7500 * (uint64_t)nSpread / 10000 + 1;
        BOOST_CHECK_EQUAL(c.Block(t + 1200, c.PostUsd(keyA, 100000, 7500, nWide)), "bad-house-rate-usd-spread");
        BOOST_CHECK_MESSAGE(GuRateRows(c) == vRows, "a refused POST_USD wrote a rate record");
        BOOST_CHECK_EQUAL(c.Block(t + 1800, c.PostUsd(keyA, 125000, 9375)), "");   // both +25%: in bound
        BOOST_CHECK_EQUAL(GuBidAt(c, c.vHash.size() + 1, RATE_SERIES_USD), 9375U);
        BOOST_CHECK_EQUAL(GuBidAt(c, c.vHash.size() + 1, RATE_SERIES_ECX), 125000U);
    }
    {   // a partners' SETKEY arms the USD restore too: up to the USD 30-day high, never above
        H2Chain c;
        BOOST_REQUIRE(c.Block(H2_T0 - 600, c.SetKey(keyA)).empty());
        BOOST_REQUIRE(c.Block(H2_T0, c.PostUsd(keyA, 100000, 7500)).empty());
        BOOST_REQUIRE(c.Block(H2_T0 + 10 * DAY, c.PostUsd(keyA, 100000, 1)).empty());   // the thief's USD cut
        BOOST_REQUIRE(c.Block(H2_TKEY, c.SetKey(keyB)).empty());
        BOOST_CHECK_EQUAL(c.Block(H2_TKEY + 600, c.PostUsd(keyB, 100000, 7501)), "bad-house-rate-usd-rise");
        BOOST_CHECK_EQUAL(c.Block(H2_TKEY + 1200, c.PostUsd(keyB, 100000, 7500)), "");
        BOOST_CHECK_EQUAL(GuBidAt(c, c.vHash.size() + 1, RATE_SERIES_USD), 7500U);
    }
    {   // without a SETKEY the cut stands: the USD rate climbs back 25% at a time
        H2Chain c;
        BOOST_REQUIRE(c.Block(H2_T0 - 600, c.SetKey(keyA)).empty());
        BOOST_REQUIRE(c.Block(H2_T0, c.PostUsd(keyA, 100000, 7500)).empty());
        BOOST_REQUIRE(c.Block(H2_T0 + 10 * DAY, c.PostUsd(keyA, 100000, 1000)).empty());
        BOOST_CHECK_EQUAL(c.Block(H2_TKEY, c.PostUsd(keyA, 100000, 7500)), "bad-house-rate-usd-rise");
        BOOST_CHECK_EQUAL(c.Block(H2_TKEY + 600, c.PostUsd(keyA, 100000, 1250)), "");
    }
    {   // undo: a POST_USD disconnected leaves the units state byte-exact
        H2Chain c;
        BOOST_REQUIRE(c.Block(H2_T0 - 600, c.SetKey(keyA)).empty());
        BOOST_REQUIRE(c.Block(H2_T0, c.PostUsd(keyA, 100000, 7500)).empty());
        const auto vBefore = c.db.Scan(UnitsKey(), UnitsKey(), SIZE_MAX);
        BOOST_REQUIRE(c.Block(H2_T0 + 3 * DAY, c.PostUsd(keyA, 110000, 8000)).empty());
        BOOST_CHECK(c.db.Scan(UnitsKey(), UnitsKey(), SIZE_MAX) != vBefore);
        c.Undo();
        BOOST_CHECK_MESSAGE(c.db.Scan(UnitsKey(), UnitsKey(), SIZE_MAX) == vBefore,
                            "a POST_USD disconnected left the units DB changed");
    }
}

// ===========================================================================
// D-2026-12-23-9, the pricing half: from the gold and USD switch a demand at height h records ('B' for ECX, 'J' for
// USD) the house's highest bid in effect at any height in [h - 11, h], W = 12.
// A posting at p is in effect from p + 1, so the window holds the bid in effect at h - 11 and every posting with
// h - 11 <= p < h; each posting leaves it on its own. The rate record keeps the earlier postings the window can reach.
// ===========================================================================
namespace {
const uint32_t WIN_HOUSE = 11;
const int64_t WIN_T0 = 500 * DAY;

// A posting of nBid (= ask) at block h, ten minutes a block (the rise cap runs on that clock).
void WinPost(CUnitsView& u, uint32_t h, uint64_t nBid, uint8_t nSeries = RATE_SERIES_ECX)
{
    Consensus::GramParams gp;
    std::string strReject;
    BOOST_REQUIRE_MESSAGE(ApplyHouseRatePost(u, WIN_HOUSE, nBid, nBid, h, WIN_T0 + 600 * (int64_t)h, gp, strReject, -1,
                                             nSeries), strReject);
}
// What a demand on the house at block h records: 'B' (ECX) or 'J' (USD), 0 = nothing recorded.
uint64_t WinDemand(CUnitsView& u, uint32_t h, uint8_t nSeries = RATE_SERIES_ECX)
{
    uint64_t n = 0;
    if (nSeries == RATE_SERIES_USD) {
        RecordDemandUsdBid(u, WIN_HOUSE, h);
        u.Get(DemandUsdBidKey(WIN_HOUSE, h), n);
    } else {
        RecordDemandBid(u, WIN_HOUSE, h);
        u.Get(DemandBidKey(WIN_HOUSE, h), n);
    }
    return n;
}
uint64_t WinHigh(const CUnitsView& u, uint32_t h, uint8_t nSeries = RATE_SERIES_ECX)
{
    uint64_t n = 0;
    return HouseBidWindowHigh(u, WIN_HOUSE, h, n, nSeries) ? n : 0;
}
CHouseRate WinRecord(const CUnitsView& u, uint8_t nSeries = RATE_SERIES_ECX)
{
    CHouseRate r;
    BOOST_REQUIRE(u.Get(HouseRateKey(WIN_HOUSE, nSeries), r));
    return r;
}
} // namespace

BOOST_AUTO_TEST_CASE(gu_win_constant)
{
    BOOST_CHECK_EQUAL(DEMAND_PRICE_WINDOW_BLOCKS, 12U);   // D-2026-12-23-9: W = 12
}

BOOST_AUTO_TEST_CASE(gu_win_cut_just_before_a_demand)
{
    NativeSwitchGuard sw(0);
    CUnitsView u(nullptr);
    WinPost(u, 100, 1000);
    WinPost(u, 101, 10);                        // the cut, one block later
    uint64_t nBid = 0, nAsk = 0;
    BOOST_REQUIRE(HouseRateAt(u, WIN_HOUSE, 102, nBid, nAsk));
    BOOST_CHECK_EQUAL(nBid, 10U);               // the bid in effect at the demand's block is the cut ...
    BOOST_CHECK_EQUAL(WinDemand(u, 102), 1000U);   // ... the demand is priced at the window's high
    // A demand in the block of the house's first posting has no bid in effect anywhere in its window: no record.
    CUnitsView u2(nullptr);
    WinPost(u2, 100, 1000);
    BOOST_CHECK_EQUAL(WinDemand(u2, 100), 0U);
    BOOST_CHECK_EQUAL(WinDemand(u2, 101), 1000U);
}

BOOST_AUTO_TEST_CASE(gu_win_a_high_expires_on_its_own)
{
    NativeSwitchGuard sw(0);
    {   // 1000 posted at p is in effect only at p + 1 (10 posted at p + 1 takes over from p + 2). A window [h - 11, h]
        // holds p + 1 while h <= p + 12: the last demand priced at 1000 is at p + 12, the first at 10 at p + 13.
        const uint32_t p = 200;
        CUnitsView u(nullptr);
        WinPost(u, p, 1000);
        WinPost(u, p + 1, 10);
        BOOST_CHECK_EQUAL(WinDemand(u, p + 1), 1000U);   // the cut's own block: 1000 is still the bid in effect
        BOOST_CHECK_EQUAL(WinDemand(u, p + 2), 1000U);
        BOOST_CHECK_EQUAL(WinDemand(u, p + 11), 1000U);
        BOOST_CHECK_EQUAL(WinDemand(u, p + 12), 1000U);   // the boundary: p + 1 = h - 11
        BOOST_CHECK_EQUAL(WinDemand(u, p + 13), 10U);     // one past it: the 1000 left the window
        BOOST_CHECK_EQUAL(WinDemand(u, p + 14), 10U);
        BOOST_CHECK_EQUAL(WinDemand(u, p + 100), 10U);
    }
    {   // A high in effect for a long time: 1000 posted at 300, 900 at 400. 1000 is in effect through 400, so the window
        // holds it while h - 11 <= 400; the bid in effect at a window's first height comes from the posting before it.
        CUnitsView u(nullptr);
        WinPost(u, 300, 1000);
        WinPost(u, 400, 900);
        BOOST_CHECK_EQUAL(WinRecord(u).vEarlierPost.size(), 1U);   // 300 is the latest at or before 400 - W: kept
        BOOST_CHECK_EQUAL(WinDemand(u, 401), 1000U);
        BOOST_CHECK_EQUAL(WinDemand(u, 411), 1000U);   // h - 11 = 400: 1000 was in effect there
        BOOST_CHECK_EQUAL(WinDemand(u, 412), 900U);    // h - 11 = 401: 900 from then on
    }
}

BOOST_AUTO_TEST_CASE(gu_win_small_falls_keep_no_guard_alive)
{
    // One posting a block, each 10 below the last (1000, 990, 980, ...), and a demand in each block after its posting.
    // A demand at q + i is priced at the bid in effect at q + i - 11, the posting of q + i - 12: the highest still in the
    // window, which falls with the postings; never the first 1000 kept alive by the falls after it.
    NativeSwitchGuard sw(0);
    CUnitsView u(nullptr);
    const uint32_t q = 1000;
    for (uint32_t i = 0; i <= 40; i++) {
        const uint32_t h = q + i;
        const uint64_t nBefore = WinHigh(u, h);   // read before the block's posting ...
        WinPost(u, h, 1000 - 10 * i);
        BOOST_CHECK_EQUAL(WinHigh(u, h), nBefore);   // ... and after it: the same (it counts from h + 1)
        const uint64_t nWant = i == 0 ? 0 : 1000 - 10 * (i > 12 ? i - 12 : 0);
        BOOST_CHECK_EQUAL(WinDemand(u, h), nWant);
    }
    BOOST_CHECK_EQUAL(WinDemand(u, q + 41), 710U);   // the posting of q + 29, in effect at q + 30 = h - 11
}

BOOST_AUTO_TEST_CASE(gu_win_a_rise_inside_the_window_counts)
{
    NativeSwitchGuard sw(0);
    CUnitsView u(nullptr);
    const uint32_t r = 600;
    WinPost(u, r, 1000);
    WinPost(u, r + 1, 1200);   // +20%: inside the rise cap; in effect at r + 2 only
    WinPost(u, r + 2, 900);
    BOOST_CHECK_EQUAL(WinDemand(u, r + 5), 1200U);
    BOOST_CHECK_EQUAL(WinDemand(u, r + 13), 1200U);   // h - 11 = r + 2
    BOOST_CHECK_EQUAL(WinDemand(u, r + 14), 900U);
}

BOOST_AUTO_TEST_CASE(gu_win_usd_series_records_j_on_its_own)
{
    // The USD series keeps its own postings and window, into 'J'; the ECX series into 'B'. ECX: 100000 at u0, cut to
    // 50000 at u0 + 1 (100000 in effect at u0 + 1 only). USD: 7500 at u0, cut to 6000 at u0 + 2 (7500 in effect at
    // u0 + 1 and u0 + 2).
    NativeSwitchGuard sw(0);
    CUnitsView u(nullptr);
    const uint32_t u0 = 700;
    WinPost(u, u0, 100000);
    WinPost(u, u0, 7500, RATE_SERIES_USD);
    WinPost(u, u0 + 1, 50000);
    WinPost(u, u0 + 2, 6000, RATE_SERIES_USD);
    BOOST_CHECK_EQUAL(WinDemand(u, u0 + 3), 100000U);
    BOOST_CHECK_EQUAL(WinDemand(u, u0 + 3, RATE_SERIES_USD), 7500U);
    BOOST_CHECK_EQUAL(WinDemand(u, u0 + 12), 100000U);
    BOOST_CHECK_EQUAL(WinDemand(u, u0 + 12, RATE_SERIES_USD), 7500U);
    BOOST_CHECK_EQUAL(WinDemand(u, u0 + 13), 50000U);                   // the ECX high has left ...
    BOOST_CHECK_EQUAL(WinDemand(u, u0 + 13, RATE_SERIES_USD), 7500U);   // ... the USD one hasn't (h - 11 = u0 + 2)
    BOOST_CHECK_EQUAL(WinDemand(u, u0 + 14, RATE_SERIES_USD), 6000U);
    // Each record lists only its own series' postings.
    BOOST_CHECK(WinRecord(u).vEarlierPost == (std::vector<std::pair<uint32_t, uint64_t>>{{u0, 100000}}));
    BOOST_CHECK(WinRecord(u, RATE_SERIES_USD).vEarlierPost == (std::vector<std::pair<uint32_t, uint64_t>>{{u0, 7500}}));
}

BOOST_AUTO_TEST_CASE(gu_win_before_the_switch_records_the_bid_at_h)
{
    {   // switch never: 'B' is the bid in effect at h, exactly as before; the list is kept all the same
        NativeSwitchGuard sw(Consensus::NATIVE_TOKEN_HEIGHT_NEVER);
        CUnitsView u(nullptr);
        WinPost(u, 100, 1000);
        WinPost(u, 101, 10);
        uint64_t nBid = 0, nAsk = 0;
        BOOST_REQUIRE(HouseRateAt(u, WIN_HOUSE, 102, nBid, nAsk));
        BOOST_CHECK_EQUAL(WinDemand(u, 102), nBid);
        BOOST_CHECK_EQUAL(WinDemand(u, 101), 1000U);   // the cut's own block: the bid then
        BOOST_CHECK_EQUAL(nBid, 10U);
        BOOST_CHECK(WinRecord(u).vEarlierPost == (std::vector<std::pair<uint32_t, uint64_t>>{{100, 1000}}));
    }
    {   // switch at S: a demand at S - 1 is priced the old way; from S the window reaches the postings before S
        const uint32_t S = 2000;
        NativeSwitchGuard sw(S);
        CUnitsView u(nullptr);
        WinPost(u, S - 3, 1000);
        WinPost(u, S - 2, 10);
        BOOST_CHECK_EQUAL(WinDemand(u, S - 1), 10U);
        BOOST_CHECK_EQUAL(WinDemand(u, S), 1000U);
    }
}

BOOST_AUTO_TEST_CASE(gu_win_list_stays_bounded)
{
    // A posting every block for 100 blocks: the record keeps at most W earlier postings (W + 1 bids with the current),
    // and in a steady run exactly the postings of p - W .. p - 1 behind the posting at p.
    NativeSwitchGuard sw(0);
    CUnitsView u(nullptr);
    const uint32_t W = DEMAND_PRICE_WINDOW_BLOCKS;
    const uint32_t p0 = 3000;
    for (uint32_t i = 0; i < 100; i++) {
        WinPost(u, p0 + i, i % 2 ? 1000 : 1001);
        const CHouseRate r = WinRecord(u);
        BOOST_CHECK_LE(r.vEarlierPost.size(), (size_t)W);
        BOOST_CHECK_EQUAL(r.vEarlierPost.size(), (size_t)std::min(i, W));
        for (size_t k = 1; k < r.vEarlierPost.size(); k++)
            BOOST_CHECK_LT(r.vEarlierPost[k - 1].first, r.vEarlierPost[k].first);   // oldest first
    }
    const CHouseRate r = WinRecord(u);
    BOOST_REQUIRE_EQUAL(r.vEarlierPost.size(), (size_t)W);
    BOOST_CHECK_EQUAL(r.vEarlierPost.front().first, p0 + 99 - W);
    BOOST_CHECK_EQUAL(r.vEarlierPost.back().first, p0 + 98);
    BOOST_CHECK_EQUAL(r.nPostHeight, p0 + 99);
    // The record's size: the layout before plus the list (a compact size and 12 bytes a posting).
    CHouseRate rNoList = r;
    rNoList.vEarlierPost.clear();
    BOOST_CHECK_EQUAL(GetSerializeSize(r, SER_DISK, 0), GetSerializeSize(rNoList, SER_DISK, 0) + 12 * W);
    BOOST_CHECK_EQUAL(GetSerializeSize(rNoList, SER_DISK, 0), (size_t)(8 * 15 + 4 + 1));   // fifteen 8-byte fields, a height, an empty list
}

namespace {
// A plain note DEMAND on H2_HOUSE (ConnectIssuedTx records the house's bid from its payload alone).
CMutableTransaction WinDemandTx(uint32_t nSeq)
{
    NoteDemand d;
    d.nHouseID = H2_HOUSE;
    d.vUnits.push_back(20000);
    CMutableTransaction mtx;
    mtx.nVersion = TRANSACTION_NOTE_VERSION;
    mtx.nNoteOp = NOTE_OP_DEMAND;
    mtx.vin.push_back(CTxIn(COutPoint(uint256S("de3b"), nSeq)));
    mtx.vout.push_back(CTxOut(NOTE_DUST_VALUE, CScript() << OP_TRUE));
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << d;
    mtx.vchNotePayload.assign(ss.begin(), ss.end());
    return mtx;
}
uint64_t WinBRecord(H2Chain& c, uint32_t h)
{
    CUnitsView v(&c.db);
    uint64_t n = 0;
    v.Get(DemandBidKey(H2_HOUSE, h), n);
    return n;
}
} // namespace

BOOST_AUTO_TEST_CASE(gu_win_connect_and_disconnect)
{
    CKey key;
    key.MakeNewKey(true);
    for (const bool fOn : {false, true}) {   // a demand through ConnectIssuedTx, either side of the switch
        NativeSwitchGuard sw(fOn ? 0 : Consensus::NATIVE_TOKEN_HEIGHT_NEVER);
        H2Chain c;
        BOOST_REQUIRE(c.Block(H2_T0 - 600, c.SetKey(key)).empty());     // 1
        BOOST_REQUIRE(c.Block(H2_T0, c.Post(key, 100000)).empty());      // 2
        BOOST_REQUIRE(c.Block(H2_T0 + 600, c.Post(key, 50000)).empty()); // 3: the cut
        BOOST_REQUIRE(c.Block(H2_T0 + 1200, WinDemandTx(0)).empty());    // 4: the demand
        BOOST_CHECK_EQUAL(WinBRecord(c, 4), fOn ? 100000U : 50000U);
        c.Undo();
        BOOST_CHECK_EQUAL(WinBRecord(c, 4), 0U);   // a disconnected demand leaves no record
    }
    // A disconnected posting restores the rate records byte for byte, the earlier postings' list included, also when
    // the posting pruned the list. POST_USD, so both series' lists move.
    NativeSwitchGuard sw(0);
    H2Chain c;
    BOOST_REQUIRE(c.Block(H2_T0 - 600, c.SetKey(key)).empty());
    for (int i = 0; i < 15; i++)
        BOOST_REQUIRE(c.Block(H2_T0 + 600 * i, c.PostUsd(key, 100000 - 100 * i, 7500 - 5 * i)).empty());
    const auto vRows = GuRateRows(c);
    const auto vAll = c.db.Scan(UnitsKey(), UnitsKey(), SIZE_MAX);
    CHouseRate rBefore, rAfter;
    {
        CUnitsView v(&c.db);
        BOOST_REQUIRE(v.Get(HouseRateKey(H2_HOUSE, RATE_SERIES_USD), rBefore));
    }
    BOOST_REQUIRE_EQUAL(rBefore.vEarlierPost.size(), (size_t)DEMAND_PRICE_WINDOW_BLOCKS);
    BOOST_REQUIRE(c.Block(H2_T0 + 600 * 15, c.PostUsd(key, 98000, 7400)).empty());   // drops the oldest, adds one
    {
        CUnitsView v(&c.db);
        BOOST_REQUIRE(v.Get(HouseRateKey(H2_HOUSE, RATE_SERIES_USD), rAfter));
    }
    BOOST_CHECK_EQUAL(rAfter.vEarlierPost.size(), (size_t)DEMAND_PRICE_WINDOW_BLOCKS);
    BOOST_CHECK_EQUAL(rAfter.vEarlierPost.front().first, rBefore.vEarlierPost.front().first + 1);
    BOOST_CHECK(GuRateRows(c) != vRows);
    c.Undo();
    BOOST_CHECK_MESSAGE(GuRateRows(c) == vRows, "a disconnected posting left a rate record changed");
    BOOST_CHECK_MESSAGE(c.db.Scan(UnitsKey(), UnitsKey(), SIZE_MAX) == vAll, "a disconnected posting left the units DB changed");
}

// ===========================================================================
// GU-1 piece 5 (D-2026-12-23-3, draft 4 F, I and C): gold and USD tokens in the till, from the switch. Per token i,
// t_i in mg (gold: unfrozen units; USD: floor(cents x 1000 / A30usd), 0 with no USD rate); K = sum of min(t_i, T/2);
// till = S + min(K, S); DEFER locks the attested sECX + ceil(min(K, S) x A30 / 1000).
// ===========================================================================
namespace {
const uint32_t GU5_HOUSE = 7;
const int GU5_HEIGHT = 10;

void Gu5Token(CUnitsView& u, const uint256& id, uint8_t nKind)
{
    CIssuedToken t;
    t.tokenID = id;
    t.nKind = nKind;
    u.Put(IssuedTokenKey(id), t);
}
// The house's charter: one native entry per id; nRemoveAt for the first (0 = live).
void Gu5Charter(CUnitsView& u, const std::vector<uint256>& vIds, int64_t nRemoveFirstAt = 0)
{
    CHouseCharter ch;
    for (const uint256& id : vIds) {
        CCharterToken e;
        e.nChainID = CHARTER_CHAIN_NATIVE;
        e.vchContract.assign(id.begin(), id.end());
        e.nAddedTime = 1000;
        ch.vToken.push_back(e);
    }
    if (!ch.vToken.empty())
        ch.vToken[0].nRemoveAt = nRemoveFirstAt;
    u.Put(HouseCharterKey(GU5_HOUSE), ch);
}
void Gu5Clock(CUnitsView& u)
{
    CChainClock clock;
    clock.nHeight = GU5_HEIGHT - 1;
    clock.nMonoTime = 5000;
    clock.nActiveTime = 5000;
    u.Put(ChainClockKey(), clock);
}
void Gu5UsdRate(CUnitsView& u, uint64_t nCentsPerGram)
{
    CHouseRate r;
    r.nBid = r.nAsk = nCentsPerGram;
    r.nPostHeight = 1;
    r.nPostTime = 100;
    u.Put(HouseRateKey(GU5_HOUSE, RATE_SERIES_USD), r);
}
Coin Gu5Coin(const uint256& id, uint64_t nUnits, uint64_t nFrozen = 0, const CScript& spk = CScript() << OP_TRUE)
{
    Coin c;
    c.out = CTxOut(546, spk);
    c.nHeight = 10;
    c.fIssued = true;
    c.assetID = id;
    c.nIssuedUnits = nUnits;
    c.nIssuedFrozen = nFrozen;
    return c;
}
struct RateOverrideGuard {
    const uint64_t nBefore;
    explicit RateOverrideGuard(uint64_t n) : nBefore(g_nHouseRateTestOverride) { g_nHouseRateTestOverride = n; }
    ~RateOverrideGuard() { g_nHouseRateTestOverride = nBefore; }
};
const uint256 GU5_GOLD = uint256S("a1"), GU5_USD = uint256S("a2"), GU5_GENERAL = uint256S("a3"), GU5_STRAY = uint256S("a4");
void Gu5Setup(CUnitsView& u)
{
    Gu5Token(u, GU5_GOLD, ISSUED_KIND_GOLD_MG);
    Gu5Token(u, GU5_USD, ISSUED_KIND_USD_CENTS);
    Gu5Token(u, GU5_GENERAL, ISSUED_KIND_GENERAL);
    Gu5Token(u, GU5_STRAY, ISSUED_KIND_GOLD_MG);   // not in the charter
    Gu5Charter(u, {GU5_GOLD, GU5_USD, GU5_GENERAL});
    Gu5Clock(u);
}
} // namespace

BOOST_AUTO_TEST_CASE(gu5_house_record_v17)
{
    // v17 carries the attested token holdings, and v18 the token-choice counts after them (then v19's claim counts). A
    // v17 record reads at its own layout with the counts 0, and a v16 record with no holdings, each into a CHouse that
    // held other values.
    CHouse h;
    h.vAttestTokens = {{GU5_GOLD, 1234}, {GU5_USD, 5678}};
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << h;
    BOOST_CHECK_EQUAL((uint8_t)ss[0], (uint8_t)HOUSE_SER_VERSION);
    CHouse r;
    ss >> r;
    BOOST_CHECK(r.vAttestTokens == h.vAttestTokens);
    const size_t V18_TAIL = 2 * sizeof(uint32_t) + 2 * sizeof(uint32_t) + sizeof(uint32_t);   // v18's and v19's
                                                                                          // zero counts, v20's
                                                                                          // zero lapse, last
    {
        CDataStream s18(SER_NETWORK, PROTOCOL_VERSION);
        s18 << h;
        std::vector<char> v(s18.begin(), s18.end());
        for (size_t k = v.size() - V18_TAIL; k < v.size(); k++)
            BOOST_REQUIRE_EQUAL(v[k], 0);
        v[0] = 17;
        v.resize(v.size() - V18_TAIL);
        CDataStream s17(v, SER_NETWORK, PROTOCOL_VERSION);
        CHouse r17;
        r17.nGoldChoicePaidShort = 3;
        r17.nUsdChoicePaidShort = 4;
        s17 >> r17;
        BOOST_CHECK(r17.vAttestTokens == h.vAttestTokens);
        BOOST_CHECK_EQUAL(r17.nGoldChoicePaidShort, 0U);
        BOOST_CHECK_EQUAL(r17.nUsdChoicePaidShort, 0U);
        BOOST_CHECK(s17.empty());
    }
    {
        CDataStream s18(SER_NETWORK, PROTOCOL_VERSION);
        s18 << CHouse();
        std::vector<char> v(s18.begin(), s18.end());
        BOOST_REQUIRE_EQUAL(v[v.size() - V18_TAIL - 1], 0);   // v17's empty list, just before the counts
        v[0] = 16;
        v.resize(v.size() - V18_TAIL - 1);
        CDataStream sOld(v, SER_NETWORK, PROTOCOL_VERSION);
        CHouse r16;
        r16.vAttestTokens = {{GU5_GOLD, 1}};
        r16.nGoldChoicePaidShort = 3;
        sOld >> r16;
        BOOST_CHECK(r16.vAttestTokens.empty());
        BOOST_CHECK_EQUAL(r16.nGoldChoicePaidShort, 0U);
        BOOST_CHECK(sOld.empty());
    }
}

BOOST_AUTO_TEST_CASE(gu5_till_formula)
{
    BOOST_CHECK_EQUAL(TillTokenHalfSum({}), 0U);
    BOOST_CHECK_EQUAL(TillTokenHalfSum({1000}), 500U);              // one issuer counts half
    BOOST_CHECK_EQUAL(TillTokenHalfSum({1001}), 500U);              // T odd: floor(T / 2)
    BOOST_CHECK_EQUAL(TillTokenHalfSum({1000, 1000}), 2000U);       // two equal tokens count in full
    BOOST_CHECK_EQUAL(TillTokenHalfSum({3000, 1000}), 3000U);       // one over half of T counts T / 2
    BOOST_CHECK_EQUAL(TillTokenHalfSum({0, 1000}), 500U);           // a token at 0 (USD with no rate) adds nothing
    // Each token's part (gethousecapital's counted_mg): min(t_i, floor(T / 2)), in order, summing to the half-sum.
    BOOST_CHECK(TillTokenCounted({}).empty());
    BOOST_CHECK(TillTokenCounted({1001}) == std::vector<uint64_t>({500}));
    BOOST_CHECK(TillTokenCounted({3000, 1000}) == std::vector<uint64_t>({2000, 1000}));
    BOOST_CHECK(TillTokenCounted({0, 1000}) == std::vector<uint64_t>({0, 500}));
    for (const std::vector<uint64_t>& v : std::vector<std::vector<uint64_t>>{{}, {7}, {1000, 1000}, {3000, 1000, 1},
                                                                            {5, 0, 9, 1234567}}) {
        uint64_t nSum = 0;
        for (uint64_t c : TillTokenCounted(v))
            nSum += c;
        BOOST_CHECK_EQUAL(nSum, TillTokenHalfSum(v));
    }
    BOOST_CHECK_EQUAL(TillTokenHalfSum({1000, 1000, 1000}), 3000U);
    BOOST_CHECK_EQUAL(TillWithTokensMg(10000, 2500), 12500U);
    BOOST_CHECK_EQUAL(TillWithTokensMg(10000, 25000), 20000U);      // the sECX half-floor: tokens at most S
    BOOST_CHECK_EQUAL(TillWithTokensMg(0, 25000), 0U);              // no sECX, no till
}

BOOST_AUTO_TEST_CASE(gu5_tokens_in_the_till)
{
    NativeSwitchGuard sw(0);
    CUnitsView units(nullptr);
    const ReadViewScope scope(&units, &units);
    Gu5Setup(units);
    CHouse house;
    house.nHouseID = GU5_HOUSE;
    uint64_t n = 0;
    std::string why;
    const COutPoint o1(uint256S("c1"), 0), o2(uint256S("c2"), 1);

    // Countable: gold and USD tokens the charter names, at their unfrozen units.
    BOOST_CHECK(HouseTokenCoinCountable(GU5_HOUSE, o1, Gu5Coin(GU5_GOLD, 1000), GU5_HEIGHT, n, why));
    BOOST_CHECK_EQUAL(n, 1000U);
    BOOST_CHECK(HouseTokenCoinCountable(GU5_HOUSE, o1, Gu5Coin(GU5_GOLD, 1000, 300), GU5_HEIGHT, n, why));
    BOOST_CHECK_EQUAL(n, 700U);
    units.Put(IssuedFrozenKey(o2.hash, o2.n), (uint64_t)1000);   // a FREEZE's record overrides the coin's own
    BOOST_CHECK(HouseTokenCoinCountable(GU5_HOUSE, o2, Gu5Coin(GU5_GOLD, 1000), GU5_HEIGHT, n, why));
    BOOST_CHECK_EQUAL(n, 0U);
    BOOST_CHECK(HouseTokenCoinCountable(GU5_HOUSE, o1, Gu5Coin(GU5_USD, 15000), GU5_HEIGHT, n, why));
    BOOST_CHECK_EQUAL(n, 15000U);
    // Not countable: a general token, a token outside the charter, another house's charter.
    BOOST_CHECK(!HouseTokenCoinCountable(GU5_HOUSE, o1, Gu5Coin(GU5_GENERAL, 1000), GU5_HEIGHT, n, why));
    BOOST_CHECK_EQUAL(why, "-coin-token-kind");
    BOOST_CHECK(!HouseTokenCoinCountable(GU5_HOUSE, o1, Gu5Coin(GU5_STRAY, 1000), GU5_HEIGHT, n, why));
    BOOST_CHECK_EQUAL(why, "-coin-token-charter");
    BOOST_CHECK(!HouseTokenCoinCountable(GU5_HOUSE + 1, o1, Gu5Coin(GU5_GOLD, 1000), GU5_HEIGHT, n, why));
    BOOST_CHECK_EQUAL(why, "-coin-token-charter");

    // K: one token counts half; USD with no posted USD rate counts 0, then at the 30-day highest USD ask.
    BOOST_CHECK_EQUAL(HouseTokenTillMg(house, GU5_HEIGHT, {{GU5_GOLD, 1000}}), 500U);
    BOOST_CHECK_EQUAL(HouseTokenTillMg(house, GU5_HEIGHT, {{GU5_GOLD, 1000}, {GU5_USD, 15000}}), 500U);
    Gu5UsdRate(units, 7500);   // $75.00 a gram: 15,000 cents = 2,000 mg
    BOOST_CHECK_EQUAL(HouseTokenTillMg(house, GU5_HEIGHT, {{GU5_GOLD, 1000}, {GU5_USD, 15000}}), 2500U);
    BOOST_CHECK_EQUAL(HouseTokenTillMg(house, GU5_HEIGHT, {{GU5_GOLD, 1000}, {GU5_USD, 15001}}), 2500U);   // floor
    // A charter entry past its removal counts nothing when the till is read (the record keeps units, not mg).
    Gu5Charter(units, {GU5_GOLD, GU5_USD, GU5_GENERAL}, 4000);
    BOOST_CHECK_EQUAL(HouseTokenTillMg(house, GU5_HEIGHT, {{GU5_GOLD, 1000}, {GU5_USD, 15000}}), 1000U);
    BOOST_CHECK(!HouseTokenCoinCountable(GU5_HOUSE, o1, Gu5Coin(GU5_GOLD, 1000), GU5_HEIGHT, n, why));
    BOOST_CHECK_EQUAL(why, "-coin-token-charter");

    // Before the switch: tokens count for nothing, and a token coin is a tagged coin.
    {
        NativeSwitchGuard off(Consensus::NATIVE_TOKEN_HEIGHT_NEVER);
        BOOST_CHECK_EQUAL(HouseTokenTillMg(house, GU5_HEIGHT, {{GU5_USD, 15000}}), 0U);
        BOOST_CHECK(!HouseTokenCoinCountable(GU5_HOUSE, o1, Gu5Coin(GU5_USD, 15000), GU5_HEIGHT, n, why));
        BOOST_CHECK_EQUAL(why, "-coin-tagged");
    }
}

BOOST_AUTO_TEST_CASE(till_token_values_read_the_charter_once)
{
    // The till's token values read the house's charter once for all the tokens, not once a token. The values are the
    // per-token read's (each token's record, then the charter's live native entry for it), over every charter state
    // and token list here: no charter, entries removed or live, tokens outside the charter or with no record, repeats,
    // the USD series with and without a rate.
    NativeSwitchGuard sw(0);
    const uint256 GU5_MISSING = uint256S("a5");   // no token record
    auto fnPerToken = [](const CUnitsView& u, const HouseTillTokens& v) {
        uint64_t nUsdBid = 0, nUsdAsk = 0;
        const bool fUsd = HouseRateMaxForChecks(ReadView::SoFar, GU5_HOUSE, GU5_HEIGHT, 30, nUsdBid, nUsdAsk,
                                                RATE_SERIES_USD) && nUsdAsk > 0;
        const Readout<CChainClock> rClock = ChainClockAt(u);
        std::vector<uint64_t> vOut;
        for (const auto& p : v) {
            CIssuedToken token;
            CCharterToken entry;
            uint64_t nMg = 0;
            if (rClock.IsKnown() && u.Get(IssuedTokenKey(p.first), token) &&
                    HouseCharterTokenAt(u, GU5_HOUSE, CHARTER_CHAIN_NATIVE,
                                        std::vector<unsigned char>(p.first.begin(), p.first.end()), rClock.Value(), entry)) {
                if (token.nKind == ISSUED_KIND_GOLD_MG)
                    nMg = p.second;
                else if (token.nKind == ISSUED_KIND_USD_CENTS && fUsd)
                    nMg = (uint64_t)std::min<unsigned __int128>((unsigned __int128)p.second * 1000 / nUsdAsk,
                                                                (unsigned __int128)MAX_MONEY);
            }
            vOut.push_back(nMg);
        }
        return vOut;
    };
    const std::vector<HouseTillTokens> vLists = {
        {},
        {{GU5_GOLD, 1000}},
        {{GU5_GOLD, 1000}, {GU5_USD, 15000}},
        {{GU5_STRAY, 5}, {GU5_GENERAL, 7}, {GU5_GOLD, 3}},
        {{GU5_MISSING, 9}, {GU5_GOLD, 1}, {GU5_USD, 2}},
        {{GU5_GOLD, 1}, {GU5_GOLD, 2}, {GU5_USD, 3}, {GU5_USD, 4}},
        {{GU5_USD, 15001}, {GU5_GOLD, 4000}, {GU5_STRAY, 1}, {GU5_MISSING, 2}, {GU5_GENERAL, 3}, {GU5_GOLD, 5},
         {GU5_USD, 6}, {GU5_GOLD, 7}},
    };
    CHouse house;
    house.nHouseID = GU5_HOUSE;
    size_t nCompared = 0;
    for (int nCharter = 0; nCharter < 5; nCharter++) {
        for (const bool fUsdRate : {false, true}) {
            CUnitsView units(nullptr);
            const ReadViewScope scope(&units, &units);
            Gu5Setup(units);
            if (nCharter == 0)
                units.Erase(HouseCharterKey(GU5_HOUSE));                      // no charter
            else if (nCharter == 2)
                Gu5Charter(units, {GU5_GOLD, GU5_USD, GU5_GENERAL}, 4000);    // the first entry removed (now is 5,000)
            else if (nCharter == 3)
                Gu5Charter(units, {GU5_USD, GU5_GOLD}, 6000);                 // the first entry's removal not yet due
            else if (nCharter == 4)
                Gu5Charter(units, {GU5_USD});                                 // gold outside the charter
            if (fUsdRate)
                Gu5UsdRate(units, 7500);
            for (const HouseTillTokens& v : vLists) {
                const std::vector<uint64_t> vGot = HouseTokenTillValues(house, GU5_HEIGHT, v), vWant = fnPerToken(units, v);
                BOOST_CHECK_MESSAGE(vGot == vWant, strprintf("charter state %d, USD rate %d, %u tokens", nCharter,
                                                             fUsdRate, v.size()));
                nCompared++;
            }
        }
    }
    BOOST_CHECK_EQUAL(nCompared, 5U * 2 * vLists.size());
}

BOOST_AUTO_TEST_CASE(discharge_token_values_read_each_token_once)
{
    // A discharge's entries share one read of each delivered token's record: the values and refusals are each entry's
    // own read's, for gold and USD tokens, a token not chosen, of the wrong kind, the house's own, with no record, late.
    NativeSwitchGuard sw(0);
    CUnitsView units(nullptr);
    const ReadViewScope scope(&units, &units);
    Gu5Setup(units);
    Gu5UsdRate(units, 7500);
    const uint256 GU5_OWN = uint256S("a6"), GU5_MISSING = uint256S("a5");
    {
        CIssuedToken t;
        t.tokenID = GU5_OWN;
        t.nKind = ISSUED_KIND_GOLD_MG;
        t.nIssuerHouseID = GU5_HOUSE;
        units.Put(IssuedTokenKey(GU5_OWN), t);
    }
    // Outputs 0-9, each delivering a token (output 10 none)
    const std::vector<uint256> vOutToken = {GU5_GOLD, GU5_USD, GU5_GOLD, GU5_GENERAL, GU5_OWN, GU5_USD, GU5_MISSING,
                                            GU5_GOLD, GU5_USD, GU5_GOLD};
    CMutableTransaction mtx;
    mtx.nVersion = TRANSACTION_NOTE_VERSION;
    for (size_t o = 0; o <= vOutToken.size(); o++)
        mtx.vout.emplace_back(546, CScript() << OP_TRUE);
    for (size_t o = 0; o < vOutToken.size(); o++) {
        CIssuedOut io;
        io.nOut = (uint32_t)o;
        io.tokenID = vOutToken[o];
        io.nUnits = 1000 + o;
        mtx.vIssuedOut.push_back(io);
    }
    const CTransaction tx(mtx);
    auto fnChoice = [](uint8_t nKind, std::vector<uint256> v) {
        DemandTokenChoice c;
        c.nKind = nKind;
        std::sort(v.begin(), v.end());
        c.vTokenID = v;
        return c;
    };
    const DemandTokenChoice cGold = fnChoice(ISSUED_KIND_GOLD_MG, {GU5_GOLD, GU5_GENERAL, GU5_OWN, GU5_MISSING});
    const DemandTokenChoice cUsd = fnChoice(ISSUED_KIND_USD_CENTS, {GU5_USD});
    const DemandTokenChoice cNone;
    const int nHeight = 200;
    for (const uint32_t nDemand : {(uint32_t)nHeight - 1, (uint32_t)(nHeight - 1 - DEMAND_CHOICE_TOKEN_CLOCK_BLOCKS - 1)}) {
        DischargeTokenCache cache;
        for (const DemandTokenChoice* pc : {&cGold, &cUsd, &cNone}) {
            for (uint32_t o = 0; o <= vOutToken.size(); o++) {
                uint64_t nMgOwn = 7, nMgShared = 7;
                std::string strOwn = "x", strShared = "x";
                const bool fOwn = DischargeTokenValueForChecks(tx, o, GU5_HOUSE, *pc, nDemand, nHeight, nMgOwn, strOwn);
                const bool fShared = DischargeTokenValueForChecks(tx, o, GU5_HOUSE, *pc, nDemand, nHeight, nMgShared,
                                                                  strShared, &cache);
                BOOST_CHECK_MESSAGE(fOwn == fShared && nMgOwn == nMgShared && strOwn == strShared,
                                    strprintf("output %u, kind %u, demand %u: %d %u %s / %d %u %s", o, pc->nKind, nDemand,
                                              fOwn, nMgOwn, strOwn, fShared, nMgShared, strShared));
            }
        }
        // One record read a token the choices name and the outputs deliver (gold, general, own, missing; USD)
        BOOST_CHECK_EQUAL(cache.size(), 5U);
        BOOST_CHECK(!cache.at(GU5_MISSING).fFound);
        BOOST_CHECK(cache.at(GU5_OWN).fFound && cache.at(GU5_OWN).nIssuerHouseID == GU5_HOUSE);
    }
}

BOOST_AUTO_TEST_CASE(gu5_defer_lock_adds_the_token_part)
{
    NativeSwitchGuard sw(0);
    CUnitsView units(nullptr);
    const ReadViewScope scope(&units, &units);
    Gu5Setup(units);
    CHouse house;
    house.nHouseID = GU5_HOUSE;
    house.amountLastAttestReserves = 1000000;   // S = 10,000 mg at 100,000 sats a gram
    {
        RateOverrideGuard rate(100000);
        BOOST_CHECK_EQUAL(HouseDeferLockSats(house, GU5_HEIGHT), 1000000);              // no tokens
        house.vAttestTokens = {{GU5_GOLD, 4000}};                                       // K = 2,000 mg
        BOOST_CHECK_EQUAL(HouseDeferLockSats(house, GU5_HEIGHT), 1200000);
        house.vAttestTokens = {{GU5_GOLD, 4001}};                                       // K = floor(4,001 / 2)
        BOOST_CHECK_EQUAL(HouseDeferLockSats(house, GU5_HEIGHT), 1200000);
        house.vAttestTokens = {{GU5_GOLD, 40000}};                                      // K over S: at most S
        BOOST_CHECK_EQUAL(HouseDeferLockSats(house, GU5_HEIGHT), 2000000);
        house.vAttestTokens = {{GU5_GOLD, 4000}, {GU5_STRAY, 4000}};                    // the stray counts nothing
        BOOST_CHECK_EQUAL(HouseDeferLockSats(house, GU5_HEIGHT), 1200000);
        {
            NativeSwitchGuard off(Consensus::NATIVE_TOKEN_HEIGHT_NEVER);
            BOOST_CHECK_EQUAL(HouseDeferLockSats(house, GU5_HEIGHT), 1000000);
        }
    }
    {   // rounded up: S = floor(1,000,000 x 1,000 / 100,001) = 9,999 mg; K = 2,000 mg -> ceil(2,000 x 100,001 / 1,000)
        RateOverrideGuard rate(100001);
        house.vAttestTokens = {{GU5_GOLD, 4000}};
        BOOST_CHECK_EQUAL(HouseDeferLockSats(house, GU5_HEIGHT), 1000000 + 200002);
    }
}

BOOST_AUTO_TEST_CASE(gu5_reserve_proofs_count_token_coins)
{
    NativeSwitchGuard sw(0);
    CUnitsView units(nullptr);
    const ReadViewScope scope(&units, &units);
    Gu5Setup(units);
    CKey key;
    key.MakeNewKey(true);
    const CPubKey pub = key.GetPubKey();
    const CScript spk = GetScriptForDestination(pub.GetID());
    const uint256 houseID = uint256S("ee");
    const int nHeight = 100;
    const uint32_t nAsOf = 99;
    std::map<COutPoint, Coin> mapCoin;
    const std::function<bool(const COutPoint&, Coin&)> fnCoin = [&](const COutPoint& o, Coin& c) {
        auto it = mapCoin.find(o);
        if (it == mapCoin.end()) return false;
        c = it->second;
        return true;
    };
    const std::function<bool(uint32_t, uint256&)> fnHash = [&](uint32_t h, uint256& hash) {
        if (h >= (uint32_t)nHeight) return false;
        hash = uint256S(strprintf("%064x", h + 1));
        return true;
    };
    auto fnProof = [&](const COutPoint& o) {
        AttestProof p;
        p.outpoint = o;
        p.vchPubKey.assign(pub.begin(), pub.end());
        BOOST_REQUIRE(key.Sign(HouseAttestChallenge(houseID, nAsOf, uint256S(strprintf("%064x", nAsOf + 1)), o), p.vchSig));
        return p;
    };
    const COutPoint oPlain(uint256S("d1"), 0), oGold(uint256S("d2"), 0), oGold2(uint256S("d3"), 2), oGeneral(uint256S("d4"), 0);
    Coin plain;
    plain.out = CTxOut(50000, spk);
    plain.nHeight = 10;
    mapCoin[oPlain] = plain;
    mapCoin[oGold] = Gu5Coin(GU5_GOLD, 1000, 0, spk);
    mapCoin[oGold2] = Gu5Coin(GU5_GOLD, 500, 100, spk);
    mapCoin[oGeneral] = Gu5Coin(GU5_GENERAL, 1000, 0, spk);
    const std::vector<CTxIn> vin;

    // The token coins count at their unfrozen units, one entry per token; their carrier sats don't.
    CAmount amount = -1;
    HouseTillTokens vTok;
    CValidationState ok;
    BOOST_CHECK_MESSAGE(VerifyReserveProofs(houseID, nAsOf, {fnProof(oPlain), fnProof(oGold), fnProof(oGold2)}, vin, nHeight,
                                            fnCoin, fnHash, amount, ok, "bad-house-attest", OpPath::BLOCK, &vTok, GU5_HOUSE),
                        ok.GetRejectReason());
    BOOST_CHECK_EQUAL(amount, 50000);
    BOOST_REQUIRE_EQUAL(vTok.size(), 1U);
    BOOST_CHECK(vTok[0].first == GU5_GOLD);
    BOOST_CHECK_EQUAL(vTok[0].second, 1400U);
    // Without the token list (before the switch, the callers pass none): a token coin is a tagged coin.
    CValidationState tagged;
    BOOST_CHECK(!VerifyReserveProofs(houseID, nAsOf, {fnProof(oGold)}, vin, nHeight, fnCoin, fnHash, amount, tagged,
                                     "bad-house-attest", OpPath::BLOCK));
    BOOST_CHECK_EQUAL(tagged.GetRejectReason(), "bad-house-attest-coin-tagged");
    // An uncountable token coin: refused, 0 in the mempool and 100 in a block.
    for (const bool fMempool : {true, false}) {
        CValidationState st;
        BOOST_CHECK(!VerifyReserveProofs(houseID, nAsOf, {fnProof(oGeneral)}, vin, nHeight, fnCoin, fnHash, amount, st,
                                         "bad-note-mint-reserve", fMempool ? OpPath::ATMP : OpPath::BLOCK, &vTok, GU5_HOUSE));
        BOOST_CHECK_EQUAL(st.GetRejectReason(), "bad-note-mint-reserve-coin-token-kind");
        int nDoS = -1;
        st.IsInvalid(nDoS);
        BOOST_CHECK_EQUAL(nDoS, fMempool ? 0 : 100);
    }
}

// The reserved coin form (coins.h nCoinForm; the qday single-verifier design's coin-form byte, Michael's yes
// 2026-12-23): a reserve proof naming a coin whose form isn't 0 is refused as a tagged coin, at 100 on both paths, for
// ATTEST, MINT and DISCOUNT alike, whatever the coin's tags: a gold token coin the charter names is refused before the
// token branch, with or without the token list (from or before the switch). The same coins at form 0 count, so the form
// is the only thing refused.
BOOST_AUTO_TEST_CASE(reserve_proofs_refuse_a_coin_form_not_0)
{
    CUnitsView units(nullptr);
    const ReadViewScope scope(&units, &units);
    Gu5Setup(units);
    CKey key;
    key.MakeNewKey(true);
    const CPubKey pub = key.GetPubKey();
    const CScript spk = GetScriptForDestination(pub.GetID());
    const uint256 houseID = uint256S("ee");
    const int nHeight = 100;
    const uint32_t nAsOf = 99;
    std::map<COutPoint, Coin> mapCoin;
    const std::function<bool(const COutPoint&, Coin&)> fnCoin = [&](const COutPoint& o, Coin& c) {
        auto it = mapCoin.find(o);
        if (it == mapCoin.end()) return false;
        c = it->second;
        return true;
    };
    const std::function<bool(uint32_t, uint256&)> fnHash = [&](uint32_t h, uint256& hash) {
        if (h >= (uint32_t)nHeight) return false;
        hash = uint256S(strprintf("%064x", h + 1));
        return true;
    };
    auto fnProof = [&](const COutPoint& o) {
        AttestProof p;
        p.outpoint = o;
        p.vchPubKey.assign(pub.begin(), pub.end());
        BOOST_REQUIRE(key.Sign(HouseAttestChallenge(houseID, nAsOf, uint256S(strprintf("%064x", nAsOf + 1)), o), p.vchSig));
        return p;
    };
    const COutPoint oPlain(uint256S("f1"), 0), oGold(uint256S("f2"), 0);
    Coin plain;
    plain.out = CTxOut(50000, spk);
    plain.nHeight = 10;
    const Coin gold = Gu5Coin(GU5_GOLD, 1000, 0, spk);
    const std::vector<CTxIn> vin;
    const std::vector<std::string> vPrefix = {"bad-house-attest", "bad-note-mint-reserve", "bad-bill-discount-reserve"};

    for (const int nSwitch : {0, Consensus::NATIVE_TOKEN_HEIGHT_NEVER}) {
        NativeSwitchGuard sw(nSwitch);
        // Form 0: the plain coin counts at its value; from the switch, the gold coin at its units.
        mapCoin[oPlain] = plain;
        mapCoin[oGold] = gold;
        CAmount amount = -1;
        HouseTillTokens vTok;
        CValidationState ok;
        BOOST_CHECK_MESSAGE(VerifyReserveProofs(houseID, nAsOf, {fnProof(oPlain)}, vin, nHeight, fnCoin, fnHash, amount,
                                                ok, "bad-house-attest", OpPath::BLOCK),
                            ok.GetRejectReason());
        BOOST_CHECK_EQUAL(amount, 50000);
        if (nSwitch == 0) {
            BOOST_CHECK_MESSAGE(VerifyReserveProofs(houseID, nAsOf, {fnProof(oGold)}, vin, nHeight, fnCoin, fnHash, amount,
                                                    ok, "bad-house-attest", OpPath::BLOCK, &vTok, GU5_HOUSE),
                                ok.GetRejectReason());
            BOOST_REQUIRE_EQUAL(vTok.size(), 1U);
            BOOST_CHECK_EQUAL(vTok[0].second, 1000U);
        }
        // Forms 1 and 255: refused as tagged.
        for (const uint8_t nForm : {(uint8_t)1, (uint8_t)0xFF}) {
            mapCoin[oPlain].nCoinForm = nForm;
            mapCoin[oGold].nCoinForm = nForm;
            for (const std::string& prefix : vPrefix) {
                for (const bool fMempool : {true, false}) {
                    for (const bool fTokens : {false, true}) {
                        for (const COutPoint& o : {oPlain, oGold}) {
                            CValidationState st;
                            BOOST_CHECK(!VerifyReserveProofs(houseID, nAsOf, {fnProof(o)}, vin, nHeight, fnCoin, fnHash,
                                                             amount, st, prefix, fMempool ? OpPath::ATMP : OpPath::BLOCK, fTokens ? &vTok : nullptr,
                                                             fTokens ? GU5_HOUSE : 0));
                            int nDoS = -1;
                            st.IsInvalid(nDoS);
                            BOOST_CHECK_MESSAGE(st.GetRejectReason() == prefix + "-coin-tagged" && nDoS == 100,
                                                prefix << (o == oGold ? " gold" : " plain") << " coin at form "
                                                       << (int)nForm << " (switch " << nSwitch << ", tokens " << fTokens
                                                       << ", mempool " << fMempool << "): " << st.GetRejectReason()
                                                       << " at " << nDoS);
                        }
                    }
                }
            }
        }
    }
}

// ===========================================================================
// GU-1, the vault display (D-2026-12-23-3; HOUSE_OP_VAULT): a house lists up to 8 Ethereum addresses, each with that
// address's signature blob over HouseVaultTypedData. The chain checks their format and size only, from the gold and USD
// switch, approved by the house's M-of-N, in the units DB (a disconnect undoes them).
// ===========================================================================
namespace {
const uint32_t GV_HOUSE = 3;
const uint256 GV_HOUSE_ID = uint256S("f00d");

HouseVault GvAdd(uint64_t nChainID, unsigned char chAddr, uint32_t nHouse = GV_HOUSE)
{
    HouseVault v;
    v.nHouseID = nHouse;
    v.nKind = HOUSE_VAULT_ADD;
    v.nChainID = nChainID;
    v.vchAddress.assign(20, chAddr);
    v.vchAddressSig.assign(65, 0x1b);   // an ordinary key's signature: r, s, v
    v.vApproverIndex = {0};
    v.vApproverSig = {std::vector<unsigned char>(71, 0x30)};
    v.houseID = GV_HOUSE_ID;
    return v;
}

HouseVault GvRemove(uint32_t nIndex, uint64_t nChainID, unsigned char chAddr, uint32_t nHouse = GV_HOUSE)
{
    HouseVault v = GvAdd(nChainID, chAddr, nHouse);
    v.nKind = HOUSE_VAULT_REMOVE;
    v.nIndex = nIndex;
    v.vchAddressSig.clear();
    return v;
}

CMutableTransaction GvTx(const HouseVault& v, uint32_t nSeq)
{
    CMutableTransaction mtx;
    mtx.nVersion = TRANSACTION_HOUSE_VERSION;
    mtx.nHouseOp = HOUSE_OP_VAULT;
    mtx.vin.push_back(CTxIn(COutPoint(uint256S("5641"), nSeq)));
    mtx.vout.push_back(CTxOut(1000, CScript() << OP_TRUE));
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << v;
    mtx.vchHousePayload.assign(ss.begin(), ss.end());
    return mtx;
}

std::string GvShape(const CMutableTransaction& mtx)
{
    CValidationState state;
    return CheckHouseTransactionShape(CTransaction(mtx), state) ? std::string() : state.GetRejectReason();
}

uint64_t GvSeq(H2Chain& c, uint32_t nHouse = GV_HOUSE)
{
    CUnitsView v(&c.db);
    uint64_t n = 0;
    v.Get(HouseVaultSeqKey(nHouse), n);
    return n;
}

CHouseVault GvRecord(H2Chain& c, uint32_t nHouse = GV_HOUSE)
{
    CUnitsView v(&c.db);
    CHouseVault vault;
    v.Get(HouseVaultKey(nHouse), vault);
    return vault;
}

// One block holding the op, naming the house's vault-op count at the tip (as the wallet does).
std::string GvBlock(H2Chain& c, HouseVault v, int64_t nTime)
{
    v.nPrevSeq = GvSeq(c, v.nHouseID);
    return c.Block(nTime, GvTx(v, c.nSeq++));
}

// ConnectIssuedTx at the next height on a dropped view: the reason and its DoS score.
std::pair<std::string, int> GvConnect(H2Chain& c, const HouseVault& v, bool fMempool)
{
    CUnitsView view(&c.db);
    CValidationState state;
    const int nNext = (int)c.vHash.size() + 1;
    const bool fOk = ConnectIssuedTx(CTransaction(GvTx(v, 900)), c.coins, view, nNext, state, fMempool ? OpPath::ATMP : OpPath::BLOCK);
    int nDoS = 0;
    state.IsInvalid(nDoS);
    return {fOk ? std::string() : state.GetRejectReason(), nDoS};
}
} // namespace

BOOST_AUTO_TEST_CASE(gu_vault_shape)
{
    const HouseVault a = GvAdd(1, 0x11);
    BOOST_CHECK_EQUAL(GvShape(GvTx(a, 0)), "");
    HouseVault b = a;
    b.vchAddressSig.assign(MAX_HOUSE_VAULT_SIG, 0x1b);   // 1,024 bytes: the bound
    BOOST_CHECK_EQUAL(GvShape(GvTx(b, 0)), "");
    b.vchAddressSig.push_back(0x1b);                     // 1,025
    BOOST_CHECK_EQUAL(GvShape(GvTx(b, 0)), "bad-house-vault-add");
    b = a;
    b.vchAddressSig.clear();                             // none: a contract wallet that approved the message on-chain
    BOOST_CHECK_EQUAL(GvShape(GvTx(b, 0)), "");
    b = a;
    b.nChainID = 0;                                      // no Ethereum chain has id 0
    BOOST_CHECK_EQUAL(GvShape(GvTx(b, 0)), "bad-house-vault-add");
    b.nChainID = std::numeric_limits<uint64_t>::max();
    BOOST_CHECK_EQUAL(GvShape(GvTx(b, 0)), "");
    b = a;
    b.vchAddress.resize(19);
    BOOST_CHECK_EQUAL(GvShape(GvTx(b, 0)), "bad-house-vault-add");
    b = a;
    b.vchAddress.resize(21, 0x11);
    BOOST_CHECK_EQUAL(GvShape(GvTx(b, 0)), "bad-house-vault-add");
    b = a;
    b.vchAddress.assign(20, 0);                          // the zero address
    BOOST_CHECK_EQUAL(GvShape(GvTx(b, 0)), "bad-house-vault-add");
    b.vchAddress[19] = 1;                                // one non-zero byte is an address
    BOOST_CHECK_EQUAL(GvShape(GvTx(b, 0)), "");
    b = a;
    b.nIndex = 1;                                        // an ADD names no index
    BOOST_CHECK_EQUAL(GvShape(GvTx(b, 0)), "bad-house-vault-add");

    // REMOVE names its entry (chain id and address) and carries no blob; the index itself is contextual.
    const HouseVault r = GvRemove(7, 1, 0x11);
    BOOST_CHECK_EQUAL(GvShape(GvTx(r, 0)), "");
    HouseVault q = r;
    q.vchAddressSig.assign(1, 0x1b);
    BOOST_CHECK_EQUAL(GvShape(GvTx(q, 0)), "bad-house-vault-remove");
    q = r;
    q.nChainID = 0;
    BOOST_CHECK_EQUAL(GvShape(GvTx(q, 0)), "bad-house-vault-remove");
    q = r;
    q.vchAddress.assign(20, 0);
    BOOST_CHECK_EQUAL(GvShape(GvTx(q, 0)), "bad-house-vault-remove");
    q = r;
    q.vchAddress.resize(32, 0x11);
    BOOST_CHECK_EQUAL(GvShape(GvTx(q, 0)), "bad-house-vault-remove");

    b = a;
    b.nKind = 2;                                         // no third kind
    BOOST_CHECK_EQUAL(GvShape(GvTx(b, 0)), "bad-house-vault-kind");
    b = a;
    b.nHouseID = 0;
    BOOST_CHECK_EQUAL(GvShape(GvTx(b, 0)), "bad-house-vault-payload");
    CMutableTransaction junk = GvTx(a, 0);
    junk.vchHousePayload.push_back(0);                   // a trailing byte: no payload decodes
    BOOST_CHECK_EQUAL(GvShape(junk), "bad-house-vault-payload");
    b = a;
    b.vApproverIndex.clear();
    b.vApproverSig.clear();
    BOOST_CHECK_EQUAL(GvShape(GvTx(b, 0)), "bad-house-vault-approvers");
    b = a;
    b.vApproverSig.clear();                              // an index with no signature
    BOOST_CHECK_EQUAL(GvShape(GvTx(b, 0)), "bad-house-vault-approvers");
    CMutableTransaction annex = GvTx(a, 0);
    annex.vIssuedOut.resize(1);                          // a vault op moves no token units
    BOOST_CHECK_EQUAL(GvShape(annex), "bad-house-vault-units");

    // The typed data the address signs, exactly (the agreed EIP-712 format; the app's encoder builds the same JSON and
    // hashes it to the digest its test vector holds). The ids as GetHex prints them, the address lower case.
    const std::string strZeros(62, '0');
    std::vector<unsigned char> vchAcct(20, 0);
    vchAcct[0] = 0xAB;
    vchAcct[19] = 0x0F;
    BOOST_CHECK_EQUAL(HouseVaultTypedData(uint256S("ab"), uint256S("cd"), 42161, vchAcct),
                      "{\"types\":{\"EIP712Domain\":[{\"name\":\"name\",\"type\":\"string\"},{\"name\":\"version\",\"type\":\"string\"},"
                      "{\"name\":\"chainId\",\"type\":\"uint256\"}],\"HouseAddress\":[{\"name\":\"freebankGenesis\",\"type\":\"bytes32\"},"
                      "{\"name\":\"houseId\",\"type\":\"bytes32\"},{\"name\":\"account\",\"type\":\"address\"}]},"
                      "\"primaryType\":\"HouseAddress\",\"domain\":{\"name\":\"FreeBank\",\"version\":\"1\",\"chainId\":42161},"
                      "\"message\":{\"freebankGenesis\":\"0x" + strZeros + "cd\",\"houseId\":\"0x" + strZeros + "ab\","
                      "\"account\":\"0xab0000000000000000000000000000000000000f\"}}");
    {   // The vector shared with the app (freebank-app mb/gold-b2 18bef75, house_address.rs; scripts/house-address-vector.py
        // there). The node has no keccak, so the digest is noted here for the record:
        //   digest    0xe6372d04f77396755a64d67f5aaaeff3ad9c1a9f92401b7b2957a48dd61695d9
        //   signature 0x0fa3d8e3155a89dce8e0e716f616c980dfbb20f420bc3e06d8375e82511949c16c895dd54a8deafc5dca29c998b7c1f849
        //             247b25a1aec440b83f04ff5b4deb971b (r||s||v, RFC 6979, low s; web3's well-known test key, never funds)
        // A 65-byte blob like it fits addhousevault's size check.
        const std::string strGen = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
        const std::string strHouse = "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f";
        BOOST_REQUIRE_EQUAL(uint256S(strGen).GetHex(), strGen);
        BOOST_CHECK_EQUAL(HouseVaultTypedData(uint256S(strHouse), uint256S(strGen), 1,
                                              ParseHex("2c7536e3605d9c16a7a3d7b1898e529396a65c23")),
                          "{\"types\":{\"EIP712Domain\":[{\"name\":\"name\",\"type\":\"string\"},{\"name\":\"version\",\"type\":\"string\"},"
                          "{\"name\":\"chainId\",\"type\":\"uint256\"}],\"HouseAddress\":[{\"name\":\"freebankGenesis\",\"type\":\"bytes32\"},"
                          "{\"name\":\"houseId\",\"type\":\"bytes32\"},{\"name\":\"account\",\"type\":\"address\"}]},"
                          "\"primaryType\":\"HouseAddress\",\"domain\":{\"name\":\"FreeBank\",\"version\":\"1\",\"chainId\":1},"
                          "\"message\":{\"freebankGenesis\":\"0x000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f\","
                          "\"houseId\":\"0x202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f\","
                          "\"account\":\"0x2c7536e3605d9c16a7a3d7b1898e529396a65c23\"}}");
    }
    {   // and it parses as JSON, the ids as GetHex prints them
        UniValue v;
        BOOST_REQUIRE(v.read(HouseVaultTypedData(uint256S("ab"), uint256S("cd"), 1, vchAcct)));
        BOOST_CHECK_EQUAL(v["domain"]["chainId"].get_int64(), 1);
        BOOST_CHECK_EQUAL(v["primaryType"].get_str(), "HouseAddress");
        BOOST_CHECK_EQUAL(v["message"]["houseId"].get_str(), "0x" + uint256S("ab").GetHex());
    }
}

BOOST_AUTO_TEST_CASE(gu_vault_switch_and_list)
{
    {   // before the switch: refused, and nothing is written, not even the count
        NativeSwitchGuard sw(Consensus::NATIVE_TOKEN_HEIGHT_NEVER);
        H2Chain c;
        BOOST_CHECK_EQUAL(GvBlock(c, GvAdd(1, 0x11), H2_T0), "bad-house-vault-not-yet");
        BOOST_CHECK_EQUAL(GvConnect(c, GvAdd(1, 0x11), false).second, 100);
        BOOST_CHECK_EQUAL(GvConnect(c, GvAdd(1, 0x11), true).second, 0);
        CUnitsView v(&c.db);
        BOOST_CHECK(!v.Have(HouseVaultKey(GV_HOUSE)));
        BOOST_CHECK(!v.Have(HouseVaultSeqKey(GV_HOUSE)));
    }
    {   // the switch's boundary: refused in the block before it, accepted at its height
        NativeSwitchGuard sw(2);
        H2Chain c;
        BOOST_CHECK_EQUAL(GvBlock(c, GvAdd(1, 0x11), H2_T0), "bad-house-vault-not-yet");   // height 1
        BOOST_CHECK_EQUAL(GvBlock(c, GvAdd(1, 0x11), H2_T0 + 600), "");                     // height 2
    }
    NativeSwitchGuard sw(0);
    {   // eight entries, then a ninth refused; one entry per chain id and address
        H2Chain c;
        int64_t t = H2_T0;
        for (int i = 0; i < 7; i++)
            BOOST_CHECK_EQUAL(GvBlock(c, GvAdd(1, (unsigned char)(0x11 + i)), t += 600), "");   // heights 1-7
        BOOST_CHECK_EQUAL(GvBlock(c, GvAdd(1, 0x11), t += 600), "bad-house-vault-duplicate");   // 8
        HouseVault dupBlob = GvAdd(1, 0x11);
        dupBlob.vchAddressSig.assign(130, 0x1c);   // another signature changes nothing: the pair is listed
        BOOST_CHECK_EQUAL(GvBlock(c, dupBlob, t += 600), "bad-house-vault-duplicate");          // 9
        BOOST_CHECK_EQUAL(GvBlock(c, GvAdd(10, 0x11), t += 600), "");   // 10: the same address on chain 10, the eighth
        HouseVault ninth = GvAdd(1, 0x30);
        ninth.nPrevSeq = GvSeq(c);
        BOOST_CHECK(GvConnect(c, ninth, false) == std::make_pair(std::string("bad-house-vault-full"), 100));
        BOOST_CHECK(GvConnect(c, ninth, true) == std::make_pair(std::string("bad-house-vault-full"), 0));
        BOOST_CHECK_EQUAL(GvBlock(c, GvAdd(1, 0x30), t += 600), "bad-house-vault-full");        // 11
        CHouseVault vault = GvRecord(c);
        BOOST_REQUIRE_EQUAL(vault.vEntry.size(), MAX_HOUSE_VAULT_ENTRIES);
        BOOST_CHECK_EQUAL(GvSeq(c), 8U);   // refused ops don't count
        BOOST_CHECK_EQUAL(vault.vEntry[0].nChainID, 1U);
        BOOST_CHECK(vault.vEntry[0].vchAddress == std::vector<unsigned char>(20, 0x11));
        BOOST_CHECK(vault.vEntry[0].vchAddressSig == std::vector<unsigned char>(65, 0x1b));
        BOOST_CHECK_EQUAL(vault.vEntry[0].nAddedHeight, 1U);
        BOOST_CHECK_EQUAL(vault.vEntry[7].nChainID, 10U);
        BOOST_CHECK_EQUAL(vault.vEntry[7].nAddedHeight, 10U);
        // The charter's records are untouched: a vault op never makes a charter op stale.
        CUnitsView v(&c.db);
        BOOST_CHECK(!v.Have(HouseCharterSeqKey(GV_HOUSE)));
        BOOST_CHECK(!v.Have(HouseCharterKey(GV_HOUSE)));

        // REMOVE: a missing index is refused; the entry must be the one the op names; later entries move down one.
        BOOST_CHECK_EQUAL(GvBlock(c, GvRemove(8, 1, 0x11), t += 600), "bad-house-vault-index");
        HouseVault far = GvRemove(0xFFFFFFFF, 1, 0x11);
        far.nPrevSeq = GvSeq(c);
        BOOST_CHECK(GvConnect(c, far, false) == std::make_pair(std::string("bad-house-vault-index"), 100));
        BOOST_CHECK_EQUAL(GvBlock(c, GvRemove(1, 1, 0x11), t += 600), "bad-house-vault-mismatch");   // 1 holds 0x12
        BOOST_CHECK_EQUAL(GvBlock(c, GvRemove(7, 1, 0x11), t += 600), "bad-house-vault-mismatch");   // 7: chain 10
        BOOST_CHECK_EQUAL(GvSeq(c), 8U);
        BOOST_CHECK_EQUAL(GvBlock(c, GvRemove(0, 1, 0x11), t += 600), "");
        {   // the removed entry is kept under its op's sequence (8), with the block that removed it (design 12-23)
            CUnitsView v(&c.db);
            CHouseVaultRemoved r;
            BOOST_REQUIRE(v.Get(HouseVaultRemovedKey(GV_HOUSE, 8), r));
            BOOST_CHECK(r.entry.vchAddress == std::vector<unsigned char>(20, 0x11));
            BOOST_CHECK_EQUAL(r.entry.nChainID, 1U);
            BOOST_CHECK_EQUAL(r.nRemovedHeight, (uint32_t)c.vHash.size());
            BOOST_CHECK_EQUAL(v.Scan(HouseVaultRemovedPrefix(GV_HOUSE), UnitsKey(), SIZE_MAX).size(), 1U);
        }
        vault = GvRecord(c);
        BOOST_REQUIRE_EQUAL(vault.vEntry.size(), 7U);
        BOOST_CHECK(vault.vEntry[0].vchAddress == std::vector<unsigned char>(20, 0x12));
        BOOST_CHECK_EQUAL(vault.vEntry[6].nChainID, 10U);
        BOOST_CHECK_EQUAL(GvSeq(c), 9U);
        BOOST_CHECK_EQUAL(GvBlock(c, GvAdd(1, 0x11), t += 600), "");   // room again, and the address may come back
        BOOST_CHECK_EQUAL(GvRecord(c).vEntry.size(), 8U);
    }
    {   // the same address in two houses: allowed (the app shows it on both)
        H2Chain c;
        BOOST_CHECK_EQUAL(GvBlock(c, GvAdd(1, 0x11, 3), H2_T0), "");
        BOOST_CHECK_EQUAL(GvBlock(c, GvAdd(1, 0x11, 4), H2_T0 + 600), "");
        BOOST_CHECK_EQUAL(GvRecord(c, 3).vEntry.size(), 1U);
        BOOST_CHECK_EQUAL(GvRecord(c, 4).vEntry.size(), 1U);
    }
    {   // staleness: an op signed against an older vault-op count is refused at DoS 0, as the charter's
        H2Chain c;
        BOOST_REQUIRE(GvBlock(c, GvAdd(1, 0x11), H2_T0).empty());
        HouseVault old = GvAdd(1, 0x12);
        old.nPrevSeq = 0;   // signed before the first ADD landed
        BOOST_CHECK(GvConnect(c, old, false) == std::make_pair(std::string("bad-house-vault-stale"), 0));
        BOOST_CHECK_EQUAL(c.Block(H2_T0 + 600, GvTx(old, c.nSeq++)), "bad-house-vault-stale");
        old.nPrevSeq = 2;   // a count not yet reached: ahead (RULE-A S6), not stale
        BOOST_CHECK_EQUAL(c.Block(H2_T0 + 1200, GvTx(old, c.nSeq++)), "bad-house-vault-ahead");
        BOOST_CHECK_EQUAL(GvBlock(c, GvAdd(1, 0x12), H2_T0 + 1800), "");
        // The pool's sweep (HouseRateOpCountStale) reads the count at the tip: none for a house with no vault op.
        std::string strReject;
        HouseVault fresh = GvAdd(1, 0x11, 77);
        BOOST_CHECK(!HouseRateOpCountStale(CTransaction(GvTx(fresh, 0)), strReject));
        fresh.nPrevSeq = 1;   // ahead of the house's count (none)
        BOOST_CHECK(HouseRateOpCountStale(CTransaction(GvTx(fresh, 0)), strReject));
        BOOST_CHECK_EQUAL(strReject, "bad-house-vault-ahead");
    }
    {   // a disconnect undoes ADD and REMOVE, byte for byte; removing the last entry erases the record
        H2Chain c;
        BOOST_REQUIRE(GvBlock(c, GvAdd(1, 0x11), H2_T0).empty());
        const auto vOne = c.db.Scan(UnitsKey(), UnitsKey(), SIZE_MAX);
        BOOST_REQUIRE(GvBlock(c, GvAdd(1, 0x12), H2_T0 + 600).empty());
        BOOST_CHECK(c.db.Scan(UnitsKey(), UnitsKey(), SIZE_MAX) != vOne);
        c.Undo();
        BOOST_CHECK_MESSAGE(c.db.Scan(UnitsKey(), UnitsKey(), SIZE_MAX) == vOne, "a vault ADD disconnected left a change");
        BOOST_REQUIRE(GvBlock(c, GvRemove(0, 1, 0x11), H2_T0 + 1200).empty());
        {
            CUnitsView v(&c.db);
            BOOST_CHECK(!v.Have(HouseVaultKey(GV_HOUSE)));
            BOOST_CHECK_EQUAL(GvSeq(c), 2U);
        }
        c.Undo();
        BOOST_CHECK_MESSAGE(c.db.Scan(UnitsKey(), UnitsKey(), SIZE_MAX) == vOne, "a vault REMOVE disconnected left a change");
        BOOST_CHECK_EQUAL(GvRecord(c).vEntry.size(), 1U);
    }
}

BOOST_AUTO_TEST_CASE(gu_vault_removed_record)
{
    // ApplyHouseVault's REMOVE keeps the entry with the status its caller gives (ConnectIssuedTx: the house's effective
    // status at the block), keyed by the op's sequence, so the scan is oldest removal first; a refused REMOVE keeps
    // nothing; an ADD keeps nothing.
    NativeSwitchGuard sw(0);
    H2Chain c;
    CUnitsView v(&c.db);
    std::string strReject;
    HouseVault add = GvAdd(1, 0x11);
    BOOST_REQUIRE(ApplyHouseVault(v, add, 10, 0, HOUSE_STATUS_OPEN, strReject));
    BOOST_REQUIRE(ApplyHouseVault(v, GvAdd(1, 0x12), 11, 1, HOUSE_STATUS_OPEN, strReject));
    BOOST_CHECK(v.Scan(HouseVaultRemovedPrefix(GV_HOUSE), UnitsKey(), SIZE_MAX).empty());
    BOOST_CHECK(!ApplyHouseVault(v, GvRemove(0, 1, 0x12), 12, 2, HOUSE_STATUS_STRESSED, strReject));   // index 0 is 0x11
    BOOST_CHECK_EQUAL(strReject, "bad-house-vault-mismatch");
    BOOST_CHECK(v.Scan(HouseVaultRemovedPrefix(GV_HOUSE), UnitsKey(), SIZE_MAX).empty());
    BOOST_REQUIRE(ApplyHouseVault(v, GvRemove(1, 1, 0x12), 300, 2, HOUSE_STATUS_STRESSED, strReject));
    BOOST_REQUIRE(ApplyHouseVault(v, GvRemove(0, 1, 0x11), 301, 3, HOUSE_STATUS_DEFERRED, strReject));
    const auto vRemoved = v.Scan(HouseVaultRemovedPrefix(GV_HOUSE), UnitsKey(), SIZE_MAX);
    BOOST_REQUIRE_EQUAL(vRemoved.size(), 2U);
    CHouseVaultRemoved r;
    BOOST_REQUIRE(v.Get(HouseVaultRemovedKey(GV_HOUSE, 2), r));
    BOOST_CHECK(r.entry.vchAddress == std::vector<unsigned char>(20, 0x12));
    BOOST_CHECK_EQUAL(r.nRemovedHeight, 300U);
    BOOST_CHECK_EQUAL(r.chStatus, HOUSE_STATUS_STRESSED);
    BOOST_CHECK_EQUAL(r.entry.nAddedHeight, 11U);
    BOOST_CHECK(vRemoved[0].first == HouseVaultRemovedKey(GV_HOUSE, 2));   // oldest removal first
    BOOST_REQUIRE(v.Get(HouseVaultRemovedKey(GV_HOUSE, 3), r));
    BOOST_CHECK_EQUAL(r.chStatus, HOUSE_STATUS_DEFERRED);
    // Another house's removals sit under its own prefix.
    BOOST_CHECK(v.Scan(HouseVaultRemovedPrefix(GV_HOUSE + 1), UnitsKey(), SIZE_MAX).empty());
    // The record round-trips.
    CDataStream ss(SER_DISK, CLIENT_VERSION);
    ss << r;
    CHouseVaultRemoved r2;
    ss >> r2;
    BOOST_CHECK(r2.entry.vchAddress == r.entry.vchAddress && r2.nRemovedHeight == r.nRemovedHeight &&
                r2.chStatus == r.chStatus && r2.entry.vchAddressSig == r.entry.vchAddressSig);
    BOOST_CHECK(ss.empty());
}

BOOST_AUTO_TEST_CASE(gu_vault_approvals)
{
    // From the switch: below it CheckHouseOperation refuses a vault op first (OP-2's CheckOpSwitch, op_switch_tests).
    NativeSwitchGuard sw(0);
    CKey k0, k1, kOther;
    k0.MakeNewKey(true);
    k1.MakeNewKey(true);
    kOther.MakeNewKey(true);
    CHouse house;
    house.nHouseID = GV_HOUSE;
    house.houseID = GV_HOUSE_ID;
    house.nTier = HOUSE_TIER_MULTI_PARTNER;
    house.nThresholdM = 2;
    house.strClassID = "vault";
    house.nDenomMgGold = 1000;
    house.status = HOUSE_STATUS_OPEN;
    house.nRegisteredHeight = 1000;
    house.nLastAttestHeight = 1000;
    house.amountLastAttestReserves = 100 * COIN;
    for (const CKey* k : {&k0, &k1}) {
        HousePartner p;
        const CPubKey pub = k->GetPubKey();
        p.vchPubKey.assign(pub.begin(), pub.end());
        p.amountPledge = HOUSE_MIN_PLEDGE;
        p.status = HOUSE_PARTNER_ACTIVE;
        house.vPartner.Add(p);
    }
    const auto fnGetHouse = [&](uint32_t id, CHouse& out) {
        if (id != house.nHouseID)
            return false;
        out = house;
        return true;
    };
    // The op approved by these keys at these partner indexes: they sign the finished tx without their signatures.
    const auto fnSigned = [](HouseVault v, const std::vector<const CKey*>& vKey, const std::vector<uint32_t>& vIdx) {
        v.vApproverIndex.clear();
        v.vApproverSig.clear();
        const uint256 h = HouseVaultSigHash(CTransaction(GvTx(v, 0)));
        v.vApproverIndex = vIdx;
        for (const CKey* k : vKey) {
            std::vector<unsigned char> vchSig;
            BOOST_REQUIRE(k->Sign(h, vchSig));
            v.vApproverSig.push_back(vchSig);
        }
        return v;
    };
    const auto fnCheck = [&](const HouseVault& v, bool fMempool) {
        CValidationState state;
        CHouse houseOut;
        const bool fOk = CheckHouseOperation(CTransaction(GvTx(v, 0)), state, 1000, fnGetHouse,
                                             [](const uint256&) { return false; }, [](const std::string&) { return false; },
                                             [](const COutPoint&, Coin&) { return false; },
                                             [](uint32_t, uint256&) { return false; }, houseOut, fMempool ? OpPath::ATMP : OpPath::BLOCK);
        int nDoS = 0;
        state.IsInvalid(nDoS);
        if (fOk)
            BOOST_CHECK(houseOut.houseID == house.houseID && houseOut.nThresholdM == house.nThresholdM);   // unchanged
        return std::make_pair(fOk ? std::string() : state.GetRejectReason(), nDoS);
    };
    const std::pair<std::string, int> ok("", 0);

    const HouseVault add = fnSigned(GvAdd(1, 0x11), {&k0, &k1}, {0, 1});
    BOOST_CHECK(fnCheck(add, false) == ok);
    BOOST_CHECK(fnCheck(fnSigned(GvRemove(0, 1, 0x11), {&k0, &k1}, {0, 1}), false) == ok);
    // M-of-N: one approver of two is too few; a key that isn't the partner's at that index fails.
    BOOST_CHECK(fnCheck(fnSigned(GvAdd(1, 0x11), {&k0}, {0}), false) ==
                std::make_pair(std::string("bad-house-vault-approver"), 100));
    BOOST_CHECK(fnCheck(fnSigned(GvAdd(1, 0x11), {&k0, &kOther}, {0, 1}), false) ==
                std::make_pair(std::string("bad-house-vault-approver"), 100));
    // The partners sign the entry as listed, the address's blob included: a blob swapped in after is refused.
    HouseVault swapped = add;
    swapped.vchAddressSig.assign(65, 0x1c);
    BOOST_CHECK(fnCheck(swapped, false).first == "bad-house-vault-approver");
    swapped = add;
    swapped.nPrevSeq = 5;   // the op count is signed too
    BOOST_CHECK(fnCheck(swapped, false).first == "bad-house-vault-approver");
    // Signed for another house's declared id: refused (no ban on the mempool path).
    HouseVault other = GvAdd(1, 0x11);
    other.houseID = uint256S("beef");
    other = fnSigned(other, {&k0, &k1}, {0, 1});
    BOOST_CHECK(fnCheck(other, false) == std::make_pair(std::string("bad-house-vault-house"), 100));
    BOOST_CHECK(fnCheck(other, true) == std::make_pair(std::string("bad-house-vault-house"), 0));
    // An unknown house; a house that is no longer live.
    BOOST_CHECK(fnCheck(fnSigned(GvAdd(1, 0x11, 99), {&k0, &k1}, {0, 1}), false).first == "bad-house-unknown");
    house.status = HOUSE_STATUS_INSOLVENT;
    BOOST_CHECK(fnCheck(add, false) == std::make_pair(std::string("bad-house-vault-closed"), 100));
    BOOST_CHECK(fnCheck(add, true) == std::make_pair(std::string("bad-house-vault-closed"), 0));
}

// ---- FR-1 READ-VIEW step 6: the rules behind the family switch (each keeps the old rule below it) -------------------

namespace {
/** The family switch for one test: on from nHeight (FAMILY_RULE_HEIGHT_NEVER: off), restored after. */
struct FamilySwitchScope {
    const int nBefore;
    explicit FamilySwitchScope(int nHeight) : nBefore(Params().GetConsensus().nFamilyRuleHeight)
    {
        UpdateFamilyRuleHeight(nHeight);
    }
    ~FamilySwitchScope() { UpdateFamilyRuleHeight(nBefore); }
};
void PutClockAt(CUnitsView& units, uint32_t nHeight, int64_t nMono, int64_t nActive)
{
    CClockAt at;
    at.nMono = nMono;
    at.nActive = nActive;
    units.Put(ClockAtKey(nHeight), at);
}
} // namespace

// HR1-8 / R5-18: the rise cap's window rollover counts the current bid's time in effect from its own block's clock. B0
// holds two windows; B1 = 1.25 B0 is posted at J on its parent's clock, and block J lands after a two-day stall. At
// J + 1 (on block J's clock) B1 has been in effect for no time at all, and B0 was in effect for block J, so the lowest
// bid in effect over the last window is B0: B2 = 1.25 B1 = 1.5625 B0 is a rise. Counted from B1's parent clock (the old
// rule), B1 looks two days old and B2 passes.
BOOST_AUTO_TEST_CASE(fr1_hr1_8_rise_rollover_counts_from_the_posts_own_block)
{
    Consensus::GramParams gp;
    const int64_t W = gp.nRateRiseWindowSecs;
    const int64_t T0 = 200 * DAY, T1 = T0 + 2 * W;
    const uint32_t J = 40;
    const auto fnB2 = [&](int nSwitch) {
        FamilySwitchScope sw(nSwitch);
        CUnitsView units(nullptr);
        std::string strReject;
        BOOST_REQUIRE(ApplyHouseRatePost(units, 3, 100000, 100000, 10, T0, gp, strReject));   // B0
        PutClockAt(units, 10, T0 + 600, T0 + 600);
        BOOST_REQUIRE_MESSAGE(ApplyHouseRatePost(units, 3, 125000, 125000, J, T1, gp, strReject), strReject);   // B1
        PutClockAt(units, J, T1 + 2 * DAY, T1 + 3600);   // block J after the stall (active capped at the gap)
        return ApplyHouseRatePost(units, 3, 156250, 156250, J + 1, T1 + 2 * DAY, gp, strReject) ? std::string()
                                                                                                : strReject;
    };
    BOOST_CHECK_EQUAL(fnB2(Consensus::FAMILY_RULE_HEIGHT_NEVER), "");   // switch off: accepted, as today
    BOOST_CHECK_EQUAL(fnB2(J + 2), "");                                   // not yet on at J + 1
    BOOST_CHECK_EQUAL(fnB2(J + 1), "bad-house-rate-rise");
    BOOST_CHECK_EQUAL(fnB2(0), "bad-house-rate-rise");
}

// HR1-9: freshness ages a posting from its own block's clock. A POST at P on its parent's clock T, block P after a
// two-day stall: at P + 1 (on block P's clock) the rate is a block old, fresh; from its parent's clock (the old rule)
// it is two days old, stale. The same either side of a re-POST earlier in block P + 1: the record then holds the
// replaced posting's time in nPrevPostTime, stored on its own block's clock under the switch.
BOOST_AUTO_TEST_CASE(fr1_hr1_9_freshness_ages_from_the_posts_own_block)
{
    Consensus::GramParams gp;
    const int64_t T = 300 * DAY, R = gp.nRateRefreshSecs, nStall = 2 * DAY;
    const uint32_t P = 60;
    const auto fnFresh = [&](int nSwitch, bool fRepost, uint32_t nHeight, int64_t nNow) {
        FamilySwitchScope sw(nSwitch);
        CUnitsView units(nullptr);
        std::string strReject;
        PutClockAt(units, P - 1, T, T);
        BOOST_REQUIRE(ApplyHouseRatePost(units, 4, 100000, 100000, P, T, gp, strReject));
        PutClockAt(units, P, T + nStall, T + 3600);   // block P after the stall
        if (fRepost) {   // the same bid again, earlier in block P + 1
            BOOST_REQUIRE_MESSAGE(ApplyHouseRatePost(units, 4, 100000, 100000, P + 1, T + nStall, gp, strReject),
                                  strReject);
        }
        return HouseRateFresh(units, 4, nHeight, nNow, R);
    };
    for (bool fRepost : {false, true}) {
        BOOST_CHECK(!fnFresh(Consensus::FAMILY_RULE_HEIGHT_NEVER, fRepost, P + 1, T + nStall));   // off: stale
        BOOST_CHECK(!fnFresh(P + 2, fRepost, P + 1, T + nStall));                                  // not yet on
        BOOST_CHECK(fnFresh(P + 1, fRepost, P + 1, T + nStall));                                   // on: fresh
        BOOST_CHECK(fnFresh(0, fRepost, P + 1, T + nStall));
    }
    // Under the switch it stays fresh for the refresh period from block P's clock, and no longer.
    BOOST_CHECK(fnFresh(0, false, P + 2, T + nStall + R));
    BOOST_CHECK(!fnFresh(0, false, P + 2, T + nStall + R + 1));
}

// R5-20: under the switch a charter REMOVE's 30-day notice counts chain active time, so a stall can't shorten it. A
// REMOVE at t, then a ten-day stall (active time leaves it out): by the monotone deadline the entry dies 20 active
// days after the REMOVE; by the active one it lives the full 30. ADD's prune, the duplicate check and the full count
// see the longer life. A REMOVE written below the switch keeps the monotone deadline when read above it, and below
// the switch the record's bytes are the old ones.
BOOST_AUTO_TEST_CASE(fr1_r5_20_charter_notice_counts_active_time)
{
    Consensus::GramParams gp;
    const int64_t t = 200 * DAY, N = gp.nCharterRemovalSecs, nStall = 10 * DAY;
    HouseCharter addA;
    addA.nHouseID = 7;
    addA.nKind = HOUSE_CHARTER_ADD;
    addA.nChainID = 1;
    addA.vchContract.assign(20, 0x41);
    addA.nDecimals = 18;
    addA.nGramsNum = 311034768;
    addA.nGramsDen = 10000000;
    addA.nRelated = HOUSE_RELATED_NO;
    HouseCharter addB = addA;
    addB.vchContract.assign(20, 0x42);
    HouseCharter remA;
    remA.nHouseID = 7;
    remA.nKind = HOUSE_CHARTER_REMOVE;
    remA.nIndex = 0;
    remA.nChainID = addA.nChainID;
    remA.vchContract = addA.vchContract;
    // A clock a after the REMOVE in active time, past the stall (monotone time is ahead by the stall).
    const auto fnAfter = [&](int64_t a) {
        CChainClock c;
        c.nActiveTime = t + a;
        c.nMonoTime = t + a + nStall;
        return c;
    };
    // The charter after ADD A (10), ADD B (11) and REMOVE A (12), under the switch as it stands.
    const auto fnCharter = [&](CUnitsView& units) {
        std::string strReject;
        BOOST_REQUIRE(ApplyHouseCharter(units, addA, 10, CharterClock(t - 120), gp, strReject));
        BOOST_REQUIRE(ApplyHouseCharter(units, addB, 11, CharterClock(t - 60), gp, strReject));
        BOOST_REQUIRE_MESSAGE(ApplyHouseCharter(units, remA, 12, CharterClock(t), gp, strReject), strReject);
    };
    CCharterToken tok;
    {   // Switch off: the monotone deadline, so the stall eats ten days of the notice.
        FamilySwitchScope sw(Consensus::FAMILY_RULE_HEIGHT_NEVER);
        CUnitsView units(nullptr);
        fnCharter(units);
        BOOST_CHECK(HouseCharterTokenAt(units, 7, 1, addA.vchContract, fnAfter(N - nStall - 1), tok));
        BOOST_CHECK(!HouseCharterTokenAt(units, 7, 1, addA.vchContract, fnAfter(N - nStall), tok));
        std::string strReject;   // pruned by the next ADD, so A can be added again
        BOOST_CHECK_MESSAGE(ApplyHouseCharter(units, addA, 13, fnAfter(N - nStall), gp, strReject), strReject);
    }
    {   // Switch on: the full 30 days of active time.
        FamilySwitchScope sw(0);
        CUnitsView units(nullptr);
        fnCharter(units);
        CHouseCharter charter;
        BOOST_REQUIRE(units.Get(HouseCharterKey(7), charter));
        BOOST_REQUIRE_EQUAL(charter.vRemoveActive.size(), 2u);
        BOOST_CHECK_EQUAL(charter.vRemoveActive[0], t + N);
        BOOST_CHECK_EQUAL(charter.vRemoveActive[1], 0);
        BOOST_CHECK_EQUAL(charter.vToken[0].nRemoveAt, t + N);   // still written: it marks "being removed"
        BOOST_CHECK(HouseCharterTokenAt(units, 7, 1, addA.vchContract, fnAfter(N - nStall), tok));
        BOOST_CHECK(HouseCharterTokenAt(units, 7, 1, addA.vchContract, fnAfter(N - 1), tok));
        BOOST_CHECK(!HouseCharterTokenAt(units, 7, 1, addA.vchContract, fnAfter(N), tok));
        // Still live after the stall: not pruned, so adding it again is a duplicate.
        std::string strReject;
        BOOST_CHECK(!ApplyHouseCharter(units, addA, 13, fnAfter(N - nStall), gp, strReject));
        BOOST_CHECK_EQUAL(strReject, "bad-house-charter-duplicate");
        // A new entry while A lives keeps the deadlines parallel to the entries; at the active deadline A is pruned and
        // its deadline goes with it, leaving no trailer.
        HouseCharter addC = addA;
        addC.vchContract.assign(20, 0x43);
        BOOST_CHECK_MESSAGE(ApplyHouseCharter(units, addC, 14, fnAfter(N - 1), gp, strReject), strReject);
        BOOST_REQUIRE(units.Get(HouseCharterKey(7), charter));
        BOOST_REQUIRE_EQUAL(charter.vToken.size(), 3u);
        BOOST_CHECK(charter.vRemoveActive == std::vector<int64_t>({t + N, 0, 0}));
        HouseCharter addD = addA;
        addD.vchContract.assign(20, 0x44);
        BOOST_CHECK_MESSAGE(ApplyHouseCharter(units, addD, 15, fnAfter(N), gp, strReject), strReject);
        BOOST_REQUIRE(units.Get(HouseCharterKey(7), charter));
        BOOST_CHECK_EQUAL(charter.vToken.size(), 3u);   // B, C, D
        BOOST_CHECK(!charter.HasRemoveActive());
        CDataStream ss(SER_DISK, CLIENT_VERSION);
        ss << charter;
        CDataStream ssOld(SER_DISK, CLIENT_VERSION);
        ssOld << charter.vToken;
        BOOST_CHECK(std::string(ss.begin(), ss.end()) == std::string(ssOld.begin(), ssOld.end()));
    }
    {   // A REMOVE below the switch (on from 13) read above it: the monotone deadline, for good.
        FamilySwitchScope sw(13);
        CUnitsView units(nullptr);
        fnCharter(units);
        BOOST_CHECK(!HouseCharterTokenAt(units, 7, 1, addA.vchContract, fnAfter(N - nStall), tok));
    }
    // Below the switch the record's bytes are the old layout's: the entries and nothing after them.
    for (int nSwitch : {Consensus::FAMILY_RULE_HEIGHT_NEVER, 13}) {
        FamilySwitchScope sw(nSwitch);
        CUnitsView units(nullptr);
        fnCharter(units);
        UnitsValue raw;
        CHouseCharter charter;
        BOOST_REQUIRE(units.GetRaw(HouseCharterKey(7), raw));
        BOOST_REQUIRE(units.Get(HouseCharterKey(7), charter));
        CDataStream ssOld(SER_DISK, CLIENT_VERSION);
        ssOld << charter.vToken;
        BOOST_CHECK(raw == std::vector<unsigned char>(ssOld.begin(), ssOld.end()));
        BOOST_CHECK(charter.vRemoveActive.empty());
    }
}

// RULE-A S6 (gateway docs/freebank/fr1/rulea_ban.md, STALE-AHEAD and GU1-P13-n5): a vault, charter or rate op whose
// named count is behind the house's is "-stale" (it never returns); one whose count is ahead of it, because the op it
// follows isn't on this branch, is "-ahead" (it cures when that op confirms). Both score 0 (a reorg makes either), both
// are STATE, at connect and at the pool's sweep. The wallet keeps an -ahead op (curable) and drops a -stale one.
BOOST_AUTO_TEST_CASE(rulea_s6_counts_ahead_are_ahead)
{
    NativeSwitchGuard sw(0);
    auto fnConnect = [](H2Chain& c, const CMutableTransaction& mtx, bool fMempool) {
        CUnitsView view(&c.db);
        CValidationState state;
        const bool fOk = ConnectIssuedTx(CTransaction(mtx), c.coins, view, (int)c.vHash.size() + 1, state,
                                         fMempool ? OpPath::ATMP : OpPath::BLOCK);
        int nDoS = -1;
        state.IsInvalid(nDoS);
        return std::make_pair(fOk ? std::string() : state.GetRejectReason(), nDoS);
    };
    for (const char* psz : {"bad-house-vault-ahead", "bad-house-charter-ahead", "bad-house-rate-ahead"}) {
        bool fKnown = false;
        BOOST_CHECK_MESSAGE(RefusalBanClass(psz, fKnown) == BanClass::STATE && fKnown, psz);
    }
    {   // VAULT: a second ADD signed after the first, the first then disconnected
        H2Chain c;
        BOOST_REQUIRE(GvBlock(c, GvAdd(1, 0x11), H2_T0).empty());
        HouseVault second = GvAdd(1, 0x12);
        second.nPrevSeq = GvSeq(c);   // 1
        c.Undo();
        for (const bool fMempool : {false, true})
            BOOST_CHECK(fnConnect(c, GvTx(second, 900), fMempool) ==
                        std::make_pair(std::string("bad-house-vault-ahead"), 0));
        BOOST_REQUIRE(GvBlock(c, GvAdd(1, 0x11), H2_T0 + 600).empty());   // the first returns: the second connects
        BOOST_CHECK_EQUAL(c.Block(H2_T0 + 1200, GvTx(second, c.nSeq++)), "");
        BOOST_CHECK_EQUAL(c.Block(H2_T0 + 1800, GvTx(second, c.nSeq++)), "bad-house-vault-stale");   // replayed
    }
    {   // CHARTER: the same, for an Ethereum entry
        H2Chain c;
        auto fnCharter = [&c](unsigned char ch, bool fAtTip) {
            HouseCharter h;
            h.nHouseID = H2_HOUSE;
            h.nKind = HOUSE_CHARTER_ADD;
            h.nChainID = 1;
            h.vchContract.assign(20, ch);
            h.nDecimals = 18;
            h.nGramsNum = 311034768;
            h.nGramsDen = 10000000;
            h.nRelated = HOUSE_RELATED_NO;
            CUnitsView v(&c.db);
            uint64_t n = 0;
            v.Get(HouseCharterSeqKey(H2_HOUSE), n);
            h.nPrevSeq = fAtTip ? n : n + 1;
            CMutableTransaction mtx;
            mtx.nVersion = TRANSACTION_HOUSE_VERSION;
            mtx.nHouseOp = HOUSE_OP_CHARTER;
            mtx.vin.push_back(CTxIn(COutPoint(uint256S("6368"), c.nSeq++)));
            mtx.vout.push_back(CTxOut(1000, CScript() << OP_TRUE));
            CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
            ss << h;
            mtx.vchHousePayload.assign(ss.begin(), ss.end());
            return mtx;
        };
        BOOST_REQUIRE_EQUAL(c.Block(H2_T0, fnCharter(0x45, true)), "");
        const CMutableTransaction second = fnCharter(0x46, true);   // names count 1
        c.Undo();
        for (const bool fMempool : {false, true})
            BOOST_CHECK(fnConnect(c, second, fMempool) == std::make_pair(std::string("bad-house-charter-ahead"), 0));
        BOOST_REQUIRE_EQUAL(c.Block(H2_T0 + 600, fnCharter(0x45, true)), "");
        BOOST_CHECK_EQUAL(c.Block(H2_T0 + 1200, second), "");
        BOOST_CHECK_EQUAL(c.Block(H2_T0 + 1800, second), "bad-house-charter-stale");
    }
    {   // RATE: a second SETKEY signed after the first, the first disconnected; a POST behind is stale
        H2Chain c;
        CKey keyA, keyB;
        keyA.MakeNewKey(true);
        keyB.MakeNewKey(true);
        BOOST_REQUIRE(c.Block(H2_T0 - 600, c.SetKey(keyA)).empty());
        const CMutableTransaction setkey2 = c.SetKey(keyB);   // names key count 1
        c.Undo();
        for (const bool fMempool : {false, true})
            BOOST_CHECK(fnConnect(c, setkey2, fMempool) == std::make_pair(std::string("bad-house-rate-ahead"), 0));
        BOOST_REQUIRE(c.Block(H2_T0 - 600, c.SetKey(keyA)).empty());
        BOOST_CHECK_EQUAL(c.Block(H2_T0, setkey2), "");
        const CMutableTransaction post1 = c.Post(keyB, 100000), post2 = c.Post(keyB, 100000);   // both name count n
        BOOST_REQUIRE(c.Block(H2_T0 + 600, post1).empty());
        for (const bool fMempool : {false, true})
            BOOST_CHECK(fnConnect(c, post2, fMempool) == std::make_pair(std::string("bad-house-rate-stale"), 0));
        const CMutableTransaction post3 = c.Post(keyB, 100000);   // names count n + 1
        c.Undo();
        BOOST_CHECK(fnConnect(c, post3, false) == std::make_pair(std::string("bad-house-rate-ahead"), 0));
    }
    {   // the pool's sweep reads the tip's counts (punitsdb): behind is -stale, ahead is -ahead, equal stays
        sidechain_test::SideDBScope dbs;
        const uint32_t nHouse = 79;
        {
            CUnitsView view(punitsdb.get());
            for (const UnitsKey& k : {HouseRateKeySeqKey(nHouse), HouseRatePostSeqKey(nHouse),
                                      HouseCharterSeqKey(nHouse), HouseVaultSeqKey(nHouse)})
                view.Put(k, (uint64_t)2);
            std::map<UnitsKey, UnitsSlot> mapChange, mapBefore;
            view.GetChanges(mapChange, mapBefore);
            BOOST_REQUIRE(SideDBTestAccess::WriteBlock(*punitsdb, mapChange, mapBefore, uint256S("5379")));
        }
        auto fnSweep = [](const CMutableTransaction& mtx) {
            std::string strReject;
            if (HouseRateOpCountStale(CTransaction(mtx), strReject))
                return strReject;
            if (IsHouseRatePostTx(CTransaction(mtx)) && !HouseRatePostStillValid(CTransaction(mtx), 100, strReject))
                return strReject;
            return std::string();
        };
        auto fnRate = [nHouse](uint8_t nKind, uint64_t nPrev) {
            HouseRate r;
            r.nHouseID = nHouse;
            r.nKind = nKind;
            r.nBid = r.nAsk = 100000;
            r.nPrevSeq = nPrev;
            if (nKind == HOUSE_RATE_SETKEY)
                r.vchRatePubKey.assign(33, 0x02);
            return H2RateTx(r, 7);
        };
        auto fnCharter = [nHouse](uint64_t nPrev) {
            HouseCharter h;
            h.nHouseID = nHouse;
            h.nKind = HOUSE_CHARTER_ADD;
            h.nChainID = 1;
            h.vchContract.assign(20, 0x45);
            h.nPrevSeq = nPrev;
            CMutableTransaction mtx;
            mtx.nVersion = TRANSACTION_HOUSE_VERSION;
            mtx.nHouseOp = HOUSE_OP_CHARTER;
            CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
            ss << h;
            mtx.vchHousePayload.assign(ss.begin(), ss.end());
            return mtx;
        };
        HouseVault v = GvAdd(1, 0x11, nHouse);
        for (const uint64_t nPrev : {1, 2, 3}) {
            const std::string strWant = nPrev < 2 ? "-stale" : nPrev > 2 ? "-ahead" : "";
            v.nPrevSeq = nPrev;
            BOOST_CHECK_EQUAL(fnSweep(GvTx(v, 0)), strWant.empty() ? "" : "bad-house-vault" + strWant);
            BOOST_CHECK_EQUAL(fnSweep(fnCharter(nPrev)), strWant.empty() ? "" : "bad-house-charter" + strWant);
            BOOST_CHECK_EQUAL(fnSweep(fnRate(HOUSE_RATE_SETKEY, nPrev)),
                              strWant.empty() ? "" : "bad-house-rate" + strWant);
            if (!strWant.empty())   // at the count, a POST goes on to its key (none here)
                BOOST_CHECK_EQUAL(fnSweep(fnRate(HOUSE_RATE_POST, nPrev)), "bad-house-rate" + strWant);
        }
    }
}

BOOST_AUTO_TEST_SUITE_END()
