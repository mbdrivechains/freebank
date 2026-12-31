// Copyright (c) 2026 The FreeBank developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// FR-1 package 1, ARITH step A1 (binding_arith.md s3.5, s3.7): the amount primitives, and the four rows fixed with them
// in place, each preserving today's results: the deposit book's exits (BL2-11), the block's deposit payout range
// (CR1-25), the gram schedule's validator (HR5-15, TR1-10) and the template's clock lane (MP5-15).

#include <consensus/arith.h>

#include <amount.h>
#include <bill.h>       // validation_credit.h's types
#include <chainparams.h>
#include <chainparamsbase.h>
#include <coins.h>
#include <consensus/validation.h>
#include <deposit.h>    // validation_credit.h's types
#include <house.h>
#include <miner.h>
#include <note.h>
#include <pool.h>       // validation_credit.h's types
#include <test/test_bitcoin.h>
#include <tinyformat.h>
#include <validation.h>
#include <validation_credit.h>

#include <cstdlib>
#include <limits>
#include <memory>
#include <string>
#include <vector>

#include <boost/test/unit_test.hpp>

namespace {
const unsigned __int128 U128_MAX = ~(unsigned __int128)0;
} // namespace

BOOST_FIXTURE_TEST_SUITE(arith_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(primitives)
{
    // DivUp: exact divisions stay, any remainder rounds up; the largest numerator doesn't wrap.
    BOOST_CHECK(DivUp(0, 7) == 0);
    BOOST_CHECK(DivUp(1, 7) == 1);
    BOOST_CHECK(DivUp(7, 7) == 1);
    BOOST_CHECK(DivUp(8, 7) == 2);
    BOOST_CHECK(DivUp(999, 1000) == 1);
    BOOST_CHECK(DivUp(U128_MAX, 1) == U128_MAX);
    BOOST_CHECK(DivUp(U128_MAX, 2) == U128_MAX / 2 + 1);
    // Today's inline ceiling, (x * p + 999) / 1000, is DivUp(x * p, 1000) wherever x * p + 999 doesn't wrap.
    for (uint64_t x : std::vector<uint64_t>{0, 1, 999, 1000, 1001, 123456789, (uint64_t)MAX_MONEY})
        for (uint64_t p : std::vector<uint64_t>{0, 1, 7, 1000, 1999})
            BOOST_CHECK(DivUp((unsigned __int128)x * p, 1000) == ((unsigned __int128)x * p + 999) / 1000);

    // ClampMoney: MAX_MONEY and below pass, anything above is MAX_MONEY.
    BOOST_CHECK_EQUAL(ClampMoney(0), 0);
    BOOST_CHECK_EQUAL(ClampMoney((unsigned __int128)MAX_MONEY), MAX_MONEY);
    BOOST_CHECK_EQUAL(ClampMoney((unsigned __int128)MAX_MONEY + 1), MAX_MONEY);
    BOOST_CHECK_EQUAL(ClampMoney(U128_MAX), MAX_MONEY);

    // MoneyRangeSigned: the closed range [-MAX_MONEY, MAX_MONEY], INT64_MIN outside it.
    BOOST_CHECK(MoneyRangeSigned(0));
    BOOST_CHECK(MoneyRangeSigned(MAX_MONEY) && MoneyRangeSigned(-MAX_MONEY));
    BOOST_CHECK(!MoneyRangeSigned(MAX_MONEY + 1) && !MoneyRangeSigned(-MAX_MONEY - 1));
    BOOST_CHECK(!MoneyRangeSigned(std::numeric_limits<CAmount>::max()));
    BOOST_CHECK(!MoneyRangeSigned(std::numeric_limits<CAmount>::min()));

    // SubNoUnderflow: a - b when b <= a; otherwise false, out untouched.
    unsigned __int128 out = 42;
    BOOST_CHECK(SubNoUnderflow(10, 3, out) && out == 7);
    BOOST_CHECK(SubNoUnderflow(10, 10, out) && out == 0);
    out = 42;
    BOOST_CHECK(!SubNoUnderflow(10, 11, out) && out == 42);
    BOOST_CHECK(!SubNoUnderflow(0, 1, out) && out == 42);
    BOOST_CHECK(SubNoUnderflow(U128_MAX, U128_MAX, out) && out == 0);
}

/** CR1-25: the block's deposit payout check now reads MoneyRangeSigned where it read MoneyRange(std::abs()). Same
 *  answer on every value abs is defined for; on INT64_MIN the old code was undefined (it gave INT64_MIN, refused, on
 *  this compiler), the new one refuses. The site's reason and score are unchanged ("bad-deposit-amount-range", 100). */
BOOST_AUTO_TEST_CASE(deposit_payout_range_same_answer)
{
    const CAmount nMin = std::numeric_limits<CAmount>::min();
    const CAmount nMax = std::numeric_limits<CAmount>::max();
    for (CAmount n : {(CAmount)0, (CAmount)1, (CAmount)-1, MAX_MONEY, -MAX_MONEY, MAX_MONEY + 1, -MAX_MONEY - 1,
                      MAX_MONEY / 2, -MAX_MONEY / 2, nMax, nMin + 1, 2 * MAX_MONEY, -2 * MAX_MONEY})
        BOOST_CHECK_MESSAGE(MoneyRangeSigned(n) == MoneyRange(std::abs(n)), strprintf("n = %d", n));
    BOOST_CHECK(!MoneyRangeSigned(nMin));
    // The running sum: both terms already in range, so their sum can't overflow an int64.
    BOOST_CHECK(!MoneyRangeSigned(MAX_MONEY + MAX_MONEY) && !MoneyRangeSigned(-MAX_MONEY - MAX_MONEY));
    BOOST_CHECK(MoneyRangeSigned(MAX_MONEY + -MAX_MONEY));
}

/** BL2-11: a receipt's exit takes its principal and its clock-weighted maturity off the house's deposit book, or is
 *  refused under the op's reason (DoS 100) with the book untouched. ORIGINATE's add and the exits are symmetric, so it
 *  never fires on a chain; a hand-set book shows it. */
BOOST_AUTO_TEST_CASE(deposit_book_exit)
{
    Coin receipt;
    receipt.fDeposit = true;
    receipt.nDepositPrincipal = 5000;
    receipt.nDepositOriginationHeight = 0;   // TermClockMaturity's clock-free case: the weight is principal x maturity
    receipt.nDepositMaturityHeight = 1440;
    const unsigned __int128 nWeight = (unsigned __int128)5000 * TermClockMaturity(0, 1440).Value();
    BOOST_CHECK(nWeight == (unsigned __int128)5000 * 1440);

    const auto Book = [&](uint64_t nUnits, unsigned __int128 nWt) {
        CHouse h;
        h.nDepositUnits = nUnits;
        h.SetDepositWtMaturity(nWt);
        return h;
    };
    const char* const pszReject = "bad-deposit-withdraw-book-underflow";

    {   // The exact book: both come off to zero.
        CHouse h = Book(5000, nWeight);
        CValidationState state;
        BOOST_CHECK(DepositBookExit(h, receipt, state, pszReject));
        BOOST_CHECK(state.IsValid());
        BOOST_CHECK_EQUAL(h.nDepositUnits, 0U);
        BOOST_CHECK(h.DepositWtMaturity() == 0);
    }
    {   // More on the book: the receipt's share comes off, the rest stays.
        CHouse h = Book(12000, nWeight + 777);
        CValidationState state;
        BOOST_CHECK(DepositBookExit(h, receipt, state, pszReject));
        BOOST_CHECK_EQUAL(h.nDepositUnits, 7000U);
        BOOST_CHECK(h.DepositWtMaturity() == 777);
    }
    {   // The weight one short: refused, nothing moves (before, it wrapped to about 2^128).
        CHouse h = Book(5000, nWeight - 1);
        CValidationState state;
        BOOST_CHECK(!DepositBookExit(h, receipt, state, pszReject));
        int nDoS = 0;
        BOOST_CHECK(state.IsInvalid(nDoS) && nDoS == 100);
        BOOST_CHECK_EQUAL(state.GetRejectReason(), pszReject);
        BOOST_CHECK_EQUAL(h.nDepositUnits, 5000U);
        BOOST_CHECK(h.DepositWtMaturity() == nWeight - 1);
    }
    {   // The principal short (each caller checks it first, under its own reason): refused here too.
        CHouse h = Book(4999, nWeight);
        CValidationState state;
        BOOST_CHECK(!DepositBookExit(h, receipt, state, pszReject));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), pszReject);
        BOOST_CHECK_EQUAL(h.nDepositUnits, 4999U);
        BOOST_CHECK(h.DepositWtMaturity() == nWeight);
    }
}

/** HR5-15, TR1-10: a gram schedule is non-empty, starts at 0, rises strictly, and every step's till ratio is non-zero
 *  (it divides). Every network's schedule passes, and each test updater keeps it valid. */
BOOST_AUTO_TEST_CASE(gram_schedule_validator)
{
    const Consensus::GramParams gp;
    Consensus::GramParams gpZero;
    gpZero.nTillMinBps = 0;

    BOOST_CHECK(GramScheduleIsValid({{0, gp}}));
    BOOST_CHECK(GramScheduleIsValid({{0, gp}, {10, gp}, {11, gp}}));
    BOOST_CHECK(!GramScheduleIsValid({}));
    BOOST_CHECK(!GramScheduleIsValid({{1, gp}}));                   // doesn't start at 0
    BOOST_CHECK(!GramScheduleIsValid({{0, gp}, {10, gp}, {10, gp}}));   // two steps at one height
    BOOST_CHECK(!GramScheduleIsValid({{0, gp}, {10, gp}, {5, gp}}));    // out of order
    BOOST_CHECK(!GramScheduleIsValid({{0, gpZero}}));                 // a zero till ratio, first step ...
    BOOST_CHECK(!GramScheduleIsValid({{0, gp}, {10, gpZero}}));       // ... or a later one

    for (const std::string& chain : {CBaseChainParams::MAIN, CBaseChainParams::BETA, CBaseChainParams::EASYNET,
                                     CBaseChainParams::REGTEST}) {
        const std::unique_ptr<CChainParams> params = CreateChainParams(chain);
        BOOST_CHECK_MESSAGE(GramScheduleIsValid(params->GetConsensus().vGramSchedule), chain);
        params->UpdateCreateFeeForTest(1);
        params->UpdateRampPeriodForTest(1);
        BOOST_CHECK_MESSAGE(GramScheduleIsValid(params->GetConsensus().vGramSchedule), chain + " after the updaters");
    }
}

/** MP5-15: the clock lane takes at most half the room left. Where the package limit is at or above the block's weight
 *  (always, today) it is the old expression; below, it no longer wraps to almost 2^64 but leaves no room. */
BOOST_AUTO_TEST_CASE(clock_lane_weight)
{
    for (uint64_t nBlock : std::vector<uint64_t>{0, 4000, 300000, 3999999})
        for (uint64_t nLimit : std::vector<uint64_t>{0, 4000, 300000, 4000000, 8000000}) {
            const uint64_t nGot = ClockLaneMaxWeight(nBlock, nLimit);
            if (nLimit >= nBlock)
                BOOST_CHECK_EQUAL(nGot, nBlock + (nLimit - nBlock) / 2);
            else
                BOOST_CHECK_EQUAL(nGot, nBlock);
        }
}

BOOST_AUTO_TEST_SUITE_END()
