// Copyright (c) 2026 The FreeBank developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <hash.h>
#include <key.h>
#include <test/block_cost_unit.h>
#include <test/test_bitcoin.h>
#include <tinyformat.h>
#include <uint256.h>
#include <validation.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <chrono>
#include <numeric>
#include <string>
#include <vector>

BOOST_FIXTURE_TEST_SUITE(verify_unit_tests, BasicTestingSetup)

// FbVerifyStrict's time, as the block-cost measurements take their unit (check_units_weights' verify loop, the same
// key, message and signature), and the SHA-256 loop's that carries it (test/block_cost_unit.h): per run, 2,000 single
// calls, their mean and 99th percentile, then one SHA-256 sample; over 20 runs, each one's median, second highest and
// highest, and R, the median mean over the median sample: BC_REF_RATIO when run before the library swap (off by
// default: a measurement, run by name).
BOOST_AUTO_TEST_CASE(verify_unit_mean, *boost::unit_test::disabled())
{
    const int RUNS = 20, CALLS = 2000;
    const std::string strSeed = strprintf("check units key %u", 9001);
    const uint256 hSeed = Hash(strSeed.begin(), strSeed.end());
    CKey key;
    key.Set(hSeed.begin(), hSeed.end(), true);
    const CPubKey pub = key.GetPubKey();
    const uint256 hash = Hash(BEGIN(RUNS), END(RUNS));
    std::vector<unsigned char> vchSig;
    BOOST_REQUIRE(key.Sign(hash, vchSig));
    std::string strImpl;
    const bool fImpl = BcShaImplementationOk(strImpl);
    bool fOk = true;
    std::vector<double> vMean, vP99, vSha;
    for (int nRun = 0; nRun < RUNS; nRun++) {
        std::vector<double> v;
        v.reserve(CALLS);
        for (int i = 0; i < CALLS; i++) {
            const auto t0 = std::chrono::steady_clock::now();
            fOk = FbVerifyStrict(pub, hash, vchSig) && fOk;
            v.push_back(std::chrono::duration<double, std::nano>(std::chrono::steady_clock::now() - t0).count());
        }
        std::sort(v.begin(), v.end());
        vMean.push_back(std::accumulate(v.begin(), v.end(), 0.0) / v.size());
        vP99.push_back(v[v.size() * 99 / 100]);
        vSha.push_back(BcShaSampleNs());
        BOOST_TEST_MESSAGE(strprintf("verify unit, run %d: FbVerifyStrict mean %.0f ns, p99 %.0f ns; the SHA-256 loop "
                                     "%.0f ns; their ratio %.6g", nRun + 1, vMean.back(), vP99.back(), vSha.back(),
                                     vMean.back() / vSha.back()));
    }
    BOOST_CHECK(fOk);
    std::sort(vMean.begin(), vMean.end());
    std::sort(vP99.begin(), vP99.end());
    std::sort(vSha.begin(), vSha.end());
    BOOST_TEST_MESSAGE(strprintf("verify unit: FbVerifyStrict mean %.0f ns (median run), %.0f (second highest), %.0f "
                                 "(highest); p99 %.0f ns (median run), %.0f, %.0f; a unit %.1f ns",
                                 vMean[RUNS / 2], vMean[RUNS - 2], vMean[RUNS - 1], vP99[RUNS / 2], vP99[RUNS - 2],
                                 vP99[RUNS - 1], vMean[RUNS / 2] / 1000));
    BOOST_TEST_MESSAGE(strprintf("verify unit: the SHA-256 loop %.0f ns (median run), %.0f (lowest), %.0f (highest); "
                                 "CSHA256 %s; R = the median mean / the median loop = %.6g (BC_REF_RATIO %.6g, "
                                 "measured with %s)", vSha[RUNS / 2], vSha[0], vSha[RUNS - 1], strImpl,
                                 vMean[RUNS / 2] / vSha[RUNS / 2], BC_REF_RATIO, BC_REF_SHA256));
    BOOST_CHECK_MESSAGE(fImpl, "CSHA256 runs " + strImpl + ", not " + BC_REF_SHA256);
}

BOOST_AUTO_TEST_SUITE_END()
