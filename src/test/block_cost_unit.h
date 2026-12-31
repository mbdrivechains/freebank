// Copyright (c) 2026 The FreeBank developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef FREEBANK_TEST_BLOCK_COST_UNIT_H
#define FREEBANK_TEST_BLOCK_COST_UNIT_H

#include <crypto/sha256.h>
#include <tinyformat.h>

#include <algorithm>
#include <chrono>
#include <cstring>
#include <string>
#include <vector>

/** The block-cost measurements (check_units_tests, block_cost_tests, block_cost_sigcheck_tests; off by default) count
 *  time in units of FbVerifyStrict's work as it was on the bundled secp256k1 library before its swap to v0.8.0, so that
 *  a faster verify after the swap leaves every weight's gate and the bar where they were set. The figures below were
 *  measured once, on miner3 with the depends build (-O2, test_bitcoin dynamically linked); a run carries them to its
 *  own machine and load by a SHA-256 loop timed in the same process, which the swap does not touch: the run's figure
 *  for each is the recorded one times the run's SHA-256 loop over the recorded box's (the factor, BcLiveUnit). The
 *  figures, the ratio and how each was taken are in the block-cost design notes. */

/** FbVerifyStrict's mean and 99th percentile on the recorded box, in ns: the median over 20 runs of 2,000 calls. */
static const double BC_VERIFY_MEAN_NS = 70500;
static const double BC_VERIFY_P99_NS = 97500;
/** The bar on the recorded box: the verify-only block (the count's checks of failing full-size signatures on 237-byte
 *  witness scripts, 66 an input; 452 inputs), ConnectBlock through TestBlockValidity on one thread, the least of 3
 *  runs: its time in ms, and that over its count, in ns a unit. With 7.5% for parses, the bar * 1.075. */
static const double BC_BAR_MS = 2176;
static const double BC_BAR_UNIT_NS = 72.6;
/** The bar for blocks connected cold with their side DB commit, on the recorded box: the checks-alone block
 *  (WitnessChecksTxs filling the count) connected so, in ms and in ns a unit. */
static const double BC_BAR_COLD_MS = 1865;
static const double BC_BAR_COLD_UNIT_NS = 62.2;

/** The SHA-256 loop: BC_SHA_LOOP_WRITES hashes (CSHA256, one Write and Finalize each) of a BC_SHA_LOOP_BYTES buffer,
 *  zeroed at the start of a sample, each hash copied into the buffer's first 32 bytes; a sample is the median of
 *  BC_SHA_SAMPLE_LOOPS loops, after one loop not counted, in ns a loop. */
static const size_t BC_SHA_LOOP_BYTES = 65536;
static const int BC_SHA_LOOP_WRITES = 256;
static const int BC_SHA_SAMPLE_LOOPS = 11;
/** The ratio of FbVerifyStrict's mean to the SHA-256 loop's sample before the swap (verify_unit_mean: the median
 *  of each over 20 runs, interleaved, in one process; on the parent of the swap, miner1, the median of 4 processes),
 *  and the CSHA256 implementation it was measured with (SHA256AutoDetect). A run on another implementation is not
 *  comparable. */
static const double BC_REF_RATIO = 0.00147215;
static const char* const BC_REF_SHA256 = "sse4";

/** One loop, in ns */
static inline double BcShaLoopNs(std::vector<unsigned char>& vBuf)
{
    unsigned char out[CSHA256::OUTPUT_SIZE];
    const auto t0 = std::chrono::steady_clock::now();
    for (int i = 0; i < BC_SHA_LOOP_WRITES; i++) {
        CSHA256().Write(vBuf.data(), vBuf.size()).Finalize(out);
        std::memcpy(vBuf.data(), out, sizeof(out));
    }
    return std::chrono::duration<double, std::nano>(std::chrono::steady_clock::now() - t0).count();
}

/** One sample, in ns a loop */
static inline double BcShaSampleNs()
{
    std::vector<unsigned char> vBuf(BC_SHA_LOOP_BYTES, 0);
    BcShaLoopNs(vBuf);
    std::vector<double> v;
    for (int i = 0; i < BC_SHA_SAMPLE_LOOPS; i++)
        v.push_back(BcShaLoopNs(vBuf));
    std::sort(v.begin(), v.end());
    return v[v.size() / 2];
}

/** Whether CSHA256 runs the implementation BC_REF_RATIO was measured with; strImpl gets the one it runs */
static inline bool BcShaImplementationOk(std::string& strImpl)
{
    strImpl = SHA256AutoDetect();
    return strImpl == BC_REF_SHA256;
}

/** The recorded figures carried to this run: SHA-256 samples taken between a measurement's timings, their median times
 *  BC_REF_RATIO being FbVerifyStrict's pre-swap mean on this machine and load, and that over BC_VERIFY_MEAN_NS the
 *  factor every recorded figure is multiplied by. */
class BcLiveUnit
{
    std::vector<double> m_vSha;

public:
    /** The factor for one sample */
    static double FactorOf(double dShaNs) { return dShaNs * BC_REF_RATIO / BC_VERIFY_MEAN_NS; }
    double Sample()
    {
        m_vSha.push_back(BcShaSampleNs());
        return m_vSha.back();
    }
    size_t Samples() const { return m_vSha.size(); }
    double ShaNs() const
    {
        std::vector<double> v = m_vSha;
        std::sort(v.begin(), v.end());
        return v.empty() ? 0 : v[v.size() / 2];
    }
    double Factor() const { return FactorOf(ShaNs()); }
    double VerifyMeanNs() const { return BC_VERIFY_MEAN_NS * Factor(); }
    double VerifyP99Ns() const { return BC_VERIFY_P99_NS * Factor(); }
    double BarMs() const { return BC_BAR_MS * Factor(); }
    double BarUnitNs() const { return BC_BAR_UNIT_NS * Factor(); }
    double BarColdMs() const { return BC_BAR_COLD_MS * Factor(); }
    double BarColdUnitNs() const { return BC_BAR_COLD_UNIT_NS * Factor(); }
    std::string Describe() const
    {
        return strprintf("the SHA-256 loop %.0f ns (the median of %u samples), so FbVerifyStrict's pre-swap mean is "
                         "%.0f ns here, %.3fx the recorded box's (R %.6g)", ShaNs(), Samples(), VerifyMeanNs(),
                         Factor(), BC_REF_RATIO);
    }
};

#endif // FREEBANK_TEST_BLOCK_COST_UNIT_H
