// Copyright (c) 2026 The FreeBank developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// FR-1 RULE-A S11 (gateway docs/freebank/fr1/rulea_ban.md 3.1.7): what the family A cost suites share. The stage counts
// of the op checker a probe ran (RULE-A's gate, consensus_ops.h), and the timing gate: counters are asserted on every
// run, timing only on a quiet box.

#ifndef BITCOIN_TEST_FA_STAGE_UTIL_H
#define BITCOIN_TEST_FA_STAGE_UTIL_H

#include <consensus/validation.h>
#include <consensus_ops.h>
#include <tinyformat.h>

#include <cstdio>
#include <cstdlib>
#include <functional>
#include <string>

/** The 1-minute load average when the test binary started (-1 if /proc/loadavg can't be read). Read once at start-up:
 *  the suite's own run adds about 1.0 to it, so a later read would never see a quiet box. */
inline double FaReadLoadAvg()
{
    double d = -1;
    if (FILE* f = fopen("/proc/loadavg", "r")) {
        if (fscanf(f, "%lf", &d) != 1)
            d = -1;
        fclose(f);
    }
    return d;
}
static const double g_dFaLoadAtStart = FaReadLoadAvg();

/** Is the 1 ms line (and each suite's other timing limits) enforced? FAMILY_A_COST_ENFORCE: unset or "0", report only;
 *  "1", enforce (a quiet machine, run by hand); "quiet", enforce when the load average was under 1.0 as the binary
 *  started, else report (the nightly job: CI on a quiet box without flaky shared runs). FAMILY_A_COST_REPORT_ONLY
 *  overrides both. Refusal reasons, DoS scores and the stage counters are hard assertions everywhere. */
inline bool FaCostEnforced()
{
    const char* p = getenv("FAMILY_A_COST_ENFORCE");
    if (!p || !*p || std::string(p) == "0" || getenv("FAMILY_A_COST_REPORT_ONLY"))
        return false;
    if (std::string(p) == "quiet")
        return g_dFaLoadAtStart >= 0 && g_dFaLoadAtStart < 1.0;
    return true;
}

/** Timed lines on a shared box. Load only adds time, so the least of several readings is the closest to the code's own
 *  cost, and a cost that is over its line stays over it in every round: more rounds can't pass it. With six streams
 *  building at once a full suite read MP2-5 at 2,173 us against its 2,000 us line; alone it read 865 and 985 us. The
 *  most rounds a timed line runs: */
static const int FA_MAX_ROUNDS = 5;

/** Runs fnRound (one round of timed runs; the caller keeps its minima across rounds) until fnOver() says the reading so
 *  far is under its line, or nMaxRounds rounds in all. A quiet box runs one round. Each round's probes must be fresh (a
 *  repeated tx would meet its own cached signatures). Returns the rounds run, for the test's message. */
inline int FaRounds(const std::function<void()>& fnRound, const std::function<bool()>& fnOver, int nMaxRounds = FA_MAX_ROUNDS)
{
    int n = 0;
    do {
        fnRound();
        n++;
    } while (n < nMaxRounds && fnOver());
    return n;
}

/** The stage counts of the op checker an ATMP or ConnectBlock call ran. A checker that declares an OpStages scope (the
 *  arm steps, S3-S6, add them) leaves its counts in OpStageLast(); Mark() before the call sets a marker scope's counts
 *  there, so Read() after it tells whether a staged checker ran. The marker: 0xFA57 KEY reads in WORK and nothing
 *  else, which no checker makes. */
struct FaStages {
    static const uint32_t MARK = 0xFA57;
    OpStageCounts counts = {};
    bool fStaged = false;   // a checker declared a scope during the call

    static void Mark()
    {
        OpStages marker(GetOpRule(2, 0), OpPath::BLOCK);   // version 2 has no family: a NONE row, no latch
        marker.Enter(OpStage::WORK);
        for (uint32_t i = 0; i < MARK; i++)
            OpRead(OpReadKind::KEY, "FaStages::Mark");
    }
    static bool IsMark(const OpStageCounts& c)
    {
        for (int s = 0; s < 5; s++)
            for (int k = 0; k < 4; k++)
                if (c.n[s][k] != ((s == (int)OpStage::WORK && k == (int)OpReadKind::KEY) ? MARK : 0u))
                    return false;
        return c.refusedAt == OpStage::WORK;
    }
    static FaStages Read()
    {
        FaStages r;
        r.counts = OpStageLast();
        r.fStaged = !IsMark(r.counts);
        return r;
    }
    uint32_t N(OpStage s, OpReadKind k) const { return counts.n[(int)s][(int)k]; }
    /** Reads of kind k in the stages before s. */
    uint32_t Before(OpStage s, OpReadKind k) const
    {
        uint32_t n = 0;
        for (int i = 0; i < (int)s; i++)
            n += counts.n[i][(int)k];
        return n;
    }
    std::string ToString() const
    {
        if (!fStaged)
            return "unstaged";
        static const char* const STAGE[] = {"OUTSIDE", "BYTES", "AUTH", "GUARD", "WORK"};
        std::string str = strprintf("refused in %s;", STAGE[(int)counts.refusedAt]);
        for (int s = 1; s < 5; s++)
            str += strprintf(" %s %u/%u/%u/%u", STAGE[s], counts.n[s][0], counts.n[s][1], counts.n[s][2], counts.n[s][3]);
        return str + " (input/key/index/scan)";
    }
};

#endif // BITCOIN_TEST_FA_STAGE_UTIL_H
