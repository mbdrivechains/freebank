// Copyright (c) 2026 The FreeBank developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// The script interpreter's conditionals (OP_IF, OP_NOTIF, OP_ELSE, OP_ENDIF) on a fixed corpus: shallow scripts of
// random conditionals, pushes and stack ops, and nested ones 50 to 99 deep with mixed branches and ELSEs at any
// level, some with an ENDIF missing or one too many. Each script is evaluated under the base and the witness v0
// rules, with and without MINIMALIF, and every result (success or the error, the final stack) goes into one digest.
// The golden digest and the per-result counts below were recorded with the interpreter as it was before its
// condition stack changed (vfExec as a vector of bools), so this test passing shows the same results on the corpus.
// Two timings follow: Core's nested-IF bench script, and a disabled case that connects a full block of nested
// conditionals.

#include <chainparams.h>
#include <coins.h>
#include <consensus/consensus.h>
#include <consensus/merkle.h>
#include <consensus/validation.h>
#include <crypto/sha256.h>
#include <miner.h>
#include <random.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <script/script_error.h>
#include <script/sigcache.h>
#include <tinyformat.h>
#include <uint256.h>
#include <utilstrencodings.h>
#include <utiltime.h>
#include <validation.h>

#include <test/sidechain_test_util.h>
#include <test/test_bitcoin.h>

#include <algorithm>
#include <chrono>
#include <cstdlib>
#include <iostream>
#include <map>
#include <string>
#include <vector>

#include <boost/test/unit_test.hpp>

namespace {

typedef std::vector<unsigned char> valtype;

/** One token of a shallow script: conditionals, the values they test, stack ops, and opcodes that fail even in an
 *  unexecuted branch (OP_CAT is disabled; OP_VERIF sits between OP_IF and OP_ENDIF, so it is always evaluated). */
void AddShallowToken(FastRandomContext& rng, CScript& s)
{
    switch (rng.randrange(20)) {
    case 0: case 1: case 2: s << OP_IF; break;
    case 3: case 4: s << OP_NOTIF; break;
    case 5: case 6: s << OP_ELSE; break;
    case 7: case 8: case 9: s << OP_ENDIF; break;
    case 10: s << OP_0; break;
    case 11: s << OP_1; break;
    case 12: s << OP_2; break;
    case 13: {
        // A pushed condition: empty, 0x01, 0x00 (false, not minimal), 0x80 (negative zero), 0x0100 (two bytes)
        static const std::vector<valtype> vPush = {{}, {0x01}, {0x00}, {0x80}, {0x01, 0x00}, {0x02}};
        s << vPush[rng.randrange(vPush.size())];
        break;
    }
    case 14: s << OP_DROP; break;
    case 15: s << OP_DUP; break;
    case 16: s << OP_VERIFY; break;
    case 17: {
        static const std::vector<opcodetype> vOp = {OP_RETURN, OP_NOP, OP_TOALTSTACK, OP_FROMALTSTACK, OP_CAT,
                                                    OP_VERIF, OP_VERNOTIF, OP_NOT, OP_SWAP};
        s << vOp[rng.randrange(vOp.size())];
        break;
    }
    default: {
        // The byte is drawn before the length, in separate statements: a call's arguments are evaluated in an
        // order the compiler picks, so drawing both inside one call gives a different corpus on clang than on gcc.
        const unsigned char ch = rng.randrange(256);
        const uint64_t nLen = rng.randrange(4) + 1;
        s << valtype(nLen, ch);
        break;
    }
    }
}

CScript ShallowScript(FastRandomContext& rng)
{
    CScript s;
    const uint64_t n = rng.randrange(40) + 1;
    for (uint64_t i = 0; i < n; i++)
        AddShallowToken(rng, s);
    return s;
}

/** Nested conditionals nDepth deep: each level's condition pushed up front (true or false, or a non-minimal one
 *  sometimes), an ELSE at some levels (on the way in or the way out), pushes between, and the ENDIFs, with one missing
 *  or one extra now and then. */
CScript NestedScript(FastRandomContext& rng)
{
    const int nDepth = 50 + rng.randrange(50);   // 50-99: with the ENDIFs and ELSEs, at most the 201 counted ops
    CScript s;
    for (int i = 0; i < nDepth; i++) {
        switch (rng.randrange(8)) {
        case 0: s << OP_0; break;
        case 1: s << valtype{0x00}; break;   // false, not minimal
        default: s << OP_1; break;
        }
    }
    int nElse = 0;
    for (int i = 0; i < nDepth; i++) {
        s << (rng.randrange(3) == 0 ? OP_NOTIF : OP_IF);
        if (rng.randrange(4) == 0)
            s << valtype(rng.randrange(3) + 1, 0x51);   // a push (pushes aren't counted ops)
        if (nElse < 2 && rng.randrange(25) == 0) {   // the op limit leaves room for an ELSE or two
            s << OP_ELSE;
            nElse++;
        }
    }
    s << OP_1;
    int nEnd = nDepth;
    const uint64_t r = rng.randrange(10);
    if (r == 0)
        nEnd--;
    else if (r == 1)
        nEnd++;
    for (int i = 0; i < nEnd; i++) {
        s << OP_ENDIF;
        if (nElse < 2 && rng.randrange(25) == 0) {
            s << OP_ELSE;
            nElse++;
        }
    }
    return s;
}

struct RunMode {
    SigVersion sigversion;
    unsigned int flags;
};

/** Hand-written cases, each with its result under the base rules: ELSE and ENDIF without an IF, IFs inside dead
 *  branches, NOTIF mixes, every way an ELSE can flip the top, and conditionals left open at the script's end. */
struct HandCase {
    const char* pszName;
    CScript script;
    bool fOK;
    ScriptError err;
};

std::vector<HandCase> HandCases()
{
    CScript deep, deepElse;
    for (int i = 0; i < 99; i++)
        deep << OP_1;
    deepElse = deep;
    for (int i = 0; i < 99; i++)
        deep << OP_IF;
    deep << OP_1;
    for (int i = 0; i < 99; i++)
        deep << OP_ENDIF;
    for (int i = 0; i < 98; i++) {   // an ELSE at level 49 makes the levels inside it dead
        deepElse << OP_IF;
        if (i == 48)
            deepElse << OP_ELSE;
    }
    deepElse << OP_RETURN;
    for (int i = 0; i < 98; i++)
        deepElse << OP_ENDIF;
    deepElse << OP_1;
    const ScriptError OK = SCRIPT_ERR_OK, UNBALANCED = SCRIPT_ERR_UNBALANCED_CONDITIONAL;
    return {
        {"ELSE without IF", CScript() << OP_1 << OP_ELSE, false, UNBALANCED},
        {"ENDIF without IF", CScript() << OP_1 << OP_ENDIF, false, UNBALANCED},
        {"ELSE after the IF closed", CScript() << OP_1 << OP_IF << OP_ENDIF << OP_ELSE, false, UNBALANCED},
        {"ENDIF after the IF closed", CScript() << OP_1 << OP_IF << OP_ENDIF << OP_ENDIF, false, UNBALANCED},
        {"IF with an empty stack", CScript() << OP_IF << OP_ENDIF, false, UNBALANCED},
        {"IF in a dead branch pops nothing", CScript() << OP_0 << OP_IF << OP_IF << OP_ENDIF << OP_ENDIF << OP_1, true, OK},
        {"NOTIF in a dead branch, ELSE taken",
         CScript() << OP_0 << OP_IF << OP_NOTIF << OP_RETURN << OP_ENDIF << OP_ELSE << OP_1 << OP_ENDIF, true, OK},
        {"NOTIF of false runs", CScript() << OP_0 << OP_NOTIF << OP_1 << OP_ENDIF, true, OK},
        {"NOTIF of true skips", CScript() << OP_1 << OP_NOTIF << OP_RETURN << OP_ENDIF << OP_1, true, OK},
        {"NOTIF inside NOTIF, ELSE",
         CScript() << OP_0 << OP_NOTIF << OP_1 << OP_NOTIF << OP_RETURN << OP_ELSE << OP_1 << OP_ENDIF << OP_ENDIF, true, OK},
        {"IF inside NOTIF inside IF, mixed",
         CScript() << OP_0 << OP_0 << OP_1 << OP_IF << OP_NOTIF << OP_IF << OP_RETURN << OP_ELSE << OP_1 << OP_ENDIF
                   << OP_ENDIF << OP_ENDIF, true, OK},
        {"ELSE flips an all-true stack's top to false",
         CScript() << OP_1 << OP_IF << OP_ELSE << OP_RETURN << OP_ENDIF << OP_1, true, OK},
        {"ELSE flips the top false back to true", CScript() << OP_0 << OP_IF << OP_ELSE << OP_1 << OP_ENDIF, true, OK},
        {"ELSE under a false outer level stays dead",
         CScript() << OP_0 << OP_IF << OP_1 << OP_IF << OP_ELSE << OP_RETURN << OP_ENDIF << OP_ENDIF << OP_1, true, OK},
        {"two ELSEs", CScript() << OP_1 << OP_IF << OP_ELSE << OP_ELSE << OP_1 << OP_ENDIF, true, OK},
        {"three ELSEs", CScript() << OP_1 << OP_IF << OP_ELSE << OP_ELSE << OP_ELSE << OP_RETURN << OP_ENDIF << OP_1, true, OK},
        {"inner level false, outer ELSE",
         CScript() << OP_0 << OP_1 << OP_IF << OP_IF << OP_RETURN << OP_ENDIF << OP_ELSE << OP_RETURN << OP_ENDIF << OP_1,
         true, OK},
        {"popping the first false makes all true",
         CScript() << OP_1 << OP_0 << OP_IF << OP_RETURN << OP_ENDIF << OP_IF << OP_1 << OP_ENDIF, true, OK},
        {"disabled opcode in a dead branch", CScript() << OP_0 << OP_IF << OP_CAT << OP_ENDIF << OP_1, false,
         SCRIPT_ERR_DISABLED_OPCODE},
        {"VERIF in a dead branch", CScript() << OP_0 << OP_IF << OP_VERIF << OP_ENDIF << OP_1, false, SCRIPT_ERR_BAD_OPCODE},
        {"RETURN in a dead branch", CScript() << OP_0 << OP_IF << OP_RETURN << OP_ENDIF << OP_1, true, OK},
        {"open IF at the end", CScript() << OP_1 << OP_IF << OP_1, false, UNBALANCED},
        {"open dead IF at the end", CScript() << OP_0 << OP_IF << OP_1, false, UNBALANCED},
        {"open ELSE at the end", CScript() << OP_1 << OP_IF << OP_1 << OP_ELSE, false, UNBALANCED},
        {"open NOTIF at the end", CScript() << OP_0 << OP_NOTIF << OP_1, false, UNBALANCED},
        {"99 deep, all true", deep, true, OK},
        {"98 deep, ELSE at level 49", deepElse, true, OK},
    };
}

// A chain of 100 blocks with the side DBs, for connecting a block of conditionals (TestBlockValidity).
struct ConditionBlockSetup : public TestChain100Setup {
    sidechain_test::RegtestFamilyScope family;
    sidechain_test::SideDBScope sideDBs;
};

// A coin of spk, put straight into the UTXO set under a fresh id.
COutPoint AddConditionCoin(const CScript& spk)
{
    static uint32_t nNext = 0;
    const COutPoint out(uint256S(strprintf("%064x", 0x5c000000 + nNext++)), 0);
    LOCK(cs_main);
    pcoinsTip->AddCoin(out, Coin(CTxOut(COIN, spk), 1, false, false, false, uint256()), false);
    return out;
}

// nTx txs of nPerTx inputs each, every input spending a fresh coin of spk with an empty scriptSig, to one OP_TRUE
// output.
std::vector<CMutableTransaction> SpendAll(const CScript& spk, int nTx, int nPerTx)
{
    std::vector<CMutableTransaction> vtx(nTx);
    for (CMutableTransaction& tx : vtx) {
        for (int i = 0; i < nPerTx; i++)
            tx.vin.emplace_back(AddConditionCoin(spk));
        tx.vout.assign(1, CTxOut((CAmount)nPerTx * COIN - 10000, CScript() << OP_TRUE));
    }
    return vtx;
}

// The next block from a coinbase-only template, vtx appended.
CBlock NextConditionBlock(const std::vector<CMutableTransaction>& vtx)
{
    BlockAssembler::Options opts;
    opts.blockMinFeeRate = CFeeRate(MAX_MONEY);   // leaves every pooled tx out
    CBlock block;
    std::string strError;
    BOOST_REQUIRE_MESSAGE(BlockAssembler(Params(), opts).GenerateBMMBlock(block, strError, nullptr,
        std::vector<CMutableTransaction>(), uint256(), CScript() << OP_TRUE), strError);
    BOOST_REQUIRE_EQUAL(block.vtx.size(), 1U);
    {
        LOCK(cs_main);
        block.nTime = chainActive.Tip()->GetMedianTimePast() + 1;
    }
    for (const CMutableTransaction& m : vtx)
        block.vtx.push_back(MakeTransactionRef(m));
    const int nCommit = GetWitnessCommitmentIndex(block);
    if (nCommit != -1 && block.vtx.size() > 1) {
        CMutableTransaction cb(*block.vtx[0]);
        cb.vout.erase(cb.vout.begin() + nCommit);
        block.vtx[0] = MakeTransactionRef(std::move(cb));
        LOCK(cs_main);
        GenerateCoinbaseCommitment(block, chainActive.Tip(), Params().GetConsensus());
    }
    block.hashMerkleRoot = BlockMerkleRoot(block);
    return block;
}

// TestBlockValidity's time on vtx's block in ms, the fastest of nRuns, script checks inline (one thread). Each run
// takes its own copy of the txs, their lock times raised by the run's number (every input final), so no run reads an
// earlier run's cached script results. Each run's block is required valid.
double ConnectMs(const std::vector<CMutableTransaction>& vtx, int nRuns)
{
    const int nThreadsBefore = nScriptCheckThreads;
    nScriptCheckThreads = 0;
    double dBest = 1e18;
    for (int i = 0; i < nRuns; i++) {
        std::vector<CMutableTransaction> vRun(vtx);
        for (CMutableTransaction& tx : vRun) {
            for (const CTxIn& in : tx.vin)
                BOOST_REQUIRE(in.nSequence == CTxIn::SEQUENCE_FINAL);
            tx.nLockTime += i;
        }
        const CBlock block = NextConditionBlock(vRun);
        BOOST_REQUIRE(GetBlockWeight(block) <= MAX_BLOCK_WEIGHT);
        InitSignatureCache();
        LOCK(cs_main);
        CValidationState state;
        const auto t0 = std::chrono::steady_clock::now();
        const bool fValid = TestBlockValidity(state, Params(), block, chainActive.Tip(), true, false);
        const double d = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
        BOOST_REQUIRE_MESSAGE(fValid, FormatStateMessage(state));
        dBest = std::min(dBest, d);
    }
    nScriptCheckThreads = nThreadsBefore;
    return dBest;
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(script_condition_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(conditionals_corpus)
{
    // Recorded before the condition stack changed (see the top of this file); FB_SCRIPT_CONDITION_WRITE=1 prints them.
    static const char* GOLDEN_DIGEST = "dfe7b32fe99ef6ab496e8c74f1d6082fd3111189dae37d391bca88faac4e5bc2";
    static const std::map<std::string, int> GOLDEN_COUNTS = {
        {"Attempted to use a disabled opcode", 161},
        {"Data push larger than necessary", 86},
        {"Invalid OP_IF construction", 9763},
        {"OP_IF/NOTIF argument must be minimal", 541},
        {"OP_RETURN was encountered", 166},
        {"Opcode missing or not understood", 321},
        {"Operation not valid with the current altstack size", 142},
        {"Operation not valid with the current stack size", 2227},
        {"Script failed an OP_VERIFY operation", 104},
        {"ok", 2596},
        {"unknown error", 1},
    };

    const RunMode vMode[] = {
        {SIGVERSION_BASE, 0},
        {SIGVERSION_BASE, SCRIPT_VERIFY_MINIMALIF},
        {SIGVERSION_WITNESS_V0, 0},
        {SIGVERSION_WITNESS_V0, SCRIPT_VERIFY_MINIMALIF | SCRIPT_VERIFY_MINIMALDATA},
    };
    // The hand-written cases first, their base-rule result checked by name; then the random ones.
    const std::vector<HandCase> vHand = HandCases();
    for (const HandCase& c : vHand) {
        std::vector<valtype> stack;
        ScriptError err;
        const bool fOK = EvalScript(stack, c.script, 0, BaseSignatureChecker(), SIGVERSION_BASE, &err);
        BOOST_CHECK_MESSAGE(fOK == c.fOK && err == c.err, strprintf("%s: %s, want %s", c.pszName,
                            fOK ? "ok" : ScriptErrorString(err), c.fOK ? "ok" : ScriptErrorString(c.err)));
    }
    FastRandomContext rng(uint256S("c0d1710e5c0d1710e5c0d1710e5c0d1710e5c0d1710e5c0d1710e5c0d1710e5"));
    CSHA256 hasher;
    std::map<std::string, int> mapCount;
    int nScripts = 0;
    const int nHand = vHand.size();
    for (int i = 0; i < nHand + 4000; i++) {
        const CScript script = i < nHand ? vHand[i].script : (i % 5 == 4 ? NestedScript(rng) : ShallowScript(rng));
        nScripts++;
        for (const RunMode& mode : vMode) {
            std::vector<valtype> stack;
            ScriptError err;
            const bool fOK = EvalScript(stack, script, mode.flags, BaseSignatureChecker(), mode.sigversion, &err);
            std::string strResult = strprintf("%d %d %d %s %u", i, fOK, (int)err, HexStr(script), stack.size());
            for (const valtype& v : stack)
                strResult += " " + HexStr(v);
            strResult += "\n";
            hasher.Write((const unsigned char*)strResult.data(), strResult.size());
            mapCount[fOK ? std::string("ok") : std::string(ScriptErrorString(err))]++;
        }
    }
    unsigned char out[CSHA256::OUTPUT_SIZE];
    hasher.Finalize(out);
    const std::string strDigest = HexStr(out, out + sizeof(out));

    if (std::getenv("FB_SCRIPT_CONDITION_WRITE")) {
        std::cout << "CONDITION| static const char* GOLDEN_DIGEST = \"" << strDigest << "\";\n";
        std::cout << "CONDITION| static const std::map<std::string, int> GOLDEN_COUNTS = {\n";
        for (const auto& c : mapCount)
            std::cout << "CONDITION|     {\"" << c.first << "\", " << c.second << "},\n";
        std::cout << "CONDITION| };\n";
    }
    BOOST_CHECK_EQUAL(nScripts, nHand + 4000);
    // The corpus reaches each result a conditional can give.
    for (const char* psz : {"ok", "Invalid OP_IF construction", "OP_IF/NOTIF argument must be minimal",
                            "Attempted to use a disabled opcode", "Opcode missing or not understood", "OP_RETURN was encountered",
                            "Script failed an OP_VERIFY operation", "Operation not valid with the current stack size"})
        BOOST_CHECK_MESSAGE(mapCount.count(psz) && mapCount[psz] > 0, std::string("the corpus never gives: ") + psz);
    for (const auto& c : GOLDEN_COUNTS)
        BOOST_CHECK_MESSAGE(mapCount[c.first] == c.second,
                            strprintf("%s: %d results, recorded %d", c.first, mapCount[c.first], c.second));
    BOOST_CHECK_MESSAGE(mapCount.size() == GOLDEN_COUNTS.size(), "a result kind the recording doesn't have");
    BOOST_CHECK_MESSAGE(strDigest == GOLDEN_DIGEST, "the corpus results differ from the recording: " + strDigest);
}

// Core's VerifyNestedIfScript bench (bench/verify_script.cpp; this tree builds with --disable-bench) as a unit case: 100
// nested OP_1 OP_IF, 1,000 OP_1, 100 OP_ENDIF. It always checks the script evaluates; with FB_SCRIPT_CONDITION_TIMING=N
// it also evaluates it N times and prints the time taken.
BOOST_AUTO_TEST_CASE(nested_if_bench_script)
{
    CScript script;
    for (int i = 0; i < 100; ++i)
        script << OP_1 << OP_IF;
    for (int i = 0; i < 1000; ++i)
        script << OP_1;
    for (int i = 0; i < 100; ++i)
        script << OP_ENDIF;
    std::vector<valtype> stack;
    ScriptError err;
    BOOST_CHECK(EvalScript(stack, script, 0, BaseSignatureChecker(), SIGVERSION_BASE, &err));
    BOOST_CHECK_EQUAL(stack.size(), 1000U);
    const char* pszTiming = std::getenv("FB_SCRIPT_CONDITION_TIMING");
    if (!pszTiming)
        return;
    const int nRuns = std::max(1, atoi(pszTiming));
    const int64_t nStart = GetTimeMicros();
    for (int i = 0; i < nRuns; i++) {
        std::vector<valtype> stackCopy;
        BOOST_REQUIRE(EvalScript(stackCopy, script, 0, BaseSignatureChecker(), SIGVERSION_BASE, &err));
    }
    const int64_t nMicros = GetTimeMicros() - nStart;
    std::cout << strprintf("TIMING| nested_if_bench_script: %d runs, %d us, %.2f us per run\n", nRuns, nMicros,
                           (double)nMicros / nRuns);
}

// A measurement, run by name: a full block (10 txs of 2,436 inputs) whose coins each hold 10 KB of one-byte pushes in
// a branch that never runs (OP_0 OP_IF ... OP_ENDIF OP_1), and the same inside 100 nested OP_IFs (OP_0, 100 OP_IF,
// the pushes, 100 OP_ENDIF, OP_1). Prints each block's connect time and their ratio.
BOOST_FIXTURE_TEST_CASE(nested_if_block_timing, ConditionBlockSetup, *boost::unit_test::disabled())
{
    const int RUNS = 3, TXS = 10, INPUTS = 2436;
    CScript cDead, cNested;
    cDead << OP_0 << OP_IF;
    while (cDead.size() + 2 < MAX_SCRIPT_SIZE)
        cDead << OP_1;
    cDead << OP_ENDIF << OP_1;
    cNested << OP_0;
    for (int i = 0; i < 100; i++)
        cNested << OP_IF;
    while (cNested.size() + 101 < MAX_SCRIPT_SIZE)
        cNested << OP_1;
    for (int i = 0; i < 100; i++)
        cNested << OP_ENDIF;
    cNested << OP_1;
    BOOST_REQUIRE(cDead.size() <= MAX_SCRIPT_SIZE && cNested.size() <= MAX_SCRIPT_SIZE);
    const double dDead = ConnectMs(SpendAll(cDead, TXS, INPUTS), RUNS);
    const double dNested = ConnectMs(SpendAll(cNested, TXS, INPUTS), RUNS);
    std::cout << strprintf("TIMING| nested_if_block_timing: %d inputs; pushes in a dead branch %.1f ms, inside 100 "
                           "nested OP_IFs %.1f ms; nested/dead %.2f\n", TXS * INPUTS, dDead, dNested, dNested / dDead);
}

BOOST_AUTO_TEST_SUITE_END()
