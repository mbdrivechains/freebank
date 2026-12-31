// Copyright (c) 2026 The FreeBank developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chainparams.h>
#include <consensus/merkle.h>
#include <consensus/validation.h>
#include <key.h>
#include <miner.h>
#include <policy/policy.h>
#include <script/standard.h>
#include <test/sidechain_test_util.h>
#include <test/test_bitcoin.h>
#include <txmempool.h>
#include <validation.h>

#include <boost/test/unit_test.hpp>

#include <set>

// v0.2.19 (CVE-2025-46598): mempool acceptance caps the legacy signature
// operations a transaction runs (MAX_TX_LEGACY_SIGOPS, Core 30's policy) and its
// weight, whatever its version: this chain leaves standardness off.
//
// From the family rules' switch, the per-block budgets: ConnectBlock refuses a tx running more than
// MAX_TX_LEGACY_SIGOPS legacy signature operations ("bad-txns-legacy-sigops", 100) and a block whose txs run more than
// MAX_BLOCK_LEGACY_SIGOPS together ("bad-blk-legacy-sigops", 100), each counted as GetSpentLegacySigOps counts it,
// before any script runs. Below the switch neither applies. The pool records each entry's count at admission, and the
// template skips a package that would take the block past the budget: a pool above it gives valid templates and every
// tx is mined in a later block.

BOOST_FIXTURE_TEST_SUITE(legacy_sigops_tests, TestChain100Setup)

// A coin locked by n bare OP_CHECKSIGs, injected into the UTXO set, and a tx that
// spends it (its scriptSig does not matter: the cap is checked before scripts run).
static CMutableTransaction SpendManySigOps(int i, unsigned int n)
{
    CScript script;
    for (unsigned int k = 0; k < n; k++)
        script << OP_CHECKSIG;
    const COutPoint outpoint(uint256S(strprintf("%064x", 0x2000 + i)), 0);
    {
        LOCK(cs_main);
        pcoinsTip->AddCoin(outpoint, Coin(CTxOut(COIN, script), 1, false, false, false, uint256()), false);
    }
    CMutableTransaction tx;
    tx.vin.resize(1);
    tx.vin[0].prevout = outpoint;
    tx.vout.resize(1);
    tx.vout[0].nValue = COIN - 100000;
    tx.vout[0].scriptPubKey = CScript() << OP_TRUE;
    return tx;
}

static std::string Accept(const CMutableTransaction& mtx)
{
    LOCK(cs_main);
    CValidationState state;
    AcceptToMemoryPool(mempool, state, MakeTransactionRef(mtx), nullptr, nullptr, true /* bypass_limits */, 0);
    return state.GetRejectReason();
}

BOOST_AUTO_TEST_CASE(legacy_sigops_counted_in_spent_scripts)
{
    const CMutableTransaction tx = SpendManySigOps(0, 100);
    LOCK(cs_main);
    CCoinsViewCache view(pcoinsTip.get());
    BOOST_CHECK_EQUAL(GetSpentLegacySigOps(CTransaction(tx), view), 100U);
}

BOOST_AUTO_TEST_CASE(legacy_sigops_cap_in_mempool_acceptance)
{
    fRequireStandard = false;   // as on this chain's mainnet (the unit default is upstream's true)
    BOOST_CHECK_EQUAL(Accept(SpendManySigOps(1, MAX_TX_LEGACY_SIGOPS + 1)), "bad-txns-nonstandard-too-many-sigops");
    // At the cap the transaction passes this check and fails later, at its script
    const std::string strAtCap = Accept(SpendManySigOps(2, MAX_TX_LEGACY_SIGOPS));
    BOOST_CHECK(!strAtCap.empty() && strAtCap != "bad-txns-nonstandard-too-many-sigops");
    fRequireStandard = true;
}

// ---- The per-block budgets (from the family rules' switch)

// Blocks connect here and the pool admits txs, so the side DBs are needed (TestingSetup makes none).
struct BudgetSetup : public TestChain100Setup {
    sidechain_test::RegtestFamilyScope family;
    sidechain_test::SideDBScope sideDBs;
};

// The switch for one test, put back however it ends.
struct SwitchScope {
    const int nBefore;
    explicit SwitchScope(int nHeight) : nBefore(Params().GetConsensus().nFamilyRuleHeight)
    {
        UpdateFamilyRuleHeight(nHeight);
    }
    ~SwitchScope() { UpdateFamilyRuleHeight(nBefore); }
};

static int TipHeight()
{
    LOCK(cs_main);
    return chainActive.Height();
}

// The next block at the switch (fOn) or one below it.
static void SetSwitchForNextBlock(bool fOn)
{
    UpdateFamilyRuleHeight(TipHeight() + (fOn ? 1 : 2));
}

// A script with exactly n legacy signature operations, counted accurately, that passes when run: the operations sit
// in a branch that never runs (OP_0 OP_IF ... OP_ENDIF OP_1), 20 for each OP_CHECKMULTISIG with no key count before
// it and 1 for each OP_CHECKSIG.
static CScript ScriptWithSigOps(unsigned int n)
{
    BOOST_REQUIRE(n / 20 + n % 20 + 2 <= (unsigned int)MAX_OPS_PER_SCRIPT);
    CScript script;
    script << OP_0 << OP_IF;
    for (unsigned int k = 0; k < n / 20; k++)
        script << OP_CHECKMULTISIG;
    for (unsigned int k = 0; k < n % 20; k++)
        script << OP_CHECKSIG;
    script << OP_ENDIF << OP_1;
    return script;
}

// A coin locked by script, injected into the UTXO set.
static COutPoint CoinWith(int i, const CScript& script)
{
    const COutPoint outpoint(uint256S(strprintf("%064x", 0x3000 + i)), 0);
    LOCK(cs_main);
    pcoinsTip->AddCoin(outpoint, Coin(CTxOut(COIN, script), 1, false, false, false, uint256()), false);
    return outpoint;
}

// A tx spending vIn (each COIN), paying nFee, to one OP_TRUE output.
static CMutableTransaction SpendCoins(const std::vector<COutPoint>& vIn, CAmount nFee)
{
    CMutableTransaction tx;
    for (const COutPoint& in : vIn)
        tx.vin.emplace_back(in);
    tx.vout.resize(1);
    tx.vout[0].nValue = (CAmount)vIn.size() * COIN - nFee;
    tx.vout[0].scriptPubKey = CScript() << OP_TRUE;
    return tx;
}

// One tx running n legacy signature operations in one coin it spends (n <= ~3,900).
static CMutableTransaction TxWithSigOps(int i, unsigned int n, CAmount nFee = 100000)
{
    return SpendCoins({CoinWith(i, ScriptWithSigOps(n))}, nFee);
}

static unsigned int LegacySigOps(const CMutableTransaction& tx)
{
    LOCK(cs_main);
    CCoinsViewCache view(pcoinsTip.get());
    return GetSpentLegacySigOps(CTransaction(tx), view);
}

// The next block from a coinbase-only template, vtx appended (its witness commitment made again over them).
static CBlock NextBlock(const std::vector<CMutableTransaction>& vtx)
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

// ConnectBlock's verdict on the next block holding vtx (TestBlockValidity): "" if valid, else its reason, *pnScore its
// score.
static std::string BlockVerdict(const std::vector<CMutableTransaction>& vtx, int* pnScore = nullptr)
{
    const CBlock block = NextBlock(vtx);
    LOCK(cs_main);
    CValidationState state;
    const bool fValid = TestBlockValidity(state, Params(), block, chainActive.Tip(), true, false);
    int nScore = 0;
    state.IsInvalid(nScore);
    if (pnScore)
        *pnScore = nScore;
    return fValid ? "" : state.GetRejectReason();
}

BOOST_FIXTURE_TEST_CASE(per_block_budgets_one_tx, BudgetSetup)
{
    SwitchScope scope(Consensus::FAMILY_RULE_HEIGHT_NEVER);
    const CMutableTransaction over = TxWithSigOps(0, MAX_TX_LEGACY_SIGOPS + 1);
    const CMutableTransaction at = TxWithSigOps(1, MAX_TX_LEGACY_SIGOPS);
    BOOST_REQUIRE_EQUAL(LegacySigOps(over), MAX_TX_LEGACY_SIGOPS + 1);
    BOOST_REQUIRE_EQUAL(LegacySigOps(at), MAX_TX_LEGACY_SIGOPS);

    int nScore = 0;
    SetSwitchForNextBlock(true);
    BOOST_CHECK_EQUAL(BlockVerdict({over}, &nScore), "bad-txns-legacy-sigops");
    BOOST_CHECK_EQUAL(nScore, 100);
    BOOST_CHECK_EQUAL(BlockVerdict({at}), "");
    SetSwitchForNextBlock(false);
    BOOST_CHECK_EQUAL(BlockVerdict({over}), "");
    UpdateFamilyRuleHeight(Consensus::FAMILY_RULE_HEIGHT_NEVER);
    BOOST_CHECK_EQUAL(BlockVerdict({over}), "");
}

BOOST_FIXTURE_TEST_CASE(per_block_budgets_block_sum, BudgetSetup)
{
    SwitchScope scope(Consensus::FAMILY_RULE_HEIGHT_NEVER);
    BOOST_REQUIRE_EQUAL(MAX_BLOCK_LEGACY_SIGOPS % MAX_TX_LEGACY_SIGOPS, 0U);
    std::vector<CMutableTransaction> vAt;   // MAX_BLOCK_LEGACY_SIGOPS exactly, in txs at the per-tx cap
    for (unsigned int i = 0; i < MAX_BLOCK_LEGACY_SIGOPS / MAX_TX_LEGACY_SIGOPS; i++)
        vAt.push_back(TxWithSigOps(i, MAX_TX_LEGACY_SIGOPS));
    std::vector<CMutableTransaction> vOver = vAt;   // one more
    vOver.push_back(TxWithSigOps(100, 1));
    unsigned int nSum = 0;
    for (const CMutableTransaction& tx : vOver)
        nSum += LegacySigOps(tx);
    BOOST_REQUIRE_EQUAL(nSum, MAX_BLOCK_LEGACY_SIGOPS + 1);

    int nScore = 0;
    SetSwitchForNextBlock(true);
    BOOST_CHECK_EQUAL(BlockVerdict(vOver, &nScore), "bad-blk-legacy-sigops");
    BOOST_CHECK_EQUAL(nScore, 100);
    BOOST_CHECK_EQUAL(BlockVerdict(vAt), "");
    SetSwitchForNextBlock(false);
    BOOST_CHECK_EQUAL(BlockVerdict(vOver), "");
}

// The count's shapes: the 1-of-3 bare multisig (3 in a ~115-byte input), a scriptSig's own operations, a P2SH redeem
// script's, and segwit inputs (0, however many operations their witness scripts hold).
BOOST_FIXTURE_TEST_CASE(per_block_budgets_shapes_counted, BudgetSetup)
{
    SwitchScope scope(Consensus::FAMILY_RULE_HEIGHT_NEVER);
    std::vector<CPubKey> vKeys;
    for (int k = 0; k < 3; k++) {
        CKey key;
        key.MakeNewKey(true);
        vKeys.push_back(key.GetPubKey());
    }
    const CScript scriptMultisig = GetScriptForMultisig(1, vKeys);
    const CScript scriptSigMultisig = CScript() << OP_0 << std::vector<unsigned char>(72, 0x30);
    {
        CMutableTransaction one = SpendCoins({CoinWith(0, scriptMultisig)}, 10000);
        one.vin[0].scriptSig = scriptSigMultisig;
        BOOST_CHECK_EQUAL(LegacySigOps(one), 3U);
        const size_t nInputBytes = ::GetSerializeSize(one.vin[0], SER_NETWORK, PROTOCOL_VERSION);
        BOOST_CHECK(nInputBytes >= 110 && nInputBytes <= 120);
    }
    {
        // Past the per-tx cap in 1-of-3 inputs: refused at the switch before any script runs (its signatures are
        // placeholders, so below the switch the block fails at its scripts instead). The signature-check count refuses
        // it first: each of its operations counts the tx's digest bytes (per_block_budgets_one_tx refuses a tx past
        // this cap and within that count)
        std::vector<COutPoint> vIn;
        const unsigned int nInputs = MAX_TX_LEGACY_SIGOPS / 3 + 1;
        for (unsigned int i = 0; i < nInputs; i++)
            vIn.push_back(CoinWith(1000 + i, scriptMultisig));
        CMutableTransaction tx = SpendCoins(vIn, 100000);
        for (CTxIn& in : tx.vin)
            in.scriptSig = scriptSigMultisig;
        BOOST_REQUIRE_EQUAL(LegacySigOps(tx), 3 * nInputs);
        BOOST_REQUIRE(3 * nInputs > MAX_TX_LEGACY_SIGOPS);
        int nScore = 0;
        SetSwitchForNextBlock(true);
        {
            LOCK(cs_main);
            CCoinsViewCache view(pcoinsTip.get());
            BOOST_CHECK(GetTxCheckUnits(CTransaction(tx), view, SCRIPT_VERIFY_P2SH) > MAX_TX_CHECK_UNITS);
        }
        BOOST_CHECK_EQUAL(BlockVerdict({tx}, &nScore), "bad-txns-sigchecks");
        BOOST_CHECK_EQUAL(nScore, 100);
        SetSwitchForNextBlock(false);
        const std::string strBelow = BlockVerdict({tx});
        BOOST_CHECK(!strBelow.empty() && strBelow != "bad-txns-legacy-sigops" && strBelow != "bad-txns-sigchecks");
    }
    {
        // The scriptSig's own operations count, and a P2SH redeem script's, accurately
        CMutableTransaction tx = SpendCoins({CoinWith(2, ScriptWithSigOps(7))}, 10000);
        tx.vin[0].scriptSig = CScript() << OP_0 << OP_IF << OP_CHECKSIG << OP_CHECKSIG << OP_ENDIF;
        BOOST_CHECK_EQUAL(LegacySigOps(tx), 9U);
        const CScript redeem = ScriptWithSigOps(45);
        CMutableTransaction p2sh = SpendCoins({CoinWith(3, GetScriptForDestination(CScriptID(redeem)))}, 10000);
        p2sh.vin[0].scriptSig = CScript() << std::vector<unsigned char>(redeem.begin(), redeem.end());
        BOOST_CHECK_EQUAL(LegacySigOps(p2sh), 45U);
    }
    {
        // Segwit inputs count 0: P2WPKH, and P2WSH whose witness scripts hold the per-tx cap each. A block of them
        // past the per-block budget, were they counted, is taken at the switch (segwit on for this part only).
        const CScript scriptWpkh = GetScriptForDestination(WitnessV0KeyHash(vKeys[0].GetID()));
        CMutableTransaction wpkh = SpendCoins({CoinWith(4, scriptWpkh)}, 10000);
        BOOST_CHECK_EQUAL(LegacySigOps(wpkh), 0U);
        struct SegwitScope {
            SegwitScope()
            {
                UpdateVersionBitsParameters(Consensus::DEPLOYMENT_SEGWIT, Consensus::BIP9Deployment::ALWAYS_ACTIVE,
                                            Consensus::BIP9Deployment::NO_TIMEOUT);
            }
            ~SegwitScope()
            {
                UpdateVersionBitsParameters(Consensus::DEPLOYMENT_SEGWIT, 0, Consensus::BIP9Deployment::NO_TIMEOUT);
            }
        } segwit;
        const CScript witnessScript = ScriptWithSigOps(MAX_TX_LEGACY_SIGOPS);
        std::vector<CMutableTransaction> vtx;
        unsigned int nWitnessOps = 0;
        for (unsigned int i = 0; nWitnessOps <= MAX_BLOCK_LEGACY_SIGOPS; i++) {
            CMutableTransaction tx = SpendCoins({CoinWith(2000 + i, GetScriptForWitness(witnessScript))}, 10000);
            tx.vin[0].scriptWitness.stack.emplace_back(witnessScript.begin(), witnessScript.end());
            BOOST_CHECK_EQUAL(LegacySigOps(tx), 0U);
            nWitnessOps += MAX_TX_LEGACY_SIGOPS;
            vtx.push_back(tx);
        }
        SetSwitchForNextBlock(true);
        BOOST_CHECK_EQUAL(BlockVerdict(vtx), "");
    }
}

static std::string Pool(const CMutableTransaction& tx)
{
    LOCK(cs_main);
    CValidationState state;
    const bool fAccepted = AcceptToMemoryPool(mempool, state, MakeTransactionRef(tx), nullptr, nullptr,
                                              true /* bypass_limits */, 0);
    return fAccepted ? "" : state.GetRejectReason();
}

static unsigned int PooledLegacySigOps(const CMutableTransaction& tx)
{
    LOCK(mempool.cs);
    const auto it = mempool.mapTx.find(tx.GetHash());
    BOOST_REQUIRE(it != mempool.mapTx.end());
    return it->GetLegacySigOps();
}

// The template on the tip (OP_TRUE coinbase), connected: its txs' legacy operations (counted on the tip's coins)
// and its pooled txs, which leave the pool, and nothing else does.
static void MineTemplate(unsigned int& nLegacy, std::set<uint256>& setTx)
{
    CBlock block;
    std::string strError;
    BOOST_REQUIRE_MESSAGE(BlockAssembler(Params()).GenerateBMMBlock(block, strError, nullptr,
        std::vector<CMutableTransaction>(), uint256(), CScript() << OP_TRUE), strError);
    int nBefore = 0;
    nLegacy = 0;
    setTx.clear();
    {
        LOCK(cs_main);
        CCoinsViewCache view(pcoinsTip.get());
        for (size_t i = 1; i < block.vtx.size(); i++) {
            nLegacy += GetSpentLegacySigOps(*block.vtx[i], view);
            setTx.insert(block.vtx[i]->GetHash());
        }
        block.nTime = chainActive.Tip()->GetMedianTimePast() + 1;
        nBefore = chainActive.Height();
    }
    const size_t nPoolBefore = mempool.size();
    block.hashMerkleRoot = BlockMerkleRoot(block);
    sidechain_test::ProcessBlockWithoutMainchain(std::make_shared<const CBlock>(block));
    BOOST_REQUIRE_MESSAGE(TipHeight() == nBefore + 1, "a template didn't connect");
    BOOST_CHECK_EQUAL(mempool.size(), nPoolBefore - setTx.size());
}

// A pool past the per-block budget: 20 txs of 2,450 operations at a high fee rate and 10 of 1 at a low one (49,010 in
// all). At the switch every template is valid and holds at most the budget: the first takes 8 large txs, skips the
// rest and still takes every small one, and the three blocks mine the whole pool. Below the switch one block takes
// it all. The pool's count at admission is GetSpentLegacySigOps'.
BOOST_FIXTURE_TEST_CASE(per_block_budgets_template, BudgetSetup)
{
    SwitchScope scope(Consensus::FAMILY_RULE_HEIGHT_NEVER);
    fRequireStandard = false;   // as on this chain's mainnet (the unit default is upstream's true)
    const unsigned int nLarge = 2450;
    for (const bool fOn : {true, false}) {
        mempool.clear();
        std::set<uint256> setLarge, setSmall;
        for (int i = 0; i < 20; i++) {
            const CMutableTransaction tx = TxWithSigOps((fOn ? 0 : 100) + i, nLarge, 200000);
            BOOST_REQUIRE_EQUAL(Pool(tx), "");
            BOOST_CHECK_EQUAL(PooledLegacySigOps(tx), nLarge);
            setLarge.insert(tx.GetHash());
        }
        for (int i = 0; i < 10; i++) {
            const CMutableTransaction tx = TxWithSigOps((fOn ? 200 : 300) + i, 1, 20000);
            BOOST_REQUIRE_EQUAL(Pool(tx), "");
            BOOST_CHECK_EQUAL(PooledLegacySigOps(tx), 1U);
            setSmall.insert(tx.GetHash());
        }
        SetSwitchForNextBlock(fOn);
        std::set<uint256> setMined;
        int nBlocks = 0;
        while (mempool.size() > 0 && nBlocks < 5) {
            unsigned int nLegacy = 0;
            std::set<uint256> setTx;
            MineTemplate(nLegacy, setTx);
            ++nBlocks;
            BOOST_TEST_MESSAGE("per-block budgets, switch " << (fOn ? "on" : "off") << ": block " << nBlocks
                               << " holds " << setTx.size() << " txs, " << nLegacy << " legacy sigops");
            if (fOn) {
                BOOST_CHECK(nLegacy <= MAX_BLOCK_LEGACY_SIGOPS);
                if (nBlocks == 1) {
                    for (const uint256& hash : setSmall)
                        BOOST_CHECK(setTx.count(hash));
                    BOOST_CHECK_EQUAL(setTx.size(), setSmall.size() + MAX_BLOCK_LEGACY_SIGOPS / nLarge);
                }
            }
            setMined.insert(setTx.begin(), setTx.end());
        }
        BOOST_CHECK_EQUAL(nBlocks, fOn ? 3 : 1);
        BOOST_CHECK_EQUAL(setMined.size(), setLarge.size() + setSmall.size());
        BOOST_CHECK_EQUAL(mempool.size(), 0U);
    }
    fRequireStandard = true;
}

BOOST_AUTO_TEST_SUITE_END()
