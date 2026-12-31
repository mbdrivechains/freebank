// Copyright (c) 2026 The FreeBank developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chainparams.h>
#include <consensus/consensus.h>
#include <consensus/merkle.h>
#include <consensus/validation.h>
#include <key.h>
#include <miner.h>
#include <policy/policy.h>
#include <script/interpreter.h>
#include <script/standard.h>
#include <test/sidechain_test_util.h>
#include <test/test_bitcoin.h>
#include <txmempool.h>
#include <validation.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <set>
#include <vector>

// Block cost, part 3 (the signature-check count): from the family rules' switch ConnectBlock counts each tx's
// signature checks as GetTxCheckUnits counts them (in units, CHECK_UNITS a check), before any of them runs, and refuses
// a tx of more than MAX_TX_CHECK_UNITS ("bad-txns-sigchecks", 100) and a block whose txs make more than
// MAX_BLOCK_CHECK_UNITS together ("bad-blk-sigchecks", 100). Below the switch neither applies. The pool refuses a tx past
// MAX_TX_CHECK_UNITS ("bad-txns-too-many-sigchecks") and records each entry's count, and the template skips a package
// that would take the block past the budget. A block of 2-of-3 P2WSH spends at the block weight fits. The op column's
// rows are block_cost_sigcheck_tests'; the hash ops and signed bytes are check_units_tests'.

namespace {

struct SigCheckSetup : public TestChain100Setup {
    sidechain_test::RegtestFamilyScope family;
    sidechain_test::SideDBScope sideDBs;
    const int nSwitchBefore;
    SigCheckSetup() : nSwitchBefore(Params().GetConsensus().nFamilyRuleHeight)
    {
        // Segwit on for these tests (the witness scripts carry the counts)
        UpdateVersionBitsParameters(Consensus::DEPLOYMENT_SEGWIT, Consensus::BIP9Deployment::ALWAYS_ACTIVE,
                                    Consensus::BIP9Deployment::NO_TIMEOUT);
    }
    ~SigCheckSetup()
    {
        UpdateVersionBitsParameters(Consensus::DEPLOYMENT_SEGWIT, 0, Consensus::BIP9Deployment::NO_TIMEOUT);
        UpdateFamilyRuleHeight(nSwitchBefore);
        fRequireStandard = true;
    }
};

int TipHeight()
{
    LOCK(cs_main);
    return chainActive.Height();
}

// The next block at the switch (fOn) or one below it.
void SetSwitchForNextBlock(bool fOn)
{
    UpdateFamilyRuleHeight(TipHeight() + (fOn ? 1 : 2));
}

// A witness script with exactly n signature operations, counted accurately, that passes when run: the operations sit
// in a branch that never runs (OP_0 OP_IF ... OP_ENDIF OP_1), 20 for each OP_CHECKMULTISIG with no key count before
// it and 1 for each OP_CHECKSIG.
CScript ScriptWithChecks(unsigned int n)
{
    BOOST_REQUIRE(n / 20 + n % 20 + 4 <= (unsigned int)MAX_OPS_PER_SCRIPT);
    CScript script;
    script << OP_0 << OP_IF;
    for (unsigned int k = 0; k < n / 20; k++)
        script << OP_CHECKMULTISIG;
    for (unsigned int k = 0; k < n % 20; k++)
        script << OP_CHECKSIG;
    script << OP_ENDIF << OP_1;
    return script;
}

// A P2WSH coin of witnessScript worth nValue, injected into the UTXO set under id i.
COutPoint WitnessCoin(int i, const CScript& witnessScript, CAmount nValue = COIN)
{
    const COutPoint outpoint(uint256S(strprintf("%064x", 0x5100000 + i)), 0);
    LOCK(cs_main);
    pcoinsTip->AddCoin(outpoint, Coin(CTxOut(nValue, GetScriptForWitness(witnessScript)), 1, false, false, false,
                                      uint256()), false);
    return outpoint;
}

// One tx whose inputs' witness scripts make n signature checks in all (3,000 an input at most; no hash ops, and each
// script within the free script-code bytes, so it counts n checks exactly), paying nFee, to one OP_TRUE output. Coin ids
// from i * 4.
CMutableTransaction TxWithChecks(int i, unsigned int n, CAmount nFee = 100000)
{
    CMutableTransaction tx;
    for (int k = 0; n > 0; k++) {
        const unsigned int nPart = std::min(n, 3000u);
        const CScript script = ScriptWithChecks(nPart);
        tx.vin.emplace_back(WitnessCoin(i * 4 + k, script));
        tx.vin.back().scriptWitness.stack.emplace_back(script.begin(), script.end());
        n -= nPart;
    }
    tx.vout.resize(1);
    tx.vout[0].nValue = (CAmount)tx.vin.size() * COIN - nFee;
    tx.vout[0].scriptPubKey = CScript() << OP_TRUE;
    return tx;
}

const unsigned int WITNESS_FLAGS = SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS;

// tx's count in units
uint64_t Checks(const CTransaction& tx)
{
    LOCK(cs_main);
    CCoinsViewCache view(pcoinsTip.get());
    return GetTxCheckUnits(tx, view, WITNESS_FLAGS);
}

// The next block from a coinbase-only template, vtx appended (its witness commitment made again over them).
CBlock NextBlock(const std::vector<CMutableTransaction>& vtx)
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
// score; *pnWeight the block's weight.
std::string BlockVerdict(const std::vector<CMutableTransaction>& vtx, int* pnScore = nullptr,
                         uint64_t* pnWeight = nullptr)
{
    const CBlock block = NextBlock(vtx);
    if (pnWeight)
        *pnWeight = GetBlockWeight(block);
    LOCK(cs_main);
    CValidationState state;
    const bool fValid = TestBlockValidity(state, Params(), block, chainActive.Tip(), true, false);
    int nScore = 0;
    state.IsInvalid(nScore);
    if (pnScore)
        *pnScore = nScore;
    return fValid ? "" : state.GetRejectReason();
}

std::string Pool(const CMutableTransaction& tx)
{
    LOCK(cs_main);
    CValidationState state;
    const bool fAccepted = AcceptToMemoryPool(mempool, state, MakeTransactionRef(tx), nullptr, nullptr,
                                              true /* bypass_limits */, 0);
    return fAccepted ? "" : state.GetRejectReason();
}

uint64_t PooledChecks(const CMutableTransaction& tx)
{
    LOCK(mempool.cs);
    const auto it = mempool.mapTx.find(tx.GetHash());
    BOOST_REQUIRE(it != mempool.mapTx.end());
    return it->GetCheckUnits();
}

// The template on the tip (OP_TRUE coinbase), connected: its signature checks in units, the coinbase's included (counted on
// the tip's coins), and its pooled txs, which leave the pool, and nothing else does.
void MineTemplate(uint64_t& nChecks, std::set<uint256>& setTx)
{
    CBlock block;
    std::string strError;
    BOOST_REQUIRE_MESSAGE(BlockAssembler(Params()).GenerateBMMBlock(block, strError, nullptr,
        std::vector<CMutableTransaction>(), uint256(), CScript() << OP_TRUE), strError);
    int nBefore = 0;
    nChecks = 0;
    setTx.clear();
    {
        LOCK(cs_main);
        CCoinsViewCache view(pcoinsTip.get());
        // The coinbase counts as ConnectBlock counts it: none (its input never runs; it carries no op and no refund
        // request), so the template's txs alone fill the budget.
        const uint64_t nCoinbase = GetTxCheckUnits(*block.vtx[0], view, WITNESS_FLAGS);
        BOOST_CHECK_EQUAL(nCoinbase, 0U);
        nChecks += nCoinbase;
        for (size_t i = 1; i < block.vtx.size(); i++) {
            nChecks += GetTxCheckUnits(*block.vtx[i], view, WITNESS_FLAGS);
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

} // namespace

BOOST_FIXTURE_TEST_SUITE(sigcheck_budget_tests, SigCheckSetup)

// One tx: MAX_TX_SIG_CHECKS taken, one more refused at the switch, taken below it.
BOOST_AUTO_TEST_CASE(sigcheck_budget_one_tx)
{
    const CMutableTransaction over = TxWithChecks(0, MAX_TX_SIG_CHECKS + 1);
    const CMutableTransaction at = TxWithChecks(1, MAX_TX_SIG_CHECKS);
    BOOST_REQUIRE_EQUAL(Checks(CTransaction(over)), MAX_TX_CHECK_UNITS + CHECK_UNITS);
    BOOST_REQUIRE_EQUAL(Checks(CTransaction(at)), MAX_TX_CHECK_UNITS);

    int nScore = 0;
    SetSwitchForNextBlock(true);
    BOOST_CHECK_EQUAL(BlockVerdict({over}, &nScore), "bad-txns-sigchecks");
    BOOST_CHECK_EQUAL(nScore, 100);
    BOOST_CHECK_EQUAL(BlockVerdict({at}), "");
    SetSwitchForNextBlock(false);
    BOOST_CHECK_EQUAL(BlockVerdict({over}), "");
}

// A block: MAX_BLOCK_SIG_CHECKS together taken, one more refused at the switch, taken below it.
BOOST_AUTO_TEST_CASE(sigcheck_budget_block_sum)
{
    BOOST_REQUIRE_EQUAL(MAX_BLOCK_SIG_CHECKS % MAX_TX_SIG_CHECKS, 0U);
    std::vector<CMutableTransaction> vAt;   // MAX_BLOCK_SIG_CHECKS exactly, in txs at the per-tx cap
    for (unsigned int i = 0; i < MAX_BLOCK_SIG_CHECKS / MAX_TX_SIG_CHECKS; i++)
        vAt.push_back(TxWithChecks(i, MAX_TX_SIG_CHECKS));
    std::vector<CMutableTransaction> vOver = vAt;   // one more
    vOver.push_back(TxWithChecks(100, 1));
    uint64_t nSum = 0;
    for (const CMutableTransaction& tx : vOver)
        nSum += Checks(CTransaction(tx));
    BOOST_REQUIRE_EQUAL(nSum, MAX_BLOCK_CHECK_UNITS + CHECK_UNITS);

    int nScore = 0;
    SetSwitchForNextBlock(true);
    BOOST_CHECK_EQUAL(BlockVerdict(vOver, &nScore), "bad-blk-sigchecks");
    BOOST_CHECK_EQUAL(nScore, 100);
    BOOST_CHECK_EQUAL(BlockVerdict(vAt), "");
    SetSwitchForNextBlock(false);
    BOOST_CHECK_EQUAL(BlockVerdict(vOver), "");
}

// A block of 2-of-3 P2WSH spends, as full as the block weight allows, with real signatures: each input counts 3 (its
// witness script's CHECKMULTISIG, counted accurately), and the block stays within MAX_BLOCK_SIG_CHECKS at the switch.
BOOST_AUTO_TEST_CASE(sigcheck_budget_multisig_block)
{
    std::vector<CKey> vKey(3);
    std::vector<CPubKey> vPub;
    for (CKey& key : vKey) {
        key.MakeNewKey(true);
        vPub.push_back(key.GetPubKey());
    }
    const CScript witnessScript = GetScriptForMultisig(2, vPub);
    // A tx of nIn such spends (coin ids from nId), signed by the first two keys, to one OP_TRUE output
    const auto fnTx = [&](int nId, int nIn) {
        CMutableTransaction tx;
        for (int k = 0; k < nIn; k++)
            tx.vin.emplace_back(WitnessCoin(nId + k, witnessScript));
        tx.vout.resize(1);
        tx.vout[0].nValue = (CAmount)nIn * COIN - 100000;
        tx.vout[0].scriptPubKey = CScript() << OP_TRUE;
        const CTransaction txUnsigned(tx);   // a witness signature's digest leaves the witnesses out
        const PrecomputedTransactionData txdata(txUnsigned);
        for (int k = 0; k < nIn; k++) {
            const uint256 hash = SignatureHash(witnessScript, txUnsigned, k, SIGHASH_ALL, COIN, SIGVERSION_WITNESS_V0,
                                               &txdata);
            std::vector<std::vector<unsigned char>>& stack = tx.vin[k].scriptWitness.stack;
            stack.emplace_back();   // CHECKMULTISIG's extra item
            for (int s = 0; s < 2; s++) {
                std::vector<unsigned char> vchSig;
                BOOST_REQUIRE(vKey[s].Sign(hash, vchSig));
                vchSig.push_back((unsigned char)SIGHASH_ALL);
                stack.push_back(vchSig);
            }
            stack.emplace_back(witnessScript.begin(), witnessScript.end());
        }
        return tx;
    };
    const CMutableTransaction one = fnTx(0, 1);
    BOOST_REQUIRE_EQUAL(Checks(CTransaction(one)), 3 * CHECK_UNITS);
    const uint64_t nPerInput = GetTransactionWeight(CTransaction(fnTx(10, 2))) - GetTransactionWeight(CTransaction(one));
    // Txs of 200 inputs while they fit, then one of what is left, under the block weight less a 4,000 reserve (the
    // header and the coinbase), 400 kept for each tx's own fields
    std::vector<CMutableTransaction> vtx;
    uint64_t nWeight = 4000, nChecks = 0;
    int nId = 1000;
    while (true) {
        const uint64_t nRoom = MAX_BLOCK_WEIGHT - nWeight;
        const int nIn = (int)std::min<uint64_t>(200, nRoom > 400 ? (nRoom - 400) / nPerInput : 0);
        if (nIn < 2)
            break;
        CMutableTransaction tx = fnTx(nId, nIn);
        nId += nIn;
        const uint64_t n = GetTransactionWeight(CTransaction(tx));
        if (nWeight + n > MAX_BLOCK_WEIGHT)
            break;
        nWeight += n;
        nChecks += Checks(CTransaction(tx));
        vtx.push_back(std::move(tx));
    }
    SetSwitchForNextBlock(true);
    uint64_t nBlockWeight = 0;
    BOOST_CHECK_EQUAL(BlockVerdict(vtx, nullptr, &nBlockWeight), "");
    BOOST_TEST_MESSAGE("sigcheck budget: a block of " << (nId - 1000) << " 2-of-3 P2WSH spends, weight " << nBlockWeight
                       << ", " << FormatCheckUnits(nChecks) << " signature checks");
    BOOST_CHECK(nBlockWeight <= MAX_BLOCK_WEIGHT);
    BOOST_CHECK(nBlockWeight > MAX_BLOCK_WEIGHT - 4000 - 400 - 2 * nPerInput);   // full: no room for a tx of 2 more
    BOOST_CHECK(nChecks <= MAX_BLOCK_CHECK_UNITS);
    BOOST_CHECK(nChecks >= 28000 * CHECK_UNITS);
}

// ConnectBlock counts under the block's own script flags (the flags its script checks run under), witness included:
// one tx of a bare legacy input (1,000 sigops, counted by GetSpentLegacySigOps, each with the tx's legacy digest bytes)
// and P2WSH inputs (counted by CountWitnessSigOps only when the flags carry SCRIPT_VERIFY_WITNESS), with as many witness
// checks as fit the per-tx cap ("at") and one more ("over"). "over" is refused at the switch, which only a count with
// the witness's checks can do; "at" is taken; below the switch both are.
BOOST_AUTO_TEST_CASE(sigcheck_budget_block_flags)
{
    {
        LOCK(cs_main);
        BOOST_REQUIRE(IsWitnessEnabled(chainActive.Tip(), Params().GetConsensus()));   // the block's flags carry it
    }
    const unsigned int nLegacy = 1000;   // within MAX_TX_LEGACY_SIGOPS
    BOOST_REQUIRE(nLegacy <= MAX_TX_LEGACY_SIGOPS);
    // A bare script of nLegacy sigops, counted accurately, that passes when run (ScriptWithChecks' shape)
    const CScript scriptLegacy = ScriptWithChecks(nLegacy);
    const auto fnTx = [&](int i, unsigned int nWitness) -> CMutableTransaction {
        CMutableTransaction tx = TxWithChecks(i, nWitness);
        const COutPoint outpoint(uint256S(strprintf("%064x", 0x5200000 + i)), 0);
        {
            LOCK(cs_main);
            pcoinsTip->AddCoin(outpoint, Coin(CTxOut(COIN, scriptLegacy), 1, false, false, false, uint256()), false);
        }
        tx.vin.emplace_back(outpoint);
        tx.vout[0].nValue += COIN;
        return tx;
    };
    // The legacy part's units (its sigops and their digest bytes) on a tx of the same shape: two witness inputs, as
    // "at" and "over" have
    uint64_t nLegacyUnits = 0;
    {
        const CMutableTransaction probe = fnTx(2, 4000);
        LOCK(cs_main);
        CCoinsViewCache view(pcoinsTip.get());
        CheckUnitParts parts;
        nLegacyUnits = GetTxCheckUnits(CTransaction(probe), view, SCRIPT_VERIFY_P2SH, &parts);   // no witness
        BOOST_CHECK_EQUAL(parts.nLegacySigOps, nLegacy);
        BOOST_CHECK_EQUAL(parts.nWitnessSigOps, 0U);
        BOOST_CHECK(nLegacyUnits > nLegacy * CHECK_UNITS);   // the digest bytes
    }
    const unsigned int nWitnessAt = (unsigned int)((MAX_TX_CHECK_UNITS - nLegacyUnits) / CHECK_UNITS);
    BOOST_REQUIRE(nWitnessAt > 3000 && nWitnessAt < 6000);   // two witness inputs
    const CMutableTransaction over = fnTx(0, nWitnessAt + 1);
    const CMutableTransaction at = fnTx(1, nWitnessAt);
    {
        LOCK(cs_main);
        CCoinsViewCache view(pcoinsTip.get());
        BOOST_CHECK_EQUAL(GetSpentLegacySigOps(CTransaction(over), view), nLegacy);
        BOOST_CHECK_EQUAL(GetTxCheckUnits(CTransaction(over), view, SCRIPT_VERIFY_P2SH), nLegacyUnits);   // no witness
        BOOST_CHECK(GetTxCheckUnits(CTransaction(over), view, WITNESS_FLAGS) > MAX_TX_CHECK_UNITS);
        BOOST_CHECK(GetTxCheckUnits(CTransaction(at), view, WITNESS_FLAGS) <= MAX_TX_CHECK_UNITS);
        BOOST_CHECK(GetTxCheckUnits(CTransaction(over), view, SCRIPT_VERIFY_P2SH) <= MAX_TX_CHECK_UNITS);
    }
    int nScore = 0;
    SetSwitchForNextBlock(true);
    BOOST_CHECK_EQUAL(BlockVerdict({over}, &nScore), "bad-txns-sigchecks");
    BOOST_CHECK_EQUAL(nScore, 100);
    BOOST_CHECK_EQUAL(BlockVerdict({at}), "");
    SetSwitchForNextBlock(false);
    BOOST_CHECK_EQUAL(BlockVerdict({over}), "");
}

// The pool: a tx past MAX_TX_CHECK_UNITS refused, one at it taken with its count recorded.
BOOST_AUTO_TEST_CASE(sigcheck_budget_pool)
{
    fRequireStandard = false;   // as on this chain's mainnet (the unit default is upstream's true)
    SetSwitchForNextBlock(true);
    BOOST_CHECK_EQUAL(Pool(TxWithChecks(0, MAX_TX_SIG_CHECKS + 1)), "bad-txns-too-many-sigchecks");
    const CMutableTransaction at = TxWithChecks(1, MAX_TX_SIG_CHECKS);
    BOOST_CHECK_EQUAL(Pool(at), "");
    BOOST_CHECK_EQUAL(PooledChecks(at), MAX_TX_CHECK_UNITS);
    mempool.clear();
}

// A pool past the per-block budget: 7 txs at the per-tx cap at a high fee rate and 10 of 1 check at a low one (42,010
// in all; the rates by the sigop-adjusted size, 30,000 vbytes for a large tx). At the switch every template is valid
// and holds at most the budget, its coinbase counting none (the first holds the 5 first large txs and exactly the
// budget), and the blocks mine the whole pool; below the switch one block takes it all.
BOOST_AUTO_TEST_CASE(sigcheck_budget_template)
{
    fRequireStandard = false;
    for (const bool fOn : {true, false}) {
        mempool.clear();
        std::set<uint256> setLarge, setSmall;
        for (int i = 0; i < 7; i++) {
            const CMutableTransaction tx = TxWithChecks((fOn ? 0 : 100) + i, MAX_TX_SIG_CHECKS, 20000000);
            BOOST_REQUIRE_EQUAL(Pool(tx), "");
            setLarge.insert(tx.GetHash());
        }
        for (int i = 0; i < 10; i++) {
            const CMutableTransaction tx = TxWithChecks((fOn ? 200 : 300) + i, 1, 20000);
            BOOST_REQUIRE_EQUAL(Pool(tx), "");
            setSmall.insert(tx.GetHash());
        }
        SetSwitchForNextBlock(fOn);
        std::set<uint256> setMined;
        int nBlocks = 0;
        while (mempool.size() > 0 && nBlocks < 5) {
            uint64_t nChecks = 0;
            std::set<uint256> setTx;
            MineTemplate(nChecks, setTx);
            ++nBlocks;
            BOOST_TEST_MESSAGE("sigcheck budget, switch " << (fOn ? "on" : "off") << ": block " << nBlocks << " holds "
                               << setTx.size() << " txs, " << FormatCheckUnits(nChecks) << " signature checks");
            if (fOn) {
                BOOST_CHECK(nChecks <= MAX_BLOCK_CHECK_UNITS);
                if (nBlocks == 1) {
                    size_t nLargeIn = 0;
                    for (const uint256& hash : setLarge)
                        nLargeIn += setTx.count(hash);
                    BOOST_CHECK_EQUAL(nLargeIn, MAX_BLOCK_SIG_CHECKS / MAX_TX_SIG_CHECKS);
                    BOOST_CHECK_EQUAL(nChecks, MAX_BLOCK_CHECK_UNITS);   // the coinbase's 0 included
                }
            }
            setMined.insert(setTx.begin(), setTx.end());
        }
        BOOST_CHECK_EQUAL(nBlocks, fOn ? 2 : 1);
        BOOST_CHECK_EQUAL(setMined.size(), setLarge.size() + setSmall.size());
        BOOST_CHECK_EQUAL(mempool.size(), 0U);
    }
}

BOOST_AUTO_TEST_SUITE_END()
