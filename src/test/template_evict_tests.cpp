// Copyright (c) 2026 The FreeBank developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <miner.h>

#include <chainparams.h>
#include <consensus/validation.h>
#include <key.h>
#include <script/interpreter.h>
#include <test/test_bitcoin.h>
#include <txmempool.h>
#include <util.h>
#include <bmmcache.h>
#include <l1client.h>
#include <validation.h>

#include <boost/test/unit_test.hpp>

#include <thread>

// v0.2.19 (C6 demand-tag-zero-pool-brick): a pooled transaction the block cannot
// hold no longer stops block production. CreateNewBlock finds it, drops it from
// the mempool with its descendants and builds the template again; after
// MAX_TEMPLATE_EVICTIONS drops it builds the block from no mempool transactions.
// The block-invalid transactions here enter the pool past acceptance
// (addUnchecked), as only a mempool / ConnectBlock mismatch could put them there.

BOOST_FIXTURE_TEST_SUITE(template_evict_tests, TestChain100Setup)

static CScript CoinbaseScript(const CKey& key)
{
    return CScript() << ToByteVector(key.GetPubKey()) << OP_CHECKSIG;
}

// A valid spend of a coin injected into the UTXO set (this suite's chain has no
// spendable coinbase: FreeBank has no subsidy), paying FEE.
static const CAmount FEE = 10000;
static CMutableTransaction SpendInjectedCoin(int i, const CKey& key)
{
    const CScript script = CoinbaseScript(key);
    const COutPoint outpoint(uint256S(strprintf("%064x", 0x1000 + i)), 0);
    {
        LOCK(cs_main);
        pcoinsTip->AddCoin(outpoint, Coin(CTxOut(COIN, script), 1, false, false, false, uint256()), false);
    }
    CMutableTransaction tx;
    tx.vin.resize(1);
    tx.vin[0].prevout = outpoint;
    tx.vout.resize(1);
    tx.vout[0].nValue = COIN - FEE;
    tx.vout[0].scriptPubKey = script;
    std::vector<unsigned char> vchSig;
    const uint256 hash = SignatureHash(script, CTransaction(tx), 0, SIGHASH_ALL, COIN, SIGVERSION_BASE);
    BOOST_REQUIRE(key.Sign(hash, vchSig));
    vchSig.push_back((unsigned char)SIGHASH_ALL);
    tx.vin[0].scriptSig = CScript() << vchSig;
    return tx;
}

// No block can hold it: it spends an output that does not exist.
static CMutableTransaction SpendsNothing(int i)
{
    CMutableTransaction tx;
    tx.vin.resize(1);
    tx.vin[0].prevout = COutPoint(uint256S(strprintf("%064x", i + 1)), 0);
    tx.vout.resize(1);
    tx.vout[0].nValue = 0;
    tx.vout[0].scriptPubKey = CScript() << OP_TRUE;
    return tx;
}

static void Pool(const CMutableTransaction& tx)
{
    LOCK2(cs_main, mempool.cs);
    TestMemPoolEntryHelper entry;
    mempool.addUnchecked(tx.GetHash(), entry.Fee(FEE).Time(GetTime()).FromTx(tx));
}

static bool InBlock(const CBlock& block, const uint256& txid)
{
    for (const CTransactionRef& tx : block.vtx)
        if (tx->GetHash() == txid) return true;
    return false;
}

static CBlock Produce(const CScript& script)
{
    CBlock block;
    std::string strError;
    BOOST_REQUIRE_MESSAGE(BlockAssembler(Params()).GenerateBMMBlock(block, strError, nullptr,
        std::vector<CMutableTransaction>(), uint256(), script), strError);
    return block;
}

BOOST_AUTO_TEST_CASE(template_drops_a_block_invalid_pooled_tx)
{
    const CMutableTransaction good = SpendInjectedCoin(0, coinbaseKey);
    const CMutableTransaction bad = SpendsNothing(0);
    Pool(bad);
    Pool(good);

    const CBlock block = Produce(CoinbaseScript(coinbaseKey));
    BOOST_CHECK(InBlock(block, good.GetHash()));
    BOOST_CHECK(!InBlock(block, bad.GetHash()));
    BOOST_CHECK(mempool.exists(good.GetHash()));
    BOOST_CHECK(!mempool.exists(bad.GetHash()));

    mempool.clear();
}

BOOST_AUTO_TEST_CASE(template_falls_back_to_no_mempool_txs)
{
    const CMutableTransaction good = SpendInjectedCoin(1, coinbaseKey);
    const int nBad = MAX_TEMPLATE_EVICTIONS + 2;
    for (int i = 0; i < nBad; i++)
        Pool(SpendsNothing(i));
    Pool(good);

    // MAX_TEMPLATE_EVICTIONS drops, then this block from no mempool transactions: production goes on.
    const CBlock first = Produce(CoinbaseScript(coinbaseKey));
    BOOST_CHECK_EQUAL(first.vtx.size(), 1U);
    BOOST_CHECK_EQUAL(mempool.size(), 3U);   // 2 bad left + good
    // The next template drops the rest and carries the valid transaction.
    const CBlock second = Produce(CoinbaseScript(coinbaseKey));
    BOOST_CHECK(InBlock(second, good.GetHash()));
    BOOST_CHECK_EQUAL(second.vtx.size(), 2U);
    BOOST_CHECK_EQUAL(mempool.size(), 1U);

    mempool.clear();
}

// CR1-17: a block is built on the tip only. Off the tip its coinbase and transactions would follow the tip's state on
// another branch, unchecked (TestBlockValidity can't connect it there), so the builder refuses; the tip's own hash is
// the tip.
BOOST_AUTO_TEST_CASE(cr1_17_a_block_is_built_on_the_tip_only)
{
    const CScript script = CoinbaseScript(coinbaseKey);
    uint256 hashTip;
    std::vector<uint256> vOffTip = {uint256S("01")};   // any block but the tip: here an unknown one, and the parent
    {
        LOCK(cs_main);
        hashTip = chainActive.Tip()->GetBlockHash();
        if (chainActive.Tip()->pprev)
            vOffTip.push_back(chainActive.Tip()->pprev->GetBlockHash());
    }
    CBlock block;
    std::string strError;
    for (const uint256& hashOff : vOffTip)
        BOOST_CHECK_MESSAGE(!BlockAssembler(Params()).GenerateBMMBlock(block, strError, nullptr,
            std::vector<CMutableTransaction>(), hashOff, script), "CR1-17: a block was built off the tip, on " << hashOff.ToString());
    strError.clear();
    BOOST_CHECK_MESSAGE(BlockAssembler(Params()).GenerateBMMBlock(block, strError, nullptr,
        std::vector<CMutableTransaction>(), hashTip, script), "CR1-17: the tip's own hash was refused: " << strError);
    BOOST_CHECK(block.hashPrevBlock == hashTip);
}

// MP1-6 (mempool pass 5 #1, security 12-10: Low, MP1-6's residual): the template's L1 questions (the deposits, the
// bundle's outcome, the shortfall window's peg events, the SCDB question) are asked before CreateNewBlock takes LOCK2,
// so a slow or unreachable L1 holds neither cs_main nor the mempool. The probe oracle checks at each question, from
// another thread, that both locks are free.
namespace {
class LockProbeOracle : public L1Oracle
{
public:
    int nWindowCalls = 0;
    int nAskedUnderLock = 0;
    LockProbeOracle() { SetL1OracleForTest(this); }
    ~LockProbeOracle() { SetL1OracleForTest(nullptr); }
    L1Answer EventsInWindow(const uint256& hashStart, const uint256& hashEnd, L1PegEvents& events) override
    {
        nWindowCalls++;
        bool fFree = false;
        std::thread([&fFree] {
            if (cs_main.try_lock()) {
                if (mempool.cs.try_lock()) {
                    fFree = true;
                    mempool.cs.unlock();
                }
                cs_main.unlock();
            }
        }).join();
        if (!fFree)
            nAskedUnderLock++;
        events = L1PegEvents();
        return L1Answer::YES;
    }
    L1Answer BmmCommitment(const uint256& hashMainBlock, const uint256& hashBMM) override { return L1Answer::UNKNOWN; }
    L1Answer BmmBlockTime(const uint256& hashMainBlock, const uint256& hashBMM, uint32_t& nTime) override
    {
        nTime = 0;
        return L1Answer::UNKNOWN;
    }
};
} // namespace

BOOST_AUTO_TEST_CASE(mp1_6_the_templates_l1_questions_hold_no_lock)
{
    const CScript script = CoinbaseScript(coinbaseKey);
    std::vector<uint256> vMain;   // an L1 list, so the shortfall window has a start and is asked
    for (int i = 1; i <= 3; i++)
        vMain.push_back(uint256S(strprintf("%064x", 0xab00 + i)));
    bmmCache.ResetMainBlockCache();
    for (const uint256& h : vMain)
        bmmCache.CacheMainBlockHash(h);
    uint256 hashTip;
    {
        LOCK(cs_main);
        hashTip = chainActive.Tip()->GetBlockHash();
    }
    {
        LockProbeOracle oracle;
        CBlock block;
        std::string strError;
        BOOST_CHECK_MESSAGE(BlockAssembler(Params()).GenerateBMMBlock(block, strError, nullptr,
            std::vector<CMutableTransaction>(), hashTip, script, vMain.back()), "the template: " << strError);
        BOOST_CHECK_MESSAGE(oracle.nWindowCalls >= 1, "the shortfall window was not asked");
        BOOST_CHECK_EQUAL(oracle.nAskedUnderLock, 0);
    }
    bmmCache.ResetMainBlockCache();
}

BOOST_AUTO_TEST_SUITE_END()
