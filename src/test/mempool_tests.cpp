// Copyright (c) 2011-2017 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <policy/policy.h>
#include <txmempool.h>
#include <arith_uint256.h>
#include <house.h>
#include <note.h>
#include <bill.h>
#include <deposit.h>
#include <pool.h>
#include <settle.h>
#include <token.h>
#include <streams.h>
#include <validation.h>
#include <util.h>

#include <test/test_bitcoin.h>

#include <boost/test/unit_test.hpp>
#include <list>
#include <set>
#include <vector>

BOOST_FIXTURE_TEST_SUITE(mempool_tests, TestingSetup)

BOOST_AUTO_TEST_CASE(MempoolRemoveTest)
{
    // Test CTxMemPool::remove functionality

    TestMemPoolEntryHelper entry;
    // Parent transaction with three children,
    // and three grand-children:
    CMutableTransaction txParent;
    txParent.vin.resize(1);
    txParent.vin[0].scriptSig = CScript() << OP_11;
    txParent.vout.resize(3);
    for (int i = 0; i < 3; i++)
    {
        txParent.vout[i].scriptPubKey = CScript() << OP_11 << OP_EQUAL;
        txParent.vout[i].nValue = 33000LL;
    }
    CMutableTransaction txChild[3];
    for (int i = 0; i < 3; i++)
    {
        txChild[i].vin.resize(1);
        txChild[i].vin[0].scriptSig = CScript() << OP_11;
        txChild[i].vin[0].prevout.hash = txParent.GetHash();
        txChild[i].vin[0].prevout.n = i;
        txChild[i].vout.resize(1);
        txChild[i].vout[0].scriptPubKey = CScript() << OP_11 << OP_EQUAL;
        txChild[i].vout[0].nValue = 11000LL;
    }
    CMutableTransaction txGrandChild[3];
    for (int i = 0; i < 3; i++)
    {
        txGrandChild[i].vin.resize(1);
        txGrandChild[i].vin[0].scriptSig = CScript() << OP_11;
        txGrandChild[i].vin[0].prevout.hash = txChild[i].GetHash();
        txGrandChild[i].vin[0].prevout.n = 0;
        txGrandChild[i].vout.resize(1);
        txGrandChild[i].vout[0].scriptPubKey = CScript() << OP_11 << OP_EQUAL;
        txGrandChild[i].vout[0].nValue = 11000LL;
    }


    CTxMemPool testPool;

    // Nothing in pool, remove should do nothing:
    unsigned int poolSize = testPool.size();
    testPool.removeRecursive(txParent);
    BOOST_CHECK_EQUAL(testPool.size(), poolSize);

    // Just the parent:
    testPool.addUnchecked(txParent.GetHash(), entry.FromTx(txParent));
    poolSize = testPool.size();
    testPool.removeRecursive(txParent);
    BOOST_CHECK_EQUAL(testPool.size(), poolSize - 1);
    
    // Parent, children, grandchildren:
    testPool.addUnchecked(txParent.GetHash(), entry.FromTx(txParent));
    for (int i = 0; i < 3; i++)
    {
        testPool.addUnchecked(txChild[i].GetHash(), entry.FromTx(txChild[i]));
        testPool.addUnchecked(txGrandChild[i].GetHash(), entry.FromTx(txGrandChild[i]));
    }
    // Remove Child[0], GrandChild[0] should be removed:
    poolSize = testPool.size();
    testPool.removeRecursive(txChild[0]);
    BOOST_CHECK_EQUAL(testPool.size(), poolSize - 2);
    // ... make sure grandchild and child are gone:
    poolSize = testPool.size();
    testPool.removeRecursive(txGrandChild[0]);
    BOOST_CHECK_EQUAL(testPool.size(), poolSize);
    poolSize = testPool.size();
    testPool.removeRecursive(txChild[0]);
    BOOST_CHECK_EQUAL(testPool.size(), poolSize);
    // Remove parent, all children/grandchildren should go:
    poolSize = testPool.size();
    testPool.removeRecursive(txParent);
    BOOST_CHECK_EQUAL(testPool.size(), poolSize - 5);
    BOOST_CHECK_EQUAL(testPool.size(), 0);

    // Add children and grandchildren, but NOT the parent (simulate the parent being in a block)
    for (int i = 0; i < 3; i++)
    {
        testPool.addUnchecked(txChild[i].GetHash(), entry.FromTx(txChild[i]));
        testPool.addUnchecked(txGrandChild[i].GetHash(), entry.FromTx(txGrandChild[i]));
    }
    // Now remove the parent, as might happen if a block-re-org occurs but the parent cannot be
    // put into the mempool (maybe because it is non-standard):
    poolSize = testPool.size();
    testPool.removeRecursive(txParent);
    BOOST_CHECK_EQUAL(testPool.size(), poolSize - 6);
    BOOST_CHECK_EQUAL(testPool.size(), 0);
}

template<typename name>
void CheckSort(CTxMemPool &pool, std::vector<std::string> &sortedOrder)
{
    BOOST_CHECK_EQUAL(pool.size(), sortedOrder.size());
    typename CTxMemPool::indexed_transaction_set::index<name>::type::iterator it = pool.mapTx.get<name>().begin();
    int count=0;
    for (; it != pool.mapTx.get<name>().end(); ++it, ++count) {
        BOOST_CHECK_EQUAL(it->GetTx().GetHash().ToString(), sortedOrder[count]);
    }
}

BOOST_AUTO_TEST_CASE(MempoolIndexingTest)
{
    CTxMemPool pool;
    TestMemPoolEntryHelper entry;

    /* 3rd highest fee */
    CMutableTransaction tx1 = CMutableTransaction();
    tx1.vout.resize(1);
    tx1.vout[0].scriptPubKey = CScript() << OP_11 << OP_EQUAL;
    tx1.vout[0].nValue = 10 * COIN;
    pool.addUnchecked(tx1.GetHash(), entry.Fee(10000LL).FromTx(tx1));

    /* highest fee */
    CMutableTransaction tx2 = CMutableTransaction();
    tx2.vout.resize(1);
    tx2.vout[0].scriptPubKey = CScript() << OP_11 << OP_EQUAL;
    tx2.vout[0].nValue = 2 * COIN;
    pool.addUnchecked(tx2.GetHash(), entry.Fee(20000LL).FromTx(tx2));

    /* lowest fee */
    CMutableTransaction tx3 = CMutableTransaction();
    tx3.vout.resize(1);
    tx3.vout[0].scriptPubKey = CScript() << OP_11 << OP_EQUAL;
    tx3.vout[0].nValue = 5 * COIN;
    pool.addUnchecked(tx3.GetHash(), entry.Fee(0LL).FromTx(tx3));

    /* 2nd highest fee */
    CMutableTransaction tx4 = CMutableTransaction();
    tx4.vout.resize(1);
    tx4.vout[0].scriptPubKey = CScript() << OP_11 << OP_EQUAL;
    tx4.vout[0].nValue = 6 * COIN;
    pool.addUnchecked(tx4.GetHash(), entry.Fee(15000LL).FromTx(tx4));

    /* equal fee rate to tx1, but newer */
    CMutableTransaction tx5 = CMutableTransaction();
    tx5.vout.resize(1);
    tx5.vout[0].scriptPubKey = CScript() << OP_11 << OP_EQUAL;
    tx5.vout[0].nValue = 11 * COIN;
    entry.nTime = 1;
    pool.addUnchecked(tx5.GetHash(), entry.Fee(10000LL).FromTx(tx5));
    BOOST_CHECK_EQUAL(pool.size(), 5);

    std::vector<std::string> sortedOrder;
    sortedOrder.resize(5);
    sortedOrder[0] = tx3.GetHash().ToString(); // 0
    sortedOrder[1] = tx5.GetHash().ToString(); // 10000
    sortedOrder[2] = tx1.GetHash().ToString(); // 10000
    sortedOrder[3] = tx4.GetHash().ToString(); // 15000
    sortedOrder[4] = tx2.GetHash().ToString(); // 20000
    LOCK(pool.cs);
    CheckSort<descendant_score>(pool, sortedOrder);

    /* low fee but with high fee child */
    /* tx6 -> tx7 -> tx8, tx9 -> tx10 */
    CMutableTransaction tx6 = CMutableTransaction();
    tx6.vout.resize(1);
    tx6.vout[0].scriptPubKey = CScript() << OP_11 << OP_EQUAL;
    tx6.vout[0].nValue = 20 * COIN;
    pool.addUnchecked(tx6.GetHash(), entry.Fee(0LL).FromTx(tx6));
    BOOST_CHECK_EQUAL(pool.size(), 6);
    // Check that at this point, tx6 is sorted low
    sortedOrder.insert(sortedOrder.begin(), tx6.GetHash().ToString());
    CheckSort<descendant_score>(pool, sortedOrder);

    CTxMemPool::setEntries setAncestors;
    setAncestors.insert(pool.mapTx.find(tx6.GetHash()));
    CMutableTransaction tx7 = CMutableTransaction();
    tx7.vin.resize(1);
    tx7.vin[0].prevout = COutPoint(tx6.GetHash(), 0);
    tx7.vin[0].scriptSig = CScript() << OP_11;
    tx7.vout.resize(2);
    tx7.vout[0].scriptPubKey = CScript() << OP_11 << OP_EQUAL;
    tx7.vout[0].nValue = 10 * COIN;
    tx7.vout[1].scriptPubKey = CScript() << OP_11 << OP_EQUAL;
    tx7.vout[1].nValue = 1 * COIN;

    CTxMemPool::setEntries setAncestorsCalculated;
    std::string dummy;
    BOOST_CHECK_EQUAL(pool.CalculateMemPoolAncestors(entry.Fee(2000000LL).FromTx(tx7), setAncestorsCalculated, 100, 1000000, 1000, 1000000, dummy), true);
    BOOST_CHECK(setAncestorsCalculated == setAncestors);

    pool.addUnchecked(tx7.GetHash(), entry.FromTx(tx7), setAncestors);
    BOOST_CHECK_EQUAL(pool.size(), 7);

    // Now tx6 should be sorted higher (high fee child): tx7, tx6, tx2, ...
    sortedOrder.erase(sortedOrder.begin());
    sortedOrder.push_back(tx6.GetHash().ToString());
    sortedOrder.push_back(tx7.GetHash().ToString());
    CheckSort<descendant_score>(pool, sortedOrder);

    /* low fee child of tx7 */
    CMutableTransaction tx8 = CMutableTransaction();
    tx8.vin.resize(1);
    tx8.vin[0].prevout = COutPoint(tx7.GetHash(), 0);
    tx8.vin[0].scriptSig = CScript() << OP_11;
    tx8.vout.resize(1);
    tx8.vout[0].scriptPubKey = CScript() << OP_11 << OP_EQUAL;
    tx8.vout[0].nValue = 10 * COIN;
    setAncestors.insert(pool.mapTx.find(tx7.GetHash()));
    pool.addUnchecked(tx8.GetHash(), entry.Fee(0LL).Time(2).FromTx(tx8), setAncestors);

    // Now tx8 should be sorted low, but tx6/tx both high
    sortedOrder.insert(sortedOrder.begin(), tx8.GetHash().ToString());
    CheckSort<descendant_score>(pool, sortedOrder);

    /* low fee child of tx7 */
    CMutableTransaction tx9 = CMutableTransaction();
    tx9.vin.resize(1);
    tx9.vin[0].prevout = COutPoint(tx7.GetHash(), 1);
    tx9.vin[0].scriptSig = CScript() << OP_11;
    tx9.vout.resize(1);
    tx9.vout[0].scriptPubKey = CScript() << OP_11 << OP_EQUAL;
    tx9.vout[0].nValue = 1 * COIN;
    pool.addUnchecked(tx9.GetHash(), entry.Fee(0LL).Time(3).FromTx(tx9), setAncestors);

    // tx9 should be sorted low
    BOOST_CHECK_EQUAL(pool.size(), 9);
    sortedOrder.insert(sortedOrder.begin(), tx9.GetHash().ToString());
    CheckSort<descendant_score>(pool, sortedOrder);

    std::vector<std::string> snapshotOrder = sortedOrder;

    setAncestors.insert(pool.mapTx.find(tx8.GetHash()));
    setAncestors.insert(pool.mapTx.find(tx9.GetHash()));
    /* tx10 depends on tx8 and tx9 and has a high fee*/
    CMutableTransaction tx10 = CMutableTransaction();
    tx10.vin.resize(2);
    tx10.vin[0].prevout = COutPoint(tx8.GetHash(), 0);
    tx10.vin[0].scriptSig = CScript() << OP_11;
    tx10.vin[1].prevout = COutPoint(tx9.GetHash(), 0);
    tx10.vin[1].scriptSig = CScript() << OP_11;
    tx10.vout.resize(1);
    tx10.vout[0].scriptPubKey = CScript() << OP_11 << OP_EQUAL;
    tx10.vout[0].nValue = 10 * COIN;

    setAncestorsCalculated.clear();
    BOOST_CHECK_EQUAL(pool.CalculateMemPoolAncestors(entry.Fee(200000LL).Time(4).FromTx(tx10), setAncestorsCalculated, 100, 1000000, 1000, 1000000, dummy), true);
    BOOST_CHECK(setAncestorsCalculated == setAncestors);

    pool.addUnchecked(tx10.GetHash(), entry.FromTx(tx10), setAncestors);

    /**
     *  tx8 and tx9 should both now be sorted higher
     *  Final order after tx10 is added:
     *
     *  tx3 = 0 (1)
     *  tx5 = 10000 (1)
     *  tx1 = 10000 (1)
     *  tx4 = 15000 (1)
     *  tx2 = 20000 (1)
     *  tx9 = 200k (2 txs)
     *  tx8 = 200k (2 txs)
     *  tx10 = 200k (1 tx)
     *  tx6 = 2.2M (5 txs)
     *  tx7 = 2.2M (4 txs)
     */
    sortedOrder.erase(sortedOrder.begin(), sortedOrder.begin()+2); // take out tx9, tx8 from the beginning
    sortedOrder.insert(sortedOrder.begin()+5, tx9.GetHash().ToString());
    sortedOrder.insert(sortedOrder.begin()+6, tx8.GetHash().ToString());
    sortedOrder.insert(sortedOrder.begin()+7, tx10.GetHash().ToString()); // tx10 is just before tx6
    CheckSort<descendant_score>(pool, sortedOrder);

    // there should be 10 transactions in the mempool
    BOOST_CHECK_EQUAL(pool.size(), 10);

    // Now try removing tx10 and verify the sort order returns to normal
    pool.removeRecursive(pool.mapTx.find(tx10.GetHash())->GetTx());
    CheckSort<descendant_score>(pool, snapshotOrder);

    pool.removeRecursive(pool.mapTx.find(tx9.GetHash())->GetTx());
    pool.removeRecursive(pool.mapTx.find(tx8.GetHash())->GetTx());
}

BOOST_AUTO_TEST_CASE(MempoolAncestorIndexingTest)
{
    CTxMemPool pool;
    TestMemPoolEntryHelper entry;

    /* 3rd highest fee */
    CMutableTransaction tx1 = CMutableTransaction();
    tx1.vout.resize(1);
    tx1.vout[0].scriptPubKey = CScript() << OP_11 << OP_EQUAL;
    tx1.vout[0].nValue = 10 * COIN;
    pool.addUnchecked(tx1.GetHash(), entry.Fee(10000LL).FromTx(tx1));

    /* highest fee */
    CMutableTransaction tx2 = CMutableTransaction();
    tx2.vout.resize(1);
    tx2.vout[0].scriptPubKey = CScript() << OP_11 << OP_EQUAL;
    tx2.vout[0].nValue = 2 * COIN;
    pool.addUnchecked(tx2.GetHash(), entry.Fee(20000LL).FromTx(tx2));
    uint64_t tx2Size = GetVirtualTransactionSize(tx2);

    /* lowest fee */
    CMutableTransaction tx3 = CMutableTransaction();
    tx3.vout.resize(1);
    tx3.vout[0].scriptPubKey = CScript() << OP_11 << OP_EQUAL;
    tx3.vout[0].nValue = 5 * COIN;
    pool.addUnchecked(tx3.GetHash(), entry.Fee(0LL).FromTx(tx3));

    /* 2nd highest fee */
    CMutableTransaction tx4 = CMutableTransaction();
    tx4.vout.resize(1);
    tx4.vout[0].scriptPubKey = CScript() << OP_11 << OP_EQUAL;
    tx4.vout[0].nValue = 6 * COIN;
    pool.addUnchecked(tx4.GetHash(), entry.Fee(15000LL).FromTx(tx4));

    /* equal fee rate to tx1, but newer */
    CMutableTransaction tx5 = CMutableTransaction();
    tx5.vout.resize(1);
    tx5.vout[0].scriptPubKey = CScript() << OP_11 << OP_EQUAL;
    tx5.vout[0].nValue = 11 * COIN;
    pool.addUnchecked(tx5.GetHash(), entry.Fee(10000LL).FromTx(tx5));
    BOOST_CHECK_EQUAL(pool.size(), 5);

    std::vector<std::string> sortedOrder;
    sortedOrder.resize(5);
    sortedOrder[0] = tx2.GetHash().ToString(); // 20000
    sortedOrder[1] = tx4.GetHash().ToString(); // 15000
    // tx1 and tx5 are both 10000
    // Ties are broken by hash, not timestamp, so determine which
    // hash comes first.
    if (tx1.GetHash() < tx5.GetHash()) {
        sortedOrder[2] = tx1.GetHash().ToString();
        sortedOrder[3] = tx5.GetHash().ToString();
    } else {
        sortedOrder[2] = tx5.GetHash().ToString();
        sortedOrder[3] = tx1.GetHash().ToString();
    }
    sortedOrder[4] = tx3.GetHash().ToString(); // 0

    LOCK(pool.cs);
    CheckSort<ancestor_score>(pool, sortedOrder);

    /* low fee parent with high fee child */
    /* tx6 (0) -> tx7 (high) */
    CMutableTransaction tx6 = CMutableTransaction();
    tx6.vout.resize(1);
    tx6.vout[0].scriptPubKey = CScript() << OP_11 << OP_EQUAL;
    tx6.vout[0].nValue = 20 * COIN;
    uint64_t tx6Size = GetVirtualTransactionSize(tx6);

    pool.addUnchecked(tx6.GetHash(), entry.Fee(0LL).FromTx(tx6));
    BOOST_CHECK_EQUAL(pool.size(), 6);
    // Ties are broken by hash
    if (tx3.GetHash() < tx6.GetHash())
        sortedOrder.push_back(tx6.GetHash().ToString());
    else
        sortedOrder.insert(sortedOrder.end()-1,tx6.GetHash().ToString());

    CheckSort<ancestor_score>(pool, sortedOrder);

    CMutableTransaction tx7 = CMutableTransaction();
    tx7.vin.resize(1);
    tx7.vin[0].prevout = COutPoint(tx6.GetHash(), 0);
    tx7.vin[0].scriptSig = CScript() << OP_11;
    tx7.vout.resize(1);
    tx7.vout[0].scriptPubKey = CScript() << OP_11 << OP_EQUAL;
    tx7.vout[0].nValue = 10 * COIN;
    uint64_t tx7Size = GetVirtualTransactionSize(tx7);

    /* set the fee to just below tx2's feerate when including ancestor */
    CAmount fee = (20000/tx2Size)*(tx7Size + tx6Size) - 1;

    pool.addUnchecked(tx7.GetHash(), entry.Fee(fee).FromTx(tx7));
    BOOST_CHECK_EQUAL(pool.size(), 7);
    sortedOrder.insert(sortedOrder.begin()+1, tx7.GetHash().ToString());
    CheckSort<ancestor_score>(pool, sortedOrder);

    /* after tx6 is mined, tx7 should move up in the sort */
    std::vector<CTransactionRef> vtx;
    vtx.push_back(MakeTransactionRef(tx6));
    pool.removeForBlock(vtx, 1);

    sortedOrder.erase(sortedOrder.begin()+1);
    // Ties are broken by hash
    if (tx3.GetHash() < tx6.GetHash())
        sortedOrder.pop_back();
    else
        sortedOrder.erase(sortedOrder.end()-2);
    sortedOrder.insert(sortedOrder.begin(), tx7.GetHash().ToString());
    CheckSort<ancestor_score>(pool, sortedOrder);

    // High-fee parent, low-fee child
    // tx7 -> tx8
    CMutableTransaction tx8 = CMutableTransaction();
    tx8.vin.resize(1);
    tx8.vin[0].prevout  = COutPoint(tx7.GetHash(), 0);
    tx8.vin[0].scriptSig = CScript() << OP_11;
    tx8.vout.resize(1);
    tx8.vout[0].scriptPubKey = CScript() << OP_11 << OP_EQUAL;
    tx8.vout[0].nValue = 10*COIN;

    // Check that we sort by min(feerate, ancestor_feerate):
    // set the fee so that the ancestor feerate is above tx1/5,
    // but the transaction's own feerate is lower
    pool.addUnchecked(tx8.GetHash(), entry.Fee(5000LL).FromTx(tx8));
    sortedOrder.insert(sortedOrder.end()-1, tx8.GetHash().ToString());
    CheckSort<ancestor_score>(pool, sortedOrder);
}


BOOST_AUTO_TEST_CASE(MempoolSizeLimitTest)
{
    CTxMemPool pool;
    TestMemPoolEntryHelper entry;

    CMutableTransaction tx1 = CMutableTransaction();
    tx1.vin.resize(1);
    tx1.vin[0].scriptSig = CScript() << OP_1;
    tx1.vout.resize(1);
    tx1.vout[0].scriptPubKey = CScript() << OP_1 << OP_EQUAL;
    tx1.vout[0].nValue = 10 * COIN;
    pool.addUnchecked(tx1.GetHash(), entry.Fee(10000LL).FromTx(tx1));

    CMutableTransaction tx2 = CMutableTransaction();
    tx2.vin.resize(1);
    tx2.vin[0].scriptSig = CScript() << OP_2;
    tx2.vout.resize(1);
    tx2.vout[0].scriptPubKey = CScript() << OP_2 << OP_EQUAL;
    tx2.vout[0].nValue = 10 * COIN;
    pool.addUnchecked(tx2.GetHash(), entry.Fee(5000LL).FromTx(tx2));

    pool.TrimToSize(pool.DynamicMemoryUsage()); // should do nothing
    BOOST_CHECK(pool.exists(tx1.GetHash()));
    BOOST_CHECK(pool.exists(tx2.GetHash()));

    pool.TrimToSize(pool.DynamicMemoryUsage() * 3 / 4); // should remove the lower-feerate transaction
    BOOST_CHECK(pool.exists(tx1.GetHash()));
    BOOST_CHECK(!pool.exists(tx2.GetHash()));

    pool.addUnchecked(tx2.GetHash(), entry.FromTx(tx2));
    CMutableTransaction tx3 = CMutableTransaction();
    tx3.vin.resize(1);
    tx3.vin[0].prevout = COutPoint(tx2.GetHash(), 0);
    tx3.vin[0].scriptSig = CScript() << OP_2;
    tx3.vout.resize(1);
    tx3.vout[0].scriptPubKey = CScript() << OP_3 << OP_EQUAL;
    tx3.vout[0].nValue = 10 * COIN;
    pool.addUnchecked(tx3.GetHash(), entry.Fee(20000LL).FromTx(tx3));

    pool.TrimToSize(pool.DynamicMemoryUsage() * 3 / 4); // tx3 should pay for tx2 (CPFP)
    BOOST_CHECK(!pool.exists(tx1.GetHash()));
    BOOST_CHECK(pool.exists(tx2.GetHash()));
    BOOST_CHECK(pool.exists(tx3.GetHash()));

    pool.TrimToSize(GetVirtualTransactionSize(tx1)); // mempool is limited to tx1's size in memory usage, so nothing fits
    BOOST_CHECK(!pool.exists(tx1.GetHash()));
    BOOST_CHECK(!pool.exists(tx2.GetHash()));
    BOOST_CHECK(!pool.exists(tx3.GetHash()));

    CFeeRate maxFeeRateRemoved(25000, GetVirtualTransactionSize(tx3) + GetVirtualTransactionSize(tx2));
    BOOST_CHECK_EQUAL(pool.GetMinFee(1).GetFeePerK(), maxFeeRateRemoved.GetFeePerK() + (CAmount)DEFAULT_INCREMENTAL_RELAY_FEE);

    CMutableTransaction tx4 = CMutableTransaction();
    tx4.vin.resize(2);
    tx4.vin[0].prevout.SetNull();
    tx4.vin[0].scriptSig = CScript() << OP_4;
    tx4.vin[1].prevout.SetNull();
    tx4.vin[1].scriptSig = CScript() << OP_4;
    tx4.vout.resize(2);
    tx4.vout[0].scriptPubKey = CScript() << OP_4 << OP_EQUAL;
    tx4.vout[0].nValue = 10 * COIN;
    tx4.vout[1].scriptPubKey = CScript() << OP_4 << OP_EQUAL;
    tx4.vout[1].nValue = 10 * COIN;

    CMutableTransaction tx5 = CMutableTransaction();
    tx5.vin.resize(2);
    tx5.vin[0].prevout = COutPoint(tx4.GetHash(), 0);
    tx5.vin[0].scriptSig = CScript() << OP_4;
    tx5.vin[1].prevout.SetNull();
    tx5.vin[1].scriptSig = CScript() << OP_5;
    tx5.vout.resize(2);
    tx5.vout[0].scriptPubKey = CScript() << OP_5 << OP_EQUAL;
    tx5.vout[0].nValue = 10 * COIN;
    tx5.vout[1].scriptPubKey = CScript() << OP_5 << OP_EQUAL;
    tx5.vout[1].nValue = 10 * COIN;

    CMutableTransaction tx6 = CMutableTransaction();
    tx6.vin.resize(2);
    tx6.vin[0].prevout = COutPoint(tx4.GetHash(), 1);
    tx6.vin[0].scriptSig = CScript() << OP_4;
    tx6.vin[1].prevout.SetNull();
    tx6.vin[1].scriptSig = CScript() << OP_6;
    tx6.vout.resize(2);
    tx6.vout[0].scriptPubKey = CScript() << OP_6 << OP_EQUAL;
    tx6.vout[0].nValue = 10 * COIN;
    tx6.vout[1].scriptPubKey = CScript() << OP_6 << OP_EQUAL;
    tx6.vout[1].nValue = 10 * COIN;

    CMutableTransaction tx7 = CMutableTransaction();
    tx7.vin.resize(2);
    tx7.vin[0].prevout = COutPoint(tx5.GetHash(), 0);
    tx7.vin[0].scriptSig = CScript() << OP_5;
    tx7.vin[1].prevout = COutPoint(tx6.GetHash(), 0);
    tx7.vin[1].scriptSig = CScript() << OP_6;
    tx7.vout.resize(2);
    tx7.vout[0].scriptPubKey = CScript() << OP_7 << OP_EQUAL;
    tx7.vout[0].nValue = 10 * COIN;
    tx7.vout[1].scriptPubKey = CScript() << OP_7 << OP_EQUAL;
    tx7.vout[1].nValue = 10 * COIN;

    pool.addUnchecked(tx4.GetHash(), entry.Fee(7000LL).FromTx(tx4));
    pool.addUnchecked(tx5.GetHash(), entry.Fee(1000LL).FromTx(tx5));
    pool.addUnchecked(tx6.GetHash(), entry.Fee(1100LL).FromTx(tx6));
    pool.addUnchecked(tx7.GetHash(), entry.Fee(9000LL).FromTx(tx7));

    // we only require this remove, at max, 2 txn, because its not clear what we're really optimizing for aside from that
    pool.TrimToSize(pool.DynamicMemoryUsage() - 1);
    BOOST_CHECK(pool.exists(tx4.GetHash()));
    BOOST_CHECK(pool.exists(tx6.GetHash()));
    BOOST_CHECK(!pool.exists(tx7.GetHash()));

    if (!pool.exists(tx5.GetHash()))
        pool.addUnchecked(tx5.GetHash(), entry.Fee(1000LL).FromTx(tx5));
    pool.addUnchecked(tx7.GetHash(), entry.Fee(9000LL).FromTx(tx7));

    pool.TrimToSize(pool.DynamicMemoryUsage() / 2); // should maximize mempool size by only removing 5/7
    BOOST_CHECK(pool.exists(tx4.GetHash()));
    BOOST_CHECK(!pool.exists(tx5.GetHash()));
    BOOST_CHECK(pool.exists(tx6.GetHash()));
    BOOST_CHECK(!pool.exists(tx7.GetHash()));

    pool.addUnchecked(tx5.GetHash(), entry.Fee(1000LL).FromTx(tx5));
    pool.addUnchecked(tx7.GetHash(), entry.Fee(9000LL).FromTx(tx7));

    std::vector<CTransactionRef> vtx;
    SetMockTime(42);
    SetMockTime(42 + CTxMemPool::ROLLING_FEE_HALFLIFE);
    BOOST_CHECK_EQUAL(pool.GetMinFee(1).GetFeePerK(), maxFeeRateRemoved.GetFeePerK() + (CAmount)DEFAULT_INCREMENTAL_RELAY_FEE);
    // ... we should keep the same min fee until we get a block
    pool.removeForBlock(vtx, 1);
    SetMockTime(42 + 2*CTxMemPool::ROLLING_FEE_HALFLIFE);
    BOOST_CHECK_EQUAL(pool.GetMinFee(1).GetFeePerK(), llround((maxFeeRateRemoved.GetFeePerK() + (CAmount)DEFAULT_INCREMENTAL_RELAY_FEE)/2.0));
    // ... then feerate should drop 1/2 each halflife

    SetMockTime(42 + 2*CTxMemPool::ROLLING_FEE_HALFLIFE + CTxMemPool::ROLLING_FEE_HALFLIFE/2);
    BOOST_CHECK_EQUAL(pool.GetMinFee(pool.DynamicMemoryUsage() * 5 / 2).GetFeePerK(), llround((maxFeeRateRemoved.GetFeePerK() + (CAmount)DEFAULT_INCREMENTAL_RELAY_FEE)/4.0));
    // ... with a 1/2 halflife when mempool is < 1/2 its target size

    SetMockTime(42 + 2*CTxMemPool::ROLLING_FEE_HALFLIFE + CTxMemPool::ROLLING_FEE_HALFLIFE/2 + CTxMemPool::ROLLING_FEE_HALFLIFE/4);
    BOOST_CHECK_EQUAL(pool.GetMinFee(pool.DynamicMemoryUsage() * 9 / 2).GetFeePerK(), llround((maxFeeRateRemoved.GetFeePerK() + (CAmount)DEFAULT_INCREMENTAL_RELAY_FEE)/8.0));
    // ... with a 1/4 halflife when mempool is < 1/4 its target size

    // v0.2.17: the incremental relay fee is 100 sat/kvB, so how many halflives
    // the decay takes depends on it; step one full halflife at a time instead of
    // hard-coding the count (the upstream test assumed 1000).
    int64_t nMock = 42 + 2*CTxMemPool::ROLLING_FEE_HALFLIFE + CTxMemPool::ROLLING_FEE_HALFLIFE/2 + CTxMemPool::ROLLING_FEE_HALFLIFE/4;
    CAmount nMinFee = pool.GetMinFee(1).GetFeePerK();
    for (int i = 0; i < 64 && nMinFee > (CAmount)DEFAULT_INCREMENTAL_RELAY_FEE; ++i) {
        nMock += CTxMemPool::ROLLING_FEE_HALFLIFE;
        SetMockTime(nMock);
        nMinFee = pool.GetMinFee(1).GetFeePerK();
    }
    BOOST_CHECK_EQUAL(nMinFee, (CAmount)DEFAULT_INCREMENTAL_RELAY_FEE);
    // ... but feerate should never drop below the incremental relay fee

    nMock += CTxMemPool::ROLLING_FEE_HALFLIFE;
    SetMockTime(nMock);
    BOOST_CHECK_EQUAL(pool.GetMinFee(1).GetFeePerK(), 0);
    // ... unless it has gone all the way to 0 (after getting past half of it)

    SetMockTime(0);
}

// Gold B (security stage A N1 follow-up, plain v1.2.1): the pool indexes each swap op by its hash lock on add and
// drops it on remove, so ATMP's one-swap-op-per-hash-lock guard is one lookup (CTxMemPool::HaveSwapLock).
BOOST_AUTO_TEST_CASE(swap_lock_index)
{
    CTxMemPool pool;
    TestMemPoolEntryHelper entry;
    LOCK(pool.cs);
    auto SwapDone = [](const uint256& hashLock, unsigned char nIn) {
        NoteSwapDone d;
        d.nHouseID = 7;
        d.hashLock = hashLock;
        d.vchPreimage = std::vector<unsigned char>(32, nIn);
        CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
        ss << d;
        CMutableTransaction m;
        m.nVersion = TRANSACTION_NOTE_VERSION;
        m.nNoteOp = NOTE_OP_SWAP_DONE;
        m.vchNotePayload = std::vector<unsigned char>(ss.begin(), ss.end());
        m.vin.resize(1);
        m.vin[0].prevout.hash = ArithToUint256(arith_uint256(0x5a00 + nIn));
        m.vout.resize(1);
        m.vout[0].nValue = 1000;
        m.vout[0].scriptPubKey = CScript() << OP_TRUE;
        return CTransaction(m);
    };
    const uint256 hashA = ArithToUint256(arith_uint256(0xa11)), hashB = ArithToUint256(arith_uint256(0xb11));
    const CTransaction txA1 = SwapDone(hashA, 1), txA2 = SwapDone(hashA, 2), txB = SwapDone(hashB, 3);
    BOOST_CHECK(!pool.HaveSwapLock(hashA));
    pool.addUnchecked(txA1.GetHash(), entry.FromTx(txA1));
    pool.addUnchecked(txB.GetHash(), entry.FromTx(txB));
    BOOST_CHECK(pool.HaveSwapLock(hashA));
    BOOST_CHECK(pool.HaveSwapLock(hashB));
    // Two with one lock (a reorg can return both): the lock stays until both are gone
    pool.addUnchecked(txA2.GetHash(), entry.FromTx(txA2));
    pool.removeRecursive(txA1);
    BOOST_CHECK(pool.HaveSwapLock(hashA));
    pool.removeRecursive(txA2);
    BOOST_CHECK(!pool.HaveSwapLock(hashA));
    BOOST_CHECK(pool.HaveSwapLock(hashB));
    pool.clear();
    BOOST_CHECK(!pool.HaveSwapLock(hashB));
    // A plain tx is not indexed
    CMutableTransaction plain;
    plain.vin.resize(1);
    plain.vout.resize(1);
    plain.vout[0].nValue = 1000;
    pool.addUnchecked(CTransaction(plain).GetHash(), entry.FromTx(plain));
    BOOST_CHECK(!pool.HaveSwapLock(uint256()));
}

// H1 (stage A, plain v1.2.1): the rate POST test that ATMP's yield and the wallet's fail-fast key on
BOOST_AUTO_TEST_CASE(house_rate_post_tx)
{
    HouseRate rate;
    rate.nHouseID = 42;
    rate.nKind = HOUSE_RATE_POST;
    rate.nBid = rate.nAsk = 1000;
    auto Tx = [](const HouseRate& r, uint8_t nOp) {
        CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
        ss << r;
        CMutableTransaction m;
        m.nVersion = TRANSACTION_HOUSE_VERSION;
        m.nHouseOp = nOp;
        m.vchHousePayload = std::vector<unsigned char>(ss.begin(), ss.end());
        return CTransaction(m);
    };
    BOOST_CHECK(IsHouseRatePostTx(Tx(rate, HOUSE_OP_RATE)));
    BOOST_CHECK_EQUAL(Tx(rate, HOUSE_OP_RATE).vchHousePayload[4], HOUSE_RATE_POST);   // the kind follows the house id
    rate.nKind = HOUSE_RATE_SETKEY;
    BOOST_CHECK(!IsHouseRatePostTx(Tx(rate, HOUSE_OP_RATE)));                         // SETKEY never yields
    rate.nKind = HOUSE_RATE_POST;
    BOOST_CHECK(!IsHouseRatePostTx(Tx(rate, HOUSE_OP_ATTEST)));                       // not a rate op
    CMutableTransaction m(Tx(rate, HOUSE_OP_RATE));
    m.nVersion = TRANSACTION_NOTE_VERSION;
    BOOST_CHECK(!IsHouseRatePostTx(CTransaction(m)));                                 // not a house tx
    m.nVersion = TRANSACTION_HOUSE_VERSION;
    m.vchHousePayload.resize(4);
    BOOST_CHECK(!IsHouseRatePostTx(CTransaction(m)));                                 // too short to hold a kind
}

// UR3-8 (ultra s3 #8): the one helper every ATMP house-slot scan uses. The table below is the consensus side, checked
// 2026-11-13: SLOT = the ops whose Check*Operation sets fHouseChanged (ConnectBlock's one-house-change-per-block set),
// READER = the ops that take no slot but read the STAGED house status at connect. An op that starts doing either must be
// added here and to GetHouseSlotIDs / GetHouseStatusReaderID together.
namespace {
CTransaction HouseOpTx(int nVersion, uint8_t nOp, uint32_t nHouse, uint32_t nHouse2 = 0)
{
    CMutableTransaction m;
    m.nVersion = nVersion;
    std::vector<unsigned char> p(8, 0);
    const uint32_t nBillID = 99;
    switch (nVersion) {
    case TRANSACTION_BILL_VERSION:   // the bill id leads, the house follows
        memcpy(p.data(), &nBillID, 4);
        memcpy(p.data() + 4, &nHouse, 4);
        m.nBillOp = nOp; m.vchBillPayload = p; break;
    case TRANSACTION_HOUSE_VERSION: memcpy(p.data(), &nHouse, 4); m.nHouseOp = nOp; m.vchHousePayload = p; break;
    case TRANSACTION_NOTE_VERSION: memcpy(p.data(), &nHouse, 4); m.nNoteOp = nOp; m.vchNotePayload = p; break;
    case TRANSACTION_DEPOSIT_VERSION: memcpy(p.data(), &nHouse, 4); m.nDepositOp = nOp; m.vchDepositPayload = p; break;
    case TRANSACTION_POOL_VERSION: memcpy(p.data(), &nHouse, 4); m.nPoolOp = nOp; m.vchPoolPayload = p; break;
    case TRANSACTION_SETTLE_VERSION:
        m.nSettleOp = nOp;
        if (nOp == SETTLE_OP_EXCHANGE) {
            memcpy(p.data(), &nHouse, 4);
            memcpy(p.data() + 4, &nHouse2, 4);
        } else {   // NET: a compact size, then the ids
            p.assign(9, 0);
            p[0] = 2;
            memcpy(p.data() + 1, &nHouse, 4);
            memcpy(p.data() + 5, &nHouse2, 4);
        }
        m.vchSettlePayload = p; break;
    }
    return CTransaction(m);
}
} // namespace

BOOST_AUTO_TEST_CASE(house_state_keys_ur3_8)
{
    const uint32_t H = 7, H2 = 8;
    const std::set<std::pair<int, uint8_t>> setSlot = {
        {TRANSACTION_BILL_VERSION, BILL_OP_DISCOUNT}, {TRANSACTION_BILL_VERSION, BILL_OP_HRETIRE},
        {TRANSACTION_BILL_VERSION, BILL_OP_HCLAIM}, {TRANSACTION_BILL_VERSION, BILL_OP_HRETIRE_NOTES},
        {TRANSACTION_BILL_VERSION, BILL_OP_HRETIRE_ESCROW}, {TRANSACTION_BILL_VERSION, BILL_OP_HCLAIM_ESCROW},
        {TRANSACTION_BILL_VERSION, BILL_OP_RECOURSE},   // R5-2: when it names the op-8 house (bytes 4..8)
        {TRANSACTION_NOTE_VERSION, NOTE_OP_MINT}, {TRANSACTION_NOTE_VERSION, NOTE_OP_REDEEM},
        {TRANSACTION_NOTE_VERSION, NOTE_OP_CLAIM}, {TRANSACTION_NOTE_VERSION, NOTE_OP_PROTEST},
        {TRANSACTION_NOTE_VERSION, NOTE_OP_LOCK}, {TRANSACTION_NOTE_VERSION, NOTE_OP_UNLOCK},
        {TRANSACTION_NOTE_VERSION, NOTE_OP_TOKEN_COLLECT}, {TRANSACTION_NOTE_VERSION, NOTE_OP_SWAP},
        {TRANSACTION_NOTE_VERSION, NOTE_OP_SWAP_PAY}, {TRANSACTION_NOTE_VERSION, NOTE_OP_SWAP_PROTEST},
        {TRANSACTION_NOTE_VERSION, NOTE_OP_SWAP_CLAIM},
        {TRANSACTION_NOTE_VERSION, NOTE_OP_CLAIM_COLLECT},   // R5-9 (D-2026-12-24-4): the failed-house COLLECT
        {TRANSACTION_DEPOSIT_VERSION, DEPOSIT_OP_ORIGINATE}, {TRANSACTION_DEPOSIT_VERSION, DEPOSIT_OP_WITHDRAW},
        {TRANSACTION_DEPOSIT_VERSION, DEPOSIT_OP_CLAIM}, {TRANSACTION_DEPOSIT_VERSION, DEPOSIT_OP_PROTEST},
        {TRANSACTION_DEPOSIT_VERSION, DEPOSIT_OP_DISCHARGE},
        {TRANSACTION_POOL_VERSION, POOL_OP_RETIRE},
    };
    const std::set<std::pair<int, uint8_t>> setReader = {
        {TRANSACTION_NOTE_VERSION, NOTE_OP_DEMAND}, {TRANSACTION_DEPOSIT_VERSION, DEPOSIT_OP_DEMAND},
        {TRANSACTION_POOL_VERSION, POOL_OP_CREATE},
    };

    // Every op code of every single-house family (house ops: every op but REGISTER, the member ops and RATE is a slot op)
    for (int v = TRANSACTION_BILL_VERSION; v <= TRANSACTION_POOL_VERSION; v++) {
        for (int op = 1; op <= 20; op++) {
            const CTransaction tx = HouseOpTx(v, (uint8_t)op, H);
            const HouseStateKeys k = GetHouseStateKeys(tx);
            bool fSlot = setSlot.count({v, (uint8_t)op}) > 0;
            if (v == TRANSACTION_HOUSE_VERSION)
                fSlot = IsHouseSlotOp((uint8_t)op);
            const bool fReader = setReader.count({v, (uint8_t)op}) > 0;
            BOOST_CHECK_MESSAGE(k.vSlot == (fSlot ? std::vector<uint32_t>{H} : std::vector<uint32_t>{}),
                                "slot set, version " << v << " op " << op);
            BOOST_CHECK_MESSAGE(k.nStatusReader == (fReader ? H : 0), "status reader, version " << v << " op " << op);
            uint32_t nR = 0;
            BOOST_CHECK_EQUAL(GetHouseStatusReaderID(tx, nR), fReader);
        }
    }
    for (const uint8_t op : {HOUSE_OP_REGISTER, HOUSE_OP_REGISTER_MO, HOUSE_OP_MEMBER_ADD, HOUSE_OP_MEMBER_REMOVE,
                             HOUSE_OP_MEMBER_PURGE, HOUSE_OP_RATE})
        BOOST_CHECK(!GetHouseStateKeys(HouseOpTx(TRANSACTION_HOUSE_VERSION, op, H)).Any());
    // Settles take every named house's slot
    BOOST_CHECK(GetHouseStateKeys(HouseOpTx(TRANSACTION_SETTLE_VERSION, SETTLE_OP_EXCHANGE, H, H2)).vSlot ==
                (std::vector<uint32_t>{H, H2}));
    BOOST_CHECK(GetHouseStateKeys(HouseOpTx(TRANSACTION_SETTLE_VERSION, SETTLE_OP_NET, H, H2)).vSlot ==
                (std::vector<uint32_t>{H, H2}));
    // A house id of 0 is no key (GetHouseSlotIDs' rule), and a short payload is none either
    BOOST_CHECK(!GetHouseStateKeys(HouseOpTx(TRANSACTION_NOTE_VERSION, NOTE_OP_DEMAND, 0)).Any());
    CMutableTransaction mShort(HouseOpTx(TRANSACTION_NOTE_VERSION, NOTE_OP_DEMAND, H));
    mShort.vchNotePayload.resize(3);
    BOOST_CHECK(!GetHouseStateKeys(CTransaction(mShort)).Any());

    auto K = [](const CTransaction& tx) { return GetHouseStateKeys(tx); };
    const CTransaction demand = HouseOpTx(TRANSACTION_NOTE_VERSION, NOTE_OP_DEMAND, H);
    // TG-3 (security 11-27): a status reader conflicts with nothing. Stage 0 B1 made readers order-free at consensus
    // (ReadHouse at BlockStart), so a DEMAND and any slot op on its house share a block; the reader arm, kept, let an
    // outbidding house op keep a holder's DEMAND out or evict it. (UR3-8 had made these pairs conflicts.)
    for (const CTransaction& s : {HouseOpTx(TRANSACTION_NOTE_VERSION, NOTE_OP_PROTEST, H),
                                  HouseOpTx(TRANSACTION_NOTE_VERSION, NOTE_OP_SWAP_PROTEST, H),
                                  HouseOpTx(TRANSACTION_DEPOSIT_VERSION, DEPOSIT_OP_PROTEST, H),
                                  HouseOpTx(TRANSACTION_DEPOSIT_VERSION, DEPOSIT_OP_DISCHARGE, H),
                                  HouseOpTx(TRANSACTION_POOL_VERSION, POOL_OP_RETIRE, H),
                                  HouseOpTx(TRANSACTION_BILL_VERSION, BILL_OP_DISCOUNT, H),
                                  HouseOpTx(TRANSACTION_HOUSE_VERSION, HOUSE_OP_ATTEST, H),
                                  HouseOpTx(TRANSACTION_SETTLE_VERSION, SETTLE_OP_EXCHANGE, H2, H)}) {
        BOOST_CHECK(!HouseStateKeysConflict(K(demand), K(s)));
        BOOST_CHECK(!HouseStateKeysConflict(K(s), K(demand)));
    }
    // ...either way round: a slot op against a pooled deposit DEMAND or pool CREATE
    const CTransaction protest = HouseOpTx(TRANSACTION_NOTE_VERSION, NOTE_OP_PROTEST, H);
    BOOST_CHECK(!HouseStateKeysConflict(K(protest), K(HouseOpTx(TRANSACTION_DEPOSIT_VERSION, DEPOSIT_OP_DEMAND, H))));
    BOOST_CHECK(!HouseStateKeysConflict(K(protest), K(HouseOpTx(TRANSACTION_POOL_VERSION, POOL_OP_CREATE, H))));
    // Readers never conflict with readers; another house never conflicts; ops with no key never conflict
    BOOST_CHECK(!HouseStateKeysConflict(K(demand), K(HouseOpTx(TRANSACTION_NOTE_VERSION, NOTE_OP_DEMAND, H))));
    BOOST_CHECK(!HouseStateKeysConflict(K(demand), K(HouseOpTx(TRANSACTION_DEPOSIT_VERSION, DEPOSIT_OP_DEMAND, H))));
    BOOST_CHECK(!HouseStateKeysConflict(K(demand), K(HouseOpTx(TRANSACTION_POOL_VERSION, POOL_OP_CREATE, H))));
    BOOST_CHECK(!HouseStateKeysConflict(K(demand), K(HouseOpTx(TRANSACTION_NOTE_VERSION, NOTE_OP_PROTEST, H2))));
    BOOST_CHECK(!HouseStateKeysConflict(K(demand), K(HouseOpTx(TRANSACTION_SETTLE_VERSION, SETTLE_OP_NET, H2, 9))));
    BOOST_CHECK(!HouseStateKeysConflict(K(protest), K(HouseOpTx(TRANSACTION_NOTE_VERSION, NOTE_OP_TRANSFER, H))));
    BOOST_CHECK(!HouseStateKeysConflict(K(protest), K(HouseOpTx(TRANSACTION_HOUSE_VERSION, HOUSE_OP_RATE, H))));
    // Slot vs slot: the same house conflicts, a settle on either of its houses too
    BOOST_CHECK(HouseStateKeysConflict(K(protest), K(HouseOpTx(TRANSACTION_DEPOSIT_VERSION, DEPOSIT_OP_ORIGINATE, H))));
    BOOST_CHECK(HouseStateKeysConflict(K(HouseOpTx(TRANSACTION_SETTLE_VERSION, SETTLE_OP_NET, 9, H)), K(protest)));
    BOOST_CHECK(!HouseStateKeysConflict(K(protest), K(HouseOpTx(TRANSACTION_DEPOSIT_VERSION, DEPOSIT_OP_ORIGINATE, H2))));
}

// TG-3 (security's ruling 11-27): the protective house-slot ops, one list for the ATMP guards and the wallet.
BOOST_AUTO_TEST_CASE(house_slot_protective_tg3)
{
    const uint32_t H = 5;
    const int nH = 1000;
    for (const CTransaction& tx : {HouseOpTx(TRANSACTION_NOTE_VERSION, NOTE_OP_PROTEST, H),
                                   HouseOpTx(TRANSACTION_NOTE_VERSION, NOTE_OP_CLAIM, H),
                                   HouseOpTx(TRANSACTION_NOTE_VERSION, NOTE_OP_SWAP_PAY, H),
                                   HouseOpTx(TRANSACTION_NOTE_VERSION, NOTE_OP_SWAP_PROTEST, H),
                                   HouseOpTx(TRANSACTION_NOTE_VERSION, NOTE_OP_SWAP_CLAIM, H),
                                   HouseOpTx(TRANSACTION_NOTE_VERSION, NOTE_OP_TOKEN_COLLECT, H),
                                   HouseOpTx(TRANSACTION_DEPOSIT_VERSION, DEPOSIT_OP_PROTEST, H),
                                   HouseOpTx(TRANSACTION_DEPOSIT_VERSION, DEPOSIT_OP_CLAIM, H),
                                   HouseOpTx(TRANSACTION_BILL_VERSION, BILL_OP_HRETIRE, H),
                                   HouseOpTx(TRANSACTION_BILL_VERSION, BILL_OP_HCLAIM, H),
                                   HouseOpTx(TRANSACTION_BILL_VERSION, BILL_OP_HRETIRE_NOTES, H),
                                   HouseOpTx(TRANSACTION_BILL_VERSION, BILL_OP_HRETIRE_ESCROW, H),
                                   HouseOpTx(TRANSACTION_BILL_VERSION, BILL_OP_HCLAIM_ESCROW, H),
                                   HouseOpTx(TRANSACTION_HOUSE_VERSION, HOUSE_OP_DEFER, H),
                                   HouseOpTx(TRANSACTION_HOUSE_VERSION, HOUSE_OP_CLOSE, H)})
        BOOST_CHECK_MESSAGE(IsHouseSlotProtective(tx, nH), strprintf("v%d op protective", tx.nVersion));
    for (const CTransaction& tx : {HouseOpTx(TRANSACTION_HOUSE_VERSION, HOUSE_OP_TOPUP, H),
                                   HouseOpTx(TRANSACTION_HOUSE_VERSION, HOUSE_OP_ATTEST, H),
                                   HouseOpTx(TRANSACTION_HOUSE_VERSION, HOUSE_OP_CHARTER, H),
                                   HouseOpTx(TRANSACTION_HOUSE_VERSION, HOUSE_OP_VAULT, H),     // GU-1
                                   HouseOpTx(TRANSACTION_HOUSE_VERSION, HOUSE_OP_MEMBER_ADD, H),
                                   HouseOpTx(TRANSACTION_HOUSE_VERSION, HOUSE_OP_EXIT, H),
                                   HouseOpTx(TRANSACTION_HOUSE_VERSION, HOUSE_OP_WINDDOWN, H),
                                   HouseOpTx(TRANSACTION_HOUSE_VERSION, HOUSE_OP_RELEASE, H),
                                   HouseOpTx(TRANSACTION_HOUSE_VERSION, HOUSE_OP_ESCROW_MERGE, H),
                                   HouseOpTx(TRANSACTION_HOUSE_VERSION, HOUSE_OP_RENEW, H),
                                   HouseOpTx(TRANSACTION_HOUSE_VERSION, HOUSE_OP_RECLAIM, H),   // no such house: not insolvent
                                   HouseOpTx(TRANSACTION_NOTE_VERSION, NOTE_OP_MINT, H),
                                   HouseOpTx(TRANSACTION_NOTE_VERSION, NOTE_OP_REDEEM, H),     // no payload: not a discharge
                                   HouseOpTx(TRANSACTION_NOTE_VERSION, NOTE_OP_LOCK, H),
                                   HouseOpTx(TRANSACTION_NOTE_VERSION, NOTE_OP_SWAP, H),
                                   HouseOpTx(TRANSACTION_NOTE_VERSION, NOTE_OP_DEMAND, H),
                                   HouseOpTx(TRANSACTION_DEPOSIT_VERSION, DEPOSIT_OP_ORIGINATE, H),
                                   HouseOpTx(TRANSACTION_DEPOSIT_VERSION, DEPOSIT_OP_WITHDRAW, H),
                                   HouseOpTx(TRANSACTION_DEPOSIT_VERSION, DEPOSIT_OP_DEMAND, H),
                                   HouseOpTx(TRANSACTION_DEPOSIT_VERSION, DEPOSIT_OP_DISCHARGE, H),   // no payload: no authorisation
                                   HouseOpTx(TRANSACTION_BILL_VERSION, BILL_OP_DISCOUNT, H),
                                   HouseOpTx(TRANSACTION_POOL_VERSION, POOL_OP_RETIRE, H),
                                   HouseOpTx(TRANSACTION_SETTLE_VERSION, SETTLE_OP_EXCHANGE, H, 6)})
        BOOST_CHECK_MESSAGE(!IsHouseSlotProtective(tx, nH), strprintf("v%d op non-protective", tx.nVersion));
    // A note REDEEM is protective only as a pre-authorised DISCHARGE the house authorised (its key in the holder fields,
    // checked at connect: every pooled op's is real); a deposit DISCHARGE only with the house's key (NT3-2).
    const std::vector<unsigned char> vchKey(33, 0x02);
    for (const uint8_t fPre : {(uint8_t)0, (uint8_t)1}) {
        for (const bool fAuth : {false, true}) {
            NoteRedeem r;
            r.nHouseID = H;
            r.fPreAuthDischarge = fPre;
            if (fAuth) {
                r.vchHolderPubKey = vchKey;
                r.vchHolderSig.assign(70, 0x30);
            }
            CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
            ss << r;
            CMutableTransaction m;
            m.nVersion = TRANSACTION_NOTE_VERSION;
            m.nNoteOp = NOTE_OP_REDEEM;
            m.vchNotePayload.assign(ss.begin(), ss.end());
            BOOST_CHECK_EQUAL(IsHouseSlotProtective(CTransaction(m), nH), fPre == 1 && fAuth);
        }
    }
    for (const bool fAuth : {false, true}) {
        DepositDischarge d;
        d.nHouseID = H;
        if (fAuth) {
            d.vchHousePubKey = vchKey;
            d.vchHouseSig.assign(70, 0x30);
        }
        CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
        ss << d;
        CMutableTransaction m;
        m.nVersion = TRANSACTION_DEPOSIT_VERSION;
        m.nDepositOp = DEPOSIT_OP_DISCHARGE;
        m.vchDepositPayload.assign(ss.begin(), ss.end());
        BOOST_CHECK_EQUAL(IsHouseSlotProtective(CTransaction(m), nH), fAuth);
    }
}

BOOST_AUTO_TEST_SUITE_END()
