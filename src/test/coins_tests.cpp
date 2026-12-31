// Copyright (c) 2014-2017 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chainparams.h>   // the gold and USD switch (UpdateNativeTokenHeight): the coin-form rule holds on both sides
#include <coins.h>
#include <consensus/tx_verify.h>   // Consensus::CheckTxInputs (the coin-form gate)
#include <script/standard.h>
#include <uint256.h>
#include <undo.h>
#include <utilstrencodings.h>
#include <test/test_bitcoin.h>
#include <validation.h>
#include <consensus/validation.h>

#include <vector>
#include <map>

#include <boost/test/unit_test.hpp>

int ApplyTxInUndo(Coin&& undo, CCoinsViewCache& view, const COutPoint& out);

namespace
{
//! equality test
bool operator==(const Coin &a, const Coin &b) {
    // Empty Coin objects are always equal.
    if (a.IsSpent() && b.IsSpent()) return true;
    return a.fCoinBase == b.fCoinBase &&
           a.nHeight == b.nHeight &&
           a.out == b.out;
}

class CCoinsViewTest : public CCoinsView
{
    uint256 hashBestBlock_;
    std::map<COutPoint, Coin> map_;

public:
    bool GetCoin(const COutPoint& outpoint, Coin& coin) const override
    {
        std::map<COutPoint, Coin>::const_iterator it = map_.find(outpoint);
        if (it == map_.end()) {
            return false;
        }
        coin = it->second;
        if (coin.IsSpent() && InsecureRandBool() == 0) {
            // Randomly return false in case of an empty entry.
            return false;
        }
        return true;
    }

    uint256 GetBestBlock() const override { return hashBestBlock_; }

    bool BatchWrite(CCoinsMap& mapCoins, const uint256& hashBlock) override
    {
        for (CCoinsMap::iterator it = mapCoins.begin(); it != mapCoins.end(); ) {
            if (it->second.flags & CCoinsCacheEntry::DIRTY) {
                // Same optimization used in CCoinsViewDB is to only write dirty entries.
                map_[it->first] = it->second.coin;
                if (it->second.coin.IsSpent() && InsecureRandRange(3) == 0) {
                    // Randomly delete empty entries on write.
                    map_.erase(it->first);
                }
            }
            mapCoins.erase(it++);
        }
        if (!hashBlock.IsNull())
            hashBestBlock_ = hashBlock;
        return true;
    }
};

class CCoinsViewCacheTest : public CCoinsViewCache
{
public:
    explicit CCoinsViewCacheTest(CCoinsView* _base) : CCoinsViewCache(_base) {}

    void SelfTest() const
    {
        // Manually recompute the dynamic usage of the whole data, and compare it.
        size_t ret = memusage::DynamicUsage(cacheCoins);
        size_t count = 0;
        for (const auto& entry : cacheCoins) {
            ret += entry.second.coin.DynamicMemoryUsage();
            ++count;
        }
        BOOST_CHECK_EQUAL(GetCacheSize(), count);
        BOOST_CHECK_EQUAL(DynamicMemoryUsage(), ret);
    }

    CCoinsMap& map() const { return cacheCoins; }
    size_t& usage() const { return cachedCoinsUsage; }
};

} // namespace

BOOST_FIXTURE_TEST_SUITE(coins_tests, BasicTestingSetup)

static const unsigned int NUM_SIMULATION_ITERATIONS = 40000;

// This is a large randomized insert/remove simulation test on a variable-size
// stack of caches on top of CCoinsViewTest.
//
// It will randomly create/update/delete Coin entries to a tip of caches, with
// txids picked from a limited list of random 256-bit hashes. Occasionally, a
// new tip is added to the stack of caches, or the tip is flushed and removed.
//
// During the process, booleans are kept to make sure that the randomized
// operation hits all branches.
BOOST_AUTO_TEST_CASE(coins_cache_simulation_test)
{
    // Various coverage trackers.
    bool removed_all_caches = false;
    bool reached_4_caches = false;
    bool added_an_entry = false;
    bool added_an_unspendable_entry = false;
    bool removed_an_entry = false;
    bool updated_an_entry = false;
    bool found_an_entry = false;
    bool missed_an_entry = false;
    bool uncached_an_entry = false;

    // A simple map to track what we expect the cache stack to represent.
    std::map<COutPoint, Coin> result;

    // The cache stack.
    CCoinsViewTest base; // A CCoinsViewTest at the bottom.
    std::vector<CCoinsViewCacheTest*> stack; // A stack of CCoinsViewCaches on top.
    stack.push_back(new CCoinsViewCacheTest(&base)); // Start with one cache.

    // Use a limited set of random transaction ids, so we do test overwriting entries.
    std::vector<uint256> txids;
    txids.resize(NUM_SIMULATION_ITERATIONS / 8);
    for (unsigned int i = 0; i < txids.size(); i++) {
        txids[i] = InsecureRand256();
    }

    for (unsigned int i = 0; i < NUM_SIMULATION_ITERATIONS; i++) {
        // Do a random modification.
        {
            uint256 txid = txids[InsecureRandRange(txids.size())]; // txid we're going to modify in this iteration.
            Coin& coin = result[COutPoint(txid, 0)];

            // Determine whether to test HaveCoin before or after Access* (or both). As these functions
            // can influence each other's behaviour by pulling things into the cache, all combinations
            // are tested.
            bool test_havecoin_before = InsecureRandBits(2) == 0;
            bool test_havecoin_after = InsecureRandBits(2) == 0;

            bool result_havecoin = test_havecoin_before ? stack.back()->HaveCoin(COutPoint(txid, 0)) : false;
            const Coin& entry = (InsecureRandRange(500) == 0) ? AccessByTxid(*stack.back(), txid) : stack.back()->AccessCoin(COutPoint(txid, 0));
            BOOST_CHECK(coin == entry);
            BOOST_CHECK(!test_havecoin_before || result_havecoin == !entry.IsSpent());

            if (test_havecoin_after) {
                bool ret = stack.back()->HaveCoin(COutPoint(txid, 0));
                BOOST_CHECK(ret == !entry.IsSpent());
            }

            if (InsecureRandRange(5) == 0 || coin.IsSpent()) {
                Coin newcoin;
                newcoin.out.nValue = InsecureRand32();
                newcoin.nHeight = 1;
                if (InsecureRandRange(16) == 0 && coin.IsSpent()) {
                    newcoin.out.scriptPubKey.assign(1 + InsecureRandBits(6), OP_RETURN);
                    BOOST_CHECK(newcoin.out.scriptPubKey.IsUnspendable());
                    added_an_unspendable_entry = true;
                } else {
                    newcoin.out.scriptPubKey.assign(InsecureRandBits(6), 0); // Random sizes so we can test memory usage accounting
                    (coin.IsSpent() ? added_an_entry : updated_an_entry) = true;
                    coin = newcoin;
                }
                stack.back()->AddCoin(COutPoint(txid, 0), std::move(newcoin), !coin.IsSpent() || InsecureRand32() & 1);
            } else {
                removed_an_entry = true;
                coin.Clear();
                stack.back()->SpendCoin(COutPoint(txid, 0));
            }
        }

        // One every 10 iterations, remove a random entry from the cache
        if (InsecureRandRange(10) == 0) {
            COutPoint out(txids[InsecureRand32() % txids.size()], 0);
            int cacheid = InsecureRand32() % stack.size();
            stack[cacheid]->Uncache(out);
            uncached_an_entry |= !stack[cacheid]->HaveCoinInCache(out);
        }

        // Once every 1000 iterations and at the end, verify the full cache.
        if (InsecureRandRange(1000) == 1 || i == NUM_SIMULATION_ITERATIONS - 1) {
            for (const auto& entry : result) {
                bool have = stack.back()->HaveCoin(entry.first);
                const Coin& coin = stack.back()->AccessCoin(entry.first);
                BOOST_CHECK(have == !coin.IsSpent());
                BOOST_CHECK(coin == entry.second);
                if (coin.IsSpent()) {
                    missed_an_entry = true;
                } else {
                    BOOST_CHECK(stack.back()->HaveCoinInCache(entry.first));
                    found_an_entry = true;
                }
            }
            for (const CCoinsViewCacheTest *test : stack) {
                test->SelfTest();
            }
        }

        if (InsecureRandRange(100) == 0) {
            // Every 100 iterations, flush an intermediate cache
            if (stack.size() > 1 && InsecureRandBool() == 0) {
                unsigned int flushIndex = InsecureRandRange(stack.size() - 1);
                stack[flushIndex]->Flush();
            }
        }
        if (InsecureRandRange(100) == 0) {
            // Every 100 iterations, change the cache stack.
            if (stack.size() > 0 && InsecureRandBool() == 0) {
                //Remove the top cache
                stack.back()->Flush();
                delete stack.back();
                stack.pop_back();
            }
            if (stack.size() == 0 || (stack.size() < 4 && InsecureRandBool())) {
                //Add a new cache
                CCoinsView* tip = &base;
                if (stack.size() > 0) {
                    tip = stack.back();
                } else {
                    removed_all_caches = true;
                }
                stack.push_back(new CCoinsViewCacheTest(tip));
                if (stack.size() == 4) {
                    reached_4_caches = true;
                }
            }
        }
    }

    // Clean up the stack.
    while (stack.size() > 0) {
        delete stack.back();
        stack.pop_back();
    }

    // Verify coverage.
    BOOST_CHECK(removed_all_caches);
    BOOST_CHECK(reached_4_caches);
    BOOST_CHECK(added_an_entry);
    BOOST_CHECK(added_an_unspendable_entry);
    BOOST_CHECK(removed_an_entry);
    BOOST_CHECK(updated_an_entry);
    BOOST_CHECK(found_an_entry);
    BOOST_CHECK(missed_an_entry);
    BOOST_CHECK(uncached_an_entry);
}

// Store of all necessary tx and undo data for next test
typedef std::map<COutPoint, std::tuple<CTransaction,CTxUndo,Coin>> UtxoData;
UtxoData utxoData;

UtxoData::iterator FindRandomFrom(const std::set<COutPoint> &utxoSet) {
    assert(utxoSet.size());
    auto utxoSetIt = utxoSet.lower_bound(COutPoint(InsecureRand256(), 0));
    if (utxoSetIt == utxoSet.end()) {
        utxoSetIt = utxoSet.begin();
    }
    auto utxoDataIt = utxoData.find(*utxoSetIt);
    assert(utxoDataIt != utxoData.end());
    return utxoDataIt;
}


// This test is similar to the previous test
// except the emphasis is on testing the functionality of UpdateCoins
// random txs are created and UpdateCoins is used to update the cache stack
// In particular it is tested that spending a duplicate coinbase tx
// has the expected effect (the other duplicate is overwritten at all cache levels)
BOOST_AUTO_TEST_CASE(updatecoins_simulation_test)
{
    bool spent_a_duplicate_coinbase = false;
    // A simple map to track what we expect the cache stack to represent.
    std::map<COutPoint, Coin> result;

    // The cache stack.
    CCoinsViewTest base; // A CCoinsViewTest at the bottom.
    std::vector<CCoinsViewCacheTest*> stack; // A stack of CCoinsViewCaches on top.
    stack.push_back(new CCoinsViewCacheTest(&base)); // Start with one cache.

    // Track the txids we've used in various sets
    std::set<COutPoint> coinbase_coins;
    std::set<COutPoint> disconnected_coins;
    std::set<COutPoint> duplicate_coins;
    std::set<COutPoint> utxoset;

    for (unsigned int i = 0; i < NUM_SIMULATION_ITERATIONS; i++) {
        uint32_t randiter = InsecureRand32();

        // 19/20 txs add a new transaction
        if (randiter % 20 < 19) {
            CMutableTransaction tx;
            tx.vin.resize(1);
            tx.vout.resize(1);
            tx.vout[0].nValue = i; //Keep txs unique unless intended to duplicate
            tx.vout[0].scriptPubKey.assign(InsecureRand32() & 0x3F, 0); // Random sizes so we can test memory usage accounting
            unsigned int height = InsecureRand32();
            Coin old_coin;

            // 2/20 times create a new coinbase
            if (randiter % 20 < 2 || coinbase_coins.size() < 10) {
                // 1/10 of those times create a duplicate coinbase
                if (InsecureRandRange(10) == 0 && coinbase_coins.size()) {
                    auto utxod = FindRandomFrom(coinbase_coins);
                    // Reuse the exact same coinbase
                    tx = std::get<0>(utxod->second);
                    // shouldn't be available for reconnection if its been duplicated
                    disconnected_coins.erase(utxod->first);

                    duplicate_coins.insert(utxod->first);
                }
                else {
                    coinbase_coins.insert(COutPoint(tx.GetHash(), 0));
                }
                assert(CTransaction(tx).IsCoinBase());
            }

            // 17/20 times reconnect previous or add a regular tx
            else {

                COutPoint prevout;
                // 1/20 times reconnect a previously disconnected tx
                if (randiter % 20 == 2 && disconnected_coins.size()) {
                    auto utxod = FindRandomFrom(disconnected_coins);
                    tx = std::get<0>(utxod->second);
                    prevout = tx.vin[0].prevout;
                    if (!CTransaction(tx).IsCoinBase() && !utxoset.count(prevout)) {
                        disconnected_coins.erase(utxod->first);
                        continue;
                    }

                    // If this tx is already IN the UTXO, then it must be a coinbase, and it must be a duplicate
                    if (utxoset.count(utxod->first)) {
                        assert(CTransaction(tx).IsCoinBase());
                        assert(duplicate_coins.count(utxod->first));
                    }
                    disconnected_coins.erase(utxod->first);
                }

                // 16/20 times create a regular tx
                else {
                    auto utxod = FindRandomFrom(utxoset);
                    prevout = utxod->first;

                    // Construct the tx to spend the coins of prevouthash
                    tx.vin[0].prevout = prevout;
                    assert(!CTransaction(tx).IsCoinBase());
                }
                // In this simple test coins only have two states, spent or unspent, save the unspent state to restore
                old_coin = result[prevout];
                // Update the expected result of prevouthash to know these coins are spent
                result[prevout].Clear();

                utxoset.erase(prevout);

                // The test is designed to ensure spending a duplicate coinbase will work properly
                // if that ever happens and not resurrect the previously overwritten coinbase
                if (duplicate_coins.count(prevout)) {
                    spent_a_duplicate_coinbase = true;
                }

            }
            // Update the expected result to know about the new output coins
            assert(tx.vout.size() == 1);
            const COutPoint outpoint(tx.GetHash(), 0);
            result[outpoint] = Coin(tx.vout[0], height, CTransaction(tx).IsCoinBase(), false, false, uint256());

            // Call UpdateCoins on the top cache
            CTxUndo undo;
            BOOST_CHECK(UpdateCoins(tx, *(stack.back()), undo, height));

            // Update the utxo set for future spends
            utxoset.insert(outpoint);

            // Track this tx and undo info to use later
            utxoData.emplace(outpoint, std::make_tuple(tx,undo,old_coin));
        } else if (utxoset.size()) {
            //1/20 times undo a previous transaction
            auto utxod = FindRandomFrom(utxoset);

            CTransaction &tx = std::get<0>(utxod->second);
            CTxUndo &undo = std::get<1>(utxod->second);
            Coin &orig_coin = std::get<2>(utxod->second);

            // Update the expected result
            // Remove new outputs
            result[utxod->first].Clear();
            // If not coinbase restore prevout
            if (!tx.IsCoinBase()) {
                result[tx.vin[0].prevout] = orig_coin;
            }

            // Disconnect the tx from the current UTXO
            // See code in DisconnectBlock
            // remove outputs
            stack.back()->SpendCoin(utxod->first);
            // restore inputs
            if (!tx.IsCoinBase()) {
                const COutPoint &out = tx.vin[0].prevout;
                Coin coin = undo.vprevout[0];
                ApplyTxInUndo(std::move(coin), *(stack.back()), out);
            }
            // Store as a candidate for reconnection
            disconnected_coins.insert(utxod->first);

            // Update the utxoset
            utxoset.erase(utxod->first);
            if (!tx.IsCoinBase())
                utxoset.insert(tx.vin[0].prevout);
        }

        // Once every 1000 iterations and at the end, verify the full cache.
        if (InsecureRandRange(1000) == 1 || i == NUM_SIMULATION_ITERATIONS - 1) {
            for (const auto& entry : result) {
                bool have = stack.back()->HaveCoin(entry.first);
                const Coin& coin = stack.back()->AccessCoin(entry.first);
                BOOST_CHECK(have == !coin.IsSpent());
                BOOST_CHECK(coin == entry.second);
            }
        }

        // One every 10 iterations, remove a random entry from the cache
        if (utxoset.size() > 1 && InsecureRandRange(30) == 0) {
            stack[InsecureRand32() % stack.size()]->Uncache(FindRandomFrom(utxoset)->first);
        }
        if (disconnected_coins.size() > 1 && InsecureRandRange(30) == 0) {
            stack[InsecureRand32() % stack.size()]->Uncache(FindRandomFrom(disconnected_coins)->first);
        }
        if (duplicate_coins.size() > 1 && InsecureRandRange(30) == 0) {
            stack[InsecureRand32() % stack.size()]->Uncache(FindRandomFrom(duplicate_coins)->first);
        }

        if (InsecureRandRange(100) == 0) {
            // Every 100 iterations, flush an intermediate cache
            if (stack.size() > 1 && InsecureRandBool() == 0) {
                unsigned int flushIndex = InsecureRandRange(stack.size() - 1);
                stack[flushIndex]->Flush();
            }
        }
        if (InsecureRandRange(100) == 0) {
            // Every 100 iterations, change the cache stack.
            if (stack.size() > 0 && InsecureRandBool() == 0) {
                stack.back()->Flush();
                delete stack.back();
                stack.pop_back();
            }
            if (stack.size() == 0 || (stack.size() < 4 && InsecureRandBool())) {
                CCoinsView* tip = &base;
                if (stack.size() > 0) {
                    tip = stack.back();
                }
                stack.push_back(new CCoinsViewCacheTest(tip));
            }
        }
    }

    // Clean up the stack.
    while (stack.size() > 0) {
        delete stack.back();
        stack.pop_back();
    }

    // Verify coverage.
    BOOST_CHECK(spent_a_duplicate_coinbase);
}

BOOST_AUTO_TEST_CASE(ccoins_serialization)
{
    // TODO update with new serialization examples
    /*
    // Good example
    CDataStream ss1(ParseHex("97f23c835800816115944e077fe7c803cfa57f29b36bf87c1d35"), SER_DISK, CLIENT_VERSION);
    Coin cc1;
    ss1 >> cc1;
    BOOST_CHECK_EQUAL(cc1.fCoinBase, false);
    BOOST_CHECK_EQUAL(cc1.nHeight, 203998);
    BOOST_CHECK_EQUAL(cc1.out.nValue, 60000000000ULL);
    BOOST_CHECK_EQUAL(HexStr(cc1.out.scriptPubKey), HexStr(GetScriptForDestination(CKeyID(uint160(ParseHex("816115944e077fe7c803cfa57f29b36bf87c1d35"))))));

    // Good example
    CDataStream ss2(ParseHex("8ddf77bbd123008c988f1a4a4de2161e0f50aac7f17e7f9555caa4"), SER_DISK, CLIENT_VERSION);
    Coin cc2;
    ss2 >> cc2;
    BOOST_CHECK_EQUAL(cc2.fCoinBase, true);
    BOOST_CHECK_EQUAL(cc2.nHeight, 120891);
    BOOST_CHECK_EQUAL(cc2.out.nValue, 110397);
    BOOST_CHECK_EQUAL(HexStr(cc2.out.scriptPubKey), HexStr(GetScriptForDestination(CKeyID(uint160(ParseHex("8c988f1a4a4de2161e0f50aac7f17e7f9555caa4"))))));

    // Smallest possible example
    CDataStream ss3(ParseHex("000006"), SER_DISK, CLIENT_VERSION);
    Coin cc3;
    ss3 >> cc3;
    BOOST_CHECK_EQUAL(cc3.fCoinBase, false);
    BOOST_CHECK_EQUAL(cc3.nHeight, 0);
    BOOST_CHECK_EQUAL(cc3.out.nValue, 0);
    BOOST_CHECK_EQUAL(cc3.out.scriptPubKey.size(), 0);

    // scriptPubKey that ends beyond the end of the stream
    CDataStream ss4(ParseHex("000007"), SER_DISK, CLIENT_VERSION);
    try {
        Coin cc4;
        ss4 >> cc4;
        BOOST_CHECK_MESSAGE(false, "We should have thrown");
    } catch (const std::ios_base::failure& e) {
    }

    // Very large scriptPubKey (3*10^9 bytes) past the end of the stream
    CDataStream tmp(SER_DISK, CLIENT_VERSION);
    uint64_t x = 3000000000ULL;
    tmp << VARINT(x);
    BOOST_CHECK_EQUAL(HexStr(tmp.begin(), tmp.end()), "8a95c0bb00");
    CDataStream ss5(ParseHex("00008a95c0bb00"), SER_DISK, CLIENT_VERSION);
    try {
        Coin cc5;
        ss5 >> cc5;
        BOOST_CHECK_MESSAGE(false, "We should have thrown");
    } catch (const std::ios_base::failure& e) {
    }
    */
}

const static COutPoint OUTPOINT;
const static CAmount PRUNED = -1;
const static CAmount ABSENT = -2;
const static CAmount FAIL = -3;
const static CAmount VALUE1 = 100;
const static CAmount VALUE2 = 200;
const static CAmount VALUE3 = 300;
const static char DIRTY = CCoinsCacheEntry::DIRTY;
const static char FRESH = CCoinsCacheEntry::FRESH;
const static char NO_ENTRY = -1;

const static auto FLAGS = {char(0), FRESH, DIRTY, char(DIRTY | FRESH)};
const static auto CLEAN_FLAGS = {char(0), FRESH};
const static auto ABSENT_FLAGS = {NO_ENTRY};

void SetCoinsValue(CAmount value, Coin& coin)
{
    assert(value != ABSENT);
    coin.Clear();
    assert(coin.IsSpent());
    if (value != PRUNED) {
        coin.out.nValue = value;
        coin.nHeight = 1;
        assert(!coin.IsSpent());
    }
}

size_t InsertCoinsMapEntry(CCoinsMap& map, CAmount value, char flags)
{
    if (value == ABSENT) {
        assert(flags == NO_ENTRY);
        return 0;
    }
    assert(flags != NO_ENTRY);
    CCoinsCacheEntry entry;
    entry.flags = flags;
    SetCoinsValue(value, entry.coin);
    auto inserted = map.emplace(OUTPOINT, std::move(entry));
    assert(inserted.second);
    return inserted.first->second.coin.DynamicMemoryUsage();
}

void GetCoinsMapEntry(const CCoinsMap& map, CAmount& value, char& flags)
{
    auto it = map.find(OUTPOINT);
    if (it == map.end()) {
        value = ABSENT;
        flags = NO_ENTRY;
    } else {
        if (it->second.coin.IsSpent()) {
            value = PRUNED;
        } else {
            value = it->second.coin.out.nValue;
        }
        flags = it->second.flags;
        assert(flags != NO_ENTRY);
    }
}

void WriteCoinsViewEntry(CCoinsView& view, CAmount value, char flags)
{
    CCoinsMap map;
    InsertCoinsMapEntry(map, value, flags);
    view.BatchWrite(map, {});
}

class SingleEntryCacheTest
{
public:
    SingleEntryCacheTest(CAmount base_value, CAmount cache_value, char cache_flags)
    {
        WriteCoinsViewEntry(base, base_value, base_value == ABSENT ? NO_ENTRY : DIRTY);
        cache.usage() += InsertCoinsMapEntry(cache.map(), cache_value, cache_flags);
    }

    CCoinsView root;
    CCoinsViewCacheTest base{&root};
    CCoinsViewCacheTest cache{&base};
};

void CheckAccessCoin(CAmount base_value, CAmount cache_value, CAmount expected_value, char cache_flags, char expected_flags)
{
    SingleEntryCacheTest test(base_value, cache_value, cache_flags);
    test.cache.AccessCoin(OUTPOINT);
    test.cache.SelfTest();

    CAmount result_value;
    char result_flags;
    GetCoinsMapEntry(test.cache.map(), result_value, result_flags);
    BOOST_CHECK_EQUAL(result_value, expected_value);
    BOOST_CHECK_EQUAL(result_flags, expected_flags);
}

BOOST_AUTO_TEST_CASE(ccoins_access)
{
    /* Check AccessCoin behavior, requesting a coin from a cache view layered on
     * top of a base view, and checking the resulting entry in the cache after
     * the access.
     *
     *               Base    Cache   Result  Cache        Result
     *               Value   Value   Value   Flags        Flags
     */
    CheckAccessCoin(ABSENT, ABSENT, ABSENT, NO_ENTRY   , NO_ENTRY   );
    CheckAccessCoin(ABSENT, PRUNED, PRUNED, 0          , 0          );
    CheckAccessCoin(ABSENT, PRUNED, PRUNED, FRESH      , FRESH      );
    CheckAccessCoin(ABSENT, PRUNED, PRUNED, DIRTY      , DIRTY      );
    CheckAccessCoin(ABSENT, PRUNED, PRUNED, DIRTY|FRESH, DIRTY|FRESH);
    CheckAccessCoin(ABSENT, VALUE2, VALUE2, 0          , 0          );
    CheckAccessCoin(ABSENT, VALUE2, VALUE2, FRESH      , FRESH      );
    CheckAccessCoin(ABSENT, VALUE2, VALUE2, DIRTY      , DIRTY      );
    CheckAccessCoin(ABSENT, VALUE2, VALUE2, DIRTY|FRESH, DIRTY|FRESH);
    CheckAccessCoin(PRUNED, ABSENT, ABSENT, NO_ENTRY   , NO_ENTRY   );
    CheckAccessCoin(PRUNED, PRUNED, PRUNED, 0          , 0          );
    CheckAccessCoin(PRUNED, PRUNED, PRUNED, FRESH      , FRESH      );
    CheckAccessCoin(PRUNED, PRUNED, PRUNED, DIRTY      , DIRTY      );
    CheckAccessCoin(PRUNED, PRUNED, PRUNED, DIRTY|FRESH, DIRTY|FRESH);
    CheckAccessCoin(PRUNED, VALUE2, VALUE2, 0          , 0          );
    CheckAccessCoin(PRUNED, VALUE2, VALUE2, FRESH      , FRESH      );
    CheckAccessCoin(PRUNED, VALUE2, VALUE2, DIRTY      , DIRTY      );
    CheckAccessCoin(PRUNED, VALUE2, VALUE2, DIRTY|FRESH, DIRTY|FRESH);
    CheckAccessCoin(VALUE1, ABSENT, VALUE1, NO_ENTRY   , 0          );
    CheckAccessCoin(VALUE1, PRUNED, PRUNED, 0          , 0          );
    CheckAccessCoin(VALUE1, PRUNED, PRUNED, FRESH      , FRESH      );
    CheckAccessCoin(VALUE1, PRUNED, PRUNED, DIRTY      , DIRTY      );
    CheckAccessCoin(VALUE1, PRUNED, PRUNED, DIRTY|FRESH, DIRTY|FRESH);
    CheckAccessCoin(VALUE1, VALUE2, VALUE2, 0          , 0          );
    CheckAccessCoin(VALUE1, VALUE2, VALUE2, FRESH      , FRESH      );
    CheckAccessCoin(VALUE1, VALUE2, VALUE2, DIRTY      , DIRTY      );
    CheckAccessCoin(VALUE1, VALUE2, VALUE2, DIRTY|FRESH, DIRTY|FRESH);
}

void CheckSpendCoins(CAmount base_value, CAmount cache_value, CAmount expected_value, char cache_flags, char expected_flags)
{
    SingleEntryCacheTest test(base_value, cache_value, cache_flags);
    test.cache.SpendCoin(OUTPOINT);
    test.cache.SelfTest();

    CAmount result_value;
    char result_flags;
    GetCoinsMapEntry(test.cache.map(), result_value, result_flags);
    BOOST_CHECK_EQUAL(result_value, expected_value);
    BOOST_CHECK_EQUAL(result_flags, expected_flags);
};

BOOST_AUTO_TEST_CASE(ccoins_spend)
{
    /* Check SpendCoin behavior, requesting a coin from a cache view layered on
     * top of a base view, spending, and then checking
     * the resulting entry in the cache after the modification.
     *
     *              Base    Cache   Result  Cache        Result
     *              Value   Value   Value   Flags        Flags
     */
    CheckSpendCoins(ABSENT, ABSENT, ABSENT, NO_ENTRY   , NO_ENTRY   );
    CheckSpendCoins(ABSENT, PRUNED, PRUNED, 0          , DIRTY      );
    CheckSpendCoins(ABSENT, PRUNED, ABSENT, FRESH      , NO_ENTRY   );
    CheckSpendCoins(ABSENT, PRUNED, PRUNED, DIRTY      , DIRTY      );
    CheckSpendCoins(ABSENT, PRUNED, ABSENT, DIRTY|FRESH, NO_ENTRY   );
    CheckSpendCoins(ABSENT, VALUE2, PRUNED, 0          , DIRTY      );
    CheckSpendCoins(ABSENT, VALUE2, ABSENT, FRESH      , NO_ENTRY   );
    CheckSpendCoins(ABSENT, VALUE2, PRUNED, DIRTY      , DIRTY      );
    CheckSpendCoins(ABSENT, VALUE2, ABSENT, DIRTY|FRESH, NO_ENTRY   );
    CheckSpendCoins(PRUNED, ABSENT, ABSENT, NO_ENTRY   , NO_ENTRY   );
    CheckSpendCoins(PRUNED, PRUNED, PRUNED, 0          , DIRTY      );
    CheckSpendCoins(PRUNED, PRUNED, ABSENT, FRESH      , NO_ENTRY   );
    CheckSpendCoins(PRUNED, PRUNED, PRUNED, DIRTY      , DIRTY      );
    CheckSpendCoins(PRUNED, PRUNED, ABSENT, DIRTY|FRESH, NO_ENTRY   );
    CheckSpendCoins(PRUNED, VALUE2, PRUNED, 0          , DIRTY      );
    CheckSpendCoins(PRUNED, VALUE2, ABSENT, FRESH      , NO_ENTRY   );
    CheckSpendCoins(PRUNED, VALUE2, PRUNED, DIRTY      , DIRTY      );
    CheckSpendCoins(PRUNED, VALUE2, ABSENT, DIRTY|FRESH, NO_ENTRY   );
    CheckSpendCoins(VALUE1, ABSENT, PRUNED, NO_ENTRY   , DIRTY      );
    CheckSpendCoins(VALUE1, PRUNED, PRUNED, 0          , DIRTY      );
    CheckSpendCoins(VALUE1, PRUNED, ABSENT, FRESH      , NO_ENTRY   );
    CheckSpendCoins(VALUE1, PRUNED, PRUNED, DIRTY      , DIRTY      );
    CheckSpendCoins(VALUE1, PRUNED, ABSENT, DIRTY|FRESH, NO_ENTRY   );
    CheckSpendCoins(VALUE1, VALUE2, PRUNED, 0          , DIRTY      );
    CheckSpendCoins(VALUE1, VALUE2, ABSENT, FRESH      , NO_ENTRY   );
    CheckSpendCoins(VALUE1, VALUE2, PRUNED, DIRTY      , DIRTY      );
    CheckSpendCoins(VALUE1, VALUE2, ABSENT, DIRTY|FRESH, NO_ENTRY   );
}

void CheckAddCoinBase(CAmount base_value, CAmount cache_value, CAmount modify_value, CAmount expected_value, char cache_flags, char expected_flags, bool coinbase)
{
    SingleEntryCacheTest test(base_value, cache_value, cache_flags);

    CAmount result_value;
    char result_flags;
    try {
        CTxOut output;
        output.nValue = modify_value;
        test.cache.AddCoin(OUTPOINT, Coin(std::move(output), 1, coinbase, false, false, uint256()), coinbase);
        test.cache.SelfTest();
        GetCoinsMapEntry(test.cache.map(), result_value, result_flags);
    } catch (std::logic_error& e) {
        result_value = FAIL;
        result_flags = NO_ENTRY;
    }

    BOOST_CHECK_EQUAL(result_value, expected_value);
    BOOST_CHECK_EQUAL(result_flags, expected_flags);
}

// Simple wrapper for CheckAddCoinBase function above that loops through
// different possible base_values, making sure each one gives the same results.
// This wrapper lets the coins_add test below be shorter and less repetitive,
// while still verifying that the CoinsViewCache::AddCoin implementation
// ignores base values.
template <typename... Args>
void CheckAddCoin(Args&&... args)
{
    for (CAmount base_value : {ABSENT, PRUNED, VALUE1})
        CheckAddCoinBase(base_value, std::forward<Args>(args)...);
}

BOOST_AUTO_TEST_CASE(ccoins_add)
{
    /* Check AddCoin behavior, requesting a new coin from a cache view,
     * writing a modification to the coin, and then checking the resulting
     * entry in the cache after the modification. Verify behavior with the
     * with the AddCoin potential_overwrite argument set to false, and to true.
     *
     *           Cache   Write   Result  Cache        Result       potential_overwrite
     *           Value   Value   Value   Flags        Flags
     */
    CheckAddCoin(ABSENT, VALUE3, VALUE3, NO_ENTRY   , DIRTY|FRESH, false);
    CheckAddCoin(ABSENT, VALUE3, VALUE3, NO_ENTRY   , DIRTY      , true );
    CheckAddCoin(PRUNED, VALUE3, VALUE3, 0          , DIRTY|FRESH, false);
    CheckAddCoin(PRUNED, VALUE3, VALUE3, 0          , DIRTY      , true );
    CheckAddCoin(PRUNED, VALUE3, VALUE3, FRESH      , DIRTY|FRESH, false);
    CheckAddCoin(PRUNED, VALUE3, VALUE3, FRESH      , DIRTY|FRESH, true );
    CheckAddCoin(PRUNED, VALUE3, VALUE3, DIRTY      , DIRTY      , false);
    CheckAddCoin(PRUNED, VALUE3, VALUE3, DIRTY      , DIRTY      , true );
    CheckAddCoin(PRUNED, VALUE3, VALUE3, DIRTY|FRESH, DIRTY|FRESH, false);
    CheckAddCoin(PRUNED, VALUE3, VALUE3, DIRTY|FRESH, DIRTY|FRESH, true );
    CheckAddCoin(VALUE2, VALUE3, FAIL  , 0          , NO_ENTRY   , false);
    CheckAddCoin(VALUE2, VALUE3, VALUE3, 0          , DIRTY      , true );
    CheckAddCoin(VALUE2, VALUE3, FAIL  , FRESH      , NO_ENTRY   , false);
    CheckAddCoin(VALUE2, VALUE3, VALUE3, FRESH      , DIRTY|FRESH, true );
    CheckAddCoin(VALUE2, VALUE3, FAIL  , DIRTY      , NO_ENTRY   , false);
    CheckAddCoin(VALUE2, VALUE3, VALUE3, DIRTY      , DIRTY      , true );
    CheckAddCoin(VALUE2, VALUE3, FAIL  , DIRTY|FRESH, NO_ENTRY   , false);
    CheckAddCoin(VALUE2, VALUE3, VALUE3, DIRTY|FRESH, DIRTY|FRESH, true );
}

void CheckWriteCoins(CAmount parent_value, CAmount child_value, CAmount expected_value, char parent_flags, char child_flags, char expected_flags)
{
    SingleEntryCacheTest test(ABSENT, parent_value, parent_flags);

    CAmount result_value;
    char result_flags;
    try {
        WriteCoinsViewEntry(test.cache, child_value, child_flags);
        test.cache.SelfTest();
        GetCoinsMapEntry(test.cache.map(), result_value, result_flags);
    } catch (std::logic_error& e) {
        result_value = FAIL;
        result_flags = NO_ENTRY;
    }

    BOOST_CHECK_EQUAL(result_value, expected_value);
    BOOST_CHECK_EQUAL(result_flags, expected_flags);
}

BOOST_AUTO_TEST_CASE(ccoins_write)
{
    /* Check BatchWrite behavior, flushing one entry from a child cache to a
     * parent cache, and checking the resulting entry in the parent cache
     * after the write.
     *
     *              Parent  Child   Result  Parent       Child        Result
     *              Value   Value   Value   Flags        Flags        Flags
     */
    CheckWriteCoins(ABSENT, ABSENT, ABSENT, NO_ENTRY   , NO_ENTRY   , NO_ENTRY   );
    CheckWriteCoins(ABSENT, PRUNED, PRUNED, NO_ENTRY   , DIRTY      , DIRTY      );
    CheckWriteCoins(ABSENT, PRUNED, ABSENT, NO_ENTRY   , DIRTY|FRESH, NO_ENTRY   );
    CheckWriteCoins(ABSENT, VALUE2, VALUE2, NO_ENTRY   , DIRTY      , DIRTY      );
    CheckWriteCoins(ABSENT, VALUE2, VALUE2, NO_ENTRY   , DIRTY|FRESH, DIRTY|FRESH);
    CheckWriteCoins(PRUNED, ABSENT, PRUNED, 0          , NO_ENTRY   , 0          );
    CheckWriteCoins(PRUNED, ABSENT, PRUNED, FRESH      , NO_ENTRY   , FRESH      );
    CheckWriteCoins(PRUNED, ABSENT, PRUNED, DIRTY      , NO_ENTRY   , DIRTY      );
    CheckWriteCoins(PRUNED, ABSENT, PRUNED, DIRTY|FRESH, NO_ENTRY   , DIRTY|FRESH);
    CheckWriteCoins(PRUNED, PRUNED, PRUNED, 0          , DIRTY      , DIRTY      );
    CheckWriteCoins(PRUNED, PRUNED, PRUNED, 0          , DIRTY|FRESH, DIRTY      );
    CheckWriteCoins(PRUNED, PRUNED, ABSENT, FRESH      , DIRTY      , NO_ENTRY   );
    CheckWriteCoins(PRUNED, PRUNED, ABSENT, FRESH      , DIRTY|FRESH, NO_ENTRY   );
    CheckWriteCoins(PRUNED, PRUNED, PRUNED, DIRTY      , DIRTY      , DIRTY      );
    CheckWriteCoins(PRUNED, PRUNED, PRUNED, DIRTY      , DIRTY|FRESH, DIRTY      );
    CheckWriteCoins(PRUNED, PRUNED, ABSENT, DIRTY|FRESH, DIRTY      , NO_ENTRY   );
    CheckWriteCoins(PRUNED, PRUNED, ABSENT, DIRTY|FRESH, DIRTY|FRESH, NO_ENTRY   );
    CheckWriteCoins(PRUNED, VALUE2, VALUE2, 0          , DIRTY      , DIRTY      );
    CheckWriteCoins(PRUNED, VALUE2, VALUE2, 0          , DIRTY|FRESH, DIRTY      );
    CheckWriteCoins(PRUNED, VALUE2, VALUE2, FRESH      , DIRTY      , DIRTY|FRESH);
    CheckWriteCoins(PRUNED, VALUE2, VALUE2, FRESH      , DIRTY|FRESH, DIRTY|FRESH);
    CheckWriteCoins(PRUNED, VALUE2, VALUE2, DIRTY      , DIRTY      , DIRTY      );
    CheckWriteCoins(PRUNED, VALUE2, VALUE2, DIRTY      , DIRTY|FRESH, DIRTY      );
    CheckWriteCoins(PRUNED, VALUE2, VALUE2, DIRTY|FRESH, DIRTY      , DIRTY|FRESH);
    CheckWriteCoins(PRUNED, VALUE2, VALUE2, DIRTY|FRESH, DIRTY|FRESH, DIRTY|FRESH);
    CheckWriteCoins(VALUE1, ABSENT, VALUE1, 0          , NO_ENTRY   , 0          );
    CheckWriteCoins(VALUE1, ABSENT, VALUE1, FRESH      , NO_ENTRY   , FRESH      );
    CheckWriteCoins(VALUE1, ABSENT, VALUE1, DIRTY      , NO_ENTRY   , DIRTY      );
    CheckWriteCoins(VALUE1, ABSENT, VALUE1, DIRTY|FRESH, NO_ENTRY   , DIRTY|FRESH);
    CheckWriteCoins(VALUE1, PRUNED, PRUNED, 0          , DIRTY      , DIRTY      );
    CheckWriteCoins(VALUE1, PRUNED, FAIL  , 0          , DIRTY|FRESH, NO_ENTRY   );
    CheckWriteCoins(VALUE1, PRUNED, ABSENT, FRESH      , DIRTY      , NO_ENTRY   );
    CheckWriteCoins(VALUE1, PRUNED, FAIL  , FRESH      , DIRTY|FRESH, NO_ENTRY   );
    CheckWriteCoins(VALUE1, PRUNED, PRUNED, DIRTY      , DIRTY      , DIRTY      );
    CheckWriteCoins(VALUE1, PRUNED, FAIL  , DIRTY      , DIRTY|FRESH, NO_ENTRY   );
    CheckWriteCoins(VALUE1, PRUNED, ABSENT, DIRTY|FRESH, DIRTY      , NO_ENTRY   );
    CheckWriteCoins(VALUE1, PRUNED, FAIL  , DIRTY|FRESH, DIRTY|FRESH, NO_ENTRY   );
    CheckWriteCoins(VALUE1, VALUE2, VALUE2, 0          , DIRTY      , DIRTY      );
    CheckWriteCoins(VALUE1, VALUE2, FAIL  , 0          , DIRTY|FRESH, NO_ENTRY   );
    CheckWriteCoins(VALUE1, VALUE2, VALUE2, FRESH      , DIRTY      , DIRTY|FRESH);
    CheckWriteCoins(VALUE1, VALUE2, FAIL  , FRESH      , DIRTY|FRESH, NO_ENTRY   );
    CheckWriteCoins(VALUE1, VALUE2, VALUE2, DIRTY      , DIRTY      , DIRTY      );
    CheckWriteCoins(VALUE1, VALUE2, FAIL  , DIRTY      , DIRTY|FRESH, NO_ENTRY   );
    CheckWriteCoins(VALUE1, VALUE2, VALUE2, DIRTY|FRESH, DIRTY      , DIRTY|FRESH);
    CheckWriteCoins(VALUE1, VALUE2, FAIL  , DIRTY|FRESH, DIRTY|FRESH, NO_ENTRY   );

    // The checks above omit cases where the child flags are not DIRTY, since
    // they would be too repetitive (the parent cache is never updated in these
    // cases). The loop below covers these cases and makes sure the parent cache
    // is always left unchanged.
    for (CAmount parent_value : {ABSENT, PRUNED, VALUE1})
        for (CAmount child_value : {ABSENT, PRUNED, VALUE2})
            for (char parent_flags : parent_value == ABSENT ? ABSENT_FLAGS : FLAGS)
                for (char child_flags : child_value == ABSENT ? ABSENT_FLAGS : CLEAN_FLAGS)
                    CheckWriteCoins(parent_value, child_value, parent_value, parent_flags, child_flags, parent_flags);
}

// Byte-length pins for the two positional on-disk records. THIS is what makes
// FREEBANK_DISK_FORMAT_VERSION more than a good intention: appending a field to
// Coin::Serialize or TxInUndoSerializer::Serialize without bumping the version
// fails here, at build time, in the same commit - instead of on an upgraded
// node months later, where a field-shifted parse restores coins with the wrong
// custody tags. If you changed the format deliberately: bump the constant AND
// these two numbers together.
//
// The arithmetic, so a failure is diagnosable rather than a mystery:
//   prefix   VARINT(nHeight*2 + fCoinBase) with nHeight=1        ->  1
//   txout    VARINT(CompressAmount(1000)=4)                      ->  1
//            VARINT(1 + 6 special) then the 1-byte OP_RETURN     ->  2
//   tags     fBitAsset 1 + fBitAssetControl 1 (+ assetID 32 only
//            when a colour flag is set, v3)                      ->  2
//            fBill 1 + fBillEscrow 1 + nBillID 4                 ->  6
//            fHouseEscrow 1 + nHouseID 4                         ->  5
//            fNote 1 + nNoteUnits 8 + nDemandHeight 4            -> 13
//            fDeposit 1 + principal 8 + rate 4 + mat 4 + orig 4  -> 21
//            fPoolEscrow 1 + fLpShare 1 + nLpUnits 8             -> 10
//            fCustody 1                                       ->  1
//            fIssued 1 (+ token id 32, units 8 and frozen 8 only
//            when it is set, v4)                              ->  1
//            nCoinForm 1 (v8: always, and last)               ->  1
//   Coin = 1 + 3 + 60 = 64. TxInUndo adds the one-byte legacy version dummy
//   that is emitted whenever nHeight > 0, so 65. A coloured coin adds the
//   32-byte asset id: 96 / 97.
BOOST_AUTO_TEST_CASE(disk_record_format_pin)
{
    Coin c;
    c.out.nValue = 1000;
    c.out.scriptPubKey = CScript() << OP_RETURN;  // uncompressible, 1 byte
    c.nHeight = 1;
    c.fCoinBase = false;

    // v4 (gram-notes release): +1 for the fIssued flag. v8: +1 for the coin form.
    BOOST_CHECK_EQUAL(::GetSerializeSize(c, SER_DISK, CLIENT_VERSION), (size_t)64);

    const TxInUndoSerializer undoser(&c);
    BOOST_CHECK_EQUAL(::GetSerializeSize(undoser, SER_DISK, CLIENT_VERSION), (size_t)65);

    // v3 (v0.2.18): a coloured coin carries its full 32-byte genesis txid, in
    // the coin and in the undo record, and round-trips it.
    Coin a = c;
    a.fBitAsset = true;
    a.assetID = uint256S("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef");
    BOOST_CHECK_EQUAL(::GetSerializeSize(a, SER_DISK, CLIENT_VERSION), (size_t)96);
    const TxInUndoSerializer undoserA(&a);
    BOOST_CHECK_EQUAL(::GetSerializeSize(undoserA, SER_DISK, CLIENT_VERSION), (size_t)97);
    {
        CDataStream ss(SER_DISK, CLIENT_VERSION);
        ss << a;
        Coin b;
        ss >> b;
        BOOST_CHECK(b.fBitAsset && !b.fBitAssetControl && b.assetID == a.assetID);
        CDataStream ssu(SER_DISK, CLIENT_VERSION);
        ssu << undoserA;
        Coin u;
        TxInUndoDeserializer undodeser(&u);
        ssu >> undodeser;
        BOOST_CHECK(u.fBitAsset && u.assetID == a.assetID);
    }

    // v4 (gram-notes release): an issued-token coin adds its token id (32), units (8) and frozen units (8), in the
    // coin and in the undo record, and round-trips them.
    Coin t = c;
    t.SetIssued(uint256S("aa"), 1000, 40);
    BOOST_CHECK_EQUAL(::GetSerializeSize(t, SER_DISK, CLIENT_VERSION), (size_t)(64 + 48));
    const TxInUndoSerializer undoserT(&t);
    BOOST_CHECK_EQUAL(::GetSerializeSize(undoserT, SER_DISK, CLIENT_VERSION), (size_t)(65 + 48));
    {
        CDataStream ssu(SER_DISK, CLIENT_VERSION);
        ssu << undoserT;
        Coin u;
        TxInUndoDeserializer undodeser(&u);
        ssu >> undodeser;
        BOOST_CHECK(u.fIssued && u.assetID == t.assetID && u.nIssuedUnits == 1000u && u.nIssuedFrozen == 40u);
    }

    // v8: the coin form is the last byte of both records, after the fIssued block, whatever else the coin carries; a
    // form that isn't 0 changes no length.
    for (Coin f : {c, a, t}) {
        for (const uint8_t nForm : {(uint8_t)0x01, (uint8_t)0xA5}) {
            const size_t nCoinBytes = ::GetSerializeSize(f, SER_DISK, CLIENT_VERSION);
            const size_t nUndoBytes = ::GetSerializeSize(TxInUndoSerializer(&f), SER_DISK, CLIENT_VERSION);
            f.nCoinForm = nForm;
            CDataStream ss(SER_DISK, CLIENT_VERSION);
            ss << f;
            BOOST_REQUIRE_EQUAL(ss.size(), nCoinBytes);
            BOOST_CHECK_EQUAL((int)(uint8_t)ss[ss.size() - 1], (int)nForm);
            CDataStream ssu(SER_DISK, CLIENT_VERSION);
            ssu << TxInUndoSerializer(&f);
            BOOST_REQUIRE_EQUAL(ssu.size(), nUndoBytes);
            BOOST_CHECK_EQUAL((int)(uint8_t)ssu[ssu.size() - 1], (int)nForm);
            f.nCoinForm = COIN_FORM_V0;
        }
    }

    // v2 evidence (D-3): the block-index entry grew hashLastDeposit. A
    // default-constructed entry (all-zero VARINTs, no file positions) pins the
    // fixed-field layout: 1 (stream version varint, 0) + 3 (height/status/tx)
    // + 4 (header nVersion) + 32*2 (prev/merkle) + 4 (nTime) + 32*2
    // (mainblock/bundle) + 32 (hashLastDeposit) = 172. It was 140 in v1.
    CDiskBlockIndex di;
    BOOST_CHECK_EQUAL(::GetSerializeSize(di, SER_DISK, 0), (size_t)172);

    // A bump without updating the pins above is also a mistake - the sizes are
    // the evidence for the version, so they move together.
    BOOST_CHECK_EQUAL(FREEBANK_DISK_FORMAT_VERSION, 8);   // v5 (S5X-2), v6 (refactor step 3), v7 (RF-6): the sizes did not move; v8 (gold and USD's token and burn records, and the coin form): +1 in the coin and undo records above; see coins.h
}

// ===========================================================================
// The reserved coin form (coins.h nCoinForm; disk format v8; the qday single-verifier design's coin-form byte,
// Michael's yes 2026-12-23): every coin is created with form 0, the byte rides the coin record and the undo record last
// (so a disconnect restores it), and spending a coin of any other form is invalid (bad-txns-coin-form, DoS 100).
// ===========================================================================
namespace {
//! The first field two coins differ in, or "" when every field matches. (This file's operator== compares only the
//! height, the coinbase flag and the output.)
std::string CoinDiff(const Coin& a, const Coin& b)
{
#define COIN_DIFF_FIELD(f) if (!(a.f == b.f)) return #f;
    COIN_DIFF_FIELD(out.nValue) COIN_DIFF_FIELD(out.scriptPubKey) COIN_DIFF_FIELD(fCoinBase) COIN_DIFF_FIELD(nHeight)
    COIN_DIFF_FIELD(fBitAsset) COIN_DIFF_FIELD(fBitAssetControl) COIN_DIFF_FIELD(assetID)
    COIN_DIFF_FIELD(fBill) COIN_DIFF_FIELD(fBillEscrow) COIN_DIFF_FIELD(nBillID)
    COIN_DIFF_FIELD(fHouseEscrow) COIN_DIFF_FIELD(nHouseID)
    COIN_DIFF_FIELD(fNote) COIN_DIFF_FIELD(nNoteUnits) COIN_DIFF_FIELD(nDemandHeight)
    COIN_DIFF_FIELD(fDeposit) COIN_DIFF_FIELD(nDepositPrincipal) COIN_DIFF_FIELD(nDepositRateBps)
    COIN_DIFF_FIELD(nDepositMaturityHeight) COIN_DIFF_FIELD(nDepositOriginationHeight)
    COIN_DIFF_FIELD(fPoolEscrow) COIN_DIFF_FIELD(fLpShare) COIN_DIFF_FIELD(nLpUnits) COIN_DIFF_FIELD(fCustody)
    COIN_DIFF_FIELD(fIssued) COIN_DIFF_FIELD(nIssuedUnits) COIN_DIFF_FIELD(nIssuedFrozen) COIN_DIFF_FIELD(nCoinForm)
#undef COIN_DIFF_FIELD
    return "";
}

const CScript& CoinFormScript()
{
    static const CScript spk = GetScriptForDestination(CKeyID(uint160(std::vector<unsigned char>(20, 0x4c))));
    return spk;
}

//! One coin of each tag kind, with its own values in every field it carries, at form 0.
std::vector<std::pair<std::string, Coin>> CoinFormKinds()
{
    auto Base = [](CAmount nValue) {
        return Coin(CTxOut(nValue, CoinFormScript()), 7, false, false, false, uint256());
    };
    std::vector<std::pair<std::string, Coin>> v;
    v.emplace_back("plain", Base(50000));
    Coin c = Base(60000);
    c.fCoinBase = true;
    v.emplace_back("coinbase", c);
    v.emplace_back("asset units", Coin(CTxOut(1000, CoinFormScript()), 7, false, true, false, uint256S("a55e7")));
    v.emplace_back("asset control", Coin(CTxOut(546, CoinFormScript()), 7, false, false, true, uint256S("a55e7")));
    c = Base(546);
    c.SetBill(false, 11);
    v.emplace_back("bill title", c);
    c = Base(80000);
    c.SetBill(true, 12);
    v.emplace_back("bill escrow", c);
    c = Base(90000);
    c.SetHouseEscrow(13);
    v.emplace_back("house escrow", c);
    c = Base(546);
    c.SetNote(14, 123456, 900);
    v.emplace_back("note (demanded)", c);
    c = Base(546);
    c.SetDeposit(15, 250000, 450, 120000, 480);
    v.emplace_back("deposit receipt", c);
    c = Base(546);
    c.SetNote(16, 777);
    c.SetPoolEscrow(16);   // the pool's note-side custody coin is dual-tagged
    v.emplace_back("pool escrow", c);
    c = Base(546);
    c.SetLpShare(17, 4242);
    v.emplace_back("LP share", c);
    c = Base(70000);
    c.SetCustody();   // a token pool's sats coin
    v.emplace_back("custody (sats)", c);
    c = Base(546);
    c.SetIssued(uint256S("70c0"), 3000, 0);
    c.SetCustody();   // a token pool's units coin
    v.emplace_back("custody (token units)", c);
    c = Base(546);
    c.SetIssued(uint256S("70c1"), 1000, 40);
    v.emplace_back("issued", c);
    return v;
}

//! The verdict CheckTxInputs gives a plain transaction that spends `coin` from vin[nAt] of three inputs, the others
//! plain coins: "" when it passes, else the reject reason, with its score in nDoS.
std::string CoinFormSpendVerdict(const Coin& coin, uint32_t nAt, int& nDoS)
{
    CCoinsView base;
    CCoinsViewCache cache(&base);
    CMutableTransaction mtx;
    for (uint32_t i = 0; i < 3; i++) {
        const COutPoint o(uint256S("f0f0"), i);
        const Coin plain(CTxOut(50000, CoinFormScript()), 7, false, false, false, uint256());
        cache.AddCoin(o, i == nAt ? Coin(coin) : Coin(plain), false);
        mtx.vin.push_back(CTxIn(o));
    }
    mtx.vout.push_back(CTxOut(100, CoinFormScript()));
    CValidationState state;
    CAmount nFee = 0;
    nDoS = 0;
    if (Consensus::CheckTxInputs(CTransaction(mtx), state, cache, 200, nFee))
        return "";
    state.IsInvalid(nDoS);
    return state.GetRejectReason().empty() ? std::string("(refused)") : state.GetRejectReason();
}

struct CoinFormSwitchGuard {
    const int nBefore;
    explicit CoinFormSwitchGuard(int nHeight) : nBefore(Params().GetConsensus().nNativeTokenHeight)
    {
        UpdateNativeTokenHeight(nHeight);
    }
    ~CoinFormSwitchGuard() { UpdateNativeTokenHeight(nBefore); }
};
} // namespace

// Every constructor and Clear() make form 0. Both records carry the form, 0, 1 or 255, and give back every field of
// every tag kind; each is read into a coin that already holds another kind and form, so the read must set every field.
BOOST_AUTO_TEST_CASE(coin_form_round_trips_every_tag_kind)
{
    const std::vector<std::pair<std::string, Coin>> vKinds = CoinFormKinds();
    BOOST_REQUIRE_GE(vKinds.size(), 8U);
    BOOST_CHECK_EQUAL((int)Coin().nCoinForm, (int)COIN_FORM_V0);
    const CTxOut out(1000, CoinFormScript());
    BOOST_CHECK_EQUAL((int)Coin(out, 7, false, false, false, uint256()).nCoinForm, (int)COIN_FORM_V0);
    BOOST_CHECK_EQUAL((int)Coin(CTxOut(out), 7, true, true, false, uint256S("a55e7")).nCoinForm, (int)COIN_FORM_V0);
    Coin cleared = vKinds.back().second;
    cleared.nCoinForm = 9;
    cleared.Clear();
    BOOST_CHECK_EQUAL((int)cleared.nCoinForm, (int)COIN_FORM_V0);

    Coin used = vKinds.back().second;   // an issued coin, at a form of its own
    used.nCoinForm = 7;
    for (const auto& k : vKinds) {
        BOOST_CHECK_MESSAGE(k.second.nCoinForm == COIN_FORM_V0,
                            k.first << ": built at form " << (int)k.second.nCoinForm);
        for (const uint8_t nForm : {(uint8_t)0, (uint8_t)1, (uint8_t)0xFF}) {
            Coin c = k.second;
            c.nCoinForm = nForm;
            CDataStream ss(SER_DISK, CLIENT_VERSION);
            ss << c;
            Coin back = used;
            ss >> back;
            BOOST_CHECK_MESSAGE(ss.empty() && CoinDiff(c, back).empty(),
                                k.first << " at form " << (int)nForm << ": the coin record gave back a different "
                                        << CoinDiff(c, back) << " (" << ss.size() << " bytes left)");
            CDataStream ssu(SER_DISK, CLIENT_VERSION);
            ssu << TxInUndoSerializer(&c);
            Coin undone = used;
            TxInUndoDeserializer undodeser(&undone);
            ssu >> undodeser;
            BOOST_CHECK_MESSAGE(ssu.empty() && CoinDiff(c, undone).empty(),
                                k.first << " at form " << (int)nForm << ": the undo record gave back a different "
                                        << CoinDiff(c, undone) << " (" << ssu.size() << " bytes left)");
        }
    }
}

// The reorg case: a connect moves each spent coin into the block's undo record (UpdateCoins's input step), the record
// goes through the bytes the block files hold (SER_DISK, CLIENT_VERSION, as UndoWriteToDisk and UndoReadFromDisk), and
// the disconnect restores each coin from it (DisconnectBlock: the outputs spent, then ApplyTxInUndo, last input first).
// Every coin comes back with its form and every tag field. A form-0 coin can't show the byte was carried (a record
// without it would also give 0), so coins at forms 1 and 255 are planted beside each kind's form-0 coin.
BOOST_AUTO_TEST_CASE(coin_form_survives_connect_and_disconnect)
{
    CCoinsView base;
    CCoinsViewCache cache(&base);
    std::vector<std::pair<COutPoint, Coin>> vPlanted;
    CMutableTransaction mtx;
    uint32_t n = 0;
    for (const auto& k : CoinFormKinds()) {
        for (const uint8_t nForm : {(uint8_t)0, (uint8_t)1, (uint8_t)0xFF}) {
            Coin c = k.second;
            c.nCoinForm = nForm;
            const COutPoint o(uint256S("c0f0"), n++);
            cache.AddCoin(o, Coin(c), false);
            vPlanted.emplace_back(o, c);
            mtx.vin.push_back(CTxIn(o));
        }
    }
    mtx.vout.push_back(CTxOut(1000, CoinFormScript()));
    const CTransaction tx(mtx);
    const COutPoint outNew(tx.GetHash(), 0);

    // The connect.
    CBlockUndo blockundo;
    blockundo.vtxundo.emplace_back();
    for (const CTxIn& in : tx.vin) {
        blockundo.vtxundo.back().vprevout.emplace_back();
        BOOST_REQUIRE(cache.SpendCoin(in.prevout, &blockundo.vtxundo.back().vprevout.back()));
    }
    cache.AddCoin(outNew, Coin(tx.vout[0], 200, false, false, false, uint256()), false);
    for (const auto& p : vPlanted)
        BOOST_CHECK(!cache.HaveCoin(p.first));

    // The undo record, through its disk bytes.
    CDataStream ss(SER_DISK, CLIENT_VERSION);
    ss << blockundo;
    CBlockUndo readundo;
    ss >> readundo;
    BOOST_REQUIRE(ss.empty());
    BOOST_REQUIRE_EQUAL(readundo.vtxundo.size(), 1U);
    BOOST_REQUIRE_EQUAL(readundo.vtxundo[0].vprevout.size(), tx.vin.size());

    // The disconnect.
    BOOST_CHECK(cache.SpendCoin(outNew));
    for (size_t j = tx.vin.size(); j-- > 0;) {
        const int nResult = ApplyTxInUndo(std::move(readundo.vtxundo[0].vprevout[j]), cache, tx.vin[j].prevout);
        BOOST_CHECK_EQUAL(nResult, 0);   // DISCONNECT_OK
    }

    // Each coin is back as it was, and so is its chainstate record (what the next flush writes, read back).
    for (const auto& p : vPlanted) {
        const Coin& restored = cache.AccessCoin(p.first);
        BOOST_CHECK_MESSAGE(CoinDiff(p.second, restored).empty(),
                            "input " << p.first.n << " (form " << (int)p.second.nCoinForm
                                     << "): the disconnect restored a different " << CoinDiff(p.second, restored));
        CDataStream ssc(SER_DISK, CLIENT_VERSION);
        ssc << restored;
        Coin reread;
        ssc >> reread;
        BOOST_CHECK_MESSAGE(CoinDiff(p.second, reread).empty(),
                            "input " << p.first.n << ": its chainstate record after the disconnect gave back a "
                                     << "different " << CoinDiff(p.second, reread));
    }
}

// The gate (CheckTxInputs, first in its input loop, before any family's spend logic): a coin whose form isn't 0 can't
// be spent, at DoS 100 from the check (ConnectBlock and AcceptToMemoryPool run the same one; ATMP's exit then scores it
// 0, the reason being STATE in the ban column: ban_score_tests), whatever its tags and wherever it sits in vin. The same coins at form 0 never meet the rule: a plain coin
// and a matured coinbase pass, and a tagged coin meets its own family's refusal. The rule has no switch: the same
// before and after the gold and USD switch.
BOOST_AUTO_TEST_CASE(coin_form_not_0_cannot_be_spent)
{
    for (const int nSwitch : {Consensus::NATIVE_TOKEN_HEIGHT_NEVER, 0}) {
        const CoinFormSwitchGuard sw(nSwitch);
        for (const auto& k : CoinFormKinds()) {
            for (const uint32_t nAt : {0U, 2U}) {
                Coin c = k.second;
                int nDoS = -1;
                const std::string strForm0 = CoinFormSpendVerdict(c, nAt, nDoS);
                BOOST_CHECK_MESSAGE(strForm0 != "bad-txns-coin-form", k.first << " at form 0 met the coin-form rule");
                if (k.first == "plain" || k.first == "coinbase")
                    BOOST_CHECK_MESSAGE(strForm0.empty(), k.first << " at form 0, vin[" << nAt << "], switch "
                                                                  << nSwitch << ": refused, " << strForm0);
                for (const uint8_t nForm : {(uint8_t)1, (uint8_t)0xFF}) {
                    c.nCoinForm = nForm;
                    const std::string str = CoinFormSpendVerdict(c, nAt, nDoS);
                    BOOST_CHECK_MESSAGE(str == "bad-txns-coin-form" && nDoS == 100,
                                        k.first << " at form " << (int)nForm << ", vin[" << nAt << "], switch "
                                                << nSwitch << ": got " << (str.empty() ? std::string("accepted") : str)
                                                << " at " << nDoS);
                }
            }
        }
    }
}

BOOST_AUTO_TEST_SUITE_END()
