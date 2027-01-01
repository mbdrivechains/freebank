// Copyright (c) 2012-2017 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <wallet/wallet.h>

#include <set>
#include <stdint.h>
#include <utility>
#include <vector>

#include <arith_uint256.h>
#include <bill.h>
#include <pool.h>
#include <base58.h>
#include <chainparams.h>
#include <consensus/tx_verify.h>   // CheckTxInputs (OP-3 part 4b)
#include <consensus/params.h>
#include <consensus/validation.h>
#include <bill.h>
#include <core_io.h>
#include <fs.h>
#include <hash.h>
#include <deposit.h>
#include <damage.h>
#include <house.h>
#include <issued.h>
#include <houserate.h>
#include <note.h>
#include <policy/policy.h>
#include <pool.h>
#include <rpc/server.h>
#include <settle.h>
#include <streams.h>
#include <test/family_rule_scope.h>
#include <token.h>   // NOTE_OP_TOKEN_CLAIM, NOTE_OP_TOKEN_COLLECT
#include <test/sidedb_test_access.h>
#include <test/test_bitcoin.h>
#include <units.h>
#include <undo.h>
#include <utilstrencodings.h>
#include <validation.h>
#include <wallet/coincontrol.h>
#include <wallet/test/wallet_test_fixture.h>
#include <test/sidechain_test_util.h>
#include <validationinterface.h>

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <future>
#include <functional>
#include <thread>

#include <boost/test/unit_test.hpp>
#include <univalue.h>

extern UniValue importmulti(const JSONRPCRequest& request);
extern UniValue dumpwallet(const JSONRPCRequest& request);
extern UniValue importwallet(const JSONRPCRequest& request);
extern UniValue createwithdrawal(const JSONRPCRequest& request);
extern bool g_fMainchainMainFamily; // base58.cpp (A9)
void WalletTxToJSON(const CWallet* pwallet, const CWalletTx& wtx, UniValue& entry); // rpcwallet.cpp (no header)
// GU-1 (wallet/issued_wallet.cpp): the off-FreeBank burn reference, and the read-only token RPCs a node registers apart.
void DeriveBurnReference(const CKey& keySeed, const uint256& tokenID, const COutPoint& firstIn, uint64_t nUnits,
                         const std::string& strRef, std::vector<unsigned char>& vchSalt, std::vector<unsigned char>& vchHash);
std::vector<unsigned char> BurnReferenceHash(const std::vector<unsigned char>& vchSalt, const std::string& strRef);
void RegisterIssuedNodeRPCCommands(CRPCTable& t);
// The consensus checks of a note and a deposit op (validation_note.cpp, validation_deposit.cpp; their header is internal to
// validation), which the choice-demand tests run on what the wallet builds.
bool CheckNoteOperation(const CTransaction& tx, CValidationState& state, int nHeight, uint64_t nNoteUnitsIn,
                        const std::function<bool(uint32_t, CHouse&)>& fnGetHouse,
                        const std::function<bool(const COutPoint&, Coin&)>& fnGetCoin,
                        const std::function<bool(const COutPoint&, Coin&)>& fnGetProofCoin,
                        const std::function<bool(uint32_t, uint256&)>& fnGetBlockHash,
                        CHouse& houseOut, bool& fHouseChanged, OpPath path);
bool CheckDepositOperation(const CTransaction& tx, CValidationState& state, int nHeight,
                           const std::function<bool(uint32_t, CHouse&)>& fnGetHouse,
                           const std::function<bool(const COutPoint&, Coin&)>& fnGetCoin,
                           CHouse& houseOut, bool& fHouseChanged, OpPath path);

// how many times to run all the tests to have a chance to catch errors that only show up with particular random shuffles
#define RUN_TESTS 100

// some tests fail 1% of the time due to bad luck.
// we repeat those tests this many times and only complain if all iterations of the test fail
#define RANDOM_REPEATS 5

std::vector<std::unique_ptr<CWalletTx>> wtxn;

typedef std::set<CInputCoin> CoinSet;

BOOST_FIXTURE_TEST_SUITE(wallet_tests, WalletTestingSetup)

static const CWallet testWallet;
static std::vector<COutput> vCoins;

static void add_coin(const CAmount& nValue, int nAge = 6*24, bool fIsFromMe = false, int nInput=0)
{
    static int nextLockTime = 0;
    CMutableTransaction tx;
    tx.nLockTime = nextLockTime++;        // so all transactions get different hashes
    tx.vout.resize(nInput+1);
    tx.vout[nInput].nValue = nValue;
    if (fIsFromMe) {
        // IsFromMe() returns (GetDebit() > 0), and GetDebit() is 0 if vin.empty(),
        // so stop vin being empty, and cache a non-zero Debit to fake out IsFromMe()
        tx.vin.resize(1);
    }
    std::unique_ptr<CWalletTx> wtx(new CWalletTx(&testWallet, MakeTransactionRef(std::move(tx))));
    if (fIsFromMe)
    {
        wtx->fDebitCached = true;
        wtx->nDebitCached = 1;
    }
    COutput output(wtx.get(), nInput, nAge, true /* spendable */, true /* solvable */, true /* safe */);
    vCoins.push_back(output);
    wtxn.emplace_back(std::move(wtx));
}

static void empty_wallet(void)
{
    vCoins.clear();
    wtxn.clear();
}

static bool equal_sets(CoinSet a, CoinSet b)
{
    std::pair<CoinSet::iterator, CoinSet::iterator> ret = mismatch(a.begin(), a.end(), b.begin());
    return ret.first == a.end() && ret.second == b.end();
}

BOOST_AUTO_TEST_CASE(coin_selection_tests)
{
    CoinSet setCoinsRet, setCoinsRet2;
    CAmount nValueRet;

    LOCK(testWallet.cs_wallet);

    // test multiple times to allow for differences in the shuffle order
    for (int i = 0; i < RUN_TESTS; i++)
    {
        empty_wallet();

        // with an empty wallet we can't even pay one cent
        BOOST_CHECK(!testWallet.SelectCoinsMinConf( 1 * CENT, 1, 6, 0, vCoins, setCoinsRet, nValueRet));

        add_coin(1*CENT, 4);        // add a new 1 cent coin

        // with a new 1 cent coin, we still can't find a mature 1 cent
        BOOST_CHECK(!testWallet.SelectCoinsMinConf( 1 * CENT, 1, 6, 0, vCoins, setCoinsRet, nValueRet));

        // but we can find a new 1 cent
        BOOST_CHECK( testWallet.SelectCoinsMinConf( 1 * CENT, 1, 1, 0, vCoins, setCoinsRet, nValueRet));
        BOOST_CHECK_EQUAL(nValueRet, 1 * CENT);

        add_coin(2*CENT);           // add a mature 2 cent coin

        // we can't make 3 cents of mature coins
        BOOST_CHECK(!testWallet.SelectCoinsMinConf( 3 * CENT, 1, 6, 0, vCoins, setCoinsRet, nValueRet));

        // we can make 3 cents of new coins
        BOOST_CHECK( testWallet.SelectCoinsMinConf( 3 * CENT, 1, 1, 0, vCoins, setCoinsRet, nValueRet));
        BOOST_CHECK_EQUAL(nValueRet, 3 * CENT);

        add_coin(5*CENT);           // add a mature 5 cent coin,
        add_coin(10*CENT, 3, true); // a new 10 cent coin sent from one of our own addresses
        add_coin(20*CENT);          // and a mature 20 cent coin

        // now we have new: 1+10=11 (of which 10 was self-sent), and mature: 2+5+20=27.  total = 38

        // we can't make 38 cents only if we disallow new coins:
        BOOST_CHECK(!testWallet.SelectCoinsMinConf(38 * CENT, 1, 6, 0, vCoins, setCoinsRet, nValueRet));
        // we can't even make 37 cents if we don't allow new coins even if they're from us
        BOOST_CHECK(!testWallet.SelectCoinsMinConf(38 * CENT, 6, 6, 0, vCoins, setCoinsRet, nValueRet));
        // but we can make 37 cents if we accept new coins from ourself
        BOOST_CHECK( testWallet.SelectCoinsMinConf(37 * CENT, 1, 6, 0, vCoins, setCoinsRet, nValueRet));
        BOOST_CHECK_EQUAL(nValueRet, 37 * CENT);
        // and we can make 38 cents if we accept all new coins
        BOOST_CHECK( testWallet.SelectCoinsMinConf(38 * CENT, 1, 1, 0, vCoins, setCoinsRet, nValueRet));
        BOOST_CHECK_EQUAL(nValueRet, 38 * CENT);

        // try making 34 cents from 1,2,5,10,20 - we can't do it exactly
        BOOST_CHECK( testWallet.SelectCoinsMinConf(34 * CENT, 1, 1, 0, vCoins, setCoinsRet, nValueRet));
        BOOST_CHECK_EQUAL(nValueRet, 35 * CENT);       // but 35 cents is closest
        BOOST_CHECK_EQUAL(setCoinsRet.size(), 3U);     // the best should be 20+10+5.  it's incredibly unlikely the 1 or 2 got included (but possible)

        // when we try making 7 cents, the smaller coins (1,2,5) are enough.  We should see just 2+5
        BOOST_CHECK( testWallet.SelectCoinsMinConf( 7 * CENT, 1, 1, 0, vCoins, setCoinsRet, nValueRet));
        BOOST_CHECK_EQUAL(nValueRet, 7 * CENT);
        BOOST_CHECK_EQUAL(setCoinsRet.size(), 2U);

        // when we try making 8 cents, the smaller coins (1,2,5) are exactly enough.
        BOOST_CHECK( testWallet.SelectCoinsMinConf( 8 * CENT, 1, 1, 0, vCoins, setCoinsRet, nValueRet));
        BOOST_CHECK(nValueRet == 8 * CENT);
        BOOST_CHECK_EQUAL(setCoinsRet.size(), 3U);

        // when we try making 9 cents, no subset of smaller coins is enough, and we get the next bigger coin (10)
        BOOST_CHECK( testWallet.SelectCoinsMinConf( 9 * CENT, 1, 1, 0, vCoins, setCoinsRet, nValueRet));
        BOOST_CHECK_EQUAL(nValueRet, 10 * CENT);
        BOOST_CHECK_EQUAL(setCoinsRet.size(), 1U);

        // now clear out the wallet and start again to test choosing between subsets of smaller coins and the next biggest coin
        empty_wallet();

        add_coin( 6*CENT);
        add_coin( 7*CENT);
        add_coin( 8*CENT);
        add_coin(20*CENT);
        add_coin(30*CENT); // now we have 6+7+8+20+30 = 71 cents total

        // check that we have 71 and not 72
        BOOST_CHECK( testWallet.SelectCoinsMinConf(71 * CENT, 1, 1, 0, vCoins, setCoinsRet, nValueRet));
        BOOST_CHECK(!testWallet.SelectCoinsMinConf(72 * CENT, 1, 1, 0, vCoins, setCoinsRet, nValueRet));

        // now try making 16 cents.  the best smaller coins can do is 6+7+8 = 21; not as good at the next biggest coin, 20
        BOOST_CHECK( testWallet.SelectCoinsMinConf(16 * CENT, 1, 1, 0, vCoins, setCoinsRet, nValueRet));
        BOOST_CHECK_EQUAL(nValueRet, 20 * CENT); // we should get 20 in one coin
        BOOST_CHECK_EQUAL(setCoinsRet.size(), 1U);

        add_coin( 5*CENT); // now we have 5+6+7+8+20+30 = 75 cents total

        // now if we try making 16 cents again, the smaller coins can make 5+6+7 = 18 cents, better than the next biggest coin, 20
        BOOST_CHECK( testWallet.SelectCoinsMinConf(16 * CENT, 1, 1, 0, vCoins, setCoinsRet, nValueRet));
        BOOST_CHECK_EQUAL(nValueRet, 18 * CENT); // we should get 18 in 3 coins
        BOOST_CHECK_EQUAL(setCoinsRet.size(), 3U);

        add_coin( 18*CENT); // now we have 5+6+7+8+18+20+30

        // and now if we try making 16 cents again, the smaller coins can make 5+6+7 = 18 cents, the same as the next biggest coin, 18
        BOOST_CHECK( testWallet.SelectCoinsMinConf(16 * CENT, 1, 1, 0, vCoins, setCoinsRet, nValueRet));
        BOOST_CHECK_EQUAL(nValueRet, 18 * CENT);  // we should get 18 in 1 coin
        BOOST_CHECK_EQUAL(setCoinsRet.size(), 1U); // because in the event of a tie, the biggest coin wins

        // now try making 11 cents.  we should get 5+6
        BOOST_CHECK( testWallet.SelectCoinsMinConf(11 * CENT, 1, 1, 0, vCoins, setCoinsRet, nValueRet));
        BOOST_CHECK_EQUAL(nValueRet, 11 * CENT);
        BOOST_CHECK_EQUAL(setCoinsRet.size(), 2U);

        // check that the smallest bigger coin is used
        add_coin( 1*COIN);
        add_coin( 2*COIN);
        add_coin( 3*COIN);
        add_coin( 4*COIN); // now we have 5+6+7+8+18+20+30+100+200+300+400 = 1094 cents
        BOOST_CHECK( testWallet.SelectCoinsMinConf(95 * CENT, 1, 1, 0, vCoins, setCoinsRet, nValueRet));
        BOOST_CHECK_EQUAL(nValueRet, 1 * COIN);  // we should get 1 BTC in 1 coin
        BOOST_CHECK_EQUAL(setCoinsRet.size(), 1U);

        BOOST_CHECK( testWallet.SelectCoinsMinConf(195 * CENT, 1, 1, 0, vCoins, setCoinsRet, nValueRet));
        BOOST_CHECK_EQUAL(nValueRet, 2 * COIN);  // we should get 2 BTC in 1 coin
        BOOST_CHECK_EQUAL(setCoinsRet.size(), 1U);

        // empty the wallet and start again, now with fractions of a cent, to test small change avoidance

        empty_wallet();
        add_coin(MIN_CHANGE * 1 / 10);
        add_coin(MIN_CHANGE * 2 / 10);
        add_coin(MIN_CHANGE * 3 / 10);
        add_coin(MIN_CHANGE * 4 / 10);
        add_coin(MIN_CHANGE * 5 / 10);

        // try making 1 * MIN_CHANGE from the 1.5 * MIN_CHANGE
        // we'll get change smaller than MIN_CHANGE whatever happens, so can expect MIN_CHANGE exactly
        BOOST_CHECK( testWallet.SelectCoinsMinConf(MIN_CHANGE, 1, 1, 0, vCoins, setCoinsRet, nValueRet));
        BOOST_CHECK_EQUAL(nValueRet, MIN_CHANGE);

        // but if we add a bigger coin, small change is avoided
        add_coin(1111*MIN_CHANGE);

        // try making 1 from 0.1 + 0.2 + 0.3 + 0.4 + 0.5 + 1111 = 1112.5
        BOOST_CHECK( testWallet.SelectCoinsMinConf(1 * MIN_CHANGE, 1, 1, 0, vCoins, setCoinsRet, nValueRet));
        BOOST_CHECK_EQUAL(nValueRet, 1 * MIN_CHANGE); // we should get the exact amount

        // if we add more small coins:
        add_coin(MIN_CHANGE * 6 / 10);
        add_coin(MIN_CHANGE * 7 / 10);

        // and try again to make 1.0 * MIN_CHANGE
        BOOST_CHECK( testWallet.SelectCoinsMinConf(1 * MIN_CHANGE, 1, 1, 0, vCoins, setCoinsRet, nValueRet));
        BOOST_CHECK_EQUAL(nValueRet, 1 * MIN_CHANGE); // we should get the exact amount

        // run the 'mtgox' test (see http://blockexplorer.com/tx/29a3efd3ef04f9153d47a990bd7b048a4b2d213daaa5fb8ed670fb85f13bdbcf)
        // they tried to consolidate 10 50k coins into one 500k coin, and ended up with 50k in change
        empty_wallet();
        for (int j = 0; j < 20; j++)
            add_coin(50000 * COIN);

        BOOST_CHECK( testWallet.SelectCoinsMinConf(500000 * COIN, 1, 1, 0, vCoins, setCoinsRet, nValueRet));
        BOOST_CHECK_EQUAL(nValueRet, 500000 * COIN); // we should get the exact amount
        BOOST_CHECK_EQUAL(setCoinsRet.size(), 10U); // in ten coins

        // if there's not enough in the smaller coins to make at least 1 * MIN_CHANGE change (0.5+0.6+0.7 < 1.0+1.0),
        // we need to try finding an exact subset anyway

        // sometimes it will fail, and so we use the next biggest coin:
        empty_wallet();
        add_coin(MIN_CHANGE * 5 / 10);
        add_coin(MIN_CHANGE * 6 / 10);
        add_coin(MIN_CHANGE * 7 / 10);
        add_coin(1111 * MIN_CHANGE);
        BOOST_CHECK( testWallet.SelectCoinsMinConf(1 * MIN_CHANGE, 1, 1, 0, vCoins, setCoinsRet, nValueRet));
        BOOST_CHECK_EQUAL(nValueRet, 1111 * MIN_CHANGE); // we get the bigger coin
        BOOST_CHECK_EQUAL(setCoinsRet.size(), 1U);

        // but sometimes it's possible, and we use an exact subset (0.4 + 0.6 = 1.0)
        empty_wallet();
        add_coin(MIN_CHANGE * 4 / 10);
        add_coin(MIN_CHANGE * 6 / 10);
        add_coin(MIN_CHANGE * 8 / 10);
        add_coin(1111 * MIN_CHANGE);
        BOOST_CHECK( testWallet.SelectCoinsMinConf(MIN_CHANGE, 1, 1, 0, vCoins, setCoinsRet, nValueRet));
        BOOST_CHECK_EQUAL(nValueRet, MIN_CHANGE);   // we should get the exact amount
        BOOST_CHECK_EQUAL(setCoinsRet.size(), 2U); // in two coins 0.4+0.6

        // test avoiding small change
        empty_wallet();
        add_coin(MIN_CHANGE * 5 / 100);
        add_coin(MIN_CHANGE * 1);
        add_coin(MIN_CHANGE * 100);

        // trying to make 100.01 from these three coins
        BOOST_CHECK(testWallet.SelectCoinsMinConf(MIN_CHANGE * 10001 / 100, 1, 1, 0, vCoins, setCoinsRet, nValueRet));
        BOOST_CHECK_EQUAL(nValueRet, MIN_CHANGE * 10105 / 100); // we should get all coins
        BOOST_CHECK_EQUAL(setCoinsRet.size(), 3U);

        // but if we try to make 99.9, we should take the bigger of the two small coins to avoid small change
        BOOST_CHECK(testWallet.SelectCoinsMinConf(MIN_CHANGE * 9990 / 100, 1, 1, 0, vCoins, setCoinsRet, nValueRet));
        BOOST_CHECK_EQUAL(nValueRet, 101 * MIN_CHANGE);
        BOOST_CHECK_EQUAL(setCoinsRet.size(), 2U);

        // test with many inputs
        for (CAmount amt=1500; amt < COIN; amt*=10) {
             empty_wallet();
             // Create 676 inputs (=  (old MAX_STANDARD_TX_SIZE == 100000)  / 148 bytes per input)
             for (uint16_t j = 0; j < 676; j++)
                 add_coin(amt);
             BOOST_CHECK(testWallet.SelectCoinsMinConf(2000, 1, 1, 0, vCoins, setCoinsRet, nValueRet));
             if (amt - 2000 < MIN_CHANGE) {
                 // needs more than one input:
                 uint16_t returnSize = std::ceil((2000.0 + MIN_CHANGE)/amt);
                 CAmount returnValue = amt * returnSize;
                 BOOST_CHECK_EQUAL(nValueRet, returnValue);
                 BOOST_CHECK_EQUAL(setCoinsRet.size(), returnSize);
             } else {
                 // one input is sufficient:
                 BOOST_CHECK_EQUAL(nValueRet, amt);
                 BOOST_CHECK_EQUAL(setCoinsRet.size(), 1U);
             }
        }

        // test randomness
        {
            empty_wallet();
            for (int i2 = 0; i2 < 100; i2++)
                add_coin(COIN);

            // picking 50 from 100 coins doesn't depend on the shuffle,
            // but does depend on randomness in the stochastic approximation code
            BOOST_CHECK(testWallet.SelectCoinsMinConf(50 * COIN, 1, 6, 0, vCoins, setCoinsRet , nValueRet));
            BOOST_CHECK(testWallet.SelectCoinsMinConf(50 * COIN, 1, 6, 0, vCoins, setCoinsRet2, nValueRet));
            BOOST_CHECK(!equal_sets(setCoinsRet, setCoinsRet2));

            int fails = 0;
            for (int j = 0; j < RANDOM_REPEATS; j++)
            {
                // selecting 1 from 100 identical coins depends on the shuffle; this test will fail 1% of the time
                // run the test RANDOM_REPEATS times and only complain if all of them fail
                BOOST_CHECK(testWallet.SelectCoinsMinConf(COIN, 1, 6, 0, vCoins, setCoinsRet , nValueRet));
                BOOST_CHECK(testWallet.SelectCoinsMinConf(COIN, 1, 6, 0, vCoins, setCoinsRet2, nValueRet));
                if (equal_sets(setCoinsRet, setCoinsRet2))
                    fails++;
            }
            BOOST_CHECK_NE(fails, RANDOM_REPEATS);

            // add 75 cents in small change.  not enough to make 90 cents,
            // then try making 90 cents.  there are multiple competing "smallest bigger" coins,
            // one of which should be picked at random
            add_coin(5 * CENT);
            add_coin(10 * CENT);
            add_coin(15 * CENT);
            add_coin(20 * CENT);
            add_coin(25 * CENT);

            fails = 0;
            for (int j = 0; j < RANDOM_REPEATS; j++)
            {
                // selecting 1 from 100 identical coins depends on the shuffle; this test will fail 1% of the time
                // run the test RANDOM_REPEATS times and only complain if all of them fail
                BOOST_CHECK(testWallet.SelectCoinsMinConf(90*CENT, 1, 6, 0, vCoins, setCoinsRet , nValueRet));
                BOOST_CHECK(testWallet.SelectCoinsMinConf(90*CENT, 1, 6, 0, vCoins, setCoinsRet2, nValueRet));
                if (equal_sets(setCoinsRet, setCoinsRet2))
                    fails++;
            }
            BOOST_CHECK_NE(fails, RANDOM_REPEATS);
        }
    }
    empty_wallet();
}

BOOST_AUTO_TEST_CASE(ApproximateBestSubset)
{
    CoinSet setCoinsRet;
    CAmount nValueRet;

    LOCK(testWallet.cs_wallet);

    empty_wallet();

    // Test vValue sort order
    for (int i = 0; i < 1000; i++)
        add_coin(1000 * COIN);
    add_coin(3 * COIN);

    BOOST_CHECK(testWallet.SelectCoinsMinConf(1003 * COIN, 1, 6, 0, vCoins, setCoinsRet, nValueRet));
    BOOST_CHECK_EQUAL(nValueRet, 1003 * COIN);
    BOOST_CHECK_EQUAL(setCoinsRet.size(), 2U);

    empty_wallet();
}

static void AddKey(CWallet& wallet, const CKey& key)
{
    LOCK(wallet.cs_wallet);
    wallet.AddKeyPubKey(key, key.GetPubKey());
}

BOOST_FIXTURE_TEST_CASE(rescan, TestChain100Setup)
{
    // TODO Make this test work without block subsidy
    /*
    // Cap last block file size, and mine new block in a new block file.
    CBlockIndex* const nullBlock = nullptr;
    CBlockIndex* oldTip = chainActive.Tip();
    GetBlockFileInfo(oldTip->GetBlockPos().nFile)->nSize = MAX_BLOCKFILE_SIZE;
    CreateAndProcessBlock({}, GetScriptForRawPubKey(coinbaseKey.GetPubKey()));
    CBlockIndex* newTip = chainActive.Tip();

    LOCK(cs_main);

    // Verify ScanForWalletTransactions picks up transactions in both the old
    // and new block files.
    {
        CWallet wallet;
        AddKey(wallet, coinbaseKey);
        WalletRescanReserver reserver(&wallet);
        reserver.reserve();
        BOOST_CHECK_EQUAL(nullBlock, wallet.ScanForWalletTransactions(oldTip, nullptr, reserver));
        BOOST_CHECK_EQUAL(wallet.GetImmatureBalance(), 100 * COIN);
    }

    // Prune the older block file.
    PruneOneBlockFile(oldTip->GetBlockPos().nFile);
    UnlinkPrunedFiles({oldTip->GetBlockPos().nFile});

    // Verify ScanForWalletTransactions only picks transactions in the new block
    // file.
    {
        CWallet wallet;
        AddKey(wallet, coinbaseKey);
        WalletRescanReserver reserver(&wallet);
        reserver.reserve();
        BOOST_CHECK_EQUAL(oldTip, wallet.ScanForWalletTransactions(oldTip, nullptr, reserver));
        BOOST_CHECK_EQUAL(wallet.GetImmatureBalance(), 50 * COIN);
    }

    // Verify importmulti RPC returns failure for a key whose creation time is
    // before the missing block, and success for a key whose creation time is
    // after.
    {
        CWallet wallet;
        vpwallets.insert(vpwallets.begin(), &wallet);
        UniValue keys;
        keys.setArray();
        UniValue key;
        key.setObject();
        key.pushKV("scriptPubKey", HexStr(GetScriptForRawPubKey(coinbaseKey.GetPubKey())));
        key.pushKV("timestamp", 0);
        key.pushKV("internal", UniValue(true));
        keys.push_back(key);
        key.clear();
        key.setObject();
        CKey futureKey;
        futureKey.MakeNewKey(true);
        key.pushKV("scriptPubKey", HexStr(GetScriptForRawPubKey(futureKey.GetPubKey())));
        key.pushKV("timestamp", newTip->GetBlockTimeMax() + TIMESTAMP_WINDOW + 1);
        key.pushKV("internal", UniValue(true));
        keys.push_back(key);
        JSONRPCRequest request;
        request.params.setArray();
        request.params.push_back(keys);

        UniValue response = importmulti(request);
        BOOST_CHECK_EQUAL(response.write(),
            strprintf("[{\"success\":false,\"error\":{\"code\":-1,\"message\":\"Rescan failed for key with creation "
                      "timestamp %d. There was an error reading a block from time %d, which is after or within %d "
                      "seconds of key creation, and could contain transactions pertaining to the key. As a result, "
                      "transactions and coins using this key may not appear in the wallet. This error could be caused "
                      "by pruning or data corruption (see freebankd log for details) and could be dealt with by "
                      "downloading and rescanning the relevant blocks (see -reindex and -rescan "
                      "options).\"}},{\"success\":true}]",
                              0, oldTip->GetBlockTimeMax(), TIMESTAMP_WINDOW));
        vpwallets.erase(vpwallets.begin());
    }
    */
}

// Verify importwallet RPC starts rescan at earliest block with timestamp
// greater or equal than key birthday. Previously there was a bug where
// importwallet RPC would start the scan at the latest block with timestamp less
// than or equal to key birthday.
BOOST_FIXTURE_TEST_CASE(importwallet_rescan, TestChain100Setup)
{
    // TODO Make this test work without block subsidy
    /*
    g_address_type = OUTPUT_TYPE_DEFAULT;
    g_change_type = OUTPUT_TYPE_DEFAULT;

    // Create two blocks with same timestamp to verify that importwallet rescan
    // will pick up both blocks, not just the first.
    const int64_t BLOCK_TIME = chainActive.Tip()->GetBlockTimeMax() + 5;
    SetMockTime(BLOCK_TIME);
    coinbaseTxns.emplace_back(*CreateAndProcessBlock({}, GetScriptForRawPubKey(coinbaseKey.GetPubKey())).vtx[0]);
    coinbaseTxns.emplace_back(*CreateAndProcessBlock({}, GetScriptForRawPubKey(coinbaseKey.GetPubKey())).vtx[0]);

    // Set key birthday to block time increased by the timestamp window, so
    // rescan will start at the block time.
    const int64_t KEY_TIME = BLOCK_TIME + TIMESTAMP_WINDOW;
    SetMockTime(KEY_TIME);
    coinbaseTxns.emplace_back(*CreateAndProcessBlock({}, GetScriptForRawPubKey(coinbaseKey.GetPubKey())).vtx[0]);

    LOCK(cs_main);

    // Import key into wallet and call dumpwallet to create backup file.
    {
        CWallet wallet;
        LOCK(wallet.cs_wallet);
        wallet.mapKeyMetadata[coinbaseKey.GetPubKey().GetID()].nCreateTime = KEY_TIME;
        wallet.AddKeyPubKey(coinbaseKey, coinbaseKey.GetPubKey());

        JSONRPCRequest request;
        request.params.setArray();
        request.params.push_back((pathTemp / "wallet.backup").string());
        vpwallets.insert(vpwallets.begin(), &wallet);
        ::dumpwallet(request);
    }

    // Call importwallet RPC and verify all blocks with timestamps >= BLOCK_TIME
    // were scanned, and no prior blocks were scanned.
    {
        CWallet wallet;

        JSONRPCRequest request;
        request.params.setArray();
        request.params.push_back((pathTemp / "wallet.backup").string());
        vpwallets[0] = &wallet;
        ::importwallet(request);

        LOCK(wallet.cs_wallet);
        BOOST_CHECK_EQUAL(wallet.mapWallet.size(), 3);
        BOOST_CHECK_EQUAL(coinbaseTxns.size(), 103);
        for (size_t i = 0; i < coinbaseTxns.size(); ++i) {
            bool found = wallet.GetWalletTx(coinbaseTxns[i].GetHash());
            bool expected = i >= 100;
            BOOST_CHECK_EQUAL(found, expected);
        }
    }

    SetMockTime(0);
    vpwallets.erase(vpwallets.begin());
    */
}

// Check that GetImmatureCredit() returns a newly calculated value instead of
// the cached value after a MarkDirty() call.
//
// This is a regression test written to verify a bugfix for the immature credit
// function. Similar tests probably should be written for the other credit and
// debit functions.
BOOST_FIXTURE_TEST_CASE(coin_mark_dirty_immature_credit, TestChain100Setup)
{
    // TODO Make this test work without block subsidy
    /*
    CWallet wallet;
    CWalletTx wtx(&wallet, MakeTransactionRef(coinbaseTxns.back()));
    LOCK2(cs_main, wallet.cs_wallet);
    wtx.hashBlock = chainActive.Tip()->GetBlockHash();
    wtx.nIndex = 0;

    // Call GetImmatureCredit() once before adding the key to the wallet to
    // cache the current immature credit amount, which is 0.
    BOOST_CHECK_EQUAL(wtx.GetImmatureCredit(), 0);

    // Invalidate the cached value, add the key, and make sure a new immature
    // credit amount is calculated.
    wtx.MarkDirty();
    wallet.AddKeyPubKey(coinbaseKey, coinbaseKey.GetPubKey());
    BOOST_CHECK_EQUAL(wtx.GetImmatureCredit(), 50*COIN);
    */
}

static int64_t AddTx(CWallet& wallet, uint32_t lockTime, int64_t mockTime, int64_t blockTime)
{
    CMutableTransaction tx;
    tx.nLockTime = lockTime;
    SetMockTime(mockTime);
    CBlockIndex* block = nullptr;
    if (blockTime > 0) {
        LOCK(cs_main);
        auto inserted = mapBlockIndex.emplace(GetRandHash(), new CBlockIndex);
        assert(inserted.second);
        const uint256& hash = inserted.first->first;
        block = inserted.first->second;
        block->nTime = blockTime;
        block->phashBlock = &hash;
    }

    CWalletTx wtx(&wallet, MakeTransactionRef(tx));
    if (block) {
        wtx.SetMerkleBranch(block, 0);
    }
    wallet.AddToWallet(wtx);
    LOCK(wallet.cs_wallet);
    return wallet.mapWallet.at(wtx.GetHash()).nTimeSmart;
}

// Simple test to verify assignment of CWalletTx::nSmartTime value. Could be
// expanded to cover more corner cases of smart time logic.
BOOST_AUTO_TEST_CASE(ComputeTimeSmart)
{
    CWallet wallet;

    // New transaction should use clock time if lower than block time.
    BOOST_CHECK_EQUAL(AddTx(wallet, 1, 100, 120), 100);

    // Test that updating existing transaction does not change smart time.
    BOOST_CHECK_EQUAL(AddTx(wallet, 1, 200, 220), 100);

    // New transaction should use clock time if there's no block time.
    BOOST_CHECK_EQUAL(AddTx(wallet, 2, 300, 0), 300);

    // New transaction should use block time if lower than clock time.
    BOOST_CHECK_EQUAL(AddTx(wallet, 3, 420, 400), 400);

    // New transaction should use latest entry time if higher than
    // min(block time, clock time).
    BOOST_CHECK_EQUAL(AddTx(wallet, 4, 500, 390), 400);

    // If there are future entries, new transaction should use time of the
    // newest entry that is no more than 300 seconds ahead of the clock time.
    BOOST_CHECK_EQUAL(AddTx(wallet, 5, 50, 600), 300);

    // Reset mock time for other tests.
    SetMockTime(0);
}

BOOST_AUTO_TEST_CASE(LoadReceiveRequests)
{
    CTxDestination dest = CKeyID();
    LOCK(pwalletMain->cs_wallet);
    pwalletMain->AddDestData(dest, "misc", "val_misc");
    pwalletMain->AddDestData(dest, "rr0", "val_rr0");
    pwalletMain->AddDestData(dest, "rr1", "val_rr1");

    auto values = pwalletMain->GetDestValues("rr");
    BOOST_CHECK_EQUAL(values.size(), 2);
    BOOST_CHECK_EQUAL(values[0], "val_rr0");
    BOOST_CHECK_EQUAL(values[1], "val_rr1");
}

// TODO make functional with PrevBlockCommit
/*
class ListCoinsTestingSetup : public TestChain100Setup
{
public:
    ListCoinsTestingSetup()
    {
        CreateAndProcessBlock(GetScriptForRawPubKey(coinbaseKey.GetPubKey()));
        ::bitdb.MakeMock();
        g_address_type = OUTPUT_TYPE_DEFAULT;
        g_change_type = OUTPUT_TYPE_DEFAULT;
        wallet.reset(new CWallet(std::unique_ptr<CWalletDBWrapper>(new CWalletDBWrapper(&bitdb, "wallet_test.dat"))));
        bool firstRun;
        wallet->LoadWallet(firstRun);
        AddKey(*wallet, coinbaseKey);
        WalletRescanReserver reserver(wallet.get());
        reserver.reserve();
        wallet->ScanForWalletTransactions(chainActive.Genesis(), nullptr, reserver);
    }

    ~ListCoinsTestingSetup()
    {
        wallet.reset();
        ::bitdb.Flush(true);
        ::bitdb.Reset();
    }

    CWalletTx& AddTx(CRecipient recipient)
    {
        CWalletTx wtx;
        CReserveKey reservekey(wallet.get());
        CAmount fee;
        int changePos = -1;
        std::string error;
        CCoinControl dummy;
        BOOST_CHECK(wallet->CreateTransaction({recipient}, wtx, reservekey, fee, changePos, error, dummy));
        CValidationState state;
        BOOST_CHECK(wallet->CommitTransaction(wtx, reservekey, nullptr, state));
        CMutableTransaction blocktx;
        {
            LOCK(wallet->cs_wallet);
            blocktx = CMutableTransaction(*wallet->mapWallet.at(wtx.GetHash()).tx);
        }
        CreateAndProcessBlock({CMutableTransaction(blocktx)}, GetScriptForRawPubKey(coinbaseKey.GetPubKey()));
        LOCK(wallet->cs_wallet);
        auto it = wallet->mapWallet.find(wtx.GetHash());
        BOOST_CHECK(it != wallet->mapWallet.end());
        it->second.SetMerkleBranch(chainActive.Tip(), 1);
        return it->second;
    }

    std::unique_ptr<CWallet> wallet;
};
*/

/*
BOOST_FIXTURE_TEST_CASE(ListCoins, ListCoinsTestingSetup)
{
    // TODO update to work without block subsidy
    std::string coinbaseAddress = coinbaseKey.GetPubKey().GetID().ToString();

    // Confirm ListCoins initially returns 1 coin grouped under coinbaseKey
    // address.
    auto list = wallet->ListCoins();
    BOOST_CHECK_EQUAL(list.size(), 1);
    BOOST_CHECK_EQUAL(boost::get<CKeyID>(list.begin()->first).ToString(), coinbaseAddress);
    BOOST_CHECK_EQUAL(list.begin()->second.size(), 1);

    // Check initial balance from one mature coinbase transaction.
    BOOST_CHECK_EQUAL(50 * COIN, wallet->GetAvailableBalance());

    // Add a transaction creating a change address, and confirm ListCoins still
    // returns the coin associated with the change address underneath the
    // coinbaseKey pubkey, even though the change address has a different
    // pubkey.
    AddTx(CRecipient{GetScriptForRawPubKey({}), 1 * COIN, false / subtract fee / });
    list = wallet->ListCoins();
    BOOST_CHECK_EQUAL(list.size(), 1);
    BOOST_CHECK_EQUAL(boost::get<CKeyID>(list.begin()->first).ToString(), coinbaseAddress);
    BOOST_CHECK_EQUAL(list.begin()->second.size(), 2);

    // Lock both coins. Confirm number of available coins drops to 0.
    {
        LOCK2(cs_main, wallet->cs_wallet);
        std::vector<COutput> available;
        wallet->AvailableCoins(available);
        BOOST_CHECK_EQUAL(available.size(), 2);
    }
    for (const auto& group : list) {
        for (const auto& coin : group.second) {
            LOCK(wallet->cs_wallet);
            wallet->LockCoin(COutPoint(coin.tx->GetHash(), coin.i));
        }
    }
    {
        LOCK2(cs_main, wallet->cs_wallet);
        std::vector<COutput> available;
        wallet->AvailableCoins(available);
        BOOST_CHECK_EQUAL(available.size(), 0);
    }
    // Confirm ListCoins still returns same result as before, despite coins
    // being locked.
    list = wallet->ListCoins();
    BOOST_CHECK_EQUAL(list.size(), 1);
    BOOST_CHECK_EQUAL(boost::get<CKeyID>(list.begin()->first).ToString(), coinbaseAddress);
    BOOST_CHECK_EQUAL(list.begin()->second.size(), 2);
}
*/

// --- sethdseed / DeriveNewSeed ---
// A wallet's HD addresses must be reproducible from its seed. This is the property the BitWindow
// orchestrator relies on to fold FreeBank into its one-mnemonic backup: derive a key from the
// master mnemonic, set it as this wallet's HD seed (what the sethdseed RPC does with DeriveNewSeed
// + SetHDMasterKey), and every address the wallet then hands out can be recovered by setting the
// same seed again on a fresh wallet.

static CKey FixedSeedKey(unsigned char b)
{
    std::vector<unsigned char> bytes(32, b);
    CKey key;
    key.Set(bytes.begin(), bytes.end(), true /* compressed */);
    return key;
}

static std::vector<CKeyID> ExternalAddressesFromSeed(const CKey& seed, unsigned int count)
{
    // Dummy (in-memory) wallet DB; keep a raw handle so we can derive keys directly, which is the
    // same external-chain path (m/0'/0'/n') the keypool and getnewaddress use, without the DB
    // round-trip the keypool would otherwise require.
    CWalletDBWrapper* rawdb = new CWalletDBWrapper();
    CWallet wallet{std::unique_ptr<CWalletDBWrapper>(rawdb)};
    bool firstRun;
    wallet.LoadWallet(firstRun);
    LOCK(wallet.cs_wallet);
    wallet.SetMinVersion(FEATURE_HD);

    // This mirrors sethdseed's seed-provided path exactly.
    CPubKey master = wallet.DeriveNewSeed(seed);
    BOOST_CHECK(wallet.SetHDMasterKey(master));

    CWalletDB walletdb(*rawdb);
    std::vector<CKeyID> ids;
    for (unsigned int i = 0; i < count; ++i) {
        CPubKey pubkey = wallet.GenerateNewKey(walletdb, false /* external chain */);
        ids.push_back(pubkey.GetID());
    }
    return ids;
}

BOOST_AUTO_TEST_CASE(sethdseed_reproducible_from_seed)
{
    CKey seed = FixedSeedKey(0x11);
    BOOST_CHECK(seed.IsValid());

    // Two independent wallets fed the same seed must derive the same addresses, in the same
    // order — a fresh wallet restored from the same mnemonic reproduces the funds.
    std::vector<CKeyID> a = ExternalAddressesFromSeed(seed, 8);
    std::vector<CKeyID> b = ExternalAddressesFromSeed(seed, 8);
    BOOST_CHECK_EQUAL(a.size(), 8U);
    BOOST_CHECK(a == b);
}

BOOST_AUTO_TEST_CASE(sethdseed_distinct_seeds_distinct_addresses)
{
    std::vector<CKeyID> a = ExternalAddressesFromSeed(FixedSeedKey(0x11), 8);
    std::vector<CKeyID> c = ExternalAddressesFromSeed(FixedSeedKey(0x22), 8);
    BOOST_CHECK_EQUAL(a.size(), 8U);
    BOOST_CHECK_EQUAL(c.size(), 8U);
    // Different seeds must not produce a shared address.
    for (const CKeyID& id : a) {
        for (const CKeyID& id2 : c) {
            BOOST_CHECK(id != id2);
        }
    }
}

// v0.2.13 item 5: createwithdrawal takes real L1 addresses of every standard
// type (stored as consensus carriers), and refuses destinations that would
// block every bundle (dust / non-standard) or withdrawals that could never be
// refunded. The wallet has no coins here (a FreeBank unit test cannot mine), so
// "passes every guard" shows up as the coin-selection failure.
BOOST_AUTO_TEST_CASE(createwithdrawal_l1_destinations_and_guards)
{
    const std::string strRegtestSaved = gArgs.GetArg("-regtest", "0");
    const bool fFamilySaved = g_fMainchainMainFamily;
    gArgs.ForceSetArg("-regtest", "0");
    g_fMainchainMainFamily = true; // a main-family L1 (eCash beta / mainnet)

    CPubKey pub;
    {
        LOCK(pwalletMain->cs_wallet);
        pwalletMain->TopUpKeyPool();
        BOOST_REQUIRE(pwalletMain->GetKeyFromPool(pub));
        pwalletMain->LearnRelatedScripts(pub, OUTPUT_TYPE_P2SH_SEGWIT);
    }
    const std::string strRefund = EncodeDestination(pub.GetID());
    const std::string strRefundP2SH = EncodeDestination(GetDestinationForKey(pub, OUTPUT_TYPE_P2SH_SEGWIT));
    CKey keyStranger;
    keyStranger.MakeNewKey(true);
    const std::string strRefundStranger = EncodeDestination(keyStranger.GetPubKey().GetID());

    const std::string NOCOINS = "Could not collect enough coins";
    auto create = [&](const std::string& strDest, CAmount nAmount, const std::string& strRefundDest) {
        std::string strFail;
        uint256 txid, wtid;
        BOOST_CHECK(!pwalletMain->CreateWithdrawal(nAmount, 100, 1000, strDest, strRefundDest, strFail, txid, wtid));
        return strFail;
    };
    auto isDust = [](const std::string& s) { return s.find("dust threshold") != std::string::npos; };
    auto noCoins = [&](const std::string& s) { return s.compare(0, NOCOINS.size(), NOCOINS) == 0; };

    // Stored forms: the L1 P2PKH string itself, and carriers (mainchainaddress.h)
    const std::string P2PKH = "16L5yRNPTuciSgXGHqYwn9N6NeoKqopAu";
    const std::string cP2SH = "sJLjAYgP91q8wd7MKjUPZTAhmRri9baprg";
    const std::string cP2WPKH = "fbk1qqypqxpq9qcrsszg2pvxq6rs0zqg3yyc5a6737n";
    const std::string cP2TR = "fbk1pqypqxpq9qcrsszg2pvxq6rs0zqg3yyc5z5tpwxqergd3c8g7rusqf5s3v2";

    // L1 dust thresholds at DUST_RELAY_TX_FEE (3000 sat/kvB): P2PKH 546, P2SH 540, P2WPKH 294, P2TR 330
    BOOST_CHECK(isDust(create(P2PKH, 545, strRefund)));
    BOOST_CHECK(noCoins(create(P2PKH, 546, strRefund)));
    BOOST_CHECK(isDust(create(cP2SH, 539, strRefund)));
    BOOST_CHECK(noCoins(create(cP2SH, 540, strRefund)));
    BOOST_CHECK(isDust(create(cP2WPKH, 293, strRefund)));
    BOOST_CHECK(noCoins(create(cP2WPKH, 294, strRefund)));
    BOOST_CHECK(isDust(create(cP2TR, 329, strRefund)));
    BOOST_CHECK(noCoins(create(cP2TR, 330, strRefund)));
    // A destination the bundle code cannot decode
    BOOST_CHECK_EQUAL(create("garbage", COIN, strRefund), "Invalid destination");
    // Refund guards: consensus only accepts a P2PKH refund key, and it signs with this wallet's key
    BOOST_CHECK(create(P2PKH, COIN, strRefundP2SH).find("legacy (P2PKH)") != std::string::npos);
    BOOST_CHECK(create(P2PKH, COIN, strRefundStranger).find("belong to this wallet") != std::string::npos);

    // The RPC: every L1 type is parsed and reaches coin selection; FreeBank-format
    // and other-network destinations are refused before anything is stored.
    {
        // createwithdrawal waits for the wallet to catch up with the tip first
        LOCK(cs_main);
        pwalletMain->BlockConnected({}, std::make_shared<const CBlock>(Params().GenesisBlock()), chainActive.Tip(), {});
    }
    vpwallets.insert(vpwallets.begin(), pwalletMain.get());
    auto rpc = [&](const std::string& strDest, const std::string& strAmount, const std::string& strRefundDest) -> std::string {
        JSONRPCRequest request;
        request.params.setArray();
        request.params.push_back(strDest);
        request.params.push_back(strRefundDest);
        request.params.push_back(strAmount);
        request.params.push_back("0.000001");
        request.params.push_back("0.00001");
        try {
            ::createwithdrawal(request);
        } catch (const UniValue& e) {
            return find_value(e, "message").get_str();
        }
        return "";
    };
    for (const std::string strL1 : {"16L5yRNPTuciSgXGHqYwn9N6NeoKqopAu",
                                    "31nM1WuowNDzocNxPPW9NQWJEtwWpjfcLj",
                                    "bc1qqypqxpq9qcrsszg2pvxq6rs0zqg3yyc5fcj4z3",
                                    "bc1qqypqxpq9qcrsszg2pvxq6rs0zqg3yyc5z5tpwxqergd3c8g7rusqyp0mu0",
                                    "bc1pqypqxpq9qcrsszg2pvxq6rs0zqg3yyc5z5tpwxqergd3c8g7rusqwk0jyn"}) {
        const std::string strErr = rpc(strL1, "0.01", strRefund);
        BOOST_CHECK_MESSAGE(noCoins(strErr), strL1 << ": " << strErr);
    }
    BOOST_CHECK(rpc(cP2WPKH, "0.01", strRefund).find("FreeBank (sidechain) address") != std::string::npos);
    BOOST_CHECK(rpc(cP2SH, "0.01", strRefund).find("FreeBank (sidechain) address") != std::string::npos);
    BOOST_CHECK(rpc("tb1qqypqxpq9qcrsszg2pvxq6rs0zqg3yyc5r7fxez", "0.01", strRefund).find("another network") != std::string::npos);
    BOOST_CHECK(isDust(rpc("bc1pqypqxpq9qcrsszg2pvxq6rs0zqg3yyc5z5tpwxqergd3c8g7rusqwk0jyn", "0.00000329", strRefund)));
    BOOST_CHECK(rpc(P2PKH, "0.01", strRefundP2SH).find("legacy (P2PKH)") != std::string::npos);
    vpwallets.erase(vpwallets.begin());

    gArgs.ForceSetArg("-regtest", strRegtestSaved);
    g_fMainchainMainFamily = fFamilySaved;
}

// v0.2.17 self-audit: a warning (never a refusal) when an unencrypted wallet holds funds
BOOST_AUTO_TEST_CASE(wallet_encryption_warning)
{
    // pure rule
    BOOST_CHECK(WalletEncryptionWarning(false, 0).empty());          // nothing held
    BOOST_CHECK(WalletEncryptionWarning(true, 5 * COIN).empty());    // encrypted
    const std::string strWarn = WalletEncryptionWarning(false, 5 * COIN);
    BOOST_CHECK(!strWarn.empty());
    BOOST_CHECK(strWarn.find("NOT encrypted") != std::string::npos);
    BOOST_CHECK(strWarn.find("encryptwallet") != std::string::npos);
    BOOST_CHECK(strWarn.find("5.00") != std::string::npos);

    // a fresh (unencrypted, empty) wallet: no warning
    BOOST_CHECK(!pwalletMain->IsCrypted());
    BOOST_CHECK(pwalletMain->GetEncryptionWarning().empty());

    // once encrypted, still none
    BOOST_CHECK(pwalletMain->EncryptWallet(SecureString("test passphrase")));
    BOOST_CHECK(pwalletMain->IsCrypted());
    BOOST_CHECK(pwalletMain->GetEncryptionWarning().empty());
}

// v1.0.2 credit binding: below the binding height (easynet only) the mempool refuses every credit transaction, so the
// wallet must refuse it too. Stored, it would keep its inputs spent and go out once the height passed.
BOOST_AUTO_TEST_CASE(commit_refuses_credit_below_binding_height)
{
    struct Scope {
        Consensus::Params& consensus = const_cast<Consensus::Params&>(Params().GetConsensus());
        const int nSaved = consensus.nCreditBindingHeight;
        ~Scope() { consensus.nCreditBindingHeight = nSaved; }
    } scope;
    CMutableTransaction m;
    m.nVersion = TRANSACTION_HOUSE_VERSION;
    m.nHouseOp = HOUSE_OP_CLOSE;
    m.vchHousePayload = {0x07, 0x00, 0x00, 0x00};
    m.vin.push_back(CTxIn(COutPoint(uint256S("0d"), 0)));
    m.vout.push_back(CTxOut(100000, CScript() << OP_TRUE));
    CWalletTx wtx(pwalletMain.get(), MakeTransactionRef(m));
    CReserveKey reservekey(pwalletMain.get());
    {
        LOCK(cs_main);
        scope.consensus.nCreditBindingHeight = chainActive.Height() + 2;
    }
    CValidationState state;
    BOOST_CHECK(!pwalletMain->CommitTransaction(wtx, reservekey, nullptr, state));
    BOOST_CHECK_EQUAL(state.GetRejectReason(), "credit-binding-not-active");
    LOCK(pwalletMain->cs_wallet);
    BOOST_CHECK_EQUAL(pwalletMain->mapWallet.count(wtx.GetHash()), 0U);
}

// signdiscount warns when the bill's face, at its reference house's 30-day highest ask (what the drawee repays,
// D-2026-11-20-1), is worth less than the price at the buying house's own 30-day highest ask (the notes it pays with).
BOOST_AUTO_TEST_CASE(discount_price_warning_values_price_at_buyers_rate)
{
    // The seller's own reference house at 1 sat/g, the buyer at 1000: a face of 50,000,000 mg repays 50,000 sats, the
    // price of 40,000,000 mg costs 40,000,000 sats of the buyer's notes.
    const std::string w = DiscountPriceWarning(50000000, 40000000, 7, 1, 3, 1000);
    BOOST_CHECK(!w.empty());
    BOOST_CHECK(w.find("0.0005 sECX") != std::string::npos);
    BOOST_CHECK(w.find("0.40 sECX") != std::string::npos);
    BOOST_CHECK(w.find("reference house 7") != std::string::npos);
    BOOST_CHECK(w.find("house 3's own") != std::string::npos);
    // The buyer is its own reference: a price at or below face never warns.
    BOOST_CHECK_EQUAL(DiscountPriceWarning(50000000, 40000000, 3, 1000, 3, 1000), "");
    BOOST_CHECK_EQUAL(DiscountPriceWarning(50000000, 50000000, 3, 1000, 3, 1000), "");
    // A lower reference rate is fine while the face still covers the price: 1,000,000 mg at 950 = 950,000 sats, the
    // price 950,000 mg at 1000 = 950,000 sats.
    BOOST_CHECK_EQUAL(DiscountPriceWarning(1000000, 950000, 7, 950, 3, 1000), "");
    // One mg more of price and the face no longer covers it (950,001 sats against 950,000).
    BOOST_CHECK(!DiscountPriceWarning(1000000, 950001, 7, 950, 3, 1000).empty());
    // A missing rate can't be valued: say so.
    BOOST_CHECK(DiscountPriceWarning(1000000, 950000, 7, 0, 3, 1000).find("reference house 7 has no rate") != std::string::npos);
    BOOST_CHECK(DiscountPriceWarning(1000000, 950000, 7, 950, 3, 0).find("House 3 has no 30-day ask") != std::string::npos);
}

// A netting round's blob passes through every house, so a house's wallet records its own part (the round's terms, key,
// bundles, funding and change) at join and fund, and goes on only while the blob carries that part unchanged.
BOOST_AUTO_TEST_CASE(netting_part_record_roundtrip_and_diff)
{
    SettleNetRoundPart part;
    part.nHouseID = 4;
    part.vchPresentKey = std::vector<unsigned char>(33, 0x02);
    SettleNetRoundBundle bundle;
    bundle.nIssuer = 7;
    bundle.nUnits = 20000;
    bundle.vCoin.push_back(COutPoint(uint256S("b1"), 0));
    part.vBundle.push_back(bundle);
    part.fFunded = true;
    part.vFunding.push_back(COutPoint(uint256S("f1"), 1));
    part.scriptChange = CScript() << OP_TRUE;

    const std::string strTerms = "00aa";
    const std::string strRecord = NettingPartRecordEncode(strTerms, part);
    std::string strTermsBack;
    SettleNetRoundPart back;
    BOOST_REQUIRE(NettingPartRecordDecode(strRecord, strTermsBack, back));
    BOOST_CHECK_EQUAL(strTermsBack, strTerms);
    BOOST_CHECK_EQUAL(NettingPartDiff(part, back, true), "");
    // Not a record: another version, trailing bytes, not hex.
    BOOST_CHECK(!NettingPartRecordDecode("02" + strRecord.substr(2), strTermsBack, back));
    BOOST_CHECK(!NettingPartRecordDecode(strRecord + "00", strTermsBack, back));
    BOOST_CHECK(!NettingPartRecordDecode("zz", strTermsBack, back));
    BOOST_CHECK(!NettingPartRecordDecode("", strTermsBack, back));

    // Each edit a relaying house could make is named; at fund time (fFunding false) the funding is ours to replace.
    SettleNetRoundPart edit = part;
    edit.vchPresentKey.clear();
    edit.vBundle.clear();
    BOOST_CHECK_EQUAL(NettingPartDiff(part, edit, false), "presentment key");
    edit = part;
    edit.vBundle[0].nUnits += 1;
    BOOST_CHECK_EQUAL(NettingPartDiff(part, edit, false), "bundles");
    edit = part;
    edit.vBundle[0].vCoin.push_back(COutPoint(uint256S("b2"), 0));
    BOOST_CHECK_EQUAL(NettingPartDiff(part, edit, false), "bundles");
    edit = part;
    edit.vBundle.clear();
    BOOST_CHECK_EQUAL(NettingPartDiff(part, edit, false), "bundles");
    edit = part;
    edit.vFunding.push_back(COutPoint(uint256S("f2"), 0));
    BOOST_CHECK_EQUAL(NettingPartDiff(part, edit, false), "");
    BOOST_CHECK_EQUAL(NettingPartDiff(part, edit, true), "funding coins");
    edit = part;
    edit.vFunding[0] = COutPoint(uint256S("f3"), 1);
    BOOST_CHECK_EQUAL(NettingPartDiff(part, edit, true), "funding coins");
    edit = part;
    edit.fFunded = false;
    BOOST_CHECK_EQUAL(NettingPartDiff(part, edit, true), "funding coins");
    edit = part;
    edit.scriptChange = CScript() << OP_FALSE;
    BOOST_CHECK_EQUAL(NettingPartDiff(part, edit, false), "");
    BOOST_CHECK_EQUAL(NettingPartDiff(part, edit, true), "change address");
    edit = part;
    edit.nHouseID = 5;
    BOOST_CHECK_EQUAL(NettingPartDiff(part, edit, false), "house");
}

// WA1-10 (wallet-1 pass 1 #12, Medium; testing 12-23): AbandonTransaction must abandon every in-wallet descendant, not
// only direct children. Its walk read mapTxSpends.lower_bound(COutPoint(hashTx, 0)) while comparing against `now`, so
// from a child it found nothing (Core's bug, fixed upstream in #13652). A -> B -> C -> D, none in a block or the mempool.
BOOST_AUTO_TEST_CASE(wa1_10_abandon_reaches_every_descendant)
{
    auto spend = [](const COutPoint& prev) {
        CMutableTransaction m;
        m.vin.push_back(CTxIn(prev));
        m.vout.push_back(CTxOut(100000, CScript() << OP_TRUE));
        m.vout.push_back(CTxOut(100000, CScript() << OP_TRUE));
        return MakeTransactionRef(m);
    };
    const CTransactionRef a = spend(COutPoint(uint256S("a1"), 0));
    const CTransactionRef b = spend(COutPoint(a->GetHash(), 1));   // vout 1: not the first output of its parent
    const CTransactionRef c = spend(COutPoint(b->GetHash(), 0));
    const CTransactionRef d = spend(COutPoint(c->GetHash(), 1));
    {
        LOCK2(cs_main, pwalletMain->cs_wallet);
        for (const CTransactionRef& tx : {a, b, c, d})
            BOOST_REQUIRE(pwalletMain->AddToWallet(CWalletTx(pwalletMain.get(), tx)));
    }
    BOOST_REQUIRE(pwalletMain->AbandonTransaction(a->GetHash()));
    LOCK(pwalletMain->cs_wallet);
    BOOST_CHECK(pwalletMain->mapWallet.at(a->GetHash()).isAbandoned());
    BOOST_CHECK(pwalletMain->mapWallet.at(b->GetHash()).isAbandoned());
    BOOST_CHECK_MESSAGE(pwalletMain->mapWallet.at(c->GetHash()).isAbandoned(),
                        "WA1-10: a grandchild of the abandoned tx stays pending (the walk reaches direct children only)");
    BOOST_CHECK_MESSAGE(pwalletMain->mapWallet.at(d->GetHash()).isAbandoned(),
                        "WA1-10: a great-grandchild of the abandoned tx stays pending");
}

// WA1-1 (wallet-1 pass 1 #1 = wallet-2 pass 1 #3, Medium; testing 12-23): a builder must never wait on the validation
// queue while its caller holds cs_main and cs_wallet. The RPC wrappers sync, then take LOCK2, then call the builder; if
// a block connected while the wrapper waited for LOCK2, a builder that syncs again (MintNote did, at its
// BlockUntilSyncedToCurrentChain) sees the wallet behind the tip and calls SyncWithValidationInterfaceQueue, whose
// drain waits on CWallet::BlockConnected, which needs the LOCK2 this thread holds: the node freezes.
// Unit blocks don't connect in this suite (BMM), so the test builds that race's end state by hand: one thread takes
// LOCK2, moves the tip one block past the wallet's last processed block and queues the wallet's BlockConnected for it
// (as connecting a block does), then calls MintNote with arguments that pass every check before its sync. It must
// return. A deadlock can't be unwound, so on timeout the test prints FAIL and ends the process (exit 1): until the fix
// lands it ends the unit run here.
BOOST_AUTO_TEST_CASE(wa1_1_builder_never_waits_on_queue_under_locks)
{
    // In-memory side DBs: past its sync point MintNote reads the house DB, which WalletTestingSetup doesn't create
    // (freebankd found the null phousetree on the fixed build, where MintNote no longer stops at the sync).
    sidechain_test::SideDBScope sideDBs;
    CWallet* const w = pwalletMain.get();
    {
        LOCK(cs_wallets);
        vpwallets.push_back(w);   // MintNote's first check is HasWallets()
    }
    const std::map<uint256, BitAssetTransactionData> mapNoAssets;
    const auto noConflicts = std::make_shared<const std::vector<CTransactionRef>>();
    const auto emptyBlock = std::make_shared<const CBlock>();
    CBlockIndex* pTip;
    {
        LOCK(cs_main);
        pTip = chainActive.Tip();
    }
    BOOST_REQUIRE(pTip);
    GetMainSignals().BlockConnected(mapNoAssets, emptyBlock, pTip, noConflicts);
    SyncWithValidationInterfaceQueue();   // the wallet has processed the tip

    uint256 hashNext = uint256S("a11a11");
    CBlockIndex next;   // the block that connects while the RPC waits for LOCK2
    next.phashBlock = &hashNext;
    next.pprev = pTip;
    next.nHeight = pTip->nHeight + 1;
    next.BuildSkip();

    std::promise<std::string> promise;
    std::future<std::string> future = promise.get_future();
    std::thread worker([&] {
        LOCK2(cs_main, w->cs_wallet);
        chainActive.SetTip(&next);
        GetMainSignals().BlockConnected(mapNoAssets, emptyBlock, &next, noConflicts);   // waits behind our cs_main
        std::string strFail;
        uint256 txid;
        // Arguments pass MintNote's checks before its sync (a wallet, no pooled op for the house, units in range);
        // the unknown house is refused after it.
        w->MintNote(strFail, txid, 999999, 1000, 1000, CScript() << OP_TRUE);
        promise.set_value(strFail);
    });
    if (future.wait_for(std::chrono::seconds(30)) != std::future_status::ready) {
        fprintf(stderr, "FAIL: WA1-1: MintNote, called under LOCK2(cs_main, cs_wallet) with the wallet one block behind "
                        "the tip, is still waiting on the validation queue after 30 s (deadlock: the wallet's queued "
                        "BlockConnected needs those locks). Ending the test process.\n");
        fflush(stderr);
        std::_Exit(1);
    }
    worker.join();
    // It ran past its old sync point to the house lookup (an empty house DB: unknown house), so the test isn't vacuous.
    BOOST_CHECK_EQUAL(future.get(), "Unknown house!");
    SyncWithValidationInterfaceQueue();   // the queued BlockConnected runs now
    {
        LOCK(cs_main);
        chainActive.SetTip(pTip);
    }
    GetMainSignals().BlockConnected(mapNoAssets, emptyBlock, pTip, noConflicts);   // the wallet off `next`
    SyncWithValidationInterfaceQueue();
    LOCK(cs_wallets);
    vpwallets.erase(std::remove(vpwallets.begin(), vpwallets.end(), w), vpwallets.end());
}

// A token pool op of ours built on another wallet's pending pool op keeps the custody chain it builds on, and a block
// op that takes a custody coin of that chain (not being one of its ops) marks it conflicted. Our op shares no input
// with that block op, and its parent isn't in the wallet, so the wallet's own conflict walk never reaches it.
BOOST_AUTO_TEST_CASE(pool_op_on_foreign_parent_conflicts_when_its_chain_breaks)
{
    CWallet* const w = pwalletMain.get();
    auto poolOp = [](const COutPoint& outToken, const COutPoint& outSats, uint8_t nOp, CAmount nSats = 500000) {
        CMutableTransaction m;
        m.nVersion = TRANSACTION_TOKEN_VERSION;
        m.nIssuedOp = nOp;
        m.vin.push_back(CTxIn(outToken));
        m.vin.push_back(CTxIn(outSats));
        m.vout.push_back(CTxOut(1000, CScript() << OP_TRUE));
        m.vout.push_back(CTxOut(nSats, CScript() << OP_TRUE));
        return MakeTransactionRef(m);
    };
    const uint256 hashBase = uint256S("b0b0");   // the pool record's confirmed custody pair: hashBase:0, hashBase:1
    const COutPoint baseToken(hashBase, 0), baseSats(hashBase, 1);
    const CTransactionRef f = poolOp(baseToken, baseSats, ISSUED_OP_POOL_SWAP);   // another wallet's pending swap
    const CTransactionRef c = poolOp(COutPoint(f->GetHash(), 0), COutPoint(f->GetHash(), 1), ISSUED_OP_POOL_SWAP);
    const CTransactionRef g = poolOp(COutPoint(c->GetHash(), 0), COutPoint(c->GetHash(), 1), ISSUED_OP_POOL_SWAP);
    const CTransactionRef bad = poolOp(COutPoint(uint256S("bad1"), 0), COutPoint(uint256S("bad1"), 1), ISSUED_OP_POOL_SWAP);
    {
        LOCK2(cs_main, w->cs_wallet);
        for (const CTransactionRef& tx : {c, g, bad})
            BOOST_REQUIRE(w->AddToWallet(CWalletTx(w, tx)));
        RecordPoolCustodyChain(w, c->GetHash(), baseToken, {f->GetHash()});
        // Built on our own pending op only (c's chain is recorded with c): the wallet's conflict walk covers it.
        RecordPoolCustodyChain(w, g->GetHash(), COutPoint(f->GetHash(), 0), {c->GetHash()});
        w->mapWallet.at(bad->GetHash()).mapValue[POOL_CUSTODY_CHAIN_KEY] = hashBase.GetHex() + ":x," + f->GetHash().GetHex();
        BOOST_CHECK_EQUAL(w->mapWallet.at(c->GetHash()).mapValue.at(POOL_CUSTODY_CHAIN_KEY),
                          hashBase.GetHex() + ":0," + f->GetHash().GetHex());
        BOOST_CHECK_EQUAL(w->mapWallet.at(g->GetHash()).mapValue.count(POOL_CUSTODY_CHAIN_KEY), 0U);
        UniValue entry(UniValue::VOBJ);
        WalletTxToJSON(w, w->mapWallet.at(c->GetHash()), entry);
        BOOST_CHECK(entry[POOL_CUSTODY_CHAIN_KEY].isNull());   // bookkeeping, not an RPC field
    }
    CBlockIndex* pTip;
    {
        LOCK(cs_main);
        pTip = chainActive.Tip();
    }
    BOOST_REQUIRE(pTip);
    const std::map<uint256, BitAssetTransactionData> mapNoAssets;
    const auto noConflicts = std::make_shared<const std::vector<CTransactionRef>>();
    auto connect = [&](const CTransactionRef& tx) {
        auto block = std::make_shared<CBlock>();
        block->vtx.push_back(tx);
        GetMainSignals().BlockConnected(mapNoAssets, block, pTip, noConflicts);
        SyncWithValidationInterfaceQueue();
    };
    auto depth = [&](const CTransactionRef& tx) {
        LOCK2(cs_main, w->cs_wallet);
        return w->mapWallet.at(tx->GetHash()).GetDepthInMainChain();
    };
    // The parent itself confirming takes the base coin, but it is one of the ops c builds on: no conflict.
    connect(f);
    BOOST_CHECK_EQUAL(depth(c), 0);
    // A plain tx naming the base coin can't spend custody (consensus): not a pool op, never read as one.
    CMutableTransaction plain;
    plain.vin.push_back(CTxIn(baseToken));
    plain.vout.push_back(CTxOut(1000, CScript() << OP_TRUE));
    connect(MakeTransactionRef(plain));
    BOOST_CHECK_EQUAL(depth(c), 0);
    // A pool op spending a custody coin no chain needs.
    connect(poolOp(COutPoint(uint256S("c0c0"), 0), COutPoint(uint256S("c0c0"), 1), ISSUED_OP_POOL_ADD));
    BOOST_CHECK_EQUAL(depth(c), 0);
    // Another op takes the base coin from under f (a different swap: its own txid): c can never confirm, and g, built
    // on c, falls with it.
    const CTransactionRef winner = poolOp(baseToken, baseSats, ISSUED_OP_POOL_SWAP, 400000);
    BOOST_REQUIRE(winner->GetHash() != f->GetHash());
    connect(winner);
    BOOST_CHECK_MESSAGE(depth(c) < 0, "a pool op built on a foreign parent whose custody coin a block op took stays pending");
    BOOST_CHECK(depth(g) < 0);
    BOOST_CHECK_EQUAL(depth(bad), 0);   // a malformed record is ignored
}

// The commit-time list check (WalletEscrowListFull, which CommitTransaction runs for every op that adds to an escrow
// list): from the switch, a note CLAIM adding change to a full CHANGE list, or a DEFER locking into a full RESERVE
// list, is refused before it is stored, naming the merge that makes room; one short of the cap, below the switch, or a
// claim whose own prune of a listed coin makes room, it isn't.
BOOST_AUTO_TEST_CASE(freebank_escrow_list_full_at_commit)
{
    const int nBefore = Params().GetConsensus().nFamilyRuleHeight;
    const int S = 1000;
    UpdateFamilyRuleHeight(S);
    const uint256 houseID = uint256S("e1f0");
    const auto fnListed = [](uint32_t i) { return COutPoint(uint256S("e1f1"), i); };
    CHouse house;
    house.nHouseID = 9;
    house.houseID = houseID;
    for (uint32_t i = 0; i < HOUSE_ESCROW_LIST_MAX; i++)
        house.EscrowListAdd(HOUSE_ESCROW_LIST_CHANGE, fnListed(i));
    for (uint32_t i = 0; i + 1 < HOUSE_ESCROW_LIST_MAX; i++)
        house.EscrowListAdd(HOUSE_ESCROW_LIST_RESERVE, fnListed(1000000 + i));
    const auto fnClaim = [&](const COutPoint& outSpent) {
        NoteClaim c;
        c.nHouseID = 9;
        c.fEscrowChange = 1;
        CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
        ss << c;
        CMutableTransaction m;
        m.nVersion = TRANSACTION_NOTE_VERSION;
        m.nNoteOp = NOTE_OP_CLAIM;
        m.vchNotePayload.assign(ss.begin(), ss.end());
        m.vin.push_back(CTxIn(outSpent));
        m.vout.push_back(CTxOut(COIN, CScript() << OP_TRUE));
        m.vout.push_back(CTxOut(5000, HouseEscrowScript(houseID)));
        return CTransaction(m);
    };
    CMutableTransaction mDefer;
    mDefer.nVersion = TRANSACTION_HOUSE_VERSION;
    mDefer.nHouseOp = HOUSE_OP_DEFER;
    mDefer.vin.push_back(CTxIn(COutPoint(uint256S("e1f2"), 0)));
    mDefer.vout.push_back(CTxOut(COIN, HouseEscrowScript(houseID)));
    const CTransaction txDefer(mDefer);
    const COutPoint outPledge(uint256S("e1f3"), 0);
    std::string strWhy;
    {
        LOCK(cs_main);
        BOOST_CHECK(WalletEscrowListFull(fnClaim(outPledge), house, S, strWhy));
        BOOST_CHECK_MESSAGE(strWhy.find("mergehouseescrow 9 change") != std::string::npos, strWhy);
        BOOST_CHECK(!WalletEscrowListFull(fnClaim(fnListed(5)), house, S, strWhy));   // its prune makes room
        BOOST_CHECK(!WalletEscrowListFull(fnClaim(outPledge), house, S - 1, strWhy));  // below the switch
        BOOST_CHECK(!WalletEscrowListFull(txDefer, house, S, strWhy));                 // RESERVE one short
        CHouse houseFull = house;
        houseFull.EscrowListAdd(HOUSE_ESCROW_LIST_RESERVE, fnListed(2000000));
        BOOST_CHECK(WalletEscrowListFull(txDefer, houseFull, S, strWhy));
        BOOST_CHECK_MESSAGE(strWhy.find("mergehouseescrow 9 reserve") != std::string::npos, strWhy);
        CHouse houseShort = house;
        BOOST_REQUIRE(houseShort.EscrowListRemove(HOUSE_ESCROW_LIST_CHANGE, fnListed(0)));
        BOOST_CHECK(!WalletEscrowListFull(fnClaim(outPledge), houseShort, S, strWhy));   // one short of the cap
    }
    UpdateFamilyRuleHeight(nBefore);
}

// What a resend does with a refusal: abandon on a lasting reason, keep on anything else; a FREEZE refused
// bad-issued-freeze-coin is abandoned only when a target is gone (spent on chain, or not a coin of the token), not
// while it is unconfirmed.
// The claim builders' cure at a full change list (WalletChangeListCure): from the switch, a claim-type op whose escrow
// change would join a full CHANGE list and whose picked escrow coins hold none on it takes one more, the smallest
// listed coin it can spend, so its own prune makes room. Nothing when a picked coin is listed, the list has room, the
// change is zero, below the switch, or no spendable coin is listed.
BOOST_AUTO_TEST_CASE(freebank_claim_cures_a_full_change_list)
{
    const int nBefore = Params().GetConsensus().nFamilyRuleHeight;
    const int S = 1000;
    UpdateFamilyRuleHeight(S);
    const auto fnListed = [](uint32_t i) { return COutPoint(uint256S("e1f5"), i); };
    CHouse house;
    house.nHouseID = 9;
    house.houseID = uint256S("e1f7");
    for (uint32_t i = 0; i < HOUSE_ESCROW_LIST_MAX; i++)
        house.EscrowListAdd(HOUSE_ESCROW_LIST_CHANGE, fnListed(i));
    const COutPoint outPledge(uint256S("e1f6"), 0), outPledge2(uint256S("e1f6"), 1);
    // spendable escrow, largest first: two pledges (on no list), then three listed change coins
    const std::vector<std::pair<COutPoint, CAmount>> vAll = {
        {outPledge, 10 * COIN}, {outPledge2, 5 * COIN}, {fnListed(7), 3 * COIN}, {fnListed(3), 2 * COIN},
        {fnListed(11), COIN}};
    std::pair<COutPoint, CAmount> extra;
    {
        LOCK(cs_main);
        BOOST_REQUIRE(WalletChangeListCure(house, S, 1000, vAll, {outPledge}, extra));
        BOOST_CHECK(extra.first == fnListed(11) && extra.second == COIN);   // the smallest listed
        BOOST_CHECK(!WalletChangeListCure(house, S, 1000, vAll, {outPledge, fnListed(3)}, extra));   // one listed
        BOOST_CHECK(!WalletChangeListCure(house, S, 0, vAll, {outPledge}, extra));                    // no change
        BOOST_CHECK(!WalletChangeListCure(house, S - 1, 1000, vAll, {outPledge}, extra));             // below
        BOOST_CHECK(!WalletChangeListCure(house, S, 1000, {vAll[0], vAll[1]}, {outPledge}, extra));   // none listed
        CHouse houseRoom = house;
        BOOST_REQUIRE(houseRoom.EscrowListRemove(HOUSE_ESCROW_LIST_CHANGE, fnListed(100)));
        BOOST_CHECK(!WalletChangeListCure(houseRoom, S, 1000, vAll, {outPledge}, extra));             // room
        // The cured claim is taken at the cap: its prune comes first (ApplyEscrowLists).
        NoteClaim c;
        c.nHouseID = 9;
        c.fEscrowChange = 1;
        CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
        ss << c;
        CMutableTransaction m;
        m.nVersion = TRANSACTION_NOTE_VERSION;
        m.nNoteOp = NOTE_OP_CLAIM;
        m.vchNotePayload.assign(ss.begin(), ss.end());
        m.vin.push_back(CTxIn(outPledge));
        m.vout.push_back(CTxOut(COIN, CScript() << OP_TRUE));
        m.vout.push_back(CTxOut(5000, HouseEscrowScript(house.houseID)));
        std::string strWhy;
        BOOST_CHECK(WalletEscrowListFull(CTransaction(m), house, S, strWhy));   // as built: refused
        BOOST_REQUIRE(WalletChangeListCure(house, S, 5000, vAll, {outPledge}, extra));
        m.vin.push_back(CTxIn(extra.first));
        BOOST_CHECK(!WalletEscrowListFull(CTransaction(m), house, S, strWhy));  // cured: taken at the cap
    }
    UpdateFamilyRuleHeight(nBefore);
}

// ---- The wallet's table of refusals (wallet.cpp, IsFreeBankProofGoneRefusal). That the table names every reason the
// node gives is test/refactor/refusal_table_check.py's to check (it reads the sources); this is what a resend does.

BOOST_AUTO_TEST_CASE(freebank_refusal_lasting_or_kept)
{
    CWallet* const w = pwalletMain.get();
    auto op = [](int nVersion) {
        CMutableTransaction m;
        m.nVersion = nVersion;
        m.vin.push_back(CTxIn(COutPoint(uint256S("a1"), 0)));
        m.vout.push_back(CTxOut(1000, CScript() << OP_TRUE));
        return CTransaction(m);
    };
    const uint256 tokenID = uint256S("70c0");
    auto freeze = [&](const std::vector<COutPoint>& vTarget) {
        IssuedFreeze fz;
        fz.tokenID = tokenID;
        fz.vOutpoint = vTarget;
        fz.vFrozen.assign(vTarget.size(), 1);
        CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
        ss << fz;
        CMutableTransaction m;
        m.nVersion = TRANSACTION_TOKEN_VERSION;
        m.nIssuedOp = ISSUED_OP_FREEZE;
        m.vchIssuedPayload.assign(ss.begin(), ss.end());
        m.vin.push_back(CTxIn(COutPoint(uint256S("fee0"), 0)));
        m.vout.push_back(CTxOut(1000, CScript() << OP_TRUE));
        return CTransaction(m);
    };
    auto plainTx = [](const char* pszPrev) {
        CMutableTransaction m;
        m.vin.push_back(CTxIn(COutPoint(uint256S(pszPrev), 0)));
        m.vout.push_back(CTxOut(1000, CScript() << OP_TRUE));
        return MakeTransactionRef(m);
    };
    LOCK2(cs_main, w->cs_wallet);
    const CTransaction house = op(TRANSACTION_HOUSE_VERSION), token = op(TRANSACTION_TOKEN_VERSION), plain = op(2);
    BOOST_CHECK(IsFreeBankProofGoneRefusal(w, house, "bad-house-rate-stale"));
    BOOST_CHECK(IsFreeBankProofGoneRefusal(w, house, "bad-house-charter-stale"));
    BOOST_CHECK(IsFreeBankProofGoneRefusal(w, house, "bad-house-vault-stale"));
    // RULE-A S6: a count ahead of the house's cures when the op it follows confirms, so the wallet keeps the op.
    BOOST_CHECK(!IsFreeBankProofGoneRefusal(w, house, "bad-house-rate-ahead"));
    BOOST_CHECK(!IsFreeBankProofGoneRefusal(w, house, "bad-house-charter-ahead"));
    BOOST_CHECK(!IsFreeBankProofGoneRefusal(w, house, "bad-house-vault-ahead"));
    BOOST_CHECK(IsFreeBankProofGoneRefusal(w, token, "bad-issued-pool-exists"));
    BOOST_CHECK(IsFreeBankProofGoneRefusal(w, house, "bad-house-attest-coin-missing"));
    BOOST_CHECK(!IsFreeBankProofGoneRefusal(w, plain, "bad-house-rate-stale"));   // a plain tx is Core's to judge
    BOOST_CHECK(!IsFreeBankProofGoneRefusal(w, house, ""));                       // missing inputs
    BOOST_CHECK(!IsFreeBankProofGoneRefusal(w, house, "house-rate-op-in-mempool"));
    BOOST_CHECK(!IsFreeBankProofGoneRefusal(w, house, "bad-house-attest-asof-unknown"));
    BOOST_CHECK(!IsFreeBankProofGoneRefusal(w, house, "bad-no-reason-the-table-knows"));

    auto addCoin = [&](const COutPoint& o, bool fIssued, const uint256& id) {
        Coin coin(CTxOut(ISSUED_COIN_VALUE, CScript() << OP_TRUE), 1, false, false, false, id);
        coin.fIssued = fIssued;
        coin.nIssuedUnits = fIssued ? 100 : 0;
        pcoinsTip->AddCoin(o, std::move(coin), false);
    };
    const COutPoint oConfirmed(uint256S("c001"), 0), oOtherToken(uint256S("c002"), 0), oPlain(uint256S("c003"), 0);
    const COutPoint oGone(uint256S("c004"), 0);
    addCoin(oConfirmed, true, tokenID);
    addCoin(oOtherToken, true, uint256S("70c1"));
    addCoin(oPlain, false, uint256());
    const CTransactionRef pending = plainTx("d001"), pooled = plainTx("d002");
    BOOST_REQUIRE(w->AddToWallet(CWalletTx(w, pending)));   // a pending tx of this wallet makes the target
    {
        LOCK(mempool.cs);
        TestMemPoolEntryHelper entry;
        mempool.addUnchecked(pooled->GetHash(), entry.Fee(10000).FromTx(*pooled));
    }
    const COutPoint oPending(pending->GetHash(), 0), oPooled(pooled->GetHash(), 0);
    const std::string strCoin = "bad-issued-freeze-coin";
    BOOST_CHECK(!IsFreeBankProofGoneRefusal(w, freeze({oConfirmed}), strCoin));
    BOOST_CHECK(!IsFreeBankProofGoneRefusal(w, freeze({oConfirmed, oPending, oPooled}), strCoin));   // may confirm
    BOOST_CHECK(IsFreeBankProofGoneRefusal(w, freeze({oPending, oGone}), strCoin));   // spent, or never made
    BOOST_CHECK(IsFreeBankProofGoneRefusal(w, freeze({oOtherToken}), strCoin));
    BOOST_CHECK(IsFreeBankProofGoneRefusal(w, freeze({oPlain}), strCoin));
    BOOST_REQUIRE(w->AbandonTransaction(pending->GetHash()));   // the tx that makes it can no longer confirm
    BOOST_CHECK(IsFreeBankProofGoneRefusal(w, freeze({oPending}), strCoin));
    BOOST_CHECK(!IsFreeBankProofGoneRefusal(w, freeze({oPending}), "bad-issued-freeze-direction"));   // curable
    mempool.clear();
}

static Readout<int64_t> OneClockBlockPerBlock(int nHeight) { return Readout<int64_t>::Known(nHeight); }

// A choice discharge refused -token-frozen is kept while every entry that carries tokens is inside its token window at
// the next block (an UNFREEZE cures it), and abandoned once one is past it (consensus would then say token-late, which
// it checks after the freeze). A note entry finds its demand by the id in its coins' custody scripts; a deposit entry
// is its receipt in vin order. An entry whose demand coin isn't in the UTXO set decides nothing.
BOOST_AUTO_TEST_CASE(freebank_refusal_discharge_token_frozen)
{
    CWallet* const w = pwalletMain.get();
    std::vector<std::unique_ptr<CBlockIndex>> vIndex;   // headers only: the tip's height is all the check reads
    struct Restore {   // the clock and the tip, put back however the case ends (before vIndex is freed)
        const ClockAtFn fnClock = g_fnClockAt;
        CBlockIndex* const pTip = chainActive.Tip();
        ~Restore() { LOCK(cs_main); g_fnClockAt = fnClock; chainActive.SetTip(pTip); }
    } restore;
    g_fnClockAt = &OneClockBlockPerBlock;
    LOCK2(cs_main, w->cs_wallet);
    CBlockIndex* pPrev = chainActive.Tip();
    for (int i = 0; i < 20; i++) {
        vIndex.emplace_back(new CBlockIndex());
        vIndex.back()->pprev = pPrev;
        vIndex.back()->nHeight = pPrev->nHeight + 1;
        pPrev = vIndex.back().get();
    }
    chainActive.SetTip(pPrev);
    const int nNext = chainActive.Height() + 1;
    const uint32_t nInside = nNext - DEMAND_CHOICE_TOKEN_CLOCK_BLOCKS;   // the window's last block: still inside
    const uint32_t nPast = nInside - 1;

    DemandTokenChoice choice;
    choice.nKind = ISSUED_KIND_GOLD_MG;
    choice.vTokenID = {uint256S("70d0")};
    CKey key;
    key.MakeNewKey(true);
    const std::vector<unsigned char> vchPub = ToByteVector(key.GetPubKey());
    auto addCoin = [&](const COutPoint& o, const CScript& script, bool fNote, bool fDeposit, uint32_t nDemandHeight) {
        Coin coin(CTxOut(1000, script), 1, false, false, false, uint256());
        coin.fNote = fNote;
        coin.nNoteUnits = fNote ? 1000 : 0;
        coin.fDeposit = fDeposit;
        coin.nDemandHeight = nDemandHeight ? (NOTE_DEMAND_PREAUTH_BIT | nDemandHeight) : 0;
        pcoinsTip->AddCoin(o, std::move(coin), false);
    };
    auto tokensAt = [&](CMutableTransaction& m, const std::vector<uint32_t>& vOut) {
        for (const uint32_t n : vOut) {
            CIssuedOut io;
            io.nOut = n;
            io.tokenID = choice.vTokenID[0];
            io.nUnits = 500;
            m.vIssuedOut.push_back(io);
        }
    };
    const COutPoint oFee(uint256S("fe01"), 0);
    addCoin(oFee, CScript() << OP_TRUE, false, false, 0);

    // Notes: demand A (past the window) and demand B (inside it); entry k pays vout[k] (no brassage).
    const uint256 idA = uint256S("a0"), idB = uint256S("b0");
    const COutPoint oNoteA(uint256S("a001"), 0), oNoteB(uint256S("b001"), 0), oNoteGone(uint256S("b002"), 0);
    addCoin(oNoteA, NoteDemandCustodyScript(vchPub, idA), true, false, nPast);
    addCoin(oNoteB, NoteDemandCustodyScript(vchPub, idB), true, false, nInside);
    auto noteDischarge = [&](const std::vector<COutPoint>& vNote, const std::vector<uint32_t>& vTokenOut) {
        NoteRedeem r;
        r.nHouseID = 1;
        r.fPreAuthDischarge = NOTE_DISCHARGE_CHOICE;
        r.vDischarge.resize(2);
        r.vDischarge[0].demandId = idA;
        r.vDischarge[1].demandId = idB;
        r.vDischargeChoice = {choice, choice};
        CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
        ss << r;
        CMutableTransaction m;
        m.nVersion = TRANSACTION_NOTE_VERSION;
        m.nNoteOp = NOTE_OP_REDEEM;
        m.vchNotePayload.assign(ss.begin(), ss.end());
        m.vin.push_back(CTxIn(oFee));
        for (const COutPoint& o : vNote)
            m.vin.push_back(CTxIn(o));
        m.vout.assign(2, CTxOut(ISSUED_COIN_VALUE, CScript() << OP_TRUE));
        tokensAt(m, vTokenOut);
        return CTransaction(m);
    };
    const std::string strNote = "bad-note-redeem-discharge-token-frozen";
    BOOST_CHECK(!IsFreeBankProofGoneRefusal(w, noteDischarge({oNoteA, oNoteB}, {1}), strNote));   // B, inside
    BOOST_CHECK(IsFreeBankProofGoneRefusal(w, noteDischarge({oNoteA, oNoteB}, {0}), strNote));    // A, past
    BOOST_CHECK(IsFreeBankProofGoneRefusal(w, noteDischarge({oNoteB, oNoteA}, {0, 1}), strNote));   // any past
    BOOST_CHECK(!IsFreeBankProofGoneRefusal(w, noteDischarge({oNoteB, oNoteGone}, {0}), strNote));   // A unknown
    BOOST_CHECK(!IsFreeBankProofGoneRefusal(w, noteDischarge({oNoteA, oNoteB}, {}), strNote));   // no tokens

    // Deposits: receipt A (past) then receipt B (inside), entry i pays vout[i].
    const COutPoint oRecA(uint256S("a101"), 0), oRecB(uint256S("b101"), 0), oRecGone(uint256S("b102"), 0);
    addCoin(oRecA, CScript() << OP_TRUE, false, true, nPast);
    addCoin(oRecB, CScript() << OP_TRUE, false, true, nInside);
    auto depositDischarge = [&](const std::vector<COutPoint>& vRec, const std::vector<uint32_t>& vTokenOut) {
        DepositDischarge dc;
        dc.nHouseID = 1;
        dc.vEntries.resize(vRec.size());
        dc.vChoice.assign(vRec.size(), choice);
        CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
        ss << dc;
        CMutableTransaction m;
        m.nVersion = TRANSACTION_DEPOSIT_VERSION;
        m.nDepositOp = DEPOSIT_OP_DISCHARGE;
        m.vchDepositPayload.assign(ss.begin(), ss.end());
        m.vin.push_back(CTxIn(oFee));
        for (const COutPoint& o : vRec)
            m.vin.push_back(CTxIn(o));
        m.vout.assign(2, CTxOut(ISSUED_COIN_VALUE, CScript() << OP_TRUE));
        tokensAt(m, vTokenOut);
        return CTransaction(m);
    };
    const std::string strDeposit = "bad-deposit-discharge-token-frozen";
    BOOST_CHECK(!IsFreeBankProofGoneRefusal(w, depositDischarge({oRecA, oRecB}, {1}), strDeposit));   // B, inside
    BOOST_CHECK(IsFreeBankProofGoneRefusal(w, depositDischarge({oRecA, oRecB}, {0}), strDeposit));    // A, past
    BOOST_CHECK(IsFreeBankProofGoneRefusal(w, depositDischarge({oRecB, oRecA}, {1}), strDeposit));    // vin order
    BOOST_CHECK(!IsFreeBankProofGoneRefusal(w, depositDischarge({oRecGone, oRecA}, {1}), strDeposit));   // order?
    // Without the special case the reason is curable, as the table has it; a young choice is lasting.
    BOOST_CHECK(!IsFreeBankProofGoneRefusal(w, depositDischarge({oRecA, oRecB}, {0}), "bad-deposit-discharge-prior"));
    BOOST_CHECK(IsFreeBankProofGoneRefusal(w, depositDischarge({oRecA, oRecB}, {}), "bad-deposit-demand-choice-young"));
    BOOST_CHECK(IsFreeBankProofGoneRefusal(w, noteDischarge({oNoteA, oNoteB}, {}), "bad-note-demand-choice-young"));
}

/** One clock block per block, with one height whose record reads damaged (recorded, Unknown), as a clock record that
 *  doesn't decode reads. */
static int g_nWalletClockHole = -1;
static ClockAtFn g_fnWalletClockUnder = nullptr;   // the clock under the hole (null: one clock block per block)
static Readout<int64_t> WalletClockWithHole(int nHeight)
{
    if (nHeight == g_nWalletClockHole) {
        DamageScope::Record("a test clock record");
        return Readout<int64_t>::Unknown();
    }
    return g_fnWalletClockUnder ? g_fnWalletClockUnder(nHeight) : Readout<int64_t>::Known(nHeight);
}
struct WalletClockHoleScope {
    const ClockAtFn fnPrev;
    explicit WalletClockHoleScope(int nHole) : fnPrev(g_fnClockAt)
    {
        g_fnWalletClockUnder = fnPrev;
        g_nWalletClockHole = nHole;
        g_fnClockAt = &WalletClockWithHole;
    }
    ~WalletClockHoleScope()
    {
        g_fnClockAt = fnPrev;
        g_fnWalletClockUnder = nullptr;
        g_nWalletClockHole = -1;
    }
};

// GU1-P13-n1 (FR-1 DAMAGED step 3, moved from step 1): DischargeTokenWindowPassed runs in its own scope, and a clock
// record that reads damaged is "not passed". A -token-frozen discharge whose entry is past its token window on an
// intact clock is abandoned; on a damaged clock it is kept (retried later), never abandoned on a made-up clock.
BOOST_AUTO_TEST_CASE(gu1_p13_n1_damaged_clock_keeps_the_frozen_discharge)
{
    CWallet* const w = pwalletMain.get();
    std::vector<std::unique_ptr<CBlockIndex>> vIndex;   // headers only: the tip's height is all the check reads
    struct Restore {
        const ClockAtFn fnClock = g_fnClockAt;
        CBlockIndex* const pTip = chainActive.Tip();
        ~Restore() { LOCK(cs_main); g_fnClockAt = fnClock; chainActive.SetTip(pTip); }
    } restore;
    g_fnClockAt = &OneClockBlockPerBlock;
    LOCK2(cs_main, w->cs_wallet);
    CBlockIndex* pPrev = chainActive.Tip();
    for (int i = 0; i < 20; i++) {
        vIndex.emplace_back(new CBlockIndex());
        vIndex.back()->pprev = pPrev;
        vIndex.back()->nHeight = pPrev->nHeight + 1;
        pPrev = vIndex.back().get();
    }
    chainActive.SetTip(pPrev);
    const int nNext = chainActive.Height() + 1;
    const uint32_t nPast = nNext - DEMAND_CHOICE_TOKEN_CLOCK_BLOCKS - 1;   // one block past the window

    DemandTokenChoice choice;
    choice.nKind = ISSUED_KIND_GOLD_MG;
    choice.vTokenID = {uint256S("70d1")};
    CKey key;
    key.MakeNewKey(true);
    const uint256 idA = uint256S("a1");
    const COutPoint oFee(uint256S("fe11"), 0), oNoteA(uint256S("a111"), 0);
    pcoinsTip->AddCoin(oFee, Coin(CTxOut(1000, CScript() << OP_TRUE), 1, false, false, false, uint256()), false);
    Coin note(CTxOut(1000, NoteDemandCustodyScript(ToByteVector(key.GetPubKey()), idA)), 1, false, false, false, uint256());
    note.fNote = true;
    note.nNoteUnits = 1000;
    note.nDemandHeight = NOTE_DEMAND_PREAUTH_BIT | nPast;
    pcoinsTip->AddCoin(oNoteA, std::move(note), false);
    NoteRedeem r;
    r.nHouseID = 1;
    r.fPreAuthDischarge = NOTE_DISCHARGE_CHOICE;
    r.vDischarge.resize(1);
    r.vDischarge[0].demandId = idA;
    r.vDischargeChoice = {choice};
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << r;
    CMutableTransaction m;
    m.nVersion = TRANSACTION_NOTE_VERSION;
    m.nNoteOp = NOTE_OP_REDEEM;
    m.vchNotePayload.assign(ss.begin(), ss.end());
    m.vin = {CTxIn(oFee), CTxIn(oNoteA)};
    m.vout.assign(1, CTxOut(ISSUED_COIN_VALUE, CScript() << OP_TRUE));
    CIssuedOut io;
    io.nOut = 0;
    io.tokenID = choice.vTokenID[0];
    io.nUnits = 500;
    m.vIssuedOut.push_back(io);
    const CTransaction tx(m);
    const std::string strNote = "bad-note-redeem-discharge-token-frozen";
    BOOST_CHECK(IsFreeBankProofGoneRefusal(w, tx, strNote));   // intact: past its window, so it lasts
    {
        WalletClockHoleScope hole(nNext);   // the next block's clock record reads damaged
        BOOST_CHECK(!IsFreeBankProofGoneRefusal(w, tx, strNote));
    }
    {
        WalletClockHoleScope hole((int)nPast);   // the demand's clock record reads damaged
        BOOST_CHECK(!IsFreeBankProofGoneRefusal(w, tx, strNote));
    }
    BOOST_CHECK(IsFreeBankProofGoneRefusal(w, tx, strNote));   // readable again
}

// An issuer op refused for its signature (mint, freeze, rotate, rotate-freeze) is kept while a pooled op holds its
// token's issuer slot: the mempool checks the signature against the confirmed key before the slot guard, so an op
// signed with the key a pooled rotation moves to (a reorg put the rotation back in the pool) cures when the rotation
// confirms. With the slot free it lasts. Another token's slot doesn't count.
BOOST_AUTO_TEST_CASE(freebank_refusal_issuer_sig_under_pooled_rotate)
{
    CWallet* const w = pwalletMain.get();
    const uint256 tokenID = uint256S("70e0"), otherID = uint256S("70e1");
    auto tokenOp = [](uint8_t nOp, const CDataStream& ss, const char* pszPrev) {
        CMutableTransaction m;
        m.nVersion = TRANSACTION_TOKEN_VERSION;
        m.nIssuedOp = nOp;
        m.vchIssuedPayload.assign(ss.begin(), ss.end());
        m.vin.push_back(CTxIn(COutPoint(uint256S(pszPrev), 0)));
        m.vout.push_back(CTxOut(1000, CScript() << OP_TRUE));
        return CTransaction(m);
    };
    auto mint = [&](const uint256& id) {
        IssuedMint x;
        x.tokenID = id;
        x.nUnits = 100;
        CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
        ss << x;
        return tokenOp(ISSUED_OP_MINT, ss, "f101");
    };
    auto freeze = [&](const uint256& id) {
        IssuedFreeze x;
        x.tokenID = id;
        x.vOutpoint = {COutPoint(uint256S("c0f1"), 0)};
        x.vFrozen = {1};
        CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
        ss << x;
        return tokenOp(ISSUED_OP_FREEZE, ss, "f102");
    };
    auto rotate = [&](const uint256& id, const char* pszPrev) {
        IssuedRotateIssuer x;
        x.tokenID = id;
        CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
        ss << x;
        return tokenOp(ISSUED_OP_ROTATE_ISSUER, ss, pszPrev);
    };
    auto rotateFreeze = [&](const uint256& id) {
        IssuedRotateFreeze x;
        x.tokenID = id;
        CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
        ss << x;
        return tokenOp(ISSUED_OP_ROTATE_FREEZE, ss, "f104");
    };
    const std::vector<std::pair<CTransaction, std::string>> vRefused = {
        {mint(tokenID), "bad-issued-mint-sig"}, {freeze(tokenID), "bad-issued-freeze-sig"},
        {rotate(tokenID, "f103"), "bad-issued-rotate-sig"}, {rotateFreeze(tokenID), "bad-issued-rotate-freeze-sig"}};
    LOCK2(cs_main, w->cs_wallet);
    for (const auto& r : vRefused)
        BOOST_CHECK_MESSAGE(IsFreeBankProofGoneRefusal(w, r.first, r.second), r.second + " with the slot free");
    const CTransactionRef pooled = MakeTransactionRef(rotate(tokenID, "f1f1"));   // the rotation a reorg put back
    {
        LOCK(mempool.cs);
        TestMemPoolEntryHelper entry;
        mempool.addUnchecked(pooled->GetHash(), entry.Fee(10000).FromTx(*pooled));
    }
    for (const auto& r : vRefused)
        BOOST_CHECK_MESSAGE(!IsFreeBankProofGoneRefusal(w, r.first, r.second), r.second + " with the slot held");
    BOOST_CHECK(IsFreeBankProofGoneRefusal(w, mint(otherID), "bad-issued-mint-sig"));   // another token's slot
    BOOST_CHECK(IsFreeBankProofGoneRefusal(w, mint(tokenID), "bad-issued-mint-units"));   // the slot reads only -sig
    mempool.clear();
    BOOST_CHECK(IsFreeBankProofGoneRefusal(w, mint(tokenID), "bad-issued-mint-sig"));
}

// A pending op whose refusal is lasting ("bad-txns-vout-empty": an op with no outputs, refused by CheckTransaction),
// in the wallet with broadcasting on, so ReacceptWalletTransactions tries it.
static CTransactionRef AddLastingRefusedOp(CWallet* w)
{
    CMutableTransaction m;
    m.nVersion = TRANSACTION_HOUSE_VERSION;
    m.vin.push_back(CTxIn(COutPoint(uint256S("e1e1"), 0)));
    const CTransactionRef tx = MakeTransactionRef(m);
    LOCK2(cs_main, w->cs_wallet);
    BOOST_REQUIRE(w->AddToWallet(CWalletTx(w, tx)));
    CValidationState state;
    BOOST_REQUIRE(!w->mapWallet.at(tx->GetHash()).AcceptToMemoryPool(maxTxFee, state));
    BOOST_REQUIRE_MESSAGE(IsFreeBankProofGoneRefusal(w, *tx, state.GetRejectReason()),
                          "the op is refused '" + state.GetRejectReason() + "', not a lasting reason");
    w->SetBroadcastTransactions(true);
    return tx;
}

// The start-up re-accept abandons nothing while blocks are still being connected (a -reindex, an import, or a best
// header above the tip): a refusal then can be for state the rebuild hasn't reached. Otherwise (an ordinary
// restart, checked against the node's own tip) it abandons a lasting refusal.
BOOST_AUTO_TEST_CASE(reaccept_keeps_a_lasting_refusal_while_blocks_are_connected)
{
    CWallet* const w = pwalletMain.get();
    const CTransactionRef tx = AddLastingRefusedOp(w);
    auto abandoned = [&]() {
        LOCK2(cs_main, w->cs_wallet);
        return w->mapWallet.at(tx->GetHash()).isAbandoned();
    };
    fReindex = true;
    w->ReacceptWalletTransactions();
    fReindex = false;
    BOOST_CHECK_MESSAGE(!abandoned(), "abandoned during a -reindex");
    fImporting = true;
    w->ReacceptWalletTransactions();
    fImporting = false;
    BOOST_CHECK_MESSAGE(!abandoned(), "abandoned during an import");
    {
        CBlockIndex* const pindexBefore = pindexBestHeader;
        CBlockIndex ahead;
        {
            LOCK(cs_main);
            ahead.nHeight = chainActive.Height() + 1;   // a header the active chain hasn't connected yet
            pindexBestHeader = &ahead;
        }
        w->ReacceptWalletTransactions();
        {
            LOCK(cs_main);
            pindexBestHeader = pindexBefore;
        }
        BOOST_CHECK_MESSAGE(!abandoned(), "abandoned with a best header ahead of the tip");
    }
    w->ReacceptWalletTransactions();
    BOOST_CHECK_MESSAGE(abandoned(), "kept at an ordinary restart");
}

// ---- GU-1, gold and USD on FreeBank (D-2026-12-23-3; key rotation D-2026-12-23-4): the wallet and its RPCs ----------
// The builders run for real. The wallet holds plain coins and token coins "in the genesis block" (one confirmation) and
// broadcasting is off, so CommitIssuedTx keeps each signed transaction in the wallet; the tests read it back, decode it,
// run the consensus shape check on it and verify its signatures. Nothing is mined.

namespace {

struct GuSwitch {
    const int nBefore;
    explicit GuSwitch(int nHeight) : nBefore(Params().GetConsensus().nNativeTokenHeight) { UpdateNativeTokenHeight(nHeight); }
    ~GuSwitch() { UpdateNativeTokenHeight(nBefore); }
};

/** The wallet as the RPCs see it: in-memory side DBs, this wallet the only one, synced to the tip, broadcasting off, and
 *  plain coins to pay fees from (each built transaction spends one). */
struct GuWallet {
    sidechain_test::SideDBScope sideDBs;
    CWallet* const w;
    int nTag = 0;

    explicit GuWallet(CWallet* pwallet) : w(pwallet)
    {
        {
            LOCK(cs_wallets);
            vpwallets.push_back(w);
        }
        {
            LOCK(cs_main);
            w->BlockConnected({}, std::make_shared<const CBlock>(Params().GenesisBlock()), chainActive.Tip(), {});
        }
        w->SetBroadcastTransactions(false);
        RegisterIssuedNodeRPCCommands(tableRPC);   // getissuedtoken and the other read-only ones
        for (int i = 0; i < 20; i++)
            PlainCoin(5 * COIN);
    }
    ~GuWallet()
    {
        LOCK(cs_wallets);
        vpwallets.erase(std::remove(vpwallets.begin(), vpwallets.end(), w), vpwallets.end());
    }
    CPubKey NewKey()
    {
        LOCK(w->cs_wallet);
        CPubKey pub;
        BOOST_REQUIRE(w->GetKeyFromPool(pub, false));
        return pub;
    }
    /** m, paying this wallet, as if in the genesis block: AvailableCoins and ListIssuedCoins offer its outputs. */
    COutPoint Confirmed(CMutableTransaction& m)
    {
        m.vin.push_back(CTxIn(COutPoint(ArithToUint256(arith_uint256(0x9a0000 + nTag++)), 0)));
        CWalletTx wtx(w, MakeTransactionRef(m));
        LOCK2(cs_main, w->cs_wallet);
        wtx.SetMerkleBranch(chainActive.Genesis(), 1);
        BOOST_REQUIRE(w->AddToWallet(wtx));
        return COutPoint(wtx.GetHash(), 0);
    }
    void PlainCoin(CAmount nValue)
    {
        CMutableTransaction m;
        m.vout.push_back(CTxOut(nValue, GetScriptForDestination(NewKey().GetID())));
        Confirmed(m);
    }
    COutPoint TokenCoin(const uint256& tokenID, uint64_t nUnits, uint64_t nFrozen = 0)
    {
        CMutableTransaction m;
        m.nVersion = TRANSACTION_TOKEN_VERSION;
        m.nIssuedOp = ISSUED_OP_TRANSFER;
        m.vout.push_back(CTxOut(ISSUED_COIN_VALUE, GetScriptForDestination(NewKey().GetID())));
        CIssuedOut o;
        o.nOut = 0;
        o.tokenID = tokenID;
        o.nUnits = nUnits;
        o.nFrozen = nFrozen;
        m.vIssuedOut.push_back(o);
        return Confirmed(m);
    }
    /** Writes to the units DB as a connected block leaves them. */
    void Units(const std::function<void(CUnitsView&)>& fn)
    {
        LOCK(cs_main);
        CUnitsView v(punitsdb.get());
        fn(v);
        std::map<UnitsKey, UnitsSlot> mapChange, mapBefore;
        v.GetChanges(mapChange, mapBefore);
        BOOST_REQUIRE(sidedb_test::WriteUnitsChanges(*punitsdb, mapChange, mapBefore, chainActive.Tip()->GetBlockHash()));
    }
    /** A token record (as CREATE_V2 leaves one): off-FreeBank backing, the given burn forms and minimum. */
    CIssuedToken Token(uint8_t nKind, uint8_t nForms, uint64_t nMin, const CPubKey& issuer, const CPubKey* pFreeze)
    {
        CIssuedToken t;
        t.tokenID = ArithToUint256(arith_uint256(0x7a0000 + nTag++));
        t.nKind = nKind;
        t.strTicker = "GUT";
        t.vchIssuerKey = ToByteVector(issuer);
        if (pFreeze)
            t.vchFreezeKey = ToByteVector(*pFreeze);
        t.nBackingForm = ISSUED_BACKING_OFFCHAIN;
        t.strBackingStatement = "Vault 7, held by Example AG";
        t.nBurnForms = nForms;
        t.nBurnMinUnits = nMin;
        t.strUpstream = "example";
        t.nSupply = 1000000;
        if (nKind == ISSUED_KIND_GENERAL)
            t.strUnitName = "oz";
        PutToken(t);
        return t;
    }
    void PutToken(const CIssuedToken& t) { Units([&](CUnitsView& v) { v.Put(IssuedTokenKey(t.tokenID), t); }); }
    /** An RPC as a client calls it: "" and its result, or its error's message. */
    std::string Call(const std::string& strMethod, const std::vector<UniValue>& vParams, UniValue* pResult = nullptr)
    {
        JSONRPCRequest request;
        request.strMethod = strMethod;
        request.params.setArray();
        for (const UniValue& v : vParams)
            request.params.push_back(v);
        const CRPCCommand* pcmd = tableRPC[strMethod];
        BOOST_REQUIRE_MESSAGE(pcmd, strMethod);
        try {
            const UniValue r = pcmd->actor(request);
            if (pResult)
                *pResult = r;
        } catch (const UniValue& e) {
            return find_value(e, "message").get_str();
        } catch (const std::exception& e) {
            return std::string("exception: ") + e.what();
        }
        return "";
    }
    CTransactionRef Tx(const uint256& txid)
    {
        LOCK(w->cs_wallet);
        const auto it = w->mapWallet.find(txid);
        BOOST_REQUIRE(it != w->mapWallet.end());
        return it->second.tx;
    }
    CTransactionRef Tx(const UniValue& vTxid) { return Tx(uint256S(vTxid.get_str())); }
    std::string Shape(const CTransactionRef& tx)
    {
        std::string strReason;
        return CheckIssuedShape(*tx, strReason) ? "" : strReason;
    }
};

template <typename T>
T GuDecode(const std::vector<unsigned char>& vch)
{
    T x;
    BOOST_REQUIRE(DecodeIssuedPayload(vch, x));
    return x;
}

const std::string GU_ETH = "0x1111111111111111111111111111111111111111";
const std::string GU_ETH2 = "0x2222222222222222222222222222222222222222";

std::string GuHexOf(const CPubKey& pub) { return HexStr(pub.begin(), pub.end()); }

} // namespace

// S6-1 (security 12-25): a charter, vault or rate op the wallet abandons takes with it the same house's pending ops of
// its count series that name a later count. The sequence: A, a charter op at count 4, counted; B (count 5) and B2
// (count 6) were built after it; a reorg took A back, so the tip's charter count is 4 again. On this branch A is
// refused for a lasting reason and abandoned. B and B2 are "-ahead" (curable): kept, they would be resent and connect
// after C, the next op at count 4, over it. So they go with A, and once C confirms neither is tried again. Left alone:
// another op at the tip's count (it may confirm now), another house's, and another series'. When A is kept (it
// returns: here the vault ops), so is B. An abandoned SETKEY also takes the house's POSTs past the tip's post count (a
// SETKEY moves both counts); an abandoned POST leaves the SETKEYs. The periodic resend (ResendWalletTransactionsBefore,
// which holds no lock when it abandons) does the same.
BOOST_AUTO_TEST_CASE(reaccept_abandons_the_ops_after_an_abandoned_count)
{
    GuWallet g(pwalletMain.get());
    CWallet* const w = g.w;
    g.Units([&](CUnitsView& v) {   // the tip's counts
        v.Put(HouseCharterSeqKey(77), (uint64_t)4);
        v.Put(HouseVaultSeqKey(77), (uint64_t)2);
        v.Put(HouseRateKeySeqKey(77), (uint64_t)1);
        v.Put(HouseRatePostSeqKey(77), (uint64_t)6);
    });
    const std::vector<unsigned char> vchSig(72, 0x30);
    const CPubKey keyRate = g.NewKey();
    uint32_t nTag = 0;
    // A pending op of the wallet's, of a valid shape. fLasting: no outputs, so CheckTransaction refuses it
    // ("bad-txns-vout-empty", a lasting reason); else its output is non-standard, so it is refused but kept.
    auto fnAdd = [&](uint8_t nOp, const CDataStream& ss, bool fLasting) {
        CMutableTransaction m;
        m.nVersion = TRANSACTION_HOUSE_VERSION;
        m.nHouseOp = nOp;
        m.vchHousePayload.assign(ss.begin(), ss.end());
        m.vin.push_back(CTxIn(COutPoint(ArithToUint256(arith_uint256(0x5e6100 + nTag++)), 0)));
        if (!fLasting)
            m.vout.push_back(CTxOut(1000, CScript() << OP_TRUE));
        const CTransactionRef tx = MakeTransactionRef(m);
        LOCK2(cs_main, w->cs_wallet);
        BOOST_REQUIRE(w->AddToWallet(CWalletTx(w, tx)));
        CValidationState state;
        BOOST_REQUIRE(!w->mapWallet.at(tx->GetHash()).AcceptToMemoryPool(maxTxFee, state));
        BOOST_REQUIRE_MESSAGE(IsFreeBankProofGoneRefusal(w, *tx, state.GetRejectReason()) == fLasting,
                              "setup: the op is refused '" + state.GetRejectReason() + "'");
        return tx;
    };
    auto fnCharter = [&](uint32_t nHouse, uint64_t nCount, bool fLasting) {
        HouseCharter ch;
        ch.nHouseID = nHouse;
        ch.nKind = HOUSE_CHARTER_ADD;
        ch.nChainID = 1;
        ch.vchContract.assign(20, (unsigned char)(0xc0 + nTag));
        ch.nDecimals = 18;
        ch.nGramsNum = ch.nGramsDen = 1;
        ch.nRelated = HOUSE_RELATED_NO;
        ch.nPrevSeq = nCount;
        ch.vApproverIndex = {0};
        ch.vApproverSig = {vchSig};
        CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
        ss << ch;
        return fnAdd(HOUSE_OP_CHARTER, ss, fLasting);
    };
    auto fnVault = [&](uint32_t nHouse, uint64_t nCount, bool fLasting) {
        HouseVault v;
        v.nHouseID = nHouse;
        v.nKind = HOUSE_VAULT_ADD;
        v.nChainID = 1;
        v.vchAddress.assign(20, (unsigned char)(0xa0 + nTag));
        v.vchAddressSig = vchSig;
        v.nPrevSeq = nCount;
        v.vApproverIndex = {0};
        v.vApproverSig = {vchSig};
        CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
        ss << v;
        return fnAdd(HOUSE_OP_VAULT, ss, fLasting);
    };
    auto fnRate = [&](uint32_t nHouse, bool fSetKey, uint64_t nCount, bool fLasting) {
        HouseRate rate;
        rate.nHouseID = nHouse;
        rate.nPrevSeq = nCount;
        if (fSetKey) {
            rate.nKind = HOUSE_RATE_SETKEY;
            rate.vchRatePubKey = ToByteVector(keyRate);
            rate.vApproverIndex = {0};
            rate.vApproverSig = {vchSig};
        } else {
            rate.nKind = HOUSE_RATE_POST;
            rate.nBid = 1000;
            rate.nAsk = 1010;
            rate.vchRateSig = vchSig;
        }
        CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
        ss << rate;
        return fnAdd(HOUSE_OP_RATE, ss, fLasting);
    };
    auto fnAbandoned = [&](const CTransactionRef& tx) {
        LOCK2(cs_main, w->cs_wallet);
        return w->mapWallet.at(tx->GetHash()).isAbandoned();
    };

    const CTransactionRef txA = fnCharter(77, 4, true), txB = fnCharter(77, 5, false), txB2 = fnCharter(77, 6, false);
    const CTransactionRef txAtTip = fnCharter(77, 4, false), txOtherHouse = fnCharter(78, 5, false);
    const CTransactionRef txVaultA = fnVault(77, 2, false), txVaultB = fnVault(77, 3, false);
    const CTransactionRef txKeyA = fnRate(77, true, 1, true), txKeyB = fnRate(77, true, 2, false);
    const CTransactionRef txPostAhead = fnRate(77, false, 7, false), txPostAtTip = fnRate(77, false, 6, false);
    const CTransactionRef txPostA79 = fnRate(79, false, 0, true), txPostB79 = fnRate(79, false, 1, false);
    const CTransactionRef txKey79 = fnRate(79, true, 1, false);
    w->SetBroadcastTransactions(true);
    w->ReacceptWalletTransactions();
    BOOST_CHECK(fnAbandoned(txA));
    BOOST_CHECK_MESSAGE(fnAbandoned(txB) && fnAbandoned(txB2), "a later charter count stayed after A was abandoned");
    BOOST_CHECK_MESSAGE(!fnAbandoned(txAtTip), "an op at the tip's count went with A");
    BOOST_CHECK_MESSAGE(!fnAbandoned(txOtherHouse), "another house's op went with A");
    BOOST_CHECK_MESSAGE(!fnAbandoned(txVaultA) && !fnAbandoned(txVaultB), "the vault ops (A kept) were abandoned");
    BOOST_CHECK(fnAbandoned(txKeyA));
    BOOST_CHECK_MESSAGE(fnAbandoned(txKeyB), "a later SETKEY stayed after a SETKEY was abandoned");
    BOOST_CHECK_MESSAGE(fnAbandoned(txPostAhead), "a POST past the tip's post count stayed after a SETKEY went");
    BOOST_CHECK_MESSAGE(!fnAbandoned(txPostAtTip), "a POST at the tip's post count went with a SETKEY");
    BOOST_CHECK(fnAbandoned(txPostA79));
    BOOST_CHECK_MESSAGE(fnAbandoned(txPostB79), "a later POST stayed after a POST was abandoned");
    BOOST_CHECK_MESSAGE(!fnAbandoned(txKey79), "a SETKEY went with a POST");

    // C, the next charter op at count 4, confirms: the count is 5, B's. B stays abandoned and is not tried again.
    g.Units([&](CUnitsView& v) { v.Put(HouseCharterSeqKey(77), (uint64_t)5); });
    w->ReacceptWalletTransactions();
    const std::vector<uint256> vResent = w->ResendWalletTransactionsBefore(GetTime() + 100, nullptr);
    BOOST_CHECK(fnAbandoned(txB) && fnAbandoned(txB2));
    BOOST_CHECK(std::find(vResent.begin(), vResent.end(), txB->GetHash()) == vResent.end());
    BOOST_CHECK(!mempool.exists(txB->GetHash()));

    // The periodic resend, with no lock held when it abandons
    g.Units([&](CUnitsView& v) { v.Put(HouseVaultSeqKey(80), (uint64_t)3); });
    const CTransactionRef txVaultA80 = fnVault(80, 3, true), txVaultB80 = fnVault(80, 4, false);
    w->ResendWalletTransactionsBefore(GetTime() + 100, nullptr);
    BOOST_CHECK(fnAbandoned(txVaultA80));
    BOOST_CHECK_MESSAGE(fnAbandoned(txVaultB80), "the periodic resend kept a later vault count");
    w->SetBroadcastTransactions(false);
    mempool.clear();
}

// The burn reference (freebankd's spec, D-2026-12-23-3, draft 4 K, as revised after qday's review): fixed vectors computed
// apart from the code (Python hmac/hashlib) from the spec's strings, so an app deriving the salt from its own seed must
// get these bytes.
BOOST_AUTO_TEST_CASE(gu_burn_reference_vectors)
{
    const uint256 token = uint256S("00112233445566778899aabbccddeeff0123456789abcdef0011223344556677");
    const COutPoint in1(uint256S("c0ffee00000000000000000000000000000000000000000000000000000000a1"), 1);
    std::vector<unsigned char> vchSalt, vchHash;
    DeriveBurnReference(FixedSeedKey(0x11), token, in1, 1000, "INV-2026-0001", vchSalt, vchHash);
    BOOST_CHECK_EQUAL(HexStr(vchSalt), "fc23cea78cb87d437d9768e454e60236");
    BOOST_CHECK_EQUAL(HexStr(vchHash), "eeafe0e78c03b6db682bcb9e0bf2ee65a6e0fabde12af1b250f0eeaab13bfdf3");
    BOOST_CHECK(BurnReferenceHash(vchSalt, "INV-2026-0001") == vchHash);
    // Units past 32 bits, a vout using all four bytes, a UTF-8 reference, another token.
    DeriveBurnReference(FixedSeedKey(0x11), uint256S("fb00000000000000000000000000000000000000000000000000000000000001"),
                        COutPoint(uint256S("ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100"), 0x01020304),
                        123456789012ULL, "Konto 12, M\xc3\xbcnchen", vchSalt, vchHash);
    BOOST_CHECK_EQUAL(HexStr(vchSalt), "553ff8b58a59b911e045feb2c09c0424");
    BOOST_CHECK_EQUAL(HexStr(vchHash), "cfb893c8882d0b4be002fcaccf22d38bfefb8c4c2a6b1e839674d501fc11b159");
    // Another seed.
    DeriveBurnReference(FixedSeedKey(0x22), token, in1, 1000, "INV-2026-0001", vchSalt, vchHash);
    BOOST_CHECK_EQUAL(HexStr(vchSalt), "0cedd72db0370396a947e183b1a1f545");
    BOOST_CHECK_EQUAL(HexStr(vchHash), "29d9d4438a6ecce1b3a0bef5ee6e30600de978bd23ad8f2e849139de34359164");
    // Two burns that differ only in their first input get different salts and hashes: by vout, and by txid.
    std::vector<unsigned char> vchSalt0, vchHash0, vchSaltX, vchHashX;
    DeriveBurnReference(FixedSeedKey(0x11), token, in1, 1000, "INV-2026-0001", vchSalt0, vchHash0);
    DeriveBurnReference(FixedSeedKey(0x11), token, COutPoint(in1.hash, 2), 1000, "INV-2026-0001", vchSaltX, vchHashX);
    BOOST_CHECK_EQUAL(HexStr(vchSaltX), "a7aafe8162f080a08b969fb21b57ad9b");
    BOOST_CHECK_EQUAL(HexStr(vchHashX), "6f09f8177c0dd0590f3769c2e4054d886db8cd816a3de780af9c74312cd0a208");
    BOOST_CHECK(vchSaltX != vchSalt0 && vchHashX != vchHash0);
    DeriveBurnReference(FixedSeedKey(0x11), token, COutPoint(ArithToUint256(UintToArith256(in1.hash) + 1), 1), 1000,
                        "INV-2026-0001", vchSaltX, vchHashX);
    BOOST_CHECK(vchSaltX != vchSalt0 && vchHashX != vchHash0);
    // Each other input moves the salt too.
    DeriveBurnReference(FixedSeedKey(0x11), token, in1, 1001, "INV-2026-0001", vchSaltX, vchHashX);
    BOOST_CHECK(vchSaltX != vchSalt0);
    DeriveBurnReference(FixedSeedKey(0x11), ArithToUint256(UintToArith256(token) + 1), in1, 1000, "INV-2026-0001", vchSaltX, vchHashX);
    BOOST_CHECK(vchSaltX != vchSalt0);
    DeriveBurnReference(FixedSeedKey(0x11), token, in1, 1000, "INV-2026-0002", vchSaltX, vchHashX);
    BOOST_CHECK(vchSaltX != vchSalt0);
    // The hash alone, for a given salt: one SHA-256 over the domain, the salt and ref.
    BOOST_CHECK_EQUAL(HexStr(BurnReferenceHash(ParseHex("000102030405060708090a0b0c0d0e0f"), "at the counter")),
                      "c88b723e74c5bc7d280130aa40b3e7fdf9c345823dd5b2023d2c63199251cb06");
}

// Before the switch every RPC builds what it built before, and the new forms are refused with a clear message.
BOOST_AUTO_TEST_CASE(gu_wallet_before_switch)
{
    GuSwitch sw(Consensus::NATIVE_TOKEN_HEIGHT_NEVER);
    GuWallet g(pwalletMain.get());
    UniValue r;
    BOOST_CHECK_EQUAL(g.Call("createissuedtoken", {"gold", "GOLDA", "{\"backing\":\"offchain\",\"backing_statement\":"
                                                   "\"Vault 7\",\"upstream\":\"ex\"}"}),
                      "Kinds gold, usd and general (CREATE_V2) need the gold and USD switch, which is not on at the next "
                      "block on this network; until then only usd_cents");
    BOOST_CHECK_EQUAL(g.Call("createissuedtoken", {"gold_mg", "GOLDA", GU_ETH, GU_ETH2, "tether"}),
                      "gold_mg tokens are retired under Gold B; kind must be usd_cents");
    BOOST_CHECK_EQUAL(g.Call("createissuedtoken", {"usd_cents", "USDA", GU_ETH, GU_ETH2, "tether"}, &r), "");
    const CTransactionRef txCreate = g.Tx(find_value(r, "token_id"));
    BOOST_CHECK_EQUAL(txCreate->nIssuedOp, ISSUED_OP_CREATE);
    BOOST_CHECK_EQUAL(g.Shape(txCreate), "");

    const CPubKey issuer = g.NewKey();
    const CIssuedToken usd = g.Token(ISSUED_KIND_USD_CENTS, ISSUED_BURN_ETHEREUM, ISSUED_BURN_MIN_UNITS, issuer, &issuer);
    g.TokenCoin(usd.tokenID, 5000);
    BOOST_CHECK_EQUAL(g.Call("burnissued", {usd.tokenID.GetHex(), 2000, GU_ETH}, &r), "");
    BOOST_CHECK_EQUAL(g.Tx(r)->nIssuedOp, ISSUED_OP_BURN);
    BOOST_CHECK_EQUAL(g.Shape(g.Tx(r)), "");

    BOOST_CHECK_EQUAL(g.Call("burnissuedoffchain", {usd.tokenID.GetHex(), 2000, "at the counter"}),
                      "Off-FreeBank burns (BURN_V2) need the gold and USD switch, which is not on at the next block on this network");
    const std::string NOT_YET_ROTATE = "Key rotation needs the gold and USD switch, which is not on at the next block on this network";
    BOOST_CHECK_EQUAL(g.Call("rotateissuerkey", {usd.tokenID.GetHex()}), NOT_YET_ROTATE);
    BOOST_CHECK_EQUAL(g.Call("rotatefreezekey", {usd.tokenID.GetHex(), ""}), NOT_YET_ROTATE);
    // No house is needed to see these two refused: the switch comes first.
    BOOST_CHECK_EQUAL(g.Call("addchartertoken", {77, 0, usd.tokenID.GetHex(), 0, 0, 0, "no"}),
                      "A FreeBank token in a charter (chain_id 0) needs the gold and USD switch, which is not on at the next "
                      "block on this network");
}

// createissuedtoken from the switch: CREATE_V2 from the options, signed by a new issuer key; the old form refused.
BOOST_AUTO_TEST_CASE(gu_wallet_create_v2)
{
    GuSwitch sw(0);
    GuWallet g(pwalletMain.get());
    UniValue r;
    BOOST_CHECK_EQUAL(g.Call("createissuedtoken", {"usd_cents", "USDA", GU_ETH, GU_ETH2, "tether"}),
                      "From the gold and USD switch a token is created with kind gold, usd or general and an options object "
                      "(CREATE_V2); consensus refuses the usd_cents form");
    BOOST_CHECK_EQUAL(g.Call("createissuedtoken", {"gold_mg", "GOLDA", GU_ETH, GU_ETH2, "tether"}),
                      "kind must be gold, usd or general");

    // Gold, off FreeBank, options as bitcoin-cli passes them (a string), a wallet freeze key, both burn forms.
    BOOST_CHECK_EQUAL(g.Call("createissuedtoken", {"gold", "GOLDA", "{\"backing\":\"offchain\",\"backing_statement\":"
                             "\"Vault 7, Zurich, held by Example AG\",\"burn_forms\":[\"offchain\",\"ethereum\"],"
                             "\"burn_min\":500,\"freeze_key\":true,\"upstream\":\"example-ag\"}"}, &r), "");
    {
        const CTransactionRef tx = g.Tx(find_value(r, "token_id"));
        BOOST_CHECK_EQUAL(tx->nVersion, TRANSACTION_TOKEN_VERSION);
        BOOST_CHECK_EQUAL(tx->nIssuedOp, ISSUED_OP_CREATE_V2);
        BOOST_CHECK_EQUAL(g.Shape(tx), "");
        const IssuedCreateV2 c = GuDecode<IssuedCreateV2>(tx->vchIssuedPayload);
        BOOST_CHECK_EQUAL(c.nVersion, ISSUED_CREATE_V2_VERSION);
        BOOST_CHECK_EQUAL(c.nKind, ISSUED_KIND_GOLD_MG);
        BOOST_CHECK_EQUAL(c.strTicker, "GOLDA");
        BOOST_CHECK(c.strUnitName.empty() && c.nDecimals == 0);
        BOOST_CHECK_EQUAL(c.nBackingForm, ISSUED_BACKING_OFFCHAIN);
        BOOST_CHECK_EQUAL(c.strBackingStatement, "Vault 7, Zurich, held by Example AG");
        BOOST_CHECK(c.vchBackingContract.empty() && c.vchBackingAddress.empty());
        BOOST_CHECK_EQUAL(c.nBurnForms, ISSUED_BURN_FORMS_ALL);
        BOOST_CHECK_EQUAL(c.nBurnMinUnits, 500U);
        BOOST_CHECK_EQUAL(c.strUpstream, "example-ag");
        BOOST_CHECK_EQUAL(c.nIssuerHouseID, 0U);
        BOOST_CHECK_EQUAL(HexStr(c.vchIssuerKey), find_value(r, "issuer_key").get_str());
        BOOST_CHECK_EQUAL(HexStr(c.vchFreezeKey), find_value(r, "freeze_key").get_str());
        BOOST_CHECK(!c.vchFreezeKey.empty() && c.vchFreezeKey != c.vchIssuerKey);
        BOOST_CHECK(FbVerifyStrict(CPubKey(c.vchIssuerKey), IssuedSigHash(*tx), c.vchIssuerSig));
        BOOST_CHECK(FbVerifyStrict(CPubKey(c.vchFreezeKey), IssuedSigHash(*tx), c.vchFreezeKeySig));   // D-2026-12-24-1
        CKey k;
        BOOST_CHECK(g.w->GetKey(CPubKey(c.vchIssuerKey).GetID(), k));
        BOOST_CHECK(g.w->GetKey(CPubKey(c.vchFreezeKey).GetID(), k));
        // The creation fee is burnt.
        const CAmount nFeeBurn = Params().GetConsensus().GramAt(1).nCreateFeeSats;
        BOOST_CHECK(nFeeBurn > 0);
        BOOST_CHECK(std::any_of(tx->vout.begin(), tx->vout.end(), [&](const CTxOut& o) {
            return o.scriptPubKey == CreationBurnScript() && o.nValue == nFeeBurn;
        }));
    }
    // General, Ethereum backing, an outside freeze key, decimals, defaults for the burn forms and minimum; the fee by
    // position.
    const CPubKey freezeOut = g.NewKey();
    UniValue opts(UniValue::VOBJ);
    opts.pushKV("backing", "ethereum");
    opts.pushKV("backing_contract", GU_ETH);
    opts.pushKV("backing_address", GU_ETH2);
    opts.pushKV("unit_name", "troy oz");
    opts.pushKV("decimals", 3);
    opts.pushKV("freeze_key", GuHexOf(freezeOut));
    opts.pushKV("upstream", "silver-co");
    BOOST_CHECK_EQUAL(g.Call("createissuedtoken", {"general", "SLVR", opts, "0.002"}, &r), "");
    {
        const CTransactionRef tx = g.Tx(find_value(r, "token_id"));
        BOOST_CHECK_EQUAL(g.Shape(tx), "");
        const IssuedCreateV2 c = GuDecode<IssuedCreateV2>(tx->vchIssuedPayload);
        BOOST_CHECK_EQUAL(c.nKind, ISSUED_KIND_GENERAL);
        BOOST_CHECK_EQUAL(c.strUnitName, "troy oz");
        BOOST_CHECK_EQUAL(c.nDecimals, 3);
        BOOST_CHECK_EQUAL(c.nBackingForm, ISSUED_BACKING_ETHEREUM);
        BOOST_CHECK_EQUAL(HexStr(c.vchBackingContract), GU_ETH.substr(2));
        BOOST_CHECK_EQUAL(HexStr(c.vchBackingAddress), GU_ETH2.substr(2));
        BOOST_CHECK(c.strBackingStatement.empty());
        BOOST_CHECK_EQUAL(c.nBurnForms, ISSUED_BURN_ETHEREUM);   // the backing's form
        BOOST_CHECK_EQUAL(c.nBurnMinUnits, 1U);                  // the general kind's floor
        BOOST_CHECK(CPubKey(c.vchFreezeKey) == freezeOut);
        BOOST_CHECK(FbVerifyStrict(CPubKey(c.vchIssuerKey), IssuedSigHash(*tx), c.vchIssuerSig));
        BOOST_CHECK(FbVerifyStrict(freezeOut, IssuedSigHash(*tx), c.vchFreezeKeySig));   // a given key this wallet holds
    }
    {   // A freeze key this wallet doesn't hold can't sign the creation (D-2026-12-24-1): refused before sending.
        CKey keyOther;
        keyOther.MakeNewKey(true);
        UniValue o2(UniValue::VOBJ);
        o2.pushKV("backing", "ethereum");
        o2.pushKV("backing_contract", GU_ETH);
        o2.pushKV("backing_address", GU_ETH2);
        o2.pushKV("unit_name", "troy oz");
        o2.pushKV("freeze_key", GuHexOf(keyOther.GetPubKey()));
        o2.pushKV("upstream", "silver-co");
        BOOST_CHECK_EQUAL(g.Call("createissuedtoken", {"general", "SLVR", o2, "0.002"}),
                          "A freeze key signs the creation that names it, and this wallet doesn't hold that key (use "
                          "freeze_key true for a new key of this wallet, or cosign for its holder to sign with signissuedop)");
    }
    // USD off FreeBank, no freeze key; the fee by name (it lands at the usd_cents form's place).
    opts = UniValue(UniValue::VOBJ);
    opts.pushKV("backing", "offchain");
    opts.pushKV("backing_statement", "Account 1234 at Example Bank, held by Example Trust");
    opts.pushKV("upstream", "example-trust");
    BOOST_CHECK_EQUAL(g.Call("createissuedtoken", {"usd", "USDX", opts, NullUniValue, NullUniValue, NullUniValue, "0.002"}, &r), "");
    {
        const IssuedCreateV2 c = GuDecode<IssuedCreateV2>(g.Tx(find_value(r, "token_id"))->vchIssuedPayload);
        BOOST_CHECK_EQUAL(c.nKind, ISSUED_KIND_USD_CENTS);
        BOOST_CHECK_EQUAL(c.nBurnForms, ISSUED_BURN_OFFCHAIN);
        BOOST_CHECK_EQUAL(c.nBurnMinUnits, ISSUED_BURN_MIN_UNITS);
        BOOST_CHECK(c.vchFreezeKey.empty());
        BOOST_CHECK_EQUAL(find_value(r, "freeze_key").get_str(), "");
    }

    // Refusals, each before anything is built.
    const auto refused = [&](const std::string& strKind, const std::string& strOptions) {
        return g.Call("createissuedtoken", {strKind, "GOLDA", strOptions});
    };
    const std::string OFF = "\"backing\":\"offchain\",\"backing_statement\":\"Vault 7\",\"upstream\":\"ex\"";
    BOOST_CHECK_EQUAL(refused("gold", "{" + OFF + "}"), "");   // the base the cases below change
    BOOST_CHECK_EQUAL(refused("gold", "[1]"), "options must be a JSON object");
    BOOST_CHECK_EQUAL(refused("gold", "{\"backing_statement\":\"Vault 7\",\"upstream\":\"ex\"}"),
                      "backing must be \"ethereum\" or \"offchain\"");
    BOOST_CHECK_EQUAL(refused("gold", "{" + OFF + ",\"burn_minimum\":500}"), "Unknown option: burn_minimum");
    BOOST_CHECK_EQUAL(refused("gold", "{" + OFF + ",\"unit_name\":\"g\"}"),
                      "unit_name and decimals are for general tokens: gold counts mg and usd counts cents");
    BOOST_CHECK_EQUAL(refused("usd", "{" + OFF + ",\"decimals\":2}"),
                      "unit_name and decimals are for general tokens: gold counts mg and usd counts cents");
    const std::string NEED_UNIT = "A general token needs unit_name: 1-12 printable ASCII characters, no space at either end";
    BOOST_CHECK_EQUAL(refused("general", "{" + OFF + "}"), NEED_UNIT);
    BOOST_CHECK_EQUAL(refused("general", "{" + OFF + ",\"unit_name\":\"oz \"}"), NEED_UNIT);
    BOOST_CHECK_EQUAL(refused("general", "{" + OFF + ",\"unit_name\":\"" + std::string(13, 'u') + "\"}"), NEED_UNIT);
    BOOST_CHECK_EQUAL(refused("general", "{" + OFF + ",\"unit_name\":\"oz\",\"decimals\":9}"), "decimals 0-8");
    BOOST_CHECK_EQUAL(refused("general", "{" + OFF + ",\"unit_name\":\"" + std::string(12, 'u') + "\",\"decimals\":8}"), "");
    BOOST_CHECK_EQUAL(refused("gold", "{" + OFF + ",\"backing_contract\":\"" + GU_ETH + "\"}"),
                      "Off-FreeBank backing takes backing_statement, and no backing_contract or backing_address");
    const std::string BAD_STATEMENT = "backing_statement: where and by whom the asset is held, 1-64 printable ASCII "
                                      "characters, no space at either end";
    BOOST_CHECK_EQUAL(refused("gold", "{\"backing\":\"offchain\",\"upstream\":\"ex\"}"), BAD_STATEMENT);
    BOOST_CHECK_EQUAL(refused("gold", "{\"backing\":\"offchain\",\"backing_statement\":\"" + std::string(65, 's') +
                              "\",\"upstream\":\"ex\"}"), BAD_STATEMENT);
    BOOST_CHECK_EQUAL(refused("gold", "{\"backing\":\"offchain\",\"backing_statement\":\"" + std::string(64, 's') +
                              "\",\"upstream\":\"ex\"}"), "");
    BOOST_CHECK_EQUAL(refused("gold", "{\"backing\":\"offchain\",\"backing_statement\":\"Vault\\n7\",\"upstream\":\"ex\"}"),
                      BAD_STATEMENT);
    BOOST_CHECK_EQUAL(refused("gold", "{\"backing\":\"ethereum\",\"backing_contract\":\"" + GU_ETH + "\",\"upstream\":\"ex\"}"),
                      "Ethereum backing takes backing_contract and backing_address, and no backing_statement");
    const std::string BAD_FORMS = "burn_forms must be a non-empty list of \"ethereum\" and \"offchain\"";
    BOOST_CHECK_EQUAL(refused("gold", "{" + OFF + ",\"burn_forms\":[]}"), BAD_FORMS);
    BOOST_CHECK_EQUAL(refused("gold", "{" + OFF + ",\"burn_forms\":[\"paypal\"]}"), BAD_FORMS);
    BOOST_CHECK_EQUAL(refused("gold", "{" + OFF + ",\"burn_forms\":\"offchain\"}"), BAD_FORMS);
    BOOST_CHECK_EQUAL(refused("gold", "{" + OFF + ",\"burn_min\":99}"), "burn_min must be at least 100 units (this kind's floor)");
    BOOST_CHECK_EQUAL(refused("gold", "{" + OFF + ",\"burn_min\":100}"), "");
    BOOST_CHECK_EQUAL(refused("gold", "{" + OFF + ",\"burn_min\":" + std::to_string(MAX_MONEY) + "}"), "");
    BOOST_CHECK_EQUAL(refused("gold", "{" + OFF + ",\"burn_min\":" + std::to_string(MAX_MONEY + 1) + "}"),
                      "burn_min must be at most 2100000000000000 units");
    BOOST_CHECK_EQUAL(refused("usd", "{" + OFF + ",\"burn_min\":999}"), "burn_min must be at least 1000 units (this kind's floor)");
    BOOST_CHECK_EQUAL(refused("general", "{" + OFF + ",\"unit_name\":\"oz\",\"burn_min\":0}"),
                      "burn_min must be at least 1 units (this kind's floor)");
    BOOST_CHECK_EQUAL(refused("gold", "{" + OFF + ",\"freeze_key\":\"02aa\"}"),
                      "freeze_key must be a compressed public key (33 bytes of hex)");
    BOOST_CHECK_EQUAL(refused("gold", "{" + OFF + ",\"freeze_key\":5}"), "freeze_key must be true, false or a compressed public key");
    BOOST_CHECK_EQUAL(refused("gold", "{\"backing\":\"offchain\",\"backing_statement\":\"Vault 7\"}"),
                      "upstream is required: the company behind the token, 1-32 of a-z, 0-9, '-'");
    BOOST_CHECK_EQUAL(refused("gold", "{\"backing\":\"offchain\",\"backing_statement\":\"Vault 7\",\"upstream\":\"Ex\"}"),
                      "upstream is required: the company behind the token, 1-32 of a-z, 0-9, '-'");
    BOOST_CHECK_EQUAL(g.Call("createissuedtoken", {"gold", "golda", "{" + OFF + "}"}), "ticker must be 1-12 characters, A-Z and 0-9");
    BOOST_CHECK_EQUAL(g.Call("createissuedtoken", {"gold", "GOLDA", "{" + OFF + "}", NullUniValue, "x"}),
                      "Kinds gold, usd and general take kind, ticker, options and fee");
}

// burnissued (Ethereum) and burnissuedoffchain from the switch: BURN_V2, the token's forms and minimum, the reference.
BOOST_AUTO_TEST_CASE(gu_wallet_burns)
{
    GuSwitch sw(0);
    GuWallet g(pwalletMain.get());
    UniValue r;
    const CPubKey issuer = g.NewKey();
    const CIssuedToken gold = g.Token(ISSUED_KIND_GOLD_MG, ISSUED_BURN_FORMS_ALL, 100, issuer, nullptr);
    const CIssuedToken ethOnly = g.Token(ISSUED_KIND_USD_CENTS, ISSUED_BURN_ETHEREUM, ISSUED_BURN_MIN_UNITS, issuer, nullptr);
    const CIssuedToken offOnly = g.Token(ISSUED_KIND_GENERAL, ISSUED_BURN_OFFCHAIN, 1, issuer, nullptr);
    const CIssuedToken frz = g.Token(ISSUED_KIND_GOLD_MG, ISSUED_BURN_FORMS_ALL, 100, issuer, &issuer);
    for (int i = 0; i < 10; i++)
        g.TokenCoin(gold.tokenID, 5000);
    g.TokenCoin(ethOnly.tokenID, 5000);
    g.TokenCoin(offOnly.tokenID, 50);
    g.TokenCoin(frz.tokenID, 5000, 4850);   // 150 units free to burn

    // Ethereum form.
    BOOST_CHECK_EQUAL(g.Call("burnissued", {gold.tokenID.GetHex(), 200, GU_ETH}, &r), "");
    {
        const CTransactionRef tx = g.Tx(r);
        BOOST_CHECK_EQUAL(tx->nIssuedOp, ISSUED_OP_BURN_V2);
        BOOST_CHECK_EQUAL(g.Shape(tx), "");
        const IssuedBurnV2 b = GuDecode<IssuedBurnV2>(tx->vchIssuedPayload);
        BOOST_CHECK(b.tokenID == gold.tokenID);
        BOOST_CHECK_EQUAL(b.nUnits, 200U);
        BOOST_CHECK_EQUAL(b.nForm, ISSUED_BURN_ETHEREUM);
        BOOST_CHECK_EQUAL(HexStr(b.vchDest), GU_ETH.substr(2));
        BOOST_REQUIRE_EQUAL(tx->vIssuedOut.size(), 1U);   // the change
        BOOST_CHECK_EQUAL(tx->vIssuedOut[0].nUnits, 4800U);
        BOOST_CHECK_EQUAL(tx->vIssuedOut[0].nFrozen, 0U);
    }
    // Frozen units are never burnt: the change keeps them all.
    BOOST_CHECK_EQUAL(g.Call("burnissued", {frz.tokenID.GetHex(), 151, GU_ETH}), "Insufficient unfrozen token units");
    BOOST_CHECK_EQUAL(g.Call("burnissued", {frz.tokenID.GetHex(), 150, GU_ETH}, &r), "");
    {
        const CTransactionRef tx = g.Tx(r);
        BOOST_CHECK_EQUAL(g.Shape(tx), "");
        BOOST_REQUIRE_EQUAL(tx->vIssuedOut.size(), 1U);
        BOOST_CHECK_EQUAL(tx->vIssuedOut[0].nUnits, 4850U);
        BOOST_CHECK_EQUAL(tx->vIssuedOut[0].nFrozen, 4850U);
    }
    BOOST_CHECK_EQUAL(g.Call("burnissued", {offOnly.tokenID.GetHex(), 10, GU_ETH}),
                      "This token's issuer doesn't redeem on Ethereum (getissuedtoken burn_forms): use burnissuedoffchain");
    BOOST_CHECK_EQUAL(g.Call("burnissued", {gold.tokenID.GetHex(), 99, GU_ETH}), "Below this token's burn minimum: at least 100 units");
    BOOST_CHECK_EQUAL(g.Call("burnissued", {gold.tokenID.GetHex(), 100, GU_ETH}, &r), "");   // the minimum itself
    BOOST_CHECK_EQUAL(g.Call("burnissued", {uint256S("abcd").GetHex(), 100, GU_ETH}), "Unknown token");
    const CIssuedToken lp = g.Token(ISSUED_KIND_POOL_LP, 0, 0, issuer, nullptr);
    BOOST_CHECK_EQUAL(g.Call("burnissued", {lp.tokenID.GetHex(), 100, GU_ETH}),
                      "LP shares can't be burned; take your share out of the pool with a remove instead");
    BOOST_CHECK_EQUAL(g.Call("burnissued", {gold.tokenID.GetHex(), 100, "0x0000000000000000000000000000000000000000"}),
                      "The burn's destination can't be all zero (nobody could be paid)");

    // Off FreeBank: refused for a token whose issuer takes Ethereum only.
    BOOST_CHECK_EQUAL(g.Call("burnissuedoffchain", {ethOnly.tokenID.GetHex(), 1000, "at the counter"}),
                      "This token's issuer doesn't redeem off FreeBank (getissuedtoken burn_forms): use burnissued with an "
                      "Ethereum address");
    const std::string NONE_MATCHES = "None of this wallet's HD seeds makes this burn's hash with this ref: check ref's exact "
                                     "bytes; a burn made by a wallet with no seed has a random salt, given only when it was made";
    // A wallet with no HD seed: a random salt, returned with the warning; nothing can make it again.
    BOOST_CHECK(!g.w->IsHDEnabled());
    BOOST_CHECK_EQUAL(g.Call("burnissuedoffchain", {gold.tokenID.GetHex(), 100, "at the counter"}, &r), "");
    const uint256 txidRandom = uint256S(find_value(r, "txid").get_str());
    const std::string strSaltRandom = find_value(r, "salt").get_str();
    {
        const std::vector<unsigned char> vchSaltR = ParseHex(find_value(r, "salt").get_str());
        BOOST_CHECK_EQUAL(vchSaltR.size(), 16U);
        BOOST_CHECK_EQUAL(find_value(r, "hash").get_str(), HexStr(BurnReferenceHash(vchSaltR, "at the counter")));
        BOOST_CHECK_EQUAL(find_value(r, "ref").get_str(), "at the counter");
        BOOST_CHECK_EQUAL(find_value(r, "salt_from_seed").get_bool(), false);
        BOOST_CHECK_EQUAL(find_value(r, "warning").get_str(),
                          "Keep this salt: it can't be recovered (this wallet has no HD seed to make it again)");
        const CTransactionRef tx = g.Tx(txidRandom);
        BOOST_CHECK_EQUAL(g.Shape(tx), "");
        const IssuedBurnV2 b = GuDecode<IssuedBurnV2>(tx->vchIssuedPayload);
        BOOST_CHECK_EQUAL(b.nForm, ISSUED_BURN_OFFCHAIN);
        BOOST_CHECK_EQUAL(HexStr(b.vchDest), find_value(r, "hash").get_str());
    }
    BOOST_CHECK_EQUAL(g.Call("burnissuedoffchain", {gold.tokenID.GetHex(), 100, "at the counter"}, &r), "");
    BOOST_CHECK(find_value(r, "salt").get_str() != strSaltRandom);   // a fresh random salt each time
    BOOST_CHECK_EQUAL(g.Call("getburnreference", {txidRandom.GetHex(), "at the counter"}), NONE_MATCHES);

    // With an HD seed the salt is the seed's, made from the burn's actual first input.
    {
        LOCK(g.w->cs_wallet);
        g.w->SetMinVersion(FEATURE_HD);
        BOOST_REQUIRE(g.w->SetHDMasterKey(g.w->DeriveNewSeed(FixedSeedKey(0x11))));
    }
    const auto seeded = [&](const UniValue& res, const CKey& seed, const std::string& strRef, uint64_t nUnits) {
        const CTransactionRef tx = g.Tx(find_value(res, "txid"));
        BOOST_CHECK_EQUAL(g.Shape(tx), "");
        std::vector<unsigned char> vchSalt, vchHash;
        DeriveBurnReference(seed, gold.tokenID, tx->vin.at(0).prevout, nUnits, strRef, vchSalt, vchHash);
        BOOST_CHECK_EQUAL(find_value(res, "salt").get_str(), HexStr(vchSalt));
        BOOST_CHECK_EQUAL(find_value(res, "hash").get_str(), HexStr(vchHash));
        BOOST_CHECK_EQUAL(find_value(res, "salt_from_seed").get_bool(), true);
        BOOST_CHECK(find_value(res, "warning").isNull());
        BOOST_CHECK(GuDecode<IssuedBurnV2>(tx->vchIssuedPayload).vchDest == vchHash);
        return vchHash;
    };
    BOOST_CHECK_EQUAL(g.Call("burnissuedoffchain", {gold.tokenID.GetHex(), 1000, "INV-2026-0001"}, &r), "");
    const uint256 txidA = uint256S(find_value(r, "txid").get_str());
    const std::vector<unsigned char> vchHash = seeded(r, FixedSeedKey(0x11), "INV-2026-0001", 1000);
    // The same units to the same ref again: another first input, so another salt and hash (the two don't link).
    UniValue r2;
    BOOST_CHECK_EQUAL(g.Call("burnissuedoffchain", {gold.tokenID.GetHex(), 1000, "INV-2026-0001"}, &r2), "");
    BOOST_CHECK(seeded(r2, FixedSeedKey(0x11), "INV-2026-0001", 1000) != vchHash);
    BOOST_CHECK(find_value(r2, "salt").get_str() != find_value(r, "salt").get_str());

    // getburnreference makes them again from the burn; a wrong ref, another kind of transaction, an unknown one.
    BOOST_CHECK_EQUAL(g.Call("getburnreference", {txidA.GetHex(), "INV-2026-0001"}, &r2), "");
    BOOST_CHECK_EQUAL(find_value(r2, "salt").get_str(), find_value(r, "salt").get_str());
    BOOST_CHECK_EQUAL(find_value(r2, "hash").get_str(), HexStr(vchHash));
    BOOST_CHECK_EQUAL(g.Call("getburnreference", {txidA.GetHex(), "INV-2026-0001 "}), NONE_MATCHES);
    BOOST_CHECK_EQUAL(g.Call("getburnreference", {txidA.GetHex(), "INV-2026-0002"}), NONE_MATCHES);
    BOOST_CHECK_EQUAL(g.Call("burnissued", {gold.tokenID.GetHex(), 100, GU_ETH2}, &r2), "");
    BOOST_CHECK_EQUAL(g.Call("getburnreference", {r2.get_str(), "INV-2026-0001"}),
                      "Not an off-FreeBank burn (BURN_V2 in the off-FreeBank form)");
    BOOST_CHECK_EQUAL(g.Call("getburnreference", {uint256S("abcd").GetHex(), "INV-2026-0001"}), "Not a transaction of this wallet");
    BOOST_CHECK_EQUAL(g.Call("getburnreference", {txidA.GetHex(), std::string(65, 'r')}), "ref must be 1-64 bytes of text");

    // sethdseed replaces the seed: a burn made with the old one is still proven (its key and metadata stay), and a new
    // burn's salt comes from the new seed.
    {
        LOCK(g.w->cs_wallet);
        BOOST_REQUIRE(g.w->SetHDMasterKey(g.w->DeriveNewSeed(FixedSeedKey(0x22))));
    }
    BOOST_CHECK_EQUAL(g.Call("getburnreference", {txidA.GetHex(), "INV-2026-0001"}, &r2), "");
    BOOST_CHECK_EQUAL(find_value(r2, "hash").get_str(), HexStr(vchHash));
    const std::string strRef64(64, 'r');   // the longest ref
    BOOST_CHECK_EQUAL(g.Call("burnissuedoffchain", {gold.tokenID.GetHex(), 100, strRef64}, &r), "");
    const std::vector<unsigned char> vchHashB = seeded(r, FixedSeedKey(0x22), strRef64, 100);
    BOOST_CHECK_EQUAL(g.Call("getburnreference", {find_value(r, "txid").get_str(), strRef64}, &r2), "");
    BOOST_CHECK_EQUAL(find_value(r2, "hash").get_str(), HexStr(vchHashB));
    BOOST_CHECK_EQUAL(g.Call("getburnreference", {txidRandom.GetHex(), "at the counter"}), NONE_MATCHES);

    // An off-FreeBank-only token takes a burn of 1 unit (its floor).
    BOOST_CHECK_EQUAL(g.Call("burnissuedoffchain", {offOnly.tokenID.GetHex(), 1, "acct 9"}, &r), "");
    BOOST_CHECK_EQUAL(g.Call("burnissued", {ethOnly.tokenID.GetHex(), 1000, GU_ETH}, &r), "");

    BOOST_CHECK_EQUAL(g.Call("burnissuedoffchain", {gold.tokenID.GetHex(), 100, ""}), "ref must be 1-64 bytes of text");
    BOOST_CHECK_EQUAL(g.Call("burnissuedoffchain", {gold.tokenID.GetHex(), 100, std::string(65, 'r')}), "ref must be 1-64 bytes of text");
    BOOST_CHECK_EQUAL(g.Call("burnissuedoffchain", {gold.tokenID.GetHex(), 99, "x"}), "Below this token's burn minimum: at least 100 units");

    // listissuedburns: the queue as the chain keeps it.
    CIssuedToken queued = gold;
    queued.nBurnSeq = 2;
    g.PutToken(queued);
    g.Units([&](CUnitsView& v) {
        CIssuedBurn b0, b1;
        b0.nUnits = 200; b0.vchDest = ParseHex(GU_ETH.substr(2)); b0.nHeight = 5; b0.txid = uint256S("b0"); b0.nCumUnits = 200;
        b0.nForm = ISSUED_BURN_ETHEREUM;
        b1.nUnits = 1000; b1.vchDest = vchHash; b1.nHeight = 6; b1.txid = uint256S("b1"); b1.nCumUnits = 1200;
        b1.nForm = ISSUED_BURN_OFFCHAIN;
        v.Put(IssuedBurnKey(gold.tokenID, 0), b0);
        v.Put(IssuedBurnKey(gold.tokenID, 1), b1);
    });
    BOOST_CHECK_EQUAL(g.Call("listissuedburns", {gold.tokenID.GetHex()}, &r), "");
    BOOST_CHECK_EQUAL(find_value(r, "burns_queued").get_int(), 2);
    const UniValue& burns = find_value(r, "burns");
    BOOST_REQUIRE_EQUAL(burns.size(), 2U);
    BOOST_CHECK_EQUAL(find_value(burns[0], "form").get_str(), "ethereum");
    BOOST_CHECK_EQUAL(find_value(burns[0], "eth_address").get_str(), GU_ETH);
    BOOST_CHECK_EQUAL(find_value(burns[1], "form").get_str(), "offchain");
    BOOST_CHECK_EQUAL(find_value(burns[1], "ref_hash").get_str(), HexStr(vchHash));
    BOOST_CHECK_EQUAL(find_value(burns[1], "cum_units").get_int(), 1200);
    BOOST_CHECK_EQUAL(g.Call("listissuedburns", {gold.tokenID.GetHex(), 1, 5}, &r), "");
    BOOST_CHECK_EQUAL(find_value(r, "burns").size(), 1U);
    BOOST_CHECK_EQUAL(g.Call("listissuedburns", {gold.tokenID.GetHex(), 0, 0}), "from must be 0 or more and count 1-1000");
    BOOST_CHECK_EQUAL(g.Call("listissuedburns", {gold.tokenID.GetHex(), -1}), "from must be 0 or more and count 1-1000");
    BOOST_CHECK_EQUAL(g.Call("listissuedburns", {gold.tokenID.GetHex(), 0, 1001}), "from must be 0 or more and count 1-1000");
    BOOST_CHECK_EQUAL(g.Call("listissuedburns", {gold.tokenID.GetHex(), 0, 1000}), "");
    BOOST_CHECK_EQUAL(g.Call("listissuedburns", {uint256S("abcd").GetHex()}), "Unknown token");

    // getissuedtoken shows the token's gold and USD fields.
    BOOST_CHECK_EQUAL(g.Call("getissuedtoken", {gold.tokenID.GetHex()}, &r), "");
    BOOST_CHECK_EQUAL(find_value(r, "kind").get_str(), "gold_mg");
    BOOST_CHECK_EQUAL(find_value(r, "backing").get_str(), "offchain");
    BOOST_CHECK_EQUAL(find_value(r, "backing_statement").get_str(), "Vault 7, held by Example AG");
    BOOST_CHECK_EQUAL(find_value(r, "burn_forms").write(), "[\"ethereum\",\"offchain\"]");
    BOOST_CHECK_EQUAL(find_value(r, "burn_min_units").get_int(), 100);
    BOOST_CHECK_EQUAL(find_value(r, "frozen_units").get_int(), 0);
    BOOST_CHECK_EQUAL(g.Call("getissuedtoken", {offOnly.tokenID.GetHex()}, &r), "");
    BOOST_CHECK_EQUAL(find_value(r, "kind").get_str(), "general");
    BOOST_CHECK_EQUAL(find_value(r, "unit_name").get_str(), "oz");
    BOOST_CHECK_EQUAL(find_value(r, "burn_forms").write(), "[\"offchain\"]");
}

// rotateissuerkey and rotatefreezekey from the switch; MINT and FREEZE sign with the token's current keys after one.
BOOST_AUTO_TEST_CASE(gu_wallet_rotations)
{
    GuSwitch sw(0);
    GuWallet g(pwalletMain.get());
    UniValue r;
    const CPubKey issuer = g.NewKey(), freeze = g.NewKey();
    CKey keyStranger;
    keyStranger.MakeNewKey(true);
    const CPubKey stranger = keyStranger.GetPubKey();
    const CIssuedToken tok = g.Token(ISSUED_KIND_GOLD_MG, ISSUED_BURN_OFFCHAIN, 100, issuer, &freeze);

    // ROTATE_ISSUER to a new key of this wallet, signed by the current one.
    BOOST_CHECK_EQUAL(g.Call("rotateissuerkey", {tok.tokenID.GetHex()}, &r), "");
    {
        const CTransactionRef tx = g.Tx(find_value(r, "txid"));
        BOOST_CHECK_EQUAL(tx->nIssuedOp, ISSUED_OP_ROTATE_ISSUER);
        BOOST_CHECK(tx->vIssuedOut.empty());
        BOOST_CHECK_EQUAL(g.Shape(tx), "");
        const IssuedRotateIssuer x = GuDecode<IssuedRotateIssuer>(tx->vchIssuedPayload);
        BOOST_CHECK(x.tokenID == tok.tokenID);
        BOOST_CHECK_EQUAL(HexStr(x.vchNewKey), find_value(r, "issuer_key").get_str());
        BOOST_CHECK(x.vchNewKey != tok.vchIssuerKey);
        CKey k;
        BOOST_CHECK(g.w->GetKey(CPubKey(x.vchNewKey).GetID(), k));
        BOOST_CHECK(FbVerifyStrict(issuer, IssuedSigHash(*tx), x.vchIssuerSig));
        BOOST_CHECK(FbVerifyStrict(CPubKey(x.vchNewKey), IssuedSigHash(*tx), x.vchNewKeySig));   // D-2026-12-24-1
    }
    // To a key given: one this wallet holds signs; another holder's is refused before sending (D-2026-12-24-1: the new
    // key signs, and this wallet can't sign for it).
    const CPubKey given = g.NewKey();
    BOOST_CHECK_EQUAL(g.Call("rotateissuerkey", {tok.tokenID.GetHex(), GuHexOf(given), "0.002"}, &r), "");
    {
        const CTransactionRef tx = g.Tx(find_value(r, "txid"));
        const IssuedRotateIssuer x = GuDecode<IssuedRotateIssuer>(tx->vchIssuedPayload);
        BOOST_CHECK(CPubKey(x.vchNewKey) == given);
        BOOST_CHECK(FbVerifyStrict(given, IssuedSigHash(*tx), x.vchNewKeySig));
        BOOST_CHECK_EQUAL(g.Shape(tx), "");
    }
    BOOST_CHECK_EQUAL(g.Call("rotateissuerkey", {tok.tokenID.GetHex(), GuHexOf(stranger), "0.002"}),
                      "The new issuer key signs the change, and this wallet doesn't hold new_pubkey (leave it empty for a new "
                      "key of this wallet, or use cosign for its holder to sign with signissuedop)");
    BOOST_CHECK_EQUAL(g.Call("rotateissuerkey", {tok.tokenID.GetHex(), GuHexOf(issuer)}), "new_pubkey is already the token's issuer key");
    BOOST_CHECK_EQUAL(g.Call("rotateissuerkey", {tok.tokenID.GetHex(), "02aa"}), "new_pubkey must be a compressed public key (33 bytes of hex)");
    BOOST_CHECK_EQUAL(g.Call("rotateissuerkey", {uint256S("abcd").GetHex()}), "Unknown token");
    const CIssuedToken foreign = g.Token(ISSUED_KIND_USD_CENTS, ISSUED_BURN_OFFCHAIN, 1000, stranger, &freeze);
    BOOST_CHECK_EQUAL(g.Call("rotateissuerkey", {foreign.tokenID.GetHex()}), "This wallet doesn't hold the token's issuer key");
    CIssuedToken lp = g.Token(ISSUED_KIND_POOL_LP, 0, 0, issuer, nullptr);
    BOOST_CHECK_EQUAL(g.Call("rotateissuerkey", {lp.tokenID.GetHex()}), "A pool's LP shares have no keys");

    // ROTATE_FREEZE, signed by both current keys and the new one: to a new key, and a removal (no third signature).
    const CPubKey freezeNew = g.NewKey();
    BOOST_CHECK_EQUAL(g.Call("rotatefreezekey", {tok.tokenID.GetHex(), GuHexOf(stranger)}),
                      "The new freeze key signs the change, and this wallet doesn't hold new_pubkey (use cosign for its holder "
                      "to sign with signissuedop)");
    BOOST_CHECK_EQUAL(g.Call("rotatefreezekey", {tok.tokenID.GetHex(), GuHexOf(freezeNew)}, &r), "");
    {
        const CTransactionRef tx = g.Tx(find_value(r, "txid"));
        BOOST_CHECK_EQUAL(tx->nIssuedOp, ISSUED_OP_ROTATE_FREEZE);
        BOOST_CHECK_EQUAL(g.Shape(tx), "");
        const IssuedRotateFreeze x = GuDecode<IssuedRotateFreeze>(tx->vchIssuedPayload);
        BOOST_CHECK(CPubKey(x.vchNewKey) == freezeNew);
        BOOST_CHECK_EQUAL(find_value(r, "freeze_key").get_str(), GuHexOf(freezeNew));
        BOOST_CHECK(FbVerifyStrict(issuer, IssuedSigHash(*tx), x.vchIssuerSig));
        BOOST_CHECK(FbVerifyStrict(freeze, IssuedSigHash(*tx), x.vchFreezeSig));
        BOOST_CHECK(FbVerifyStrict(freezeNew, IssuedSigHash(*tx), x.vchNewKeySig));   // D-2026-12-24-1
    }
    BOOST_CHECK_EQUAL(g.Call("rotatefreezekey", {tok.tokenID.GetHex(), ""}, &r), "");
    BOOST_CHECK(GuDecode<IssuedRotateFreeze>(g.Tx(find_value(r, "txid"))->vchIssuedPayload).vchNewKey.empty());
    BOOST_CHECK(GuDecode<IssuedRotateFreeze>(g.Tx(find_value(r, "txid"))->vchIssuedPayload).vchNewKeySig.empty());
    BOOST_CHECK_EQUAL(find_value(r, "freeze_key").get_str(), "");
    BOOST_CHECK_EQUAL(g.Call("rotatefreezekey", {tok.tokenID.GetHex(), GuHexOf(freeze)}), "new_pubkey is already the token's freeze key");
    // A removal while units are frozen; a token with no freeze key; keys this wallet lacks.
    CIssuedToken frozen = tok;
    frozen.nFrozenUnits = 5;
    g.PutToken(frozen);
    BOOST_CHECK_EQUAL(g.Call("rotatefreezekey", {tok.tokenID.GetHex(), ""}),
                      "5 units of this token are frozen: unfreeze them before removing the freeze key (nobody could after)");
    BOOST_CHECK_EQUAL(g.Call("rotatefreezekey", {tok.tokenID.GetHex(), GuHexOf(freezeNew)}, &r), "");   // a change is fine
    const CIssuedToken noFreeze = g.Token(ISSUED_KIND_GOLD_MG, ISSUED_BURN_OFFCHAIN, 100, issuer, nullptr);
    BOOST_CHECK_EQUAL(g.Call("rotatefreezekey", {noFreeze.tokenID.GetHex(), GuHexOf(stranger)}),
                      "The token has no freeze key (one is declared when the token is created, or never)");
    BOOST_CHECK_EQUAL(g.Call("rotatefreezekey", {foreign.tokenID.GetHex(), ""}),
                      "A freeze-key change is signed by both the token's issuer key and its freeze key; this wallet doesn't "
                      "hold the issuer key");
    const CIssuedToken foreignFreeze = g.Token(ISSUED_KIND_GOLD_MG, ISSUED_BURN_OFFCHAIN, 100, issuer, &stranger);
    BOOST_CHECK_EQUAL(g.Call("rotatefreezekey", {foreignFreeze.tokenID.GetHex(), ""}),
                      "A freeze-key change is signed by both the token's issuer key and its freeze key; this wallet doesn't "
                      "hold the freeze key");
    const CIssuedToken neither = g.Token(ISSUED_KIND_GOLD_MG, ISSUED_BURN_OFFCHAIN, 100, stranger, &stranger);
    BOOST_CHECK_EQUAL(g.Call("rotatefreezekey", {neither.tokenID.GetHex(), ""}),
                      "A freeze-key change is signed by both the token's issuer key and its freeze key; this wallet doesn't "
                      "hold either");

    // After a rotation (the record names the new keys) MINT and FREEZE sign with them.
    const CPubKey issuer2 = g.NewKey(), freeze2 = g.NewKey();
    CIssuedToken rotated = tok;
    rotated.vchIssuerKey = ToByteVector(issuer2);
    rotated.vchFreezeKey = ToByteVector(freeze2);
    g.PutToken(rotated);
    BOOST_CHECK_EQUAL(g.Call("mintissued", {tok.tokenID.GetHex(), 1000, EncodeDestination(issuer.GetID())}, &r), "");
    {
        const CTransactionRef tx = g.Tx(r);
        BOOST_CHECK_EQUAL(tx->nIssuedOp, ISSUED_OP_MINT);
        BOOST_CHECK(FbVerifyStrict(issuer2, IssuedSigHash(*tx), GuDecode<IssuedMint>(tx->vchIssuedPayload).vchIssuerSig));
    }
    const COutPoint coin = g.TokenCoin(tok.tokenID, 500);
    UniValue coins(UniValue::VARR), e(UniValue::VOBJ);
    e.pushKV("txid", coin.hash.GetHex());
    e.pushKV("vout", (int)coin.n);
    e.pushKV("frozen", 100);
    coins.push_back(e);
    BOOST_CHECK_EQUAL(g.Call("freezeissued", {tok.tokenID.GetHex(), coins}, &r), "");
    {
        const CTransactionRef tx = g.Tx(r);
        BOOST_CHECK_EQUAL(tx->nIssuedOp, ISSUED_OP_FREEZE);
        BOOST_CHECK(FbVerifyStrict(freeze2, IssuedSigHash(*tx), GuDecode<IssuedFreeze>(tx->vchIssuedPayload).vchFreezeSig));
    }
}

// Co-signed token ops (D-2026-12-24-1): a new key another wallet holds signs through signissuedop, between the builder's
// cosign build and its finishissuedop. One wallet plays both parts: the outside key is imported after the build.
BOOST_AUTO_TEST_CASE(gu_wallet_cosign)
{
    GuSwitch sw(0);
    GuWallet g(pwalletMain.get());
    UniValue r, s;
    const CPubKey issuer = g.NewKey(), freeze = g.NewKey();
    CKey keyOut;
    keyOut.MakeNewKey(true);
    const CPubKey out = keyOut.GetPubKey();
    const CIssuedToken tok = g.Token(ISSUED_KIND_GOLD_MG, ISSUED_BURN_OFFCHAIN, 100, issuer, &freeze);
    const auto decode = [](const UniValue& v) {
        CMutableTransaction m;
        BOOST_REQUIRE(DecodeHexTx(m, find_value(v, "hex").get_str()));
        return m;
    };
    const auto locked = [&](const CMutableTransaction& m) {
        LOCK2(cs_main, g.w->cs_wallet);
        for (const CTxIn& in : m.vin)
            if (!g.w->IsLockedCoin(in.prevout.hash, in.prevout.n))
                return false;
        return true;
    };

    // The builder: cosign only for a key this wallet doesn't hold, and only with a key named.
    const CPubKey held = g.NewKey();
    BOOST_CHECK_EQUAL(g.Call("rotateissuerkey", {tok.tokenID.GetHex(), GuHexOf(held), "0.002", true}),
                      "This wallet holds new_pubkey, so the change needs no other signer: leave cosign out");
    BOOST_CHECK_EQUAL(g.Call("rotateissuerkey", {tok.tokenID.GetHex(), "", "0.002", true}),
                      "cosign needs new_pubkey: the key another wallet holds, whose holder signs");
    BOOST_CHECK_EQUAL(g.Call("rotatefreezekey", {tok.tokenID.GetHex(), "", "0.002", true}),
                      "A removal names no new key, so there is no one to co-sign: leave cosign out");

    // ROTATE_ISSUER to the outside key: unsigned inputs, locked; the issuer's signature in, the new key's empty.
    BOOST_CHECK_EQUAL(g.Call("rotateissuerkey", {tok.tokenID.GetHex(), GuHexOf(out), "0.002", true}, &r), "");
    BOOST_CHECK_EQUAL(find_value(r, "cosign_key").get_str(), GuHexOf(out));
    const CMutableTransaction built = decode(r);
    BOOST_CHECK_EQUAL(built.nIssuedOp, ISSUED_OP_ROTATE_ISSUER);
    for (const CTxIn& in : built.vin)
        BOOST_CHECK(in.scriptSig.empty());
    BOOST_CHECK(locked(built));
    {
        const IssuedRotateIssuer x = GuDecode<IssuedRotateIssuer>(built.vchIssuedPayload);
        BOOST_CHECK(CPubKey(x.vchNewKey) == out);
        BOOST_CHECK(x.vchNewKeySig.empty());
        BOOST_CHECK(FbVerifyStrict(issuer, IssuedSigHash(CTransaction(built)), x.vchIssuerSig));
    }
    // Not sent: finishing before the co-signature is refused, and so is a co-signer without the key.
    BOOST_CHECK_EQUAL(g.Call("finishissuedop", {find_value(r, "hex")}), "The second key hasn't signed yet (signissuedop)");
    BOOST_CHECK_EQUAL(g.Call("signissuedop", {find_value(r, "hex"), true}),
                      "This wallet doesn't hold the key the op names: its holder signs");
    {
        LOCK(g.w->cs_wallet);
        BOOST_REQUIRE(g.w->AddKeyPubKey(keyOut, out));   // now this wallet plays the co-signer
    }
    // A request the issuer didn't sign as it stands is refused before anything is signed.
    {
        CMutableTransaction bad = built;
        bad.vout[0].nValue -= 1;
        BOOST_CHECK_EQUAL(g.Call("signissuedop", {EncodeHexTx(CTransaction(bad))}),
                          "The op's other signatures don't verify (the current issuer key's) against the token as this node "
                          "sees it: the request is stale, or not from the token's key holders");
    }
    // Without approve: what it is, nothing signed.
    BOOST_CHECK_EQUAL(g.Call("signissuedop", {find_value(r, "hex")}, &s), "");
    BOOST_CHECK_EQUAL(find_value(s, "op").get_str(), "rotate_issuer");
    BOOST_CHECK_EQUAL(find_value(s, "role").get_str(), "issuer");
    BOOST_CHECK_EQUAL(find_value(s, "your_key").get_str(), GuHexOf(out));
    BOOST_CHECK_EQUAL(find_value(s, "token_id").get_str(), tok.tokenID.GetHex());
    BOOST_CHECK_EQUAL(find_value(s, "ticker").get_str(), "GUT");
    BOOST_CHECK_EQUAL(find_value(s, "issuer_key").get_str(), GuHexOf(issuer));
    BOOST_CHECK(!find_value(s, "signed").get_bool());
    BOOST_CHECK(find_value(s, "hex").isNull());
    // With approve: the co-signature over the same hash (every signature is left out of it).
    BOOST_CHECK_EQUAL(g.Call("signissuedop", {find_value(r, "hex"), true}, &s), "");
    BOOST_CHECK(find_value(s, "signed").get_bool());
    const CMutableTransaction cosigned = decode(s);
    BOOST_CHECK(IssuedSigHash(CTransaction(cosigned)) == IssuedSigHash(CTransaction(built)));
    BOOST_CHECK(FbVerifyStrict(out, IssuedSigHash(CTransaction(cosigned)),
                               GuDecode<IssuedRotateIssuer>(cosigned.vchIssuedPayload).vchNewKeySig));
    BOOST_CHECK_EQUAL(g.Call("signissuedop", {find_value(s, "hex"), true}), "The op already carries a signature for this key");
    // An output changed after the co-signature: the builder's own signature no longer verifies, so nothing is sent.
    {
        CMutableTransaction bad = cosigned;
        bad.vout[0].nValue -= 1;
        BOOST_CHECK_EQUAL(g.Call("finishissuedop", {EncodeHexTx(CTransaction(bad))}),
                          "The op's signatures don't verify (the current issuer key's): the transaction changed after it was "
                          "built, or the token's keys did; build it again");
    }
    // Finished: the inputs signed, both payload signatures verify, the inputs unlocked.
    BOOST_CHECK_EQUAL(g.Call("finishissuedop", {find_value(s, "hex")}, &r), "");
    {
        const CTransactionRef tx = g.Tx(find_value(r, "txid"));
        BOOST_CHECK_EQUAL(g.Shape(tx), "");
        for (const CTxIn& in : tx->vin)
            BOOST_CHECK(!in.scriptSig.empty());
        const IssuedRotateIssuer x = GuDecode<IssuedRotateIssuer>(tx->vchIssuedPayload);
        BOOST_CHECK(FbVerifyStrict(issuer, IssuedSigHash(*tx), x.vchIssuerSig));
        BOOST_CHECK(FbVerifyStrict(out, IssuedSigHash(*tx), x.vchNewKeySig));
        BOOST_CHECK(!locked(CMutableTransaction(*tx)));
    }

    // ROTATE_FREEZE to another outside key: the description names the freeze role and the current freeze key.
    CKey keyOut2;
    keyOut2.MakeNewKey(true);
    const CPubKey out2 = keyOut2.GetPubKey();
    BOOST_CHECK_EQUAL(g.Call("rotatefreezekey", {tok.tokenID.GetHex(), GuHexOf(out2), "0.002", true}, &r), "");
    {
        LOCK(g.w->cs_wallet);
        BOOST_REQUIRE(g.w->AddKeyPubKey(keyOut2, out2));
    }
    BOOST_CHECK_EQUAL(g.Call("signissuedop", {find_value(r, "hex"), true}, &s), "");
    BOOST_CHECK_EQUAL(find_value(s, "role").get_str(), "freeze");
    BOOST_CHECK_EQUAL(find_value(s, "freeze_key").get_str(), GuHexOf(freeze));
    BOOST_CHECK_EQUAL(g.Call("finishissuedop", {find_value(s, "hex")}, &r), "");
    {
        const CTransactionRef tx = g.Tx(find_value(r, "txid"));
        const IssuedRotateFreeze x = GuDecode<IssuedRotateFreeze>(tx->vchIssuedPayload);
        BOOST_CHECK(FbVerifyStrict(issuer, IssuedSigHash(*tx), x.vchIssuerSig));
        BOOST_CHECK(FbVerifyStrict(freeze, IssuedSigHash(*tx), x.vchFreezeSig));
        BOOST_CHECK(FbVerifyStrict(out2, IssuedSigHash(*tx), x.vchNewKeySig));
    }

    // CREATE_V2 naming an outside freeze key: the creation's token id is the finished transaction's id.
    CKey keyOut3;
    keyOut3.MakeNewKey(true);
    const CPubKey out3 = keyOut3.GetPubKey();
    UniValue opts(UniValue::VOBJ);
    opts.pushKV("backing", "offchain");
    opts.pushKV("backing_statement", "Vault 9, held by Example AG");
    opts.pushKV("freeze_key", GuHexOf(out3));
    opts.pushKV("cosign", true);
    opts.pushKV("upstream", "example");
    BOOST_CHECK_EQUAL(g.Call("createissuedtoken", {"gold", "GCOS", opts, "0.002"}, &r), "");
    BOOST_CHECK_EQUAL(find_value(r, "freeze_key").get_str(), GuHexOf(out3));
    BOOST_CHECK(find_value(r, "token_id").isNull());
    {
        LOCK(g.w->cs_wallet);
        BOOST_REQUIRE(g.w->AddKeyPubKey(keyOut3, out3));
    }
    BOOST_CHECK_EQUAL(g.Call("signissuedop", {find_value(r, "hex"), true}, &s), "");
    BOOST_CHECK_EQUAL(find_value(s, "op").get_str(), "create");
    BOOST_CHECK_EQUAL(find_value(s, "ticker").get_str(), "GCOS");
    BOOST_CHECK_EQUAL(find_value(s, "backing_statement").get_str(), "Vault 9, held by Example AG");
    BOOST_CHECK_EQUAL(g.Call("finishissuedop", {find_value(s, "hex")}, &r), "");
    BOOST_CHECK_EQUAL(find_value(r, "token_id").get_str(), find_value(r, "txid").get_str());
    {
        const CTransactionRef tx = g.Tx(find_value(r, "txid"));
        BOOST_CHECK_EQUAL(g.Shape(tx), "");
        const IssuedCreateV2 c = GuDecode<IssuedCreateV2>(tx->vchIssuedPayload);
        BOOST_CHECK(FbVerifyStrict(CPubKey(c.vchIssuerKey), IssuedSigHash(*tx), c.vchIssuerSig));
        BOOST_CHECK(FbVerifyStrict(out3, IssuedSigHash(*tx), c.vchFreezeKeySig));
    }
    // cosign with a freeze key this wallet holds (or none) is refused; so is a transaction that isn't such an op.
    BOOST_CHECK_EQUAL(g.Call("createissuedtoken", {"gold", "GCOT", opts, "0.002"}),
                      "cosign is for a freeze key held by another wallet; this creation needs no other signer");
    CMutableTransaction plain;
    plain.vin.push_back(CTxIn(COutPoint(uint256S("01"), 0)));
    plain.vout.push_back(CTxOut(COIN, CScript() << OP_TRUE));
    BOOST_CHECK_EQUAL(g.Call("signissuedop", {EncodeHexTx(CTransaction(plain))}),
                      "Not a token creation or key rotation (the ops a second key signs)");
}

// posthouserate with a USD rate, a native charter entry, and how gethousecharter and gethousecapital show them.
BOOST_AUTO_TEST_CASE(gu_wallet_house)
{
    GuSwitch sw(0);
    GuWallet g(pwalletMain.get());
    UniValue r;
    const CPubKey partner = g.NewKey(), rateKey = g.NewKey();
    CHouse house;
    house.nHouseID = 77;
    house.houseID = ArithToUint256(arith_uint256(0x770077));
    house.nTier = HOUSE_TIER_MULTI_PARTNER;
    house.nThresholdM = 1;
    house.strClassID = "gu77";
    house.nDenomMgGold = 1000;
    house.status = HOUSE_STATUS_OPEN;
    house.nRegisteredHeight = 1;
    HousePartner hp;
    hp.vchPubKey = ToByteVector(partner);
    hp.amountPledge = COIN;
    house.vPartner.Add(hp);
    {
        LOCK(cs_main);
        BOOST_REQUIRE(sidedb_test::WriteHouseRecord(*phousetree, house));
    }
    g.Units([&](CUnitsView& v) { v.Put(RateKeyKey(77), ToByteVector(rateKey)); });

    // The USD rate with the ECX rate: HOUSE_RATE_POST_USD, signed by the rate key.
    BOOST_CHECK_EQUAL(g.Call("posthouserate", {77, 100000, 101000, NullUniValue, 7500, 7600}, &r), "");
    {
        const CTransactionRef tx = g.Tx(find_value(r, "txid"));
        BOOST_CHECK_EQUAL(tx->nVersion, TRANSACTION_HOUSE_VERSION);
        BOOST_CHECK_EQUAL(tx->nHouseOp, HOUSE_OP_RATE);
        CValidationState state;
        BOOST_CHECK_MESSAGE(CheckHouseTransactionShape(*tx, state), state.GetRejectReason());
        HouseRate rate;
        BOOST_REQUIRE(DecodeHousePayload(tx->vchHousePayload, rate));
        BOOST_CHECK_EQUAL(rate.nKind, HOUSE_RATE_POST_USD);
        BOOST_CHECK_EQUAL(rate.nBid, 100000U);
        BOOST_CHECK_EQUAL(rate.nAsk, 101000U);
        BOOST_CHECK_EQUAL(rate.nUsdBid, 7500U);
        BOOST_CHECK_EQUAL(rate.nUsdAsk, 7600U);
        BOOST_CHECK(FbVerifyStrict(rateKey, HouseRateSigHash(*tx), rate.vchRateSig));
    }
    BOOST_CHECK_EQUAL(g.Call("posthouserate", {77, 100000, 101000, NullUniValue, 7500}),
                      "usd_bid and usd_ask go together: give both or neither");
    BOOST_CHECK_EQUAL(g.Call("posthouserate", {77, 100000, 101000, NullUniValue, NullUniValue, 7600}),
                      "usd_bid and usd_ask go together: give both or neither");
    BOOST_CHECK_EQUAL(g.Call("posthouserate", {77, 100000, 101000, NullUniValue, 0, 7600}), "usd_bid and usd_ask must be positive");
    BOOST_CHECK_EQUAL(g.Call("posthouserate", {77, 100000, 101000, NullUniValue, 7500, 7651}),
                      "Need 0 < usd_bid <= usd_ask <= usd_bid x 1.02");
    BOOST_CHECK_EQUAL(g.Call("posthouserate", {77, 100000, 101000, NullUniValue, 7600, 7500}),
                      "Need 0 < usd_bid <= usd_ask <= usd_bid x 1.02");
    // Without one, as before.
    BOOST_CHECK_EQUAL(g.Call("posthouserate", {77, 100000, 101000}, &r), "");
    {
        HouseRate rate;
        BOOST_REQUIRE(DecodeHousePayload(g.Tx(find_value(r, "txid"))->vchHousePayload, rate));
        BOOST_CHECK_EQUAL(rate.nKind, HOUSE_RATE_POST);
    }

    // A native charter entry: the token id in place of the contract, no decimals or grams.
    const CPubKey issuer = g.NewKey();
    const CIssuedToken gold = g.Token(ISSUED_KIND_GOLD_MG, ISSUED_BURN_OFFCHAIN, 100, issuer, nullptr);
    const CIssuedToken usd = g.Token(ISSUED_KIND_USD_CENTS, ISSUED_BURN_OFFCHAIN, 1000, issuer, nullptr);
    const CIssuedToken general = g.Token(ISSUED_KIND_GENERAL, ISSUED_BURN_OFFCHAIN, 1, issuer, nullptr);
    BOOST_CHECK_EQUAL(g.Call("addchartertoken", {77, 0, gold.tokenID.GetHex(), 0, 0, 0, "no"}, &r), "");
    {
        const CTransactionRef tx = g.Tx(find_value(r, "txid"));
        CValidationState state;
        BOOST_CHECK_MESSAGE(CheckHouseTransactionShape(*tx, state), state.GetRejectReason());
        HouseCharter ch;
        BOOST_REQUIRE(DecodeHousePayload(tx->vchHousePayload, ch));
        BOOST_CHECK_EQUAL(ch.nKind, HOUSE_CHARTER_ADD);
        BOOST_CHECK_EQUAL(ch.nChainID, CHARTER_CHAIN_NATIVE);
        BOOST_CHECK(ch.vchContract == std::vector<unsigned char>(gold.tokenID.begin(), gold.tokenID.end()));
        BOOST_CHECK(ch.nDecimals == 0 && ch.nGramsNum == 0 && ch.nGramsDen == 0);
        BOOST_CHECK_EQUAL(ch.nRelated, HOUSE_RELATED_NO);
        BOOST_CHECK(FbVerifyStrict(partner, HouseCharterSigHash(*tx), ch.vApproverSig.at(0)));
    }
    // Nulls for decimals and grams (named arguments leave them out).
    BOOST_CHECK_EQUAL(g.Call("addchartertoken", {77, 0, usd.tokenID.GetHex(), NullUniValue, NullUniValue, NullUniValue, "yes"}, &r), "");
    BOOST_CHECK_EQUAL(g.Call("addchartertoken", {77, 0, general.tokenID.GetHex(), 0, 0, 0, "no"}),
                      "Only gold and USD tokens go in a charter; this one is general");
    BOOST_CHECK_EQUAL(g.Call("addchartertoken", {77, 0, uint256S("abcd").GetHex(), 0, 0, 0, "no"}),
                      "Unknown token: a charter names a FreeBank token once its creation is in a block");
    BOOST_CHECK_EQUAL(g.Call("addchartertoken", {77, 0, gold.tokenID.GetHex(), 6, 0, 0, "no"}),
                      "A FreeBank token's entry takes decimals, grams_num and grams_den 0 or null: its grams come from its kind");
    BOOST_CHECK_EQUAL(g.Call("addchartertoken", {77, 0, GU_ETH, 0, 0, 0, "no"}),
                      "With chain_id 0, contract is a FreeBank token id: 64 hex characters, as getissuedtoken shows it");
    BOOST_CHECK_EQUAL(g.Call("addchartertoken", {77, -1, GU_ETH, 18, 1, 1, "no"}), "chain_id must be positive, or 0 for a FreeBank token");
    BOOST_CHECK_EQUAL(g.Call("addchartertoken", {77, 1, GU_ETH, 18, 1, 1, "no"}, &r), "");   // an Ethereum entry, as before

    // gethousecharter marks the native entries; gethousecapital shows the USD rate once posted.
    g.Units([&](CUnitsView& v) {
        CHouseCharter charter;
        CCharterToken eth, nat;
        eth.nChainID = 1;
        eth.vchContract = ParseHex(GU_ETH.substr(2));
        eth.nDecimals = 18;
        eth.nGramsNum = eth.nGramsDen = 1;
        eth.nRelated = HOUSE_RELATED_NO;
        nat.nChainID = CHARTER_CHAIN_NATIVE;
        nat.vchContract.assign(gold.tokenID.begin(), gold.tokenID.end());
        nat.nRelated = HOUSE_RELATED_YES;
        charter.vToken = {eth, nat};
        v.Put(HouseCharterKey(77), charter);
    });
    BOOST_CHECK_EQUAL(g.Call("gethousecharter", {77}, &r), "");
    BOOST_REQUIRE_EQUAL(r.size(), 2U);
    BOOST_CHECK_EQUAL(find_value(r[0], "native").get_bool(), false);
    BOOST_CHECK(find_value(r[0], "token_id").isNull());
    BOOST_CHECK_EQUAL(find_value(r[1], "native").get_bool(), true);
    BOOST_CHECK_EQUAL(find_value(r[1], "token_id").get_str(), gold.tokenID.GetHex());
    BOOST_CHECK_EQUAL(g.Call("gethousecapital", {77}, &r), "");
    BOOST_CHECK(find_value(r, "usd_bid").isNull() && find_value(r, "usd_ask").isNull());
    g.Units([&](CUnitsView& v) {
        CHouseRate usdRate;
        usdRate.nBid = 7500;
        usdRate.nAsk = 7600;
        v.Put(HouseRateKey(77, RATE_SERIES_USD), usdRate);
    });
    BOOST_CHECK_EQUAL(g.Call("gethousecapital", {77}, &r), "");
    BOOST_CHECK_EQUAL(find_value(r, "usd_bid").get_int(), 7500);
    BOOST_CHECK_EQUAL(find_value(r, "usd_ask").get_int(), 7600);
    // The 30-day USD high reads the chain clock, which no block has set here: shown, and null.
    BOOST_CHECK(find_value(r, "usd_ask_30d_high").isNull() && r.exists("usd_ask_30d_high"));
    // The ECX rate is its own series (here the test override every house's ECX rate reads, 1000 sats per gram).
    BOOST_CHECK_EQUAL(find_value(r, "bid").get_int(), 1000);
}

// Before the switch a USD rate is refused (the house's other checks come after).
BOOST_AUTO_TEST_CASE(gu_wallet_house_before_switch)
{
    GuSwitch sw(Consensus::NATIVE_TOKEN_HEIGHT_NEVER);
    GuWallet g(pwalletMain.get());
    BOOST_CHECK_EQUAL(g.Call("posthouserate", {77, 100000, 101000, NullUniValue, 7500, 7600}),
                      "A USD rate needs the gold and USD switch, which is not on at the next block on this network");
}

// ---- GU-1, choice demands in the wallet (D-2026-12-23-3, draft 4 A) ------------------------------------------------
// A choice demand's id and standing pre-auth commit to its token choice, so the house's discharge (a note REDEEM in form 2,
// a deposit DISCHARGE with vChoice) and the saver's deposit PROTEST verify only with that choice restated. No wallet builder
// makes a choice demand, so the demands are built here by hand, signed as a holder's wallet signs them, and sit in a block
// on disk that the builders read as on a node (the house's wallet doesn't hold the holder's DEMAND); their custody coins
// are put in the coins view. Each built transaction then goes through consensus: the shape check, and the operation check
// at the next block, which verifies every entry's pre-auth. These fail on mb/gu 4e32be7b, where the wallet drops the
// choice: a note choice demand is never found (its id is recomputed without the choice), and the deposit DISCHARGE and
// PROTEST leave the choice out and fail their pre-auth check. The no-choice cases pin the old bytes.

namespace {

const int GU_DEMAND_BLOCK_FILE = 9000;   // a block file of its own (the test chain writes only blk00000.dat)

/** One block on top of the tip holding vtx, written to its own block file and made the tip without being connected (the
 *  test puts its custody coins in the coins view itself). The demand window is one block while it stands, so a demand in
 *  it can be protested at the next block. Both are undone at the end of the scope. */
struct GuDemandBlock {
    uint256 hash;
    CBlockIndex index;
    CBlockIndex* pPrevTip = nullptr;
    uint32_t nWindowBefore = 0;

    explicit GuDemandBlock(const std::vector<CMutableTransaction>& vtx)
    {
        LOCK(cs_main);
        CBlockIndex* const pTip = chainActive.Tip();
        CBlock block;
        block.nVersion = 1;
        block.hashPrevBlock = pTip->GetBlockHash();
        block.nTime = pTip->nTime + 1;
        CMutableTransaction cb;   // in the coinbase's place (the builders look for their transaction past it)
        cb.vin.resize(1);
        cb.vout.push_back(CTxOut(0, CScript() << OP_TRUE));
        block.vtx.push_back(MakeTransactionRef(std::move(cb)));
        for (const CMutableTransaction& m : vtx)
            block.vtx.push_back(MakeTransactionRef(m));
        hash = block.GetHash();
        const CDiskBlockPos pos(GU_DEMAND_BLOCK_FILE, 0);
        {
            CAutoFile file(OpenBlockFile(pos), SER_DISK, CLIENT_VERSION);
            BOOST_REQUIRE(!file.IsNull());
            file << block;
        }
        index.phashBlock = &hash;
        index.pprev = pTip;
        index.nHeight = pTip->nHeight + 1;
        index.nTime = block.nTime;
        index.nFile = pos.nFile;
        index.nDataPos = pos.nPos;
        index.nStatus = BLOCK_HAVE_DATA;
        index.BuildSkip();
        pPrevTip = pTip;
        chainActive.SetTip(&index);
        Consensus::Params& consensus = const_cast<Consensus::Params&>(Params().GetConsensus());
        nWindowBefore = consensus.nDemandWindow;
        consensus.nDemandWindow = 1;
    }
    ~GuDemandBlock()
    {
        // A builder that flushed the chainstate queued the wallet's SetBestChain: let it run before the fixture tears
        // the wallet down.
        SyncWithValidationInterfaceQueue();
        LOCK(cs_main);
        chainActive.SetTip(pPrevTip);
        const_cast<Consensus::Params&>(Params().GetConsensus()).nDemandWindow = nWindowBefore;
    }
    int Height() const { return index.nHeight; }
};

/** A key of this wallet: a holder whose demand the test signs, and who can protest it. */
CKey GuWalletKey(GuWallet& g)
{
    const CPubKey pub = g.NewKey();
    CKey key;
    LOCK(g.w->cs_wallet);
    BOOST_REQUIRE(g.w->GetKey(pub.GetID(), key));
    return key;
}

/** A gold choice of two tokens and a USD choice of one, the tokens' records in the units DB. */
struct GuChoices {
    DemandTokenChoice gold, usd;
    explicit GuChoices(GuWallet& g)
    {
        const CPubKey issuer = g.NewKey();
        gold.nKind = ISSUED_KIND_GOLD_MG;
        gold.vTokenID = {g.Token(ISSUED_KIND_GOLD_MG, ISSUED_BURN_OFFCHAIN, 100, issuer, nullptr).tokenID,
                         g.Token(ISSUED_KIND_GOLD_MG, ISSUED_BURN_OFFCHAIN, 100, issuer, nullptr).tokenID};
        std::sort(gold.vTokenID.begin(), gold.vTokenID.end());
        usd.nKind = ISSUED_KIND_USD_CENTS;
        usd.vTokenID = {g.Token(ISSUED_KIND_USD_CENTS, ISSUED_BURN_OFFCHAIN, 1000, issuer, nullptr).tokenID};
        BOOST_REQUIRE(DemandTokenChoiceShapeOK(gold) && DemandTokenChoiceShapeOK(usd));
    }
};

/** An Open house in the house DB, with notes and deposits outstanding enough to cover what the demands burn. */
void GuPutHouse(uint32_t nID, const CPubKey& partner)
{
    CHouse house;
    house.nHouseID = nID;
    house.houseID = ArithToUint256(arith_uint256(0x7d0000 + nID));
    house.nTier = HOUSE_TIER_MULTI_PARTNER;
    house.nThresholdM = 1;
    house.strClassID = strprintf("gu%u", nID);
    house.nDenomMgGold = 1000;
    house.status = HOUSE_STATUS_OPEN;
    house.nRegisteredHeight = 1;
    house.nMintedUnits = 1000000;
    house.nDepositUnits = 1000000;
    // The book's weight to match (sum of principal x clock maturity): every receipt these tests spend matures by
    // height 1, a clock maturity of at most 1. A book with units but no weight is refused at the exit
    // (bad-deposit-<op>-book-underflow, ARITH A1, BL2-11).
    house.SetDepositWtMaturity((unsigned __int128)house.nDepositUnits);
    HousePartner hp;
    hp.vchPubKey = ToByteVector(partner);
    hp.amountPledge = COIN;
    house.vPartner.Add(hp);
    LOCK(cs_main);
    BOOST_REQUIRE(sidedb_test::WriteHouseRecord(*phousetree, house));
}

struct GuNoteDemandTx {
    CMutableTransaction mtx;
    NoteDemand dem;
    uint256 id;
};

/** A note DEMAND of one coin of nUnits at house nHouse in mode nMode (with the choice in modes 3 and 4), as the holder's
 *  wallet signs one: the id and the standing pre-auth over the choice (NoteDemandId, NotePreAuthSigHash). */
GuNoteDemandTx GuNoteDemand(uint32_t nHouse, const CKey& key, uint8_t nMode, uint64_t nUnits,
                            const DemandTokenChoice& choice, int nTag)
{
    GuNoteDemandTx d;
    d.mtx.nVersion = TRANSACTION_NOTE_VERSION;
    d.mtx.nNoteOp = NOTE_OP_DEMAND;
    d.mtx.vin.push_back(CTxIn(COutPoint(ArithToUint256(arith_uint256(0xd70000 + nTag)), 0)));   // the holder's notes
    d.dem.nHouseID = nHouse;
    d.dem.vUnits.push_back(nUnits);
    d.dem.vchHolderPubKey = ToByteVector(key.GetPubKey());
    d.dem.fPreAuth = nMode;
    if (NoteDemandModeHasChoice(nMode))
        d.dem.choice = choice;
    const CScript scriptPay = NoteScriptForPubKey(d.dem.vchHolderPubKey);
    d.dem.vchPayoutScript.assign(scriptPay.begin(), scriptPay.end());
    d.mtx.vout.push_back(CTxOut(NOTE_DUST_VALUE, CScript()));
    d.id = NoteDemandId(CTransaction(d.mtx), d.dem.vUnits, d.dem.vchPayoutScript, d.dem.choice);
    d.mtx.vout[0].scriptPubKey = NoteDemandCustodyScript(d.dem.vchHolderPubKey, d.id);
    BOOST_REQUIRE(key.Sign(NotePreAuthSigHash(nHouse, d.dem.vUnits, d.dem.vchPayoutScript, d.id, d.dem.choice),
                           d.dem.vchPreAuthSig));
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << d.dem;
    d.mtx.vchNotePayload.assign(ss.begin(), ss.end());
    return d;
}

/** The demand's custody coin as its block left it: the units, tagged with the block's height in the demand's base mode. */
void GuNoteCustody(const GuNoteDemandTx& d, int nHeight)
{
    Coin c(d.mtx.vout[0], nHeight, false, false, false, uint256());
    c.SetNote(d.dem.nHouseID, d.dem.vUnits[0], NoteDemandTag((uint32_t)nHeight, d.dem.fPreAuth));
    LOCK(cs_main);
    pcoinsTip->AddCoin(COutPoint(d.mtx.GetHash(), 0), std::move(c), false);
}

/** The note demands of four houses in one block: 81 a mode 3 demand (the gold choice), 82 a mode 4 demand (the USD
 *  choice), 83 a mode 1 demand and a mode 3 one (the USD choice), 84 a mode 1 and a mode 2 demand (no choice). */
struct GuNoteScene {
    GuChoices ch;
    std::map<uint32_t, std::vector<GuNoteDemandTx>> mapHouse;
    std::unique_ptr<GuDemandBlock> pblock;
    explicit GuNoteScene(GuWallet& g) : ch(g)
    {
        const CPubKey partner = g.NewKey();
        for (const uint32_t h : {81u, 82u, 83u, 84u})
            GuPutHouse(h, partner);
        const CKey k1 = GuWalletKey(g), k2 = GuWalletKey(g);
        mapHouse[81].push_back(GuNoteDemand(81, k1, NOTE_DEMAND_MODE_PREAUTH_CHOICE, 20000, ch.gold, 1));
        mapHouse[82].push_back(GuNoteDemand(82, k1, NOTE_DEMAND_MODE_PREAUTH_QUEUE_CHOICE, 30000, ch.usd, 2));
        mapHouse[83].push_back(GuNoteDemand(83, k1, NOTE_DEMAND_MODE_PREAUTH, 15000, DemandTokenChoice(), 3));
        mapHouse[83].push_back(GuNoteDemand(83, k2, NOTE_DEMAND_MODE_PREAUTH_CHOICE, 25000, ch.usd, 4));
        mapHouse[84].push_back(GuNoteDemand(84, k1, NOTE_DEMAND_MODE_PREAUTH, 12000, DemandTokenChoice(), 5));
        mapHouse[84].push_back(GuNoteDemand(84, k2, NOTE_DEMAND_MODE_PREAUTH_QUEUE, 18000, DemandTokenChoice(), 6));
        std::vector<CMutableTransaction> vtx;
        for (const auto& kv : mapHouse)
            for (const GuNoteDemandTx& d : kv.second)
                vtx.push_back(d.mtx);
        pblock.reset(new GuDemandBlock(vtx));
        for (const auto& kv : mapHouse)
            for (const GuNoteDemandTx& d : kv.second)
                GuNoteCustody(d, pblock->Height());
    }
    /** House nHouse's demands in demand-id order (a discharge's entry order). */
    std::vector<const GuNoteDemandTx*> Sorted(uint32_t nHouse) const
    {
        std::vector<const GuNoteDemandTx*> v;
        for (const GuNoteDemandTx& d : mapHouse.at(nHouse))
            v.push_back(&d);
        std::sort(v.begin(), v.end(), [](const GuNoteDemandTx* a, const GuNoteDemandTx* b) { return a->id < b->id; });
        return v;
    }
};

/** The house's wallet discharges house nHouse's demands (dischargedemands): "" and the transaction, or the wallet's
 *  refusal. */
std::string GuDischargeNotes(GuWallet& g, uint32_t nHouse, CTransactionRef& tx, NoteRedeem& r)
{
    std::string strFail;
    uint256 txid;
    uint32_t nRemaining = 0, nDone = 0;
    if (!g.w->DischargeDemands(strFail, txid, nRemaining, nDone, nHouse, 100000, false, 0, nullptr))
        return strFail;
    tx = g.Tx(txid);
    BOOST_REQUIRE(DecodeNotePayload(tx->vchNotePayload, r));
    BOOST_CHECK_EQUAL(nDone, r.vDischarge.size());
    return "";
}

/** Consensus on a note op at the next block: the shape check, then the operation check (each entry's pre-auth), and the
 *  house record it leaves (*pHouseOut). */
std::string GuNoteVerdict(const CTransactionRef& tx, CHouse* pHouseOut = nullptr)
{
    CValidationState state;
    if (!CheckNoteTransactionShape(*tx, state))
        return "shape: " + state.GetRejectReason();
    LOCK(cs_main);
    uint64_t nUnitsIn = 0;
    for (const CTxIn& in : tx->vin) {
        Coin c;
        if (pcoinsTip->GetCoin(in.prevout, c) && c.fNote)
            nUnitsIn += c.nNoteUnits;
    }
    CHouse houseOut;
    bool fChanged = false;
    const auto fnGetCoin = [](const COutPoint& out, Coin& c) { return pcoinsTip->GetCoin(out, c); };
    if (!CheckNoteOperation(*tx, state, chainActive.Height() + 1, nUnitsIn,
                            [](uint32_t n, CHouse& h) { return phousetree->GetHouse(n, h); }, fnGetCoin, fnGetCoin,
                            [](uint32_t, uint256&) { return false; }, houseOut, fChanged, OpPath::BLOCK))
        return state.GetRejectReason();
    if (pHouseOut) {
        BOOST_CHECK(fChanged);
        *pHouseOut = houseOut;
    }
    return "";
}

/** A form 2 discharge of house nHouse's demands: one entry per demand in id order, each with its demand's choice
 *  restated (none for a demand without one), and consensus takes it. */
void GuCheckNoteChoiceDischarge(GuWallet& g, const GuNoteScene& scene, uint32_t nHouse)
{
    CTransactionRef tx;
    NoteRedeem r;
    BOOST_REQUIRE_EQUAL(GuDischargeNotes(g, nHouse, tx, r), "");
    const std::vector<const GuNoteDemandTx*> v = scene.Sorted(nHouse);
    BOOST_CHECK_EQUAL((int)r.fPreAuthDischarge, (int)NOTE_DISCHARGE_CHOICE);
    BOOST_REQUIRE_EQUAL(r.vDischarge.size(), v.size());
    BOOST_REQUIRE_EQUAL(r.vDischargeChoice.size(), v.size());
    for (size_t k = 0; k < v.size(); k++) {
        BOOST_CHECK(r.vDischarge[k].demandId == v[k]->id);
        BOOST_CHECK(r.vDischarge[k].vchPreAuthSig == v[k]->dem.vchPreAuthSig);
        BOOST_CHECK(r.vDischargeChoice[k] == v[k]->dem.choice);   // an unset choice for a demand without one
    }
    BOOST_CHECK_EQUAL(GuNoteVerdict(tx), "");
}

/** The deposit receipt every demand here is on: 20 g at 5%, matured and originated at height 1. */
const uint64_t GU_DEP_PRINCIPAL = 20000;
const uint32_t GU_DEP_RATE = 500;

struct GuDepositDemandTx {
    CMutableTransaction mtx;
    DepositDemand d;
    uint256 id;
};

/** A deposit DEMAND at house nHouse, as the saver's wallet signs one (DepositDemandId and DepositPreAuthSigHash over the
 *  choice, when it makes one). */
GuDepositDemandTx GuDepositDemand(uint32_t nHouse, const CKey& key, const DemandTokenChoice& choice, int nTag)
{
    GuDepositDemandTx x;
    const COutPoint receipt(ArithToUint256(arith_uint256(0xd80000 + nTag)), 0);
    x.d.nHouseID = nHouse;
    x.d.nPrincipal = GU_DEP_PRINCIPAL;
    x.d.nRateBps = GU_DEP_RATE;
    x.d.nMaturityHeight = 1;
    x.d.nOriginationHeight = 1;
    x.d.vchHolderPubKey = ToByteVector(key.GetPubKey());
    const CScript scriptPay = DepositScriptForPubKey(x.d.vchHolderPubKey);
    x.d.vchPayoutScript.assign(scriptPay.begin(), scriptPay.end());
    x.d.choice = choice;
    x.id = DepositDemandId(receipt, x.d);
    BOOST_REQUIRE(key.Sign(DepositPreAuthSigHash(nHouse, x.d.nPrincipal, x.d.nRateBps, x.d.nMaturityHeight,
                                                 x.d.nOriginationHeight, x.d.vchPayoutScript, x.id, x.d.choice),
                           x.d.vchPreAuthSig));
    x.mtx.nVersion = TRANSACTION_DEPOSIT_VERSION;
    x.mtx.nDepositOp = DEPOSIT_OP_DEMAND;
    x.mtx.vin.push_back(CTxIn(receipt));
    x.mtx.vout.push_back(CTxOut(DEPOSIT_DUST_VALUE, NoteDemandCustodyScript(x.d.vchHolderPubKey, x.id)));
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << x.d;
    x.mtx.vchDepositPayload.assign(ss.begin(), ss.end());
    return x;
}

/** The saver's PROTEST of that demand once its week ran, re-stating its standing authorisation and choice (a receipt
 *  whose custody coin a PROTEST created: the discharge reads the authorisation from it). */
CMutableTransaction GuDepositProtestTx(const GuDepositDemandTx& x, int nHeight)
{
    DepositProtest pr;
    pr.nHouseID = x.d.nHouseID;
    pr.nPrincipal = x.d.nPrincipal;
    pr.nRateBps = x.d.nRateBps;
    pr.nMaturityHeight = x.d.nMaturityHeight;
    pr.nOriginationHeight = x.d.nOriginationHeight;
    pr.nDemandTag = NoteDemandTag((uint32_t)nHeight, NOTE_DEMAND_MODE_PREAUTH);
    pr.vchHolderPubKey = x.d.vchHolderPubKey;
    pr.vchPayoutScript = x.d.vchPayoutScript;
    pr.vchPreAuthSig = x.d.vchPreAuthSig;
    pr.choice = x.d.choice;
    CMutableTransaction mtx;
    mtx.nVersion = TRANSACTION_DEPOSIT_VERSION;
    mtx.nDepositOp = DEPOSIT_OP_PROTEST;
    mtx.vin.push_back(CTxIn(COutPoint(x.mtx.GetHash(), 0)));
    mtx.vout.push_back(x.mtx.vout[0]);   // the same custody script: the re-issue copies the demand id
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << pr;
    mtx.vchDepositPayload.assign(ss.begin(), ss.end());
    return mtx;
}

/** A demanded receipt's custody coin, created by mtx (a DEMAND or a PROTEST) at nHeight with tag nTag. */
void GuDepositCustody(const CMutableTransaction& mtx, const DepositDemand& d, uint32_t nTag, int nHeight)
{
    Coin c(mtx.vout[0], nHeight, false, false, false, uint256());
    c.SetDeposit(d.nHouseID, d.nPrincipal, d.nRateBps, d.nMaturityHeight, d.nOriginationHeight);
    c.nDemandHeight = nTag;
    LOCK(cs_main);
    pcoinsTip->AddCoin(COutPoint(mtx.GetHash(), 0), std::move(c), false);
}

/** House 91's demanded receipts, in one block: A with the gold choice, B with the USD choice (protested: its custody coin
 *  is its PROTEST's), C without a choice. */
struct GuDepositScene {
    GuChoices ch;
    GuDepositDemandTx a, b, c;
    CMutableTransaction protestB;
    std::unique_ptr<GuDemandBlock> pblock;
    explicit GuDepositScene(GuWallet& g) : ch(g)
    {
        GuPutHouse(91, g.NewKey());
        a = GuDepositDemand(91, GuWalletKey(g), ch.gold, 1);
        b = GuDepositDemand(91, GuWalletKey(g), ch.usd, 2);
        c = GuDepositDemand(91, GuWalletKey(g), DemandTokenChoice(), 3);
        int nHeight = 0;
        {
            LOCK(cs_main);
            nHeight = chainActive.Height() + 1;
        }
        protestB = GuDepositProtestTx(b, nHeight);
        pblock.reset(new GuDemandBlock({a.mtx, b.mtx, c.mtx, protestB}));
        BOOST_REQUIRE_EQUAL(pblock->Height(), nHeight);
        const uint32_t nTag = NoteDemandTag((uint32_t)nHeight, NOTE_DEMAND_MODE_PREAUTH);
        GuDepositCustody(a.mtx, a.d, nTag, nHeight);
        GuDepositCustody(c.mtx, c.d, nTag, nHeight);
        GuDepositCustody(protestB, b.d, nTag | NOTE_DEMAND_PROTESTED_BIT, nHeight);
    }
};

/** The house's wallet discharges the receipts whose custody coins those transactions created (dischargedeposit). */
std::string GuDischargeDeposits(GuWallet& g, const std::vector<uint256>& vTxid, CTransactionRef& tx, DepositDischarge& dc)
{
    std::string strFail;
    uint256 txid;
    CAmount amountPaid = 0;
    if (!g.w->DischargeDeposit(strFail, txid, amountPaid, vTxid, 100000, nullptr, nullptr))
        return strFail;
    tx = g.Tx(txid);
    BOOST_REQUIRE(DecodeDepositPayload(tx->vchDepositPayload, dc));
    return "";
}

/** The saver's wallet protests the receipt (protestdeposit). */
std::string GuProtestDeposit(GuWallet& g, const uint256& txidCustody, CTransactionRef& tx, DepositProtest& pr)
{
    std::string strFail;
    uint256 txid;
    if (!g.w->ProtestDeposit(strFail, txid, txidCustody, 100000))
        return strFail;
    tx = g.Tx(txid);
    BOOST_REQUIRE(DecodeDepositPayload(tx->vchDepositPayload, pr));
    return "";
}

/** Consensus on a deposit op at the next block: the shape check, then the operation check (the pre-auths), and the
 *  house record it leaves (*pHouseOut). */
std::string GuDepositVerdict(const CTransactionRef& tx, CHouse* pHouseOut = nullptr)
{
    CValidationState state;
    if (!CheckDepositTransactionShape(*tx, state))
        return "shape: " + state.GetRejectReason();
    LOCK(cs_main);
    CHouse houseOut;
    bool fChanged = false;
    if (!CheckDepositOperation(*tx, state, chainActive.Height() + 1,
                               [](uint32_t n, CHouse& h) { return phousetree->GetHouse(n, h); },
                               [](const COutPoint& out, Coin& c) { return pcoinsTip->GetCoin(out, c); },
                               houseOut, fChanged, OpPath::BLOCK))
        return state.GetRejectReason();
    if (pHouseOut) {
        BOOST_CHECK(fChanged);
        *pHouseOut = houseOut;
    }
    return "";
}

std::vector<unsigned char> GuBytes(const NoteRedeem& r)
{
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << r;
    return std::vector<unsigned char>(ss.begin(), ss.end());
}

std::vector<unsigned char> GuBytes(const DepositDischarge& dc)
{
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << dc;
    return std::vector<unsigned char>(ss.begin(), ss.end());
}

} // namespace

// A mode 3 demand (a gold choice of two tokens): the house's wallet discharges it in form 2, the choice restated.
BOOST_AUTO_TEST_CASE(gu_wallet_discharge_note_mode3)
{
    GuSwitch sw(0);
    GuWallet g(pwalletMain.get());
    GuNoteScene scene(g);
    GuCheckNoteChoiceDischarge(g, scene, 81);
}

// A mode 4 demand (a queue demand with a USD choice): the same.
BOOST_AUTO_TEST_CASE(gu_wallet_discharge_note_mode4)
{
    GuSwitch sw(0);
    GuWallet g(pwalletMain.get());
    GuNoteScene scene(g);
    GuCheckNoteChoiceDischarge(g, scene, 82);
}

// A mode 1 demand and a mode 3 one at one house: one form 2 discharge pays both, the mode 1 entry's choice none.
BOOST_AUTO_TEST_CASE(gu_wallet_discharge_note_mixed)
{
    GuSwitch sw(0);
    GuWallet g(pwalletMain.get());
    GuNoteScene scene(g);
    GuCheckNoteChoiceDischarge(g, scene, 83);
}

// Demands without a choice still get form 1, byte for byte as before (and the same before the switch). Before the switch
// a choice demand is left alone: only the form that restates its choice can pay it, and that form isn't valid yet.
BOOST_AUTO_TEST_CASE(gu_wallet_discharge_note_no_choice)
{
    GuSwitch sw(0);
    GuWallet g(pwalletMain.get());
    GuNoteScene scene(g);
    CTransactionRef tx;
    NoteRedeem r;
    BOOST_REQUIRE_EQUAL(GuDischargeNotes(g, 84, tx, r), "");
    NoteRedeem expect;   // what the wallet built before choices: form 1, the entries in id order, nothing after the rate
    expect.nHouseID = 84;
    expect.fBrassage = r.fBrassage;
    expect.nRateNamed = 1000;   // the unit tests' rate
    expect.fPreAuthDischarge = NOTE_DISCHARGE_PREAUTH;
    for (const GuNoteDemandTx* d : scene.Sorted(84)) {
        NoteDischargeEntry e;
        e.demandId = d->id;
        e.vchHolderPubKey = d->dem.vchHolderPubKey;
        e.vPreAuthUnits = d->dem.vUnits;
        e.vchPayoutScript = d->dem.vchPayoutScript;
        e.vchPreAuthSig = d->dem.vchPreAuthSig;
        expect.vDischarge.push_back(e);
    }
    BOOST_CHECK(tx->vchNotePayload == GuBytes(expect));
    BOOST_CHECK_EQUAL(GuNoteVerdict(tx), "");
    {
        GuSwitch off(Consensus::NATIVE_TOKEN_HEIGHT_NEVER);
        CTransactionRef txOff;
        NoteRedeem rOff;
        BOOST_REQUIRE_EQUAL(GuDischargeNotes(g, 84, txOff, rOff), "");
        BOOST_CHECK(txOff->vchNotePayload == tx->vchNotePayload);
        BOOST_CHECK_EQUAL(GuNoteVerdict(txOff), "");
        // House 83 before the switch: its mode 1 demand alone, in form 1; its mode 3 demand waits.
        BOOST_REQUIRE_EQUAL(GuDischargeNotes(g, 83, txOff, rOff), "");
        BOOST_CHECK_EQUAL((int)rOff.fPreAuthDischarge, (int)NOTE_DISCHARGE_PREAUTH);
        BOOST_REQUIRE_EQUAL(rOff.vDischarge.size(), 1U);
        BOOST_CHECK(rOff.vDischarge[0].demandId == scene.mapHouse.at(83)[0].id);
        BOOST_CHECK(rOff.vDischargeChoice.empty());
        BOOST_CHECK_EQUAL(GuNoteVerdict(txOff), "");
        BOOST_CHECK_EQUAL(GuDischargeNotes(g, 81, txOff, rOff), "No pre-auth demand to discharge!");
    }
}

// FR-1 RULE-A S3 (gateway docs/freebank/fr1/rulea_ban.md 3.1.5, RAB-8): consensus verifies a discharge's pre-auths
// only after the rate and the token freezes (both CURABLE), so a bad pre-auth (-sig-invalid, LASTING) would come back
// behind a reason that cures, and as the oldest demand it would head every discharge after. The wallet verifies each
// demand's pre-auth before it takes it. House 85: one demand, its pre-auth bad: nothing to discharge. House 86: the bad
// demand first (the oldest goes first) and a good one: the discharge takes only the good one, and consensus takes it.
BOOST_AUTO_TEST_CASE(rulea_s3_wallet_skips_a_demand_whose_pre_auth_fails)
{
    GuWallet g(pwalletMain.get());
    const CPubKey partner = g.NewKey();
    GuPutHouse(85, partner);
    GuPutHouse(86, partner);
    const CKey k1 = GuWalletKey(g), k2 = GuWalletKey(g);
    auto fnBadPreAuth = [](GuNoteDemandTx d, const CKey& key) {   // signed over another house's digest
        BOOST_REQUIRE(key.Sign(NotePreAuthSigHash(d.dem.nHouseID + 1, d.dem.vUnits, d.dem.vchPayoutScript, d.id,
                                                  d.dem.choice), d.dem.vchPreAuthSig));
        CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
        ss << d.dem;
        d.mtx.vchNotePayload.assign(ss.begin(), ss.end());
        return d;
    };
    const GuNoteDemandTx bad85 = fnBadPreAuth(GuNoteDemand(85, k1, NOTE_DEMAND_MODE_PREAUTH, 15000, DemandTokenChoice(), 31), k1);
    const GuNoteDemandTx bad86 = fnBadPreAuth(GuNoteDemand(86, k1, NOTE_DEMAND_MODE_PREAUTH, 12000, DemandTokenChoice(), 32), k1);
    const GuNoteDemandTx good86 = GuNoteDemand(86, k2, NOTE_DEMAND_MODE_PREAUTH, 18000, DemandTokenChoice(), 33);
    GuDemandBlock block({bad85.mtx, bad86.mtx, good86.mtx});
    for (const GuNoteDemandTx* d : {&bad85, &bad86, &good86})
        GuNoteCustody(*d, block.Height());
    CTransactionRef tx;
    NoteRedeem r;
    BOOST_CHECK_EQUAL(GuDischargeNotes(g, 85, tx, r), "No pre-auth demand to discharge!");
    BOOST_REQUIRE_EQUAL(GuDischargeNotes(g, 86, tx, r), "");
    BOOST_REQUIRE_EQUAL(r.vDischarge.size(), 1U);
    BOOST_CHECK(r.vDischarge[0].demandId == good86.id);
    BOOST_CHECK_EQUAL(GuNoteVerdict(tx), "");
}

// FR-1 RULE-A S3 (3.1.6, RAB-8): every pair of reasons S3's moves reorder (b3_contextual_tests'
// rulea_s3_moved_*, token_tests' rulea_s3_token_*), with both reasons' wallet classes as IsFreeBankProofGoneRefusal
// reads them at an Open house. A LASTING reason now behind a CURABLE one would keep a doomed op pending; each such pair
// is handled: the wallet re-reads the house's status on the CURABLE reason (a closed house: lasting), or it never sends
// the op (the pre-auths, rulea_s3_wallet_skips_a_demand_whose_pre_auth_fails), or the CURABLE reason ends at the family
// rules' switch (a trailer a reorg carried below it), where the LASTING one is reported.
BOOST_AUTO_TEST_CASE(rulea_s3_moved_pairs_wallet_classes)
{
    GuWallet g(pwalletMain.get());
    const CPubKey partner = g.NewKey();
    GuPutHouse(87, partner);
    GuPutHouse(88, partner);
    {
        LOCK(cs_main);
        CHouse house;
        BOOST_REQUIRE(phousetree->GetHouse(88, house));
        house.status = HOUSE_STATUS_INSOLVENT;
        BOOST_REQUIRE(sidedb_test::WriteHouseRecord(*phousetree, house));
    }
    auto fnOp = [](uint8_t nOp, uint32_t nHouse) {
        CMutableTransaction mtx;
        mtx.nVersion = TRANSACTION_NOTE_VERSION;
        mtx.nNoteOp = nOp;
        CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
        if (nOp == NOTE_OP_REDEEM) { NoteRedeem p; p.nHouseID = nHouse; ss << p; }
        else if (nOp == NOTE_OP_TOKEN_POST) { NoteTokenPost p; p.nHouseID = nHouse; ss << p; }
        else if (nOp == NOTE_OP_TOKEN_KEYSET) { NoteTokenKeyset p; p.nHouseID = nHouse; ss << p; }
        mtx.vchNotePayload.assign(ss.begin(), ss.end());
        return CTransaction(mtx);
    };
    enum Handled { BY_ORDER, REREAD, PRECHECK, AT_SWITCH };   // BY_ORDER: the first reason is LASTING, or both CURABLE
    struct MovedPair {
        uint8_t nOp;
        const char* pszFirst;       // reported now
        bool fFirstLasting;
        const char* pszDisplaced;   // reported before S3
        bool fDisplacedLasting;
        Handled handled;
    };
    const MovedPair PAIRS[] = {
        {NOTE_OP_MINT, "bad-note-mint-approver", false, "bad-note-mint-house-not-open", false, BY_ORDER},
        {NOTE_OP_CLAIM, "bad-note-claim-sig", true, "bad-note-claim-not-insolvent", false, BY_ORDER},
        {NOTE_OP_CLAIM, "bad-note-claim-sig", true, "bad-note-claim-collecting", false, BY_ORDER},
        {NOTE_OP_CLAIM, "bad-note-claim-sig", true, "bad-note-claim-house-closed", true, BY_ORDER},
        {NOTE_OP_REDEEM, "bad-note-redeem-sig", true, "bad-note-redeem-house-closed", true, BY_ORDER},
        {NOTE_OP_REDEEM, "bad-note-redeem-discharge-house-key", false, "bad-note-redeem-house-closed", true, REREAD},
        {NOTE_OP_REDEEM, "bad-note-redeem-discharge-house-auth", true, "bad-note-redeem-house-closed", true, BY_ORDER},
        {NOTE_OP_REDEEM, "bad-note-redeem-discharge-payout-script", true, "bad-note-redeem-house-closed", true, BY_ORDER},
        {NOTE_OP_REDEEM, "bad-note-redeem-rate", false, "bad-note-redeem-discharge-sig-invalid", true, PRECHECK},
        {NOTE_OP_REDEEM, "bad-note-redeem-discharge-token-frozen", false, "bad-note-redeem-discharge-sig-invalid", true,
         PRECHECK},
        {NOTE_OP_DEMAND, "bad-note-demand-sig", true, "bad-note-demand-house-closed", true, BY_ORDER},
        {NOTE_OP_PROTEST, "bad-note-protest-sig", true, "bad-note-protest-status", false, BY_ORDER},
        {NOTE_OP_PROTEST, "bad-note-protest-sig", true, "bad-note-protest-early", false, BY_ORDER},
        {NOTE_OP_LOCK, "bad-note-lock-sig", true, "bad-note-lock-house-status", false, BY_ORDER},
        {NOTE_OP_UNLOCK, "bad-note-unlock-approver", false, "bad-note-unlock-house-status", false, BY_ORDER},
        {NOTE_OP_SWAP, "bad-note-swap-sig", true, "bad-note-swap-house-closed", true, BY_ORDER},
        {NOTE_OP_SWAP, "bad-note-swap-sig", true, "bad-note-swap-units", false, BY_ORDER},
        {NOTE_OP_SWAP_DONE, "bad-note-swap-done-payload", true, "bad-note-swap-noclock", false, BY_ORDER},
        {NOTE_OP_TOKEN_KEYSET, "bad-token-keyset-approver", false, "bad-token-keyset-house-status", true, REREAD},
        {NOTE_OP_TOKEN_KEYSET, "bad-token-keyset-exists", true, "bad-token-keyset-house-status", true, BY_ORDER},
        {NOTE_OP_TOKEN_POST, "bad-token-post-keyset", false, "bad-token-post-house-status", true, REREAD},
        {NOTE_OP_TOKEN_POST, "bad-token-post-sig", true, "bad-token-post-house-status", true, BY_ORDER},
        // B5's trailer checks, in BYTES (token_tests' rulea_s3_claim_trailer_checks_come_before_the_house_reads).
        {NOTE_OP_TOKEN_CLAIM, "bad-token-claim-keyset-txids", true, "bad-note-unknown-house", false, BY_ORDER},
        {NOTE_OP_TOKEN_CLAIM, "bad-token-claim-keyset-txids", true, "bad-token-claim-not-insolvent", false, BY_ORDER},
        {NOTE_OP_TOKEN_CLAIM, "bad-token-claim-keyset-txids", true, "bad-token-claim-window-closed", true, BY_ORDER},
        {NOTE_OP_TOKEN_CLAIM, "bad-token-claim-trailer-early", false, "bad-note-unknown-house", false, BY_ORDER},
        {NOTE_OP_TOKEN_CLAIM, "bad-token-claim-trailer-early", false, "bad-token-claim-not-insolvent", false, BY_ORDER},
        {NOTE_OP_TOKEN_CLAIM, "bad-token-claim-trailer-early", false, "bad-token-claim-window-closed", true, AT_SWITCH},
        // The rest, from comparing each note arm's order with master's (b3_contextual_tests' rulea_s3_discharge_*,
        // rulea_s3_choice_discharge_*, rulea_s3_protest_demand_unlock_remaining_pairs, rulea_s3_swap_arms_*).
        {NOTE_OP_REDEEM, "bad-note-redeem-discharge-payout-script", true, "bad-note-unknown-house", false, BY_ORDER},
        {NOTE_OP_REDEEM, "bad-note-redeem-discharge-payout-script", true, "bad-note-redeem-discharge-house-key", false,
         BY_ORDER},
        {NOTE_OP_REDEEM, "bad-note-redeem-discharge-payout-script", true, "bad-note-redeem-discharge-house-auth", true,
         BY_ORDER},
        {NOTE_OP_REDEEM, "bad-note-redeem-discharge-payout-script", true, "bad-note-redeem-discharge-custody", true,
         BY_ORDER},
        {NOTE_OP_REDEEM, "bad-note-redeem-discharge-payout-script", true, "bad-note-redeem-discharge-mixed-demand", true,
         BY_ORDER},
        {NOTE_OP_REDEEM, "bad-note-redeem-discharge-payout-script", true, "bad-note-redeem-discharge-sum", true, BY_ORDER},
        {NOTE_OP_REDEEM, "bad-note-redeem-discharge-payout-script", true, "bad-note-redeem-discharge-not-preauth", true,
         BY_ORDER},
        {NOTE_OP_REDEEM, "bad-note-redeem-discharge-payout-script", true, "bad-note-redeem-rate", false, BY_ORDER},
        {NOTE_OP_REDEEM, "bad-note-redeem-discharge-payout-script", true, "bad-note-redeem-no-rate", false, BY_ORDER},
        {NOTE_OP_REDEEM, "bad-note-redeem-discharge-payout-script", true, "bad-note-redeem-discharge-sig-invalid", true,
         BY_ORDER},
        {NOTE_OP_REDEEM, "bad-note-redeem-discharge-payout-script", true, "bad-note-redeem-interest-short", false,
         BY_ORDER},
        {NOTE_OP_REDEEM, "bad-note-redeem-discharge-payout-script", true, "bad-note-redeem-discharge-token-frozen", false,
         BY_ORDER},
        {NOTE_OP_REDEEM, "bad-note-redeem-discharge-choice-not-yet", false, "bad-note-unknown-house", false, BY_ORDER},
        {NOTE_OP_REDEEM, "bad-note-redeem-discharge-custody", true, "bad-note-redeem-house-closed", true, BY_ORDER},
        {NOTE_OP_REDEEM, "bad-note-redeem-discharge-mixed-demand", true, "bad-note-redeem-house-closed", true, BY_ORDER},
        {NOTE_OP_REDEEM, "bad-note-redeem-discharge-sum", true, "bad-note-redeem-house-closed", true, BY_ORDER},
        {NOTE_OP_REDEEM, "bad-note-redeem-discharge-not-preauth", true, "bad-note-redeem-house-closed", true, BY_ORDER},
        {NOTE_OP_PROTEST, "bad-note-protest-prior", false, "bad-note-protest-status", false, BY_ORDER},
        {NOTE_OP_PROTEST, "bad-note-protest-prior", false, "bad-note-protest-early", false, BY_ORDER},
        {NOTE_OP_PROTEST, "bad-note-protest-tag", true, "bad-note-protest-status", false, BY_ORDER},
        {NOTE_OP_PROTEST, "bad-note-protest-coin", false, "bad-note-protest-status", false, BY_ORDER},
        {NOTE_OP_DEMAND, "bad-note-demand-sig", true, "bad-note-demand-preauth-queue-required", false, BY_ORDER},
        {NOTE_OP_DEMAND, "bad-note-demand-sig", true, "bad-note-demand-preauth-required", false, BY_ORDER},
        {NOTE_OP_DEMAND, "bad-note-demand-sig", true, "bad-note-demand-queue-not-deferred", false, BY_ORDER},
        {NOTE_OP_UNLOCK, "bad-note-unlock-over-locked", false, "bad-note-unlock-house-status", false, BY_ORDER},
        {NOTE_OP_SWAP, "bad-note-swap-payload", true, "bad-note-swap-noclock", false, BY_ORDER},
        {NOTE_OP_SWAP, "bad-note-swap-sig", true, "bad-note-swap-noclock", false, BY_ORDER},
        {NOTE_OP_SWAP_PAY, "bad-note-swap-pay-payload", true, "bad-note-swap-noclock", false, BY_ORDER},
        {NOTE_OP_SWAP_CLAIM, "bad-note-swap-claim-payload", true, "bad-note-swap-noclock", false, BY_ORDER},
        {NOTE_OP_SWAP_EXPIRE, "bad-note-swap-expire-payload", true, "bad-note-swap-noclock", false, BY_ORDER},
        {NOTE_OP_SWAP_PROTEST, "bad-note-swap-protest-payload", true, "bad-note-swap-noclock", false, BY_ORDER},
    };
    LOCK2(cs_main, g.w->cs_wallet);
    for (const MovedPair& m : PAIRS) {
        const CTransaction txOpen = fnOp(m.nOp, 87), txClosed = fnOp(m.nOp, 88);
        const std::string strPair = std::string(m.pszFirst) + " before " + m.pszDisplaced;
        BOOST_CHECK_MESSAGE(IsFreeBankProofGoneRefusal(g.w, txOpen, m.pszFirst) == m.fFirstLasting,
                            strPair + ": the first reason's class");
        BOOST_CHECK_MESSAGE(IsFreeBankProofGoneRefusal(g.w, txOpen, m.pszDisplaced) == m.fDisplacedLasting,
                            strPair + ": the displaced reason's class");
        const bool fDangerous = !m.fFirstLasting && m.fDisplacedLasting;
        BOOST_CHECK_MESSAGE(fDangerous == (m.handled != BY_ORDER), strPair + ": LASTING behind CURABLE must be handled");
        if (m.handled == REREAD)
            BOOST_CHECK_MESSAGE(IsFreeBankProofGoneRefusal(g.w, txClosed, m.pszFirst),
                                strPair + ": at a closed house the wallet must treat it as lasting");
    }
}

// Deposit demands with a choice: the house's discharge restates each receipt's choice (none for one without), from the
// DEMAND or from the PROTEST that re-issued it, and consensus takes it.
BOOST_AUTO_TEST_CASE(gu_wallet_discharge_deposit_choice)
{
    GuSwitch sw(0);
    GuWallet g(pwalletMain.get());
    GuDepositScene scene(g);
    CTransactionRef tx;
    DepositDischarge dc;
    BOOST_REQUIRE_EQUAL(GuDischargeDeposits(g, {scene.a.mtx.GetHash()}, tx, dc), "");
    BOOST_REQUIRE_EQUAL(dc.vChoice.size(), 1U);
    BOOST_CHECK(dc.vChoice[0] == scene.ch.gold);
    BOOST_CHECK_EQUAL(GuDepositVerdict(tx), "");
    // A protested receipt: the choice the PROTEST re-stated.
    BOOST_REQUIRE_EQUAL(GuDischargeDeposits(g, {scene.protestB.GetHash()}, tx, dc), "");
    BOOST_REQUIRE_EQUAL(dc.vChoice.size(), 1U);
    BOOST_CHECK(dc.vChoice[0] == scene.ch.usd);
    BOOST_CHECK_EQUAL(GuDepositVerdict(tx), "");
    // A batch with a receipt without one: one choice per entry, in entry order, that one none.
    BOOST_REQUIRE_EQUAL(GuDischargeDeposits(g, {scene.c.mtx.GetHash(), scene.a.mtx.GetHash()}, tx, dc), "");
    BOOST_REQUIRE_EQUAL(dc.vChoice.size(), 2U);
    BOOST_CHECK(!dc.vChoice[0].IsSet() && dc.vChoice[0].vTokenID.empty());
    BOOST_CHECK(dc.vChoice[1] == scene.ch.gold);
    BOOST_CHECK_EQUAL(GuDepositVerdict(tx), "");
}

// R6-G part 2 (family refactor OP-3, part 4): each discharge payout carries the sats its entry burns (its demand's custody
// coins for a note discharge, the receipt's own sats for a deposit one) on top of what it is owed. The wallet adds them at
// every height, so consensus takes its discharge with the family rules' switch off and at the next block. With those sats
// taken off a payout, below the switch the discharge is still valid (the floor alone), and from the switch it is refused.
// (One scene per test: each writes its demand block at the same place.)
static int GuNextHeight()
{
    LOCK(cs_main);
    return chainActive.Height() + 1;
}

BOOST_AUTO_TEST_CASE(op3_r6g_note_discharge_builder_pays_the_burned_sats)
{
    GuSwitch sw(0);
    GuWallet g(pwalletMain.get());
    GuNoteScene notes(g);
    const int nNext = GuNextHeight();
    for (const int nSwitch : {(int)Consensus::FAMILY_RULE_HEIGHT_NEVER, nNext}) {
        FamilyRuleScope fr(nSwitch);
        const bool fOn = nSwitch == nNext;
        const std::string strAt = fOn ? " (switch at the next block)" : " (switch off)";
        // House 84: two demands without a choice, form 1. Entry k burns its demand's one custody coin.
        CTransactionRef tx;
        NoteRedeem r;
        BOOST_REQUIRE_EQUAL(GuDischargeNotes(g, 84, tx, r), "");
        BOOST_CHECK_MESSAGE(GuNoteVerdict(tx) == "", "house 84's note discharge" + strAt + ": " + GuNoteVerdict(tx));
        const std::vector<const GuNoteDemandTx*> v84 = notes.Sorted(84);
        BOOST_REQUIRE_EQUAL(r.vDischarge.size(), v84.size());
        for (size_t k = 0; k < v84.size(); k++) {
            const CAmount nDust = v84[k]->mtx.vout[0].nValue;
            BOOST_REQUIRE(nDust > 0);
            size_t nIn = 0;   // its custody coin is an input
            for (const CTxIn& in : tx->vin)
                nIn += in.prevout == COutPoint(v84[k]->mtx.GetHash(), 0);
            BOOST_REQUIRE_EQUAL(nIn, 1U);
            CMutableTransaction m(*tx);
            m.vout[NoteDischargePayoutVout(k, r.fBrassage)].nValue -= nDust;
            const std::string rShort = GuNoteVerdict(MakeTransactionRef(m));
            BOOST_CHECK_MESSAGE(rShort == (fOn ? "bad-note-redeem-interest-short" : ""),
                                strprintf("house 84, entry %u's payout less its %d burned sats%s: '%s'", k, nDust, strAt,
                                          rShort));
        }
        // House 83: a mixed form 2 discharge (a mode 1 demand and a USD choice one): consensus takes it.
        BOOST_REQUIRE_EQUAL(GuDischargeNotes(g, 83, tx, r), "");
        BOOST_CHECK_MESSAGE(GuNoteVerdict(tx) == "", "house 83's choice discharge" + strAt + ": " + GuNoteVerdict(tx));
        mempool.clear();   // the next pass builds the same discharges again
    }
}

BOOST_AUTO_TEST_CASE(op3_r6g_deposit_discharge_builder_pays_the_receipts_sats)
{
    GuSwitch sw(0);
    GuWallet g(pwalletMain.get());
    GuDepositScene deps(g);
    const int nNext = GuNextHeight();
    for (const int nSwitch : {(int)Consensus::FAMILY_RULE_HEIGHT_NEVER, nNext}) {
        FamilyRuleScope fr(nSwitch);
        const bool fOn = nSwitch == nNext;
        const std::string strAt = fOn ? " (switch at the next block)" : " (switch off)";
        // Receipt C (no choice): its payout carries the receipt's sats.
        CTransactionRef tx;
        DepositDischarge dc;
        BOOST_REQUIRE_EQUAL(GuDischargeDeposits(g, {deps.c.mtx.GetHash()}, tx, dc), "");
        BOOST_CHECK_MESSAGE(GuDepositVerdict(tx) == "", "receipt C's discharge" + strAt + ": " + GuDepositVerdict(tx));
        const CAmount nReceipt = deps.c.mtx.vout[0].nValue;
        BOOST_REQUIRE(nReceipt > 0);
        size_t nIn = 0;
        for (const CTxIn& in : tx->vin)
            nIn += in.prevout == COutPoint(deps.c.mtx.GetHash(), 0);
        BOOST_REQUIRE_EQUAL(nIn, 1U);
        CMutableTransaction m(*tx);
        m.vout[DepositDischargePayoutVout(0, dc.fBrassage)].nValue -= nReceipt;
        const std::string rShort = GuDepositVerdict(MakeTransactionRef(m));
        BOOST_CHECK_MESSAGE(rShort == (fOn ? "bad-deposit-discharge-underpaid" : ""),
                            strprintf("receipt C's payout less its %d sats%s: '%s'", nReceipt, strAt, rShort));
        // A with the gold choice, and B's protested receipt with the USD choice: consensus takes each.
        BOOST_REQUIRE_EQUAL(GuDischargeDeposits(g, {deps.a.mtx.GetHash()}, tx, dc), "");
        BOOST_CHECK_MESSAGE(GuDepositVerdict(tx) == "", "receipt A's choice discharge" + strAt + ": " + GuDepositVerdict(tx));
        BOOST_REQUIRE_EQUAL(GuDischargeDeposits(g, {deps.protestB.GetHash()}, tx, dc), "");
        BOOST_CHECK_MESSAGE(GuDepositVerdict(tx) == "", "receipt B's protested discharge" + strAt + ": " +
                            GuDepositVerdict(tx));
        mempool.clear();
    }
}

// The saver protests a choice receipt: the PROTEST re-states the choice, so its pre-auth verifies.
BOOST_AUTO_TEST_CASE(gu_wallet_protest_deposit_choice)
{
    GuSwitch sw(0);
    GuWallet g(pwalletMain.get());
    GuDepositScene scene(g);
    CTransactionRef tx;
    DepositProtest pr;
    BOOST_REQUIRE_EQUAL(GuProtestDeposit(g, scene.a.mtx.GetHash(), tx, pr), "");
    BOOST_CHECK(pr.choice == scene.ch.gold);
    BOOST_CHECK_EQUAL(GuDepositVerdict(tx), "");
}

// Receipts without a choice keep the old bytes: a discharge without the trailer (and the same before the switch), a
// protest without it. Before the switch a choice receipt is refused in the wallet, with the reason.
BOOST_AUTO_TEST_CASE(gu_wallet_deposit_no_choice)
{
    GuSwitch sw(0);
    GuWallet g(pwalletMain.get());
    GuDepositScene scene(g);
    CTransactionRef tx;
    DepositDischarge dc;
    BOOST_REQUIRE_EQUAL(GuDischargeDeposits(g, {scene.c.mtx.GetHash()}, tx, dc), "");
    DepositDischarge expect;   // what the wallet built before choices
    expect.nHouseID = 91;
    DepositDischargeEntry e;
    e.vchHolderPubKey = scene.c.d.vchHolderPubKey;
    e.vchPayoutScript = scene.c.d.vchPayoutScript;
    e.vchPreAuthSig = scene.c.d.vchPreAuthSig;
    expect.vEntries.push_back(e);
    expect.nPrevProtestOpen = 0;
    expect.nRateNamed = 1000;   // the unit tests' rate
    expect.fBrassage = dc.fBrassage;
    BOOST_CHECK(tx->vchDepositPayload == GuBytes(expect));
    BOOST_CHECK_EQUAL(GuDepositVerdict(tx), "");
    CTransactionRef txPro;
    DepositProtest pr;
    BOOST_REQUIRE_EQUAL(GuProtestDeposit(g, scene.c.mtx.GetHash(), txPro, pr), "");
    BOOST_CHECK(!pr.choice.IsSet());   // so no trailer: the payload ends at the holder's signature, as before
    BOOST_CHECK_EQUAL(GuDepositVerdict(txPro), "");
    {
        GuSwitch off(Consensus::NATIVE_TOKEN_HEIGHT_NEVER);
        CTransactionRef txOff;
        DepositDischarge dcOff;
        BOOST_REQUIRE_EQUAL(GuDischargeDeposits(g, {scene.c.mtx.GetHash()}, txOff, dcOff), "");
        BOOST_CHECK(txOff->vchDepositPayload == tx->vchDepositPayload);
        BOOST_CHECK_EQUAL(GuDepositVerdict(txOff), "");
        BOOST_CHECK_EQUAL(GuDischargeDeposits(g, {scene.c.mtx.GetHash(), scene.a.mtx.GetHash()}, txOff, dcOff),
                          scene.a.mtx.GetHash().GetHex() + ": this receipt's demand names a token choice; its discharge "
                          "needs the gold and USD switch, which is not on at the next block on this network");
        DepositProtest prOff;
        BOOST_CHECK_EQUAL(GuProtestDeposit(g, scene.a.mtx.GetHash(), txOff, prOff),
                          "This demand names a token choice; its protest needs the gold and USD switch, which is not on "
                          "at the next block on this network");
    }
}

// ---- GU-1 draft 4 B (D-2026-12-23-3): the house's wallet delivers the tokens a choice demand names -------------------
// While a choice demand would still be inside the token window (6 clock blocks from it) at the block after next, so a
// slow block still clears it, and the house's wallet holds enough of one token its holder named, confirmed and with no
// frozen units, the discharge pays the entry in that token at its own output; otherwise in sECX, as before. Each built transaction goes through consensus: the shape checks, the issued
// annex (its shape, the units' flow token by token, the frozen units' flow), and the operation check at the next block,
// whose house record carries the public count of choice demands paid short. Before this the wallet paid every choice
// entry in sECX, so the count rose on every one.

namespace {

/** n header-only blocks on top of the tip, undone at the end of the scope: the token window counts from the demand's
 *  block. nSeed keeps the hashes of nested scopes apart. */
struct GuEmptyTip {
    std::vector<uint256> vHash;
    std::vector<CBlockIndex> vIndex;
    CBlockIndex* pPrevTip = nullptr;
    explicit GuEmptyTip(int n, uint32_t nSeed = 0xe70000) : vHash(n), vIndex(n)
    {
        LOCK(cs_main);
        pPrevTip = chainActive.Tip();
        CBlockIndex* pPrev = pPrevTip;
        for (int i = 0; i < n; i++) {
            vHash[i] = ArithToUint256(arith_uint256(nSeed + i));
            vIndex[i].phashBlock = &vHash[i];
            vIndex[i].pprev = pPrev;
            vIndex[i].nHeight = pPrev->nHeight + 1;
            vIndex[i].nTime = pPrev->nTime + 1;
            vIndex[i].BuildSkip();
            pPrev = &vIndex[i];
        }
        chainActive.SetTip(pPrev);
    }
    ~GuEmptyTip()
    {
        SyncWithValidationInterfaceQueue();
        LOCK(cs_main);
        chainActive.SetTip(pPrevTip);
    }
};

/** The chain's clock in time, as a node keeps it, for the scope (the unit tests count blocks by default): each block's
 *  time from fnTime(h), genesis to the tip, and from them each block's clock record and the chain clock at the tip, as
 *  connecting the blocks writes them (AdvanceChainClock on each block's median time past). The block times are restored
 *  at the end of the scope. */
struct GuTimedClock {
    const bool fWas;
    std::vector<std::pair<CBlockIndex*, uint32_t>> vTimeBefore;
    GuTimedClock(GuWallet& g, const std::function<int64_t(int)>& fnTime) : fWas(g_fClockIsHeightForTests)
    {
        g_fClockIsHeightForTests = false;
        std::vector<CBlockIndex*> vIndex;   // genesis first
        {
            LOCK(cs_main);
            for (CBlockIndex* p = chainActive.Tip(); p; p = p->pprev)
                vIndex.insert(vIndex.begin(), p);
            for (CBlockIndex* p : vIndex) {
                vTimeBefore.emplace_back(p, p->nTime);
                p->nTime = (uint32_t)fnTime(p->nHeight);
            }
        }
        g.Units([&](CUnitsView& v) {
            v.Erase(ChainClockKey());
            for (CBlockIndex* p : vIndex)
                if (p->nHeight > 0)
                    AdvanceChainClock(v, (uint32_t)p->nHeight, p->GetMedianTimePast(),
                                      Params().GetConsensus().GramAt(p->nHeight));
        });
    }
    ~GuTimedClock()
    {
        LOCK(cs_main);
        for (const auto& e : vTimeBefore)
            e.first->nTime = e.second;
        g_fClockIsHeightForTests = fWas;
    }
};

/** A token coin of this wallet (GuWallet::TokenCoin) that the chain holds too, so consensus's input reads (the frozen
 *  check, the annex's flow) find it. */
COutPoint GuTokenCoin(GuWallet& g, const uint256& tokenID, uint64_t nUnits, uint64_t nFrozen = 0)
{
    const COutPoint out = g.TokenCoin(tokenID, nUnits, nFrozen);
    Coin c(g.Tx(out.hash)->vout[0], 1, false, false, false, uint256());
    c.SetIssued(tokenID, nUnits, nFrozen);
    LOCK(cs_main);
    pcoinsTip->AddCoin(out, std::move(c), false);
    return out;
}

/** nCount token coins of nUnits each, in one transaction to this wallet (as anyone may send them), the chain holding
 *  them too. */
std::vector<COutPoint> GuTokenCoins(GuWallet& g, const uint256& tokenID, size_t nCount, uint64_t nUnits)
{
    BOOST_REQUIRE(nCount < MAX_ISSUED_OUTS);
    CMutableTransaction m;
    m.nVersion = TRANSACTION_TOKEN_VERSION;
    m.nIssuedOp = ISSUED_OP_TRANSFER;
    for (size_t i = 0; i < nCount; i++) {
        m.vout.push_back(CTxOut(ISSUED_COIN_VALUE, GetScriptForDestination(g.NewKey().GetID())));
        CIssuedOut o;
        o.nOut = (uint32_t)i;
        o.tokenID = tokenID;
        o.nUnits = nUnits;
        m.vIssuedOut.push_back(o);
    }
    const uint256 txid = g.Confirmed(m).hash;
    std::vector<COutPoint> v;
    LOCK(cs_main);
    for (size_t i = 0; i < nCount; i++) {
        const COutPoint out(txid, (uint32_t)i);
        Coin c(g.Tx(txid)->vout[i], 1, false, false, false, uint256());
        c.SetIssued(tokenID, nUnits, 0);
        pcoinsTip->AddCoin(out, std::move(c), false);
        v.push_back(out);
    }
    return v;
}

/** The issued annex as consensus takes it: its shape, the units' flow token by token (CheckIssuedFlow), and the frozen
 *  units' flow (ConnectIssuedTx on a scratch view of the units, so nothing is written). */
std::string GuIssuedVerdict(const CTransactionRef& tx)
{
    std::string strReason;
    if (!CheckIssuedShape(*tx, strReason))
        return "shape: " + strReason;
    LOCK(cs_main);
    std::vector<Coin> vCoin(tx->vin.size());
    std::vector<const Coin*> vSpent(tx->vin.size(), nullptr);
    for (size_t i = 0; i < tx->vin.size(); i++) {
        if (pcoinsTip->GetCoin(tx->vin[i].prevout, vCoin[i]))
            vSpent[i] = &vCoin[i];
    }
    if (!CheckIssuedFlow(*tx, vSpent, strReason))
        return "flow: " + strReason;
    CUnitsView units(punitsdb.get());
    CValidationState state;
    if (!ConnectIssuedTx(*tx, *pcoinsTip, units, chainActive.Height() + 1, state, OpPath::BLOCK))
        return "connect: " + state.GetRejectReason();
    return "";
}

/** Does this wallet offer the token coin (ListIssuedCoins: unspent, or spent only by an abandoned transaction)? */
bool GuCoinListed(GuWallet& g, const uint256& tokenID, const COutPoint& out)
{
    std::vector<CIssuedWalletCoin> v;
    LOCK2(cs_main, g.w->cs_wallet);
    g.w->ListIssuedCoins(tokenID, v);
    return std::any_of(v.begin(), v.end(), [&](const CIssuedWalletCoin& c) { return c.outpoint == out; });
}

bool GuAbandoned(GuWallet& g, const uint256& txid)
{
    LOCK(g.w->cs_wallet);
    const auto it = g.w->mapWallet.find(txid);
    BOOST_REQUIRE(it != g.w->mapWallet.end());
    return it->second.isAbandoned();
}

bool GuSpends(const CTransactionRef& tx, const COutPoint& out)
{
    for (const CTxIn& in : tx->vin)
        if (in.prevout == out)
            return true;
    return false;
}

/** One demand of a scene: its house, mode and units, and the gold choice (1), the USD choice (2) or none (0). */
struct GuDeliverSpec {
    uint32_t nHouse;
    uint8_t nMode;
    uint64_t nUnits;
    int nChoice;
};

/** Note demands in one block, in block order (so the first is the oldest), each by its own holder; their houses Open. */
struct GuNoteDeliverScene {
    GuChoices ch;
    std::vector<GuNoteDemandTx> v;
    std::unique_ptr<GuDemandBlock> pblock;
    /** nChoice: 1 the gold choice, 2 the USD one, 10 + i vCustom[i], else none. */
    GuNoteDeliverScene(GuWallet& g, const std::vector<GuDeliverSpec>& vSpec,
                       const std::vector<DemandTokenChoice>& vCustom = std::vector<DemandTokenChoice>()) : ch(g)
    {
        const CPubKey partner = g.NewKey();
        std::set<uint32_t> setHouse;
        std::vector<CMutableTransaction> vtx;
        for (size_t i = 0; i < vSpec.size(); i++) {
            if (setHouse.insert(vSpec[i].nHouse).second)
                GuPutHouse(vSpec[i].nHouse, partner);
            const int n = vSpec[i].nChoice;
            const DemandTokenChoice c = n == 1 ? ch.gold : n == 2 ? ch.usd : n >= 10 ? vCustom.at(n - 10) : DemandTokenChoice();
            v.push_back(GuNoteDemand(vSpec[i].nHouse, GuWalletKey(g), vSpec[i].nMode, vSpec[i].nUnits, c, 100 + (int)i));
            vtx.push_back(v.back().mtx);
        }
        pblock.reset(new GuDemandBlock(vtx));
        for (const GuNoteDemandTx& d : v)
            GuNoteCustody(d, pblock->Height());
    }
    int Height() const { return pblock->Height(); }
    /** The entry of demand i in a discharge's payload (entries are in demand-id order). */
    size_t EntryOf(const NoteRedeem& r, size_t i) const
    {
        for (size_t k = 0; k < r.vDischarge.size(); k++)
            if (r.vDischarge[k].demandId == v[i].id)
                return k;
        BOOST_FAIL("demand not in the discharge");
        return 0;
    }
};

/** n gold choices each naming one token of its own, the tokens' records in the units DB. */
std::vector<DemandTokenChoice> GuOneTokenChoices(GuWallet& g, int n)
{
    std::vector<DemandTokenChoice> v;
    const CPubKey issuer = g.NewKey();
    for (int i = 0; i < n; i++) {
        DemandTokenChoice c;
        c.nKind = ISSUED_KIND_GOLD_MG;
        c.vTokenID = {g.Token(ISSUED_KIND_GOLD_MG, ISSUED_BURN_OFFCHAIN, 100, issuer, nullptr).tokenID};
        BOOST_REQUIRE(DemandTokenChoiceShapeOK(c));
        v.push_back(c);
    }
    return v;
}

/** The house's USD bid recorded at a USD-choice demand ('J', which RecordDemandUsdBid writes when the demand connects). */
void GuUsdBidAtDemand(GuWallet& g, uint32_t nHouse, int nHeight, uint64_t nCentsPerGram)
{
    g.Units([&](CUnitsView& u) { u.Put(DemandUsdBidKey(nHouse, (uint32_t)nHeight), nCentsPerGram); });
}

/** The interest margin the builders price at (the wallet's WalletClockMargin): nBlocks where the clock is the height,
 *  else six clock blocks a block. */
uint32_t GuMargin(uint32_t nBlocks) { return Params().GetConsensus().fClockIsHeight ? nBlocks : nBlocks * 6; }

/** What a note discharge pays note demand d, made at nHeight, at the confirmation margin: U + interest - spread (an Open
 *  house: no spread). The interest rounded as the builder rounds it at every height (the family rules' rounding: up
 *  for a demand of at least 1 g). */
uint64_t GuNoteOwedAtMargin(const GuNoteDemandTx& d, int nHeight)
{
    LOCK(cs_main);
    CHouse house;
    BOOST_REQUIRE(phousetree->GetHouse(d.dem.nHouseID, house));
    uint64_t nSigned = 0;
    for (const uint64_t u : d.dem.vUnits)
        nSigned += u;
    return d.dem.vUnits[0] + (uint64_t)NoteDemandInterestOwed(house, NoteDemandTag((uint32_t)nHeight, d.dem.fPreAuth),
        d.dem.vUnits[0], (uint32_t)(chainActive.Height() + 1) + GuMargin(6), Params().GetConsensus(),
        NoteDemandRoundsUp(nSigned));
}

/** A note discharge of the house's demands with the wallet's per-entry results. */
std::string GuDischargeNotesEntries(GuWallet& g, uint32_t nHouse, CTransactionRef& tx, NoteRedeem& r,
                                    std::vector<CDischargeEntryResult>& ve)
{
    std::string strFail;
    uint256 txid;
    uint32_t nRemaining = 0, nDone = 0;
    if (!g.w->DischargeDemands(strFail, txid, nRemaining, nDone, nHouse, 100000, false, 0, nullptr, &ve))
        return strFail;
    tx = g.Tx(txid);
    BOOST_REQUIRE(DecodeNotePayload(tx->vchNotePayload, r));
    BOOST_REQUIRE_EQUAL(ve.size(), r.vDischarge.size());
    return "";
}

/** The same for a deposit discharge. */
std::string GuDischargeDepositsEntries(GuWallet& g, const std::vector<uint256>& vTxid, CTransactionRef& tx,
                                       DepositDischarge& dc, std::vector<CDischargeEntryResult>& ve)
{
    std::string strFail;
    uint256 txid;
    CAmount amountPaid = 0;
    if (!g.w->DischargeDeposit(strFail, txid, amountPaid, vTxid, 100000, nullptr, nullptr, &ve))
        return strFail;
    tx = g.Tx(txid);
    BOOST_REQUIRE(DecodeDepositPayload(tx->vchDepositPayload, dc));
    BOOST_REQUIRE_EQUAL(ve.size(), dc.vEntries.size());
    return "";
}

/** Consensus on a note discharge (the shapes, the annex, the operation at the next block) and the house record it
 *  leaves: "" when it takes it. */
std::string GuNoteDeliverVerdict(const CTransactionRef& tx, CHouse& houseOut)
{
    const std::string strIssued = GuIssuedVerdict(tx);
    if (!strIssued.empty())
        return strIssued;
    return GuNoteVerdict(tx, &houseOut);
}

std::string GuDepositDeliverVerdict(const CTransactionRef& tx, CHouse& houseOut)
{
    const std::string strIssued = GuIssuedVerdict(tx);
    if (!strIssued.empty())
        return strIssued;
    return GuDepositVerdict(tx, &houseOut);
}

} // namespace

// A gold choice, the wallet holding more than enough of the second token its holder named: the entry's output carries
// exactly what it is owed at the margin in that token, the rest of the coin comes back as token change, consensus takes
// it and the house's count stays at zero. The same through the RPC, with the entry's fields.
BOOST_AUTO_TEST_CASE(gu_deliver_note_gold)
{
    GuSwitch sw(0);
    GuWallet g(pwalletMain.get());
    GuNoteDeliverScene s(g, {{85, NOTE_DEMAND_MODE_PREAUTH_CHOICE, 20000, 1}});
    const uint256 tok = s.ch.gold.vTokenID[1];
    const COutPoint coin = GuTokenCoin(g, tok, 30000);
    const uint64_t nOwed = GuNoteOwedAtMargin(s.v[0], s.Height());
    BOOST_REQUIRE(nOwed >= 20000 && nOwed < 30000);
    CTransactionRef tx;
    NoteRedeem r;
    std::vector<CDischargeEntryResult> ve;
    BOOST_REQUIRE_EQUAL(GuDischargeNotesEntries(g, 85, tx, r, ve), "");
    BOOST_CHECK_EQUAL((int)r.fPreAuthDischarge, (int)NOTE_DISCHARGE_CHOICE);
    CHouse h;
    BOOST_CHECK_EQUAL(GuNoteDeliverVerdict(tx, h), "");
    BOOST_CHECK_EQUAL(h.nGoldChoicePaidShort, 0U);
    BOOST_CHECK_EQUAL(h.nUsdChoicePaidShort, 0U);
    // vout[0]: the entry's payout script, the tokens, a token coin's value plus the sats of the custody coin the entry
    // burns; vout[1]: the token change to this wallet.
    BOOST_REQUIRE_EQUAL(tx->vIssuedOut.size(), 2U);
    const CIssuedOut* p0 = FindIssuedOut(*tx, 0);
    BOOST_REQUIRE(p0);
    BOOST_CHECK(p0->tokenID == tok);
    BOOST_CHECK_EQUAL(p0->nUnits, nOwed);
    BOOST_CHECK_EQUAL(p0->nFrozen, 0U);
    BOOST_CHECK(tx->vout[0].scriptPubKey == CScript(s.v[0].dem.vchPayoutScript.begin(), s.v[0].dem.vchPayoutScript.end()));
    BOOST_CHECK_EQUAL(tx->vout[0].nValue, ISSUED_COIN_VALUE + s.v[0].mtx.vout[0].nValue);
    const CIssuedOut* p1 = FindIssuedOut(*tx, 1);
    BOOST_REQUIRE(p1);
    BOOST_CHECK(p1->tokenID == tok);
    BOOST_CHECK_EQUAL(p1->nUnits, 30000 - nOwed);
    {
        LOCK(g.w->cs_wallet);
        BOOST_CHECK(g.w->IsMine(tx->vout[1]) & ISMINE_SPENDABLE);
    }
    BOOST_CHECK(GuSpends(tx, coin));
    // The value consensus gives the tokens, read by its own function: what the entry is owed.
    {
        LOCK(cs_main);
        uint64_t nMg = 0;
        std::string strReject;
        BOOST_CHECK(DischargeTokenValueForChecks(*tx, 0, 85, s.ch.gold, s.Height(), chainActive.Height() + 1, nMg,
                                                 strReject));
        BOOST_CHECK_EQUAL(nMg, nOwed);
    }
    BOOST_REQUIRE_EQUAL(ve.size(), 1U);
    BOOST_CHECK(ve[0].id == s.v[0].id);
    BOOST_CHECK_EQUAL(ve[0].nOut, 0U);
    BOOST_CHECK(ve[0].tokenID == tok);
    BOOST_CHECK_EQUAL(ve[0].nUnits, nOwed);
    BOOST_CHECK_EQUAL(ve[0].nMg, nOwed);
    BOOST_CHECK(!ve[0].fPaidShort);

    // The RPC, with the wallet holding exactly what is owed (the coin above is spent by the first build): no change.
    const COutPoint exact = GuTokenCoin(g, tok, nOwed);
    UniValue res;
    BOOST_REQUIRE_EQUAL(g.Call("dischargedemands", {85}, &res), "");
    const CTransactionRef tx2 = g.Tx(find_value(res, "txid"));
    BOOST_CHECK(GuSpends(tx2, exact));
    BOOST_CHECK(!GuSpends(tx2, coin));
    BOOST_REQUIRE_EQUAL(tx2->vIssuedOut.size(), 1U);
    BOOST_CHECK_EQUAL(GuNoteDeliverVerdict(tx2, h), "");
    BOOST_CHECK_EQUAL(h.nGoldChoicePaidShort, 0U);
    const UniValue& entries = find_value(res, "entries");
    BOOST_REQUIRE(entries.isArray());
    BOOST_REQUIRE_EQUAL(entries.size(), 1U);
    BOOST_CHECK_EQUAL(find_value(entries[0], "demand_id").get_str(), s.v[0].id.GetHex());
    BOOST_CHECK_EQUAL(find_value(entries[0], "vout").get_int(), 0);
    BOOST_CHECK(!find_value(entries[0], "paid_short").get_bool());
    const UniValue& tokens = find_value(entries[0], "tokens_delivered");
    BOOST_REQUIRE(tokens.isArray());
    BOOST_REQUIRE_EQUAL(tokens.size(), 1U);
    BOOST_CHECK_EQUAL(find_value(tokens[0], "token_id").get_str(), tok.GetHex());
    BOOST_CHECK_EQUAL(find_value(tokens[0], "units").get_int64(), (int64_t)nOwed);
    BOOST_CHECK_EQUAL(find_value(tokens[0], "mg").get_int64(), (int64_t)nOwed);
}

// A USD choice (a queue demand, mode 4) at house 86, whose USD bid recorded at the demand is 6543 cents a gram: the
// fewest cents whose value floor(cents x 1000 / 6543) reaches what is owed, valued at that recorded bid (not the house's
// rate now). House 87 has no USD bid recorded at its demand, so USD tokens count nothing there: sECX, and its USD count
// rises.
BOOST_AUTO_TEST_CASE(gu_deliver_note_usd)
{
    GuSwitch sw(0);
    GuWallet g(pwalletMain.get());
    GuNoteDeliverScene s(g, {{86, NOTE_DEMAND_MODE_PREAUTH_QUEUE_CHOICE, 30001, 2},
                             {87, NOTE_DEMAND_MODE_PREAUTH_QUEUE_CHOICE, 30001, 2}});
    const uint256 tok = s.ch.usd.vTokenID[0];
    GuUsdBidAtDemand(g, 86, s.Height(), 6543);
    GuTokenCoin(g, tok, 400000);
    GuTokenCoin(g, tok, 400000);
    const uint64_t nOwed = GuNoteOwedAtMargin(s.v[0], s.Height());
    const uint64_t nCents = (nOwed * 6543 + 999) / 1000;
    BOOST_REQUIRE(nCents * 1000 / 6543 >= nOwed && (nCents - 1) * 1000 / 6543 < nOwed);
    CTransactionRef tx;
    NoteRedeem r;
    std::vector<CDischargeEntryResult> ve;
    BOOST_REQUIRE_EQUAL(GuDischargeNotesEntries(g, 86, tx, r, ve), "");
    CHouse h;
    BOOST_CHECK_EQUAL(GuNoteDeliverVerdict(tx, h), "");
    BOOST_CHECK_EQUAL(h.nUsdChoicePaidShort, 0U);
    const CIssuedOut* p0 = FindIssuedOut(*tx, 0);
    BOOST_REQUIRE(p0);
    BOOST_CHECK(p0->tokenID == tok);
    BOOST_CHECK_EQUAL(p0->nUnits, nCents);
    BOOST_CHECK_EQUAL(ve[0].nUnits, nCents);
    BOOST_CHECK_EQUAL(ve[0].nMg, nCents * 1000 / 6543);
    BOOST_CHECK(!ve[0].fPaidShort);
    {
        LOCK(cs_main);
        uint64_t nMg = 0;
        std::string strReject;
        BOOST_CHECK(DischargeTokenValueForChecks(*tx, 0, 86, s.ch.usd, s.Height(), chainActive.Height() + 1, nMg,
                                                 strReject));
        BOOST_CHECK_EQUAL(nMg, ve[0].nMg);
    }
    // No USD bid recorded at house 87's demand: sECX, counted.
    BOOST_REQUIRE_EQUAL(GuDischargeNotesEntries(g, 87, tx, r, ve), "");
    BOOST_CHECK(tx->vIssuedOut.empty());
    BOOST_CHECK_EQUAL(GuNoteDeliverVerdict(tx, h), "");
    BOOST_CHECK_EQUAL(h.nUsdChoicePaidShort, 1U);
    BOOST_CHECK(ve[0].tokenID.IsNull());
    BOOST_CHECK(ve[0].fPaidShort);
}

// Too few: the wallet holds less of the named tokens than the entry is owed. It delivers none (one token per output, and
// a part would leave the sECX rest on a token coin) and pays all of it in sECX; consensus counts the entry short, and the
// wallet says so. Its token coins stay unspent.
BOOST_AUTO_TEST_CASE(gu_deliver_note_too_few)
{
    GuSwitch sw(0);
    GuWallet g(pwalletMain.get());
    GuNoteDeliverScene s(g, {{85, NOTE_DEMAND_MODE_PREAUTH_CHOICE, 20000, 1}});
    // Neither token alone covers it (two tokens together would, but an output carries one token).
    const COutPoint c0 = GuTokenCoin(g, s.ch.gold.vTokenID[0], 12000);
    const COutPoint c1 = GuTokenCoin(g, s.ch.gold.vTokenID[1], 12000);
    CTransactionRef tx;
    NoteRedeem r;
    std::vector<CDischargeEntryResult> ve;
    BOOST_REQUIRE_EQUAL(GuDischargeNotesEntries(g, 85, tx, r, ve), "");
    BOOST_CHECK(tx->vIssuedOut.empty());
    BOOST_CHECK(!GuSpends(tx, c0) && !GuSpends(tx, c1));
    BOOST_CHECK(tx->vout[0].nValue >= 20000);   // in sECX at the unit tests' rate, 1000 sats a gram
    CHouse h;
    BOOST_CHECK_EQUAL(GuNoteDeliverVerdict(tx, h), "");
    BOOST_CHECK_EQUAL(h.nGoldChoicePaidShort, 1U);
    BOOST_CHECK(ve[0].tokenID.IsNull());
    BOOST_CHECK_EQUAL(ve[0].nUnits, 0U);
    BOOST_CHECK(ve[0].fPaidShort);
}

// The window, on the height clock the unit tests keep, where the block after next is the next + 1. 5 clock blocks after
// the demand the tokens are delivered, and consensus values them as the wallet did; the transaction still clears a slow
// block at 6, the window's last, and is refused as token-late at 7 (why the wallet plans against the block after next).
// At 6 the wallet pays sECX, counted, though it holds plenty.
BOOST_AUTO_TEST_CASE(gu_deliver_note_window_blocks)
{
    GuSwitch sw(0);
    GuWallet g(pwalletMain.get());
    GuNoteDeliverScene s(g, {{85, NOTE_DEMAND_MODE_PREAUTH_CHOICE, 20000, 1}});
    const COutPoint coin = GuTokenCoin(g, s.ch.gold.vTokenID[0], 100000);
    CTransactionRef tx;
    NoteRedeem r;
    std::vector<CDischargeEntryResult> ve;
    CHouse h;
    {
        GuEmptyTip tip(5);   // the next block is the demand's + 6: the window's last block, inside the wallet's margin
        BOOST_CHECK_EQUAL(ClockSince(s.Height(), s.Height() + 6).Value(), 6);
        BOOST_REQUIRE_EQUAL(GuDischargeNotesEntries(g, 85, tx, r, ve), "");
        BOOST_CHECK(tx->vIssuedOut.empty());
        BOOST_CHECK(!GuSpends(tx, coin));
        BOOST_CHECK_EQUAL(GuNoteDeliverVerdict(tx, h), "");
        BOOST_CHECK_EQUAL(h.nGoldChoicePaidShort, 1U);
        BOOST_CHECK(ve[0].tokenID.IsNull());
        BOOST_CHECK(ve[0].fPaidShort);
    }
    {
        GuEmptyTip tip(4);   // the demand's + 5: the last block the wallet delivers at
        BOOST_CHECK_EQUAL(ClockSince(s.Height(), s.Height() + 5).Value(), 5);
        BOOST_REQUIRE_EQUAL(GuDischargeNotesEntries(g, 85, tx, r, ve), "");
        BOOST_REQUIRE_EQUAL(tx->vIssuedOut.size(), 2U);
        BOOST_CHECK(GuSpends(tx, coin));
        BOOST_CHECK_EQUAL(GuNoteDeliverVerdict(tx, h), "");
        BOOST_CHECK_EQUAL(h.nGoldChoicePaidShort, 0U);
        BOOST_CHECK(!ve[0].fPaidShort);
        // Consensus's valuation at 5 is the wallet's (its Verify ran the same function before sending).
        {
            LOCK(cs_main);
            uint64_t nMg = 0;
            std::string strReject;
            BOOST_CHECK(DischargeTokenValueForChecks(*tx, ve[0].nOut, 85, s.ch.gold, s.Height(), s.Height() + 5, nMg,
                                                     strReject));
            BOOST_CHECK_EQUAL(nMg, ve[0].nMg);
            BOOST_CHECK_EQUAL(FindIssuedOut(*tx, ve[0].nOut)->nUnits, ve[0].nUnits);
        }
        {
            GuEmptyTip slow(1, 0xe80000);   // one block late: the window's last block still takes it
            BOOST_CHECK_EQUAL(GuNoteDeliverVerdict(tx, h), "");
            BOOST_CHECK_EQUAL(h.nGoldChoicePaidShort, 0U);
        }
        {
            GuEmptyTip late(2, 0xe90000);   // two blocks late: past the window
            BOOST_CHECK_EQUAL(GuNoteVerdict(tx), "bad-note-redeem-discharge-token-late");
        }
    }
}

// The window on the chain's clock, as consensus measures it (ClockSince), not the block count: the block after next is
// judged on the next block's clock, which steps by its median time past, known but for the next block's own time. The
// demand at H = 1, the tip at 5 (blocks 0..4 at t0, t1, t2 = t1 + d1, t3 = t2 + d2, t4): the next block's clock is d1
// (capped at an hour) and the block after next's at most d1 + d2, which a slow block with a late time reaches.
// - d1 = 3000 s, d2 = 1200 s: 5 clock blocks at the next block but up to 7 at the one after: sECX, counted (a delivery
//   that missed a block would be token-late).
// - d1 = 3000 s, d2 = 500 s: 5, at most 5: the tokens, which still clear a slow block.
// - d1 = 3700 s, d2 = 100 s: 6, at most 6: the tokens, which still clear a slow block.
BOOST_AUTO_TEST_CASE(gu_deliver_note_window_clock)
{
    // The clock records' reads, under the timed clock, assert cs_main (ReadViewScope)
    const auto fnClockSince = [](uint32_t nStart, int nNow) { LOCK(cs_main); return ClockSince(nStart, nNow).Value(); };
    GuSwitch sw(0);
    GuWallet g(pwalletMain.get());
    GuNoteDeliverScene s(g, {{85, NOTE_DEMAND_MODE_PREAUTH_CHOICE, 20000, 1}});
    const int H = s.Height();
    BOOST_REQUIRE_EQUAL(H, 1);
    GuTokenCoin(g, s.ch.gold.vTokenID[0], 100000);
    GuTokenCoin(g, s.ch.gold.vTokenID[0], 100000);
    const int64_t T = 1700000000;
    CTransactionRef tx;
    NoteRedeem r;
    std::vector<CDischargeEntryResult> ve;
    CHouse h;
    for (const auto& c : std::vector<std::pair<int64_t, int64_t>>{{3000, 1200}, {3000, 500}, {3700, 100}}) {
        const int64_t d1 = c.first, d2 = c.second;
        const auto fnTime = [=](int n) {
            const int64_t t[] = {T, T + 1, T + 1 + d1, T + 1 + d1 + d2, T + 2 + d1 + d2, T + 100000 + d1 + d2};
            return t[n];
        };
        const int64_t nNextClock = std::min<int64_t>(d1, 3600) / 600, nAfterNextMax = (std::min<int64_t>(d1, 3600) + d2) / 600;
        BOOST_TEST_MESSAGE("d1 " << d1 << " d2 " << d2);
        GuEmptyTip tip(3);
        GuTimedClock clock(g, fnTime);
        BOOST_CHECK_EQUAL(fnClockSince(H, H + 4), nNextClock);
        BOOST_REQUIRE_EQUAL(GuDischargeNotesEntries(g, 85, tx, r, ve), "");
        BOOST_CHECK_EQUAL(GuNoteDeliverVerdict(tx, h), "");
        const bool fDeliver = nAfterNextMax <= DEMAND_CHOICE_TOKEN_CLOCK_BLOCKS;
        BOOST_CHECK_EQUAL(tx->vIssuedOut.empty(), !fDeliver);
        BOOST_CHECK_EQUAL(h.nGoldChoicePaidShort, fDeliver ? 0U : 1U);
        BOOST_CHECK_EQUAL(ve[0].fPaidShort, !fDeliver);
        if (fDeliver) {
            LOCK(cs_main);
            uint64_t nMg = 0;
            std::string strReject;
            BOOST_CHECK(DischargeTokenValueForChecks(*tx, ve[0].nOut, 85, s.ch.gold, H, H + 4, nMg, strReject));
            BOOST_CHECK_EQUAL(nMg, ve[0].nMg);
        }
        // A slow block next, with the latest time: the block after next's clock reaches the bound.
        GuEmptyTip slow(1, 0xe80000);
        GuTimedClock clockSlow(g, fnTime);
        BOOST_CHECK_EQUAL(fnClockSince(H, H + 5), nAfterNextMax);
        if (fDeliver) {
            BOOST_CHECK_EQUAL(GuNoteDeliverVerdict(tx, h), "");
            BOOST_CHECK_EQUAL(h.nGoldChoicePaidShort, 0U);
        }
    }
}

// A token discharge the next block refuses for good is abandoned once it is in no mempool (the stale sweep evicts it), so
// its coins are spendable again and the house's next discharge pays the entry in sECX: a delivery past its window,
// through the eviction's notice and through the next block's; a delivery whose coin a FREEZE has frozen since. Not one
// that would still clear.
BOOST_AUTO_TEST_CASE(gu_deliver_abandon_refused)
{
    GuSwitch sw(0);
    GuWallet g(pwalletMain.get());
    GuNoteDeliverScene s(g, {{85, NOTE_DEMAND_MODE_PREAUTH_CHOICE, 20000, 1}});
    const uint256 tok = s.ch.gold.vTokenID[0];
    const COutPoint coin = GuTokenCoin(g, tok, 100000);
    CTransactionRef tx;
    NoteRedeem r;
    std::vector<CDischargeEntryResult> ve;
    {
        GuEmptyTip tip(4);   // the next block is the demand's + 5: delivered
        BOOST_REQUIRE_EQUAL(GuDischargeNotesEntries(g, 85, tx, r, ve), "");
        BOOST_REQUIRE(GuSpends(tx, coin));
        BOOST_CHECK(!GuCoinListed(g, tok, coin));
        {
            GuEmptyTip slow(1, 0xe80000);   // + 6: it still clears
            g.w->TransactionRemovedFromMempool(tx);
            BOOST_CHECK(!GuAbandoned(g, tx->GetHash()));
            BOOST_CHECK(!GuCoinListed(g, tok, coin));
        }
        {
            GuEmptyTip late(2, 0xe90000);   // + 7: token-late, for good
            g.w->TransactionRemovedFromMempool(tx);
            BOOST_CHECK(GuAbandoned(g, tx->GetHash()));
            BOOST_CHECK(GuCoinListed(g, tok, coin));
        }
    }
    {
        GuEmptyTip tip(4);
        BOOST_REQUIRE_EQUAL(GuDischargeNotesEntries(g, 85, tx, r, ve), "");
        BOOST_REQUIRE(GuSpends(tx, coin));
        GuEmptyTip late(2, 0xe90000);
        // The next block's notice, the tip's own (the pass runs only once caught up; a discharge in no mempool after a
        // restart is caught there too).
        g.w->BlockConnected({}, std::make_shared<const CBlock>(Params().GenesisBlock()), chainActive.Tip(), {});
        BOOST_CHECK(GuAbandoned(g, tx->GetHash()));
        BOOST_CHECK(GuCoinListed(g, tok, coin));
        CTransactionRef tx2;
        BOOST_REQUIRE_EQUAL(GuDischargeNotesEntries(g, 85, tx2, r, ve), "");
        BOOST_CHECK(tx2->vIssuedOut.empty());
        BOOST_CHECK(!GuSpends(tx2, coin));
        BOOST_CHECK(ve[0].fPaidShort);
    }
    {
        GuEmptyTip tip(4);
        BOOST_REQUIRE_EQUAL(GuDischargeNotesEntries(g, 85, tx, r, ve), "");
        BOOST_REQUIRE(GuSpends(tx, coin));
        // The issuer freezes the delivered coin: the discharge is refused at the next block (token-frozen).
        g.Units([&](CUnitsView& u) { u.Put(IssuedFrozenKey(coin.hash, coin.n), (uint64_t)1); });
        g.w->TransactionRemovedFromMempool(tx);
        BOOST_CHECK(GuAbandoned(g, tx->GetHash()));
    }
}

// GU1-P12-n2 (FR-1 DAMAGED step 3, moved from step 1): WalletTokenDischargeRefused runs in its own scope, and a clock
// record that reads damaged is not "token-late". The discharge past its token window is abandoned on an intact clock
// (gu_deliver_abandon_refused); with the next block's clock record damaged it is kept, its token coin still spent by
// it, and abandoned once the record reads again.
BOOST_AUTO_TEST_CASE(gu1_p12_n2_damaged_clock_keeps_the_discharge)
{
    GuSwitch sw(0);
    GuWallet g(pwalletMain.get());
    GuNoteDeliverScene s(g, {{85, NOTE_DEMAND_MODE_PREAUTH_CHOICE, 20000, 1}});
    const uint256 tok = s.ch.gold.vTokenID[0];
    const COutPoint coin = GuTokenCoin(g, tok, 100000);
    CTransactionRef tx;
    NoteRedeem r;
    std::vector<CDischargeEntryResult> ve;
    GuEmptyTip tip(4);   // the next block is the demand's + 5: delivered
    BOOST_REQUIRE_EQUAL(GuDischargeNotesEntries(g, 85, tx, r, ve), "");
    BOOST_REQUIRE(GuSpends(tx, coin));
    GuEmptyTip late(2, 0xe90000);   // + 7: token-late, for good, on an intact clock
    {
        WalletClockHoleScope hole(chainActive.Height() + 1);
        g.w->TransactionRemovedFromMempool(tx);
        BOOST_CHECK(!GuAbandoned(g, tx->GetHash()));
        BOOST_CHECK(!GuCoinListed(g, tok, coin));
    }
    g.w->TransactionRemovedFromMempool(tx);
    BOOST_CHECK(GuAbandoned(g, tx->GetHash()));
    BOOST_CHECK(GuCoinListed(g, tok, coin));
}

// A full annex ends the batch (draft 4 G's split is not built). Nine gold-choice demands each naming a token of its own,
// the wallet holding all nine: the first eight are paid in tokens (eight tokens is an annex's most) and the ninth, which
// the next discharge can still pay in its token, is left to it ("remaining"), not paid in sECX now. Late in the window
// (5 clock blocks at the next block: the tokens still clear the block after next, but the next discharge plans past
// the window) the ninth is paid in sECX in the same batch, and counted.
BOOST_AUTO_TEST_CASE(gu_deliver_annex_full_tokens)
{
    GuSwitch sw(0);
    GuWallet g(pwalletMain.get());
    const std::vector<DemandTokenChoice> vChoice = GuOneTokenChoices(g, 9);
    std::vector<GuDeliverSpec> vSpec;
    for (int i = 0; i < 9; i++)
        vSpec.push_back(GuDeliverSpec{92, NOTE_DEMAND_MODE_PREAUTH_CHOICE, 20000, 10 + i});
    GuNoteDeliverScene s(g, vSpec, vChoice);
    for (const DemandTokenChoice& c : vChoice) {
        GuTokenCoin(g, c.vTokenID[0], 100000);
        GuTokenCoin(g, c.vTokenID[0], 100000);
    }
    std::string strFail;
    uint256 txid;
    uint32_t nRemaining = 0, nDone = 0;
    std::vector<CDischargeEntryResult> ve;
    BOOST_REQUIRE(g.w->DischargeDemands(strFail, txid, nRemaining, nDone, 92, 100000, false, 0, nullptr, &ve));
    BOOST_CHECK_EQUAL(nDone, 8U);
    BOOST_CHECK_EQUAL(nRemaining, 1U);
    CTransactionRef tx = g.Tx(txid);
    NoteRedeem r;
    BOOST_REQUIRE(DecodeNotePayload(tx->vchNotePayload, r));
    BOOST_REQUIRE_EQUAL(r.vDischarge.size(), 8U);
    for (const NoteDischargeEntry& e : r.vDischarge)
        BOOST_CHECK(e.demandId != s.v[8].id);   // the newest is left to the next discharge
    for (const CDischargeEntryResult& er : ve)
        BOOST_CHECK(!er.tokenID.IsNull() && !er.fPaidShort);
    BOOST_CHECK_EQUAL(tx->vIssuedOut.size(), 16U);   // eight deliveries, eight changes
    CHouse h;
    BOOST_CHECK_EQUAL(GuNoteDeliverVerdict(tx, h), "");
    BOOST_CHECK_EQUAL(h.nGoldChoicePaidShort, 0U);
    {
        GuEmptyTip tip(4);   // the next block is the demand's + 5
        BOOST_REQUIRE(g.w->DischargeDemands(strFail, txid, nRemaining, nDone, 92, 100000, false, 0, nullptr, &ve));
        BOOST_CHECK_EQUAL(nDone, 9U);
        BOOST_CHECK_EQUAL(nRemaining, 0U);
        tx = g.Tx(txid);
        BOOST_REQUIRE(DecodeNotePayload(tx->vchNotePayload, r));
        const size_t k8 = s.EntryOf(r, 8);
        BOOST_CHECK(ve[k8].tokenID.IsNull() && ve[k8].fPaidShort);
        BOOST_CHECK_EQUAL(GuNoteDeliverVerdict(tx, h), "");
        BOOST_CHECK_EQUAL(h.nGoldChoicePaidShort, 1U);
    }
}

// The same with the outputs: sixty-four gold-choice demands, one token, enough for all: sixty-three deliveries and the
// change fill the annex's 64 outputs, and the sixty-fourth is left to the next discharge.
BOOST_AUTO_TEST_CASE(gu_deliver_annex_full_outputs)
{
    GuSwitch sw(0);
    GuWallet g(pwalletMain.get());
    std::vector<GuDeliverSpec> vSpec;
    for (int i = 0; i < 64; i++)   // 15 g each: the 1,000 g of notes GuPutHouse records outstanding cover them
        vSpec.push_back(GuDeliverSpec{92, NOTE_DEMAND_MODE_PREAUTH_CHOICE, 15000, 1});
    GuNoteDeliverScene s(g, vSpec);
    GuTokenCoin(g, s.ch.gold.vTokenID[0], 64 * 20000);
    std::string strFail;
    uint256 txid;
    uint32_t nRemaining = 0, nDone = 0;
    std::vector<CDischargeEntryResult> ve;
    BOOST_REQUIRE(g.w->DischargeDemands(strFail, txid, nRemaining, nDone, 92, 100000, false, 0, nullptr, &ve));
    BOOST_CHECK_EQUAL(nDone, 63U);
    BOOST_CHECK_EQUAL(nRemaining, 1U);
    const CTransactionRef tx = g.Tx(txid);
    BOOST_CHECK_EQUAL(tx->vIssuedOut.size(), 64U);
    for (const CDischargeEntryResult& er : ve)
        BOOST_CHECK(!er.tokenID.IsNull() && !er.fPaidShort);
    NoteRedeem r;
    BOOST_REQUIRE(DecodeNotePayload(tx->vchNotePayload, r));
    for (const NoteDischargeEntry& e : r.vDischarge)
        BOOST_CHECK(e.demandId != s.v[63].id);
    CHouse h;
    BOOST_CHECK_EQUAL(GuNoteDeliverVerdict(tx, h), "");
    BOOST_CHECK_EQUAL(h.nGoldChoicePaidShort, 0U);
}

// Deposits: the caller names the batch, so a full annex sends nothing and names the receipts to leave for a later call;
// the first eight alone go through, all in tokens. Late in the window the ninth is paid in sECX in the batch, counted.
BOOST_AUTO_TEST_CASE(gu_deliver_annex_full_deposit)
{
    GuSwitch sw(0);
    GuWallet g(pwalletMain.get());
    const std::vector<DemandTokenChoice> vChoice = GuOneTokenChoices(g, 9);
    GuPutHouse(93, g.NewKey());
    std::vector<GuDepositDemandTx> vDem;
    std::vector<CMutableTransaction> vtx;
    for (int i = 0; i < 9; i++) {
        vDem.push_back(GuDepositDemand(93, GuWalletKey(g), vChoice[i], 20 + i));
        vtx.push_back(vDem.back().mtx);
    }
    GuDemandBlock block(vtx);
    const uint32_t nTag = NoteDemandTag((uint32_t)block.Height(), NOTE_DEMAND_MODE_PREAUTH);
    std::vector<uint256> vTxid;
    for (const GuDepositDemandTx& d : vDem) {
        GuDepositCustody(d.mtx, d.d, nTag, block.Height());
        vTxid.push_back(d.mtx.GetHash());
    }
    for (const DemandTokenChoice& c : vChoice) {
        GuTokenCoin(g, c.vTokenID[0], 100000);
        GuTokenCoin(g, c.vTokenID[0], 100000);
    }
    CTransactionRef tx;
    DepositDischarge dc;
    std::vector<CDischargeEntryResult> ve;
    const std::string strFail = GuDischargeDepositsEntries(g, vTxid, tx, dc, ve);
    BOOST_CHECK(strFail.find("takes at most 8 tokens, 64 token outputs and 50 token coins") != std::string::npos);
    BOOST_CHECK(strFail.find(vTxid[8].GetHex()) != std::string::npos);
    BOOST_CHECK(strFail.find(vTxid[7].GetHex()) == std::string::npos);
    const std::vector<uint256> vFirst(vTxid.begin(), vTxid.begin() + 8);
    BOOST_REQUIRE_EQUAL(GuDischargeDepositsEntries(g, vFirst, tx, dc, ve), "");
    for (const CDischargeEntryResult& er : ve)
        BOOST_CHECK(!er.tokenID.IsNull() && !er.fPaidShort);
    CHouse h;
    BOOST_CHECK_EQUAL(GuDepositDeliverVerdict(tx, h), "");
    BOOST_CHECK_EQUAL(h.nGoldChoicePaidShort, 0U);
    {
        GuEmptyTip tip(4);   // the next block is the demand's + 5
        BOOST_REQUIRE_EQUAL(GuDischargeDepositsEntries(g, vTxid, tx, dc, ve), "");
        BOOST_CHECK(ve[8].tokenID.IsNull() && ve[8].fPaidShort);
        BOOST_CHECK_EQUAL(GuDepositDeliverVerdict(tx, h), "");
        BOOST_CHECK_EQUAL(h.nGoldChoicePaidShort, 1U);
    }
}

// Many small coins of a named token. The delivery spends the largest coins first, so dust anyone sends the house costs
// it nothing (one input, not hundreds); and it spends at most 50 token coins (MAX_DELIVERY_COINS), so a delivery that
// would need more is paid in sECX and counted, rather than the discharge growing toward the standard weight and failing
// at its oldest demand, which blocked every discharge after it.
BOOST_AUTO_TEST_CASE(gu_deliver_dust_coins)
{
    GuSwitch sw(0);
    GuWallet g(pwalletMain.get());
    const std::vector<DemandTokenChoice> vChoice = GuOneTokenChoices(g, 2);
    GuNoteDeliverScene s(g, {{85, NOTE_DEMAND_MODE_PREAUTH_CHOICE, 20000, 1},
                             {86, NOTE_DEMAND_MODE_PREAUTH_CHOICE, 20000, 10},
                             {87, NOTE_DEMAND_MODE_PREAUTH_CHOICE, 20000, 11}}, vChoice);
    CTransactionRef tx;
    NoteRedeem r;
    std::vector<CDischargeEntryResult> ve;
    CHouse h;
    const auto fnTokenInputs = [](const CTransactionRef& t, const std::set<COutPoint>& set) {
        size_t n = 0;
        for (const CTxIn& in : t->vin)
            n += set.count(in.prevout);
        return n;
    };
    // 660 one-unit coins, then the house's own coin: the delivery spends that one alone.
    std::set<COutPoint> setGold;
    for (int i = 0; i < 11; i++)
        for (const COutPoint& o : GuTokenCoins(g, s.ch.gold.vTokenID[0], 60, 1))
            setGold.insert(o);
    const COutPoint big = GuTokenCoin(g, s.ch.gold.vTokenID[0], 100000);
    BOOST_REQUIRE_EQUAL(GuDischargeNotesEntries(g, 85, tx, r, ve), "");
    BOOST_CHECK(!ve[0].tokenID.IsNull() && !ve[0].fPaidShort);
    BOOST_CHECK(GuSpends(tx, big));
    BOOST_CHECK_EQUAL(fnTokenInputs(tx, setGold), 0U);
    BOOST_CHECK(GetTransactionWeight(*tx) < (int64_t)MAX_STANDARD_TX_WEIGHT / 20);
    BOOST_CHECK_EQUAL(GuNoteDeliverVerdict(tx, h), "");
    BOOST_CHECK_EQUAL(h.nGoldChoicePaidShort, 0U);
    // Coins sized so 50 of them cover what is owed: delivered, from 50 token inputs.
    const uint64_t nOwedB = GuNoteOwedAtMargin(s.v[1], s.Height());
    const uint64_t nSizeB = (nOwedB + 49) / 50;
    BOOST_REQUIRE(49 * nSizeB < nOwedB);
    std::vector<COutPoint> vB = GuTokenCoins(g, vChoice[0].vTokenID[0], 60, nSizeB);
    BOOST_REQUIRE_EQUAL(GuDischargeNotesEntries(g, 86, tx, r, ve), "");
    BOOST_CHECK(!ve[0].tokenID.IsNull() && !ve[0].fPaidShort);
    BOOST_CHECK_EQUAL(ve[0].nUnits, nOwedB);
    BOOST_CHECK_EQUAL(fnTokenInputs(tx, std::set<COutPoint>(vB.begin(), vB.end())), 50U);
    BOOST_CHECK_EQUAL(GuNoteDeliverVerdict(tx, h), "");
    BOOST_CHECK_EQUAL(h.nGoldChoicePaidShort, 0U);
    // Coins sized so 51 are needed: paid in sECX, counted, and the discharge goes through.
    const uint64_t nOwedC = GuNoteOwedAtMargin(s.v[2], s.Height());
    const uint64_t nSizeC = (nOwedC + 50) / 51;
    BOOST_REQUIRE(50 * nSizeC < nOwedC);
    std::vector<COutPoint> vC = GuTokenCoins(g, vChoice[1].vTokenID[0], 60, nSizeC);
    BOOST_REQUIRE_EQUAL(GuDischargeNotesEntries(g, 87, tx, r, ve), "");
    BOOST_CHECK(ve[0].tokenID.IsNull() && ve[0].fPaidShort);
    BOOST_CHECK(tx->vIssuedOut.empty());
    BOOST_CHECK_EQUAL(fnTokenInputs(tx, std::set<COutPoint>(vC.begin(), vC.end())), 0U);
    BOOST_CHECK_EQUAL(GuNoteDeliverVerdict(tx, h), "");
    BOOST_CHECK_EQUAL(h.nGoldChoicePaidShort, 1U);
}

// The 50-coin budget is the discharge's, shared by its entries oldest first. An entry that fits it alone but finds it
// used by older entries is left to the next discharge ("remaining"), as for a full annex, not paid in sECX now; one whose
// tokens need more than 50 coins alone is paid in sECX and counted, and doesn't hold up the entries after it.
// - House 88 holds T as 60 coins of 1 g: the older 45 g demand takes 46 of them (it is owed a little interest too), so
//   the 10 g demand behind it waits a block, though 14 g are left.
// - House 89 holds U in coins sized so the older demand alone needs 51: it is paid in sECX, counted, and the newer one,
//   needing a few, is delivered in the same discharge.
BOOST_AUTO_TEST_CASE(gu_deliver_coin_budget)
{
    GuSwitch sw(0);
    GuWallet g(pwalletMain.get());
    const std::vector<DemandTokenChoice> vChoice = GuOneTokenChoices(g, 2);
    GuNoteDeliverScene s(g, {{88, NOTE_DEMAND_MODE_PREAUTH_CHOICE, 45000, 10},
                             {88, NOTE_DEMAND_MODE_PREAUTH_CHOICE, 10000, 10},
                             {89, NOTE_DEMAND_MODE_PREAUTH_CHOICE, 20000, 11},
                             {89, NOTE_DEMAND_MODE_PREAUTH_CHOICE, 2000, 11}}, vChoice);
    const auto fnInputs = [](const CTransactionRef& t, const std::vector<COutPoint>& v) {
        const std::set<COutPoint> set(v.begin(), v.end());
        size_t n = 0;
        for (const CTxIn& in : t->vin)
            n += set.count(in.prevout);
        return n;
    };
    std::string strFail;
    uint256 txid;
    uint32_t nRemaining = 0, nDone = 0;
    std::vector<CDischargeEntryResult> ve;
    NoteRedeem r;
    CHouse h;

    const std::vector<COutPoint> vT = GuTokenCoins(g, vChoice[0].vTokenID[0], 60, 1000);
    const uint64_t nOld = GuNoteOwedAtMargin(s.v[0], s.Height()), nNew = GuNoteOwedAtMargin(s.v[1], s.Height());
    const size_t nCoinsOld = (size_t)((nOld + 999) / 1000), nCoinsNew = (size_t)((nNew + 999) / 1000);
    BOOST_REQUIRE_EQUAL(nCoinsOld, 46U);
    BOOST_REQUIRE(nCoinsNew <= 50 && nCoinsOld + nCoinsNew > 50);   // alone it fits; behind the older one it doesn't
    BOOST_REQUIRE(nOld + nNew <= 60000);   // held: only the budget keeps the newer one out
    BOOST_REQUIRE(g.w->DischargeDemands(strFail, txid, nRemaining, nDone, 88, 100000, false, 0, nullptr, &ve));
    BOOST_CHECK_EQUAL(nDone, 1U);
    BOOST_CHECK_EQUAL(nRemaining, 1U);
    CTransactionRef tx = g.Tx(txid);
    BOOST_REQUIRE(DecodeNotePayload(tx->vchNotePayload, r));
    BOOST_REQUIRE_EQUAL(r.vDischarge.size(), 1U);
    BOOST_CHECK(r.vDischarge[0].demandId == s.v[0].id);
    BOOST_CHECK(!ve[0].tokenID.IsNull() && !ve[0].fPaidShort);
    BOOST_CHECK_EQUAL(fnInputs(tx, vT), nCoinsOld);
    BOOST_CHECK_EQUAL(GuNoteDeliverVerdict(tx, h), "");
    BOOST_CHECK_EQUAL(h.nGoldChoicePaidShort, 0U);

    const uint64_t nOldU = GuNoteOwedAtMargin(s.v[2], s.Height()), nNewU = GuNoteOwedAtMargin(s.v[3], s.Height());
    const uint64_t nSize = (nOldU + 50) / 51;
    BOOST_REQUIRE(50 * nSize < nOldU);   // the older one alone needs 51 coins
    const std::vector<COutPoint> vU = GuTokenCoins(g, vChoice[1].vTokenID[0], 60, nSize);
    BOOST_REQUIRE(60 * nSize >= nOldU + nNewU);
    BOOST_REQUIRE(g.w->DischargeDemands(strFail, txid, nRemaining, nDone, 89, 100000, false, 0, nullptr, &ve));
    BOOST_CHECK_EQUAL(nDone, 2U);
    BOOST_CHECK_EQUAL(nRemaining, 0U);
    tx = g.Tx(txid);
    BOOST_REQUIRE(DecodeNotePayload(tx->vchNotePayload, r));
    const size_t kOld = s.EntryOf(r, 2), kNew = s.EntryOf(r, 3);
    BOOST_CHECK(ve[kOld].tokenID.IsNull() && ve[kOld].fPaidShort);
    BOOST_CHECK(!ve[kNew].tokenID.IsNull() && !ve[kNew].fPaidShort);
    BOOST_CHECK_EQUAL(fnInputs(tx, vU), (size_t)((nNewU + nSize - 1) / nSize));
    BOOST_CHECK_EQUAL(GuNoteDeliverVerdict(tx, h), "");
    BOOST_CHECK_EQUAL(h.nGoldChoicePaidShort, 1U);
}

/** A FREEZE of these coins of the token in the mempool (relay refuses a spend of a coin a pooled FREEZE targets). */
void GuPoolFreeze(const uint256& tokenID, const std::vector<COutPoint>& vOut, uint32_t nTag)
{
    CMutableTransaction m;
    m.nVersion = TRANSACTION_TOKEN_VERSION;
    m.nIssuedOp = ISSUED_OP_FREEZE;
    m.vin.push_back(CTxIn(COutPoint(ArithToUint256(arith_uint256(0xf2000 + nTag)), 0)));
    m.vout.push_back(CTxOut(COIN, CScript() << OP_TRUE));
    IssuedFreeze fz;
    fz.tokenID = tokenID;
    for (const COutPoint& o : vOut) {
        fz.vOutpoint.push_back(o);
        fz.vFrozen.push_back(1);
    }
    fz.vchFreezeSig.assign(70, 0x30);
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << fz;
    m.vchIssuedPayload.assign(ss.begin(), ss.end());
    const CTransaction tx(m);
    LOCK2(cs_main, mempool.cs);
    TestMemPoolEntryHelper entry;
    mempool.addUnchecked(tx.GetHash(), entry.Fee(10000).FromTx(tx));
    for (const COutPoint& o : vOut)
        BOOST_REQUIRE(mempool.HaveFreezeTarget(o));
}

// A coin a pooled FREEZE targets is never delivered (relay would refuse the whole discharge): the delivery takes
// another coin of the token that covers the debt, though smaller, or pays sECX, counted, when none is left (each
// discharge built here keeps its coins: it stays in the wallet); once the FREEZE is gone from the pool the coin is
// delivered again.
BOOST_AUTO_TEST_CASE(gu_deliver_pending_freeze)
{
    GuSwitch sw(0);
    GuWallet g(pwalletMain.get());
    GuNoteDeliverScene s(g, {{85, NOTE_DEMAND_MODE_PREAUTH_CHOICE, 20000, 1}});
    const uint256 tok = s.ch.gold.vTokenID[0];
    const COutPoint big = GuTokenCoin(g, tok, 100000), small = GuTokenCoin(g, tok, 50000);
    CTransactionRef tx;
    NoteRedeem r;
    std::vector<CDischargeEntryResult> ve;
    CHouse h;
    GuPoolFreeze(tok, {big}, 1);
    BOOST_REQUIRE_EQUAL(GuDischargeNotesEntries(g, 85, tx, r, ve), "");
    BOOST_CHECK(!ve[0].tokenID.IsNull() && !ve[0].fPaidShort);
    BOOST_CHECK(GuSpends(tx, small) && !GuSpends(tx, big));
    BOOST_CHECK_EQUAL(GuNoteDeliverVerdict(tx, h), "");
    BOOST_CHECK_EQUAL(h.nGoldChoicePaidShort, 0U);
    BOOST_CHECK(!GuCoinListed(g, tok, small) && GuCoinListed(g, tok, big));
    BOOST_REQUIRE_EQUAL(GuDischargeNotesEntries(g, 85, tx, r, ve), "");   // only the targeted coin is left
    BOOST_CHECK(ve[0].tokenID.IsNull() && ve[0].fPaidShort);
    BOOST_CHECK(tx->vIssuedOut.empty());
    BOOST_CHECK(!GuSpends(tx, small) && !GuSpends(tx, big));
    BOOST_CHECK_EQUAL(GuNoteDeliverVerdict(tx, h), "");
    BOOST_CHECK_EQUAL(h.nGoldChoicePaidShort, 1U);
    mempool.clear();
    BOOST_REQUIRE_EQUAL(GuDischargeNotesEntries(g, 85, tx, r, ve), "");
    BOOST_CHECK(!ve[0].tokenID.IsNull() && GuSpends(tx, big));
}

// Never delivered: a gold token the holder didn't name, the named token's coins with frozen units (by their annex, and
// by a FREEZE's record), and the house's own token (a record naming house 88 as its issuer). With only those the entry
// is paid in sECX and counted; once the wallet also holds an unfrozen coin of a named token, that coin alone pays it.
BOOST_AUTO_TEST_CASE(gu_deliver_note_never)
{
    GuSwitch sw(0);
    GuWallet g(pwalletMain.get());
    GuNoteDeliverScene s(g, {{88, NOTE_DEMAND_MODE_PREAUTH_CHOICE, 20000, 1}});
    const CIssuedToken other = g.Token(ISSUED_KIND_GOLD_MG, ISSUED_BURN_OFFCHAIN, 100, g.NewKey(), nullptr);
    BOOST_REQUIRE(!s.ch.gold.Contains(other.tokenID));
    const COutPoint cOther = GuTokenCoin(g, other.tokenID, 100000);
    const uint256 tok = s.ch.gold.vTokenID[0];
    const COutPoint cAnnexFrozen = GuTokenCoin(g, tok, 100000, 1);
    const COutPoint cRecordFrozen = GuTokenCoin(g, tok, 100000);
    g.Units([&](CUnitsView& u) { u.Put(IssuedFrozenKey(cRecordFrozen.hash, cRecordFrozen.n), (uint64_t)10); });
    CIssuedToken own;
    {
        LOCK(cs_main);
        BOOST_REQUIRE(IssuedTokenForChecks(ReadView::BlockStart, s.ch.gold.vTokenID[1], own));
    }
    own.nIssuerHouseID = 88;
    g.PutToken(own);
    const COutPoint cOwn = GuTokenCoin(g, own.tokenID, 100000);
    CTransactionRef tx;
    NoteRedeem r;
    std::vector<CDischargeEntryResult> ve;
    BOOST_REQUIRE_EQUAL(GuDischargeNotesEntries(g, 88, tx, r, ve), "");
    BOOST_CHECK(tx->vIssuedOut.empty());
    for (const COutPoint& c : {cOther, cAnnexFrozen, cRecordFrozen, cOwn})
        BOOST_CHECK(!GuSpends(tx, c));
    CHouse h;
    BOOST_CHECK_EQUAL(GuNoteDeliverVerdict(tx, h), "");
    BOOST_CHECK_EQUAL(h.nGoldChoicePaidShort, 1U);
    BOOST_CHECK(ve[0].fPaidShort);
    // An unfrozen coin of the named token: it alone pays.
    const COutPoint cFree = GuTokenCoin(g, tok, 25000);
    BOOST_REQUIRE_EQUAL(GuDischargeNotesEntries(g, 88, tx, r, ve), "");
    BOOST_REQUIRE_EQUAL(tx->vIssuedOut.size(), 2U);
    BOOST_CHECK(FindIssuedOut(*tx, 0) && FindIssuedOut(*tx, 0)->tokenID == tok);
    BOOST_CHECK(GuSpends(tx, cFree));
    for (const COutPoint& c : {cOther, cAnnexFrozen, cRecordFrozen, cOwn})
        BOOST_CHECK(!GuSpends(tx, c));
    BOOST_CHECK_EQUAL(GuNoteDeliverVerdict(tx, h), "");
    BOOST_CHECK_EQUAL(h.nGoldChoicePaidShort, 0U);
    BOOST_CHECK(!ve[0].fPaidShort);
}

// A batch: a plain pre-auth demand and two gold choice demands at one house. With enough for both choices, both get the
// tokens from the one coin (one token change), the plain entry sECX; nothing counted.
BOOST_AUTO_TEST_CASE(gu_deliver_note_batch)
{
    GuSwitch sw(0);
    GuWallet g(pwalletMain.get());
    GuNoteDeliverScene s(g, {{89, NOTE_DEMAND_MODE_PREAUTH, 15000, 0},
                             {89, NOTE_DEMAND_MODE_PREAUTH_CHOICE, 20000, 1},
                             {89, NOTE_DEMAND_MODE_PREAUTH_CHOICE, 25000, 1}});
    const uint256 tok = s.ch.gold.vTokenID[0];
    const COutPoint coin = GuTokenCoin(g, tok, 60000);
    const uint64_t nOwed1 = GuNoteOwedAtMargin(s.v[1], s.Height()), nOwed2 = GuNoteOwedAtMargin(s.v[2], s.Height());
    CTransactionRef tx;
    NoteRedeem r;
    std::vector<CDischargeEntryResult> ve;
    BOOST_REQUIRE_EQUAL(GuDischargeNotesEntries(g, 89, tx, r, ve), "");
    BOOST_REQUIRE_EQUAL(r.vDischarge.size(), 3U);
    CHouse h;
    BOOST_CHECK_EQUAL(GuNoteDeliverVerdict(tx, h), "");
    BOOST_CHECK_EQUAL(h.nGoldChoicePaidShort, 0U);
    const size_t k0 = s.EntryOf(r, 0), k1 = s.EntryOf(r, 1), k2 = s.EntryOf(r, 2);
    BOOST_CHECK(!FindIssuedOut(*tx, ve[k0].nOut));
    BOOST_CHECK(ve[k0].tokenID.IsNull() && !ve[k0].fPaidShort);   // no choice: never counted
    BOOST_REQUIRE(FindIssuedOut(*tx, ve[k1].nOut) && FindIssuedOut(*tx, ve[k2].nOut));
    BOOST_CHECK_EQUAL(FindIssuedOut(*tx, ve[k1].nOut)->nUnits, nOwed1);
    BOOST_CHECK_EQUAL(FindIssuedOut(*tx, ve[k2].nOut)->nUnits, nOwed2);
    BOOST_CHECK(!ve[k1].fPaidShort && !ve[k2].fPaidShort);
    BOOST_CHECK_EQUAL(tx->vIssuedOut.size(), 3U);   // two deliveries and the change
    BOOST_CHECK_EQUAL(tx->vIssuedOut.back().nUnits, 60000 - nOwed1 - nOwed2);
    BOOST_CHECK(GuSpends(tx, coin));
}

// The same batch with enough for one choice only: the oldest demand (the first in the block) gets the tokens, the other
// is paid in sECX and counted.
BOOST_AUTO_TEST_CASE(gu_deliver_note_batch_short)
{
    GuSwitch sw(0);
    GuWallet g(pwalletMain.get());
    GuNoteDeliverScene s(g, {{89, NOTE_DEMAND_MODE_PREAUTH, 15000, 0},
                             {89, NOTE_DEMAND_MODE_PREAUTH_CHOICE, 20000, 1},
                             {89, NOTE_DEMAND_MODE_PREAUTH_CHOICE, 25000, 1}});
    GuTokenCoin(g, s.ch.gold.vTokenID[0], 30000);
    CTransactionRef tx;
    NoteRedeem r;
    std::vector<CDischargeEntryResult> ve;
    BOOST_REQUIRE_EQUAL(GuDischargeNotesEntries(g, 89, tx, r, ve), "");
    CHouse h;
    BOOST_CHECK_EQUAL(GuNoteDeliverVerdict(tx, h), "");
    BOOST_CHECK_EQUAL(h.nGoldChoicePaidShort, 1U);
    const size_t k1 = s.EntryOf(r, 1), k2 = s.EntryOf(r, 2);
    BOOST_CHECK(FindIssuedOut(*tx, ve[k1].nOut) && !ve[k1].fPaidShort);
    BOOST_CHECK(!FindIssuedOut(*tx, ve[k2].nOut) && ve[k2].fPaidShort);
}

// Two choice entries of two kinds at one house, a gold demand and a USD one: each its own token at its own output, each
// token's change back to this wallet (units conserved token by token), nothing counted. A token coin still unconfirmed
// is never spent: a discharge takes the house slot.
BOOST_AUTO_TEST_CASE(gu_deliver_note_two_tokens)
{
    GuSwitch sw(0);
    GuWallet g(pwalletMain.get());
    GuNoteDeliverScene s(g, {{90, NOTE_DEMAND_MODE_PREAUTH_CHOICE, 20000, 1},
                             {90, NOTE_DEMAND_MODE_PREAUTH_CHOICE, 25000, 2}});
    GuUsdBidAtDemand(g, 90, s.Height(), 5000);
    const uint256 gold = s.ch.gold.vTokenID[1], usd = s.ch.usd.vTokenID[0];
    const COutPoint cGold = GuTokenCoin(g, gold, 50000);
    const COutPoint cUsd = GuTokenCoin(g, usd, 500000);
    // An unconfirmed coin of each (in the wallet at depth 0, in its mempool): never spent.
    std::vector<COutPoint> vUnconfirmed;
    for (const uint256& tok : {gold, usd}) {
        CMutableTransaction m;
        m.nVersion = TRANSACTION_TOKEN_VERSION;
        m.nIssuedOp = ISSUED_OP_TRANSFER;
        m.vin.push_back(CTxIn(COutPoint(ArithToUint256(arith_uint256(0x9b0000 + vUnconfirmed.size())), 0)));
        m.vout.push_back(CTxOut(ISSUED_COIN_VALUE, GetScriptForDestination(g.NewKey().GetID())));
        CIssuedOut o;
        o.nOut = 0;
        o.tokenID = tok;
        o.nUnits = 900000;
        m.vIssuedOut.push_back(o);
        CWalletTx wtx(g.w, MakeTransactionRef(m));
        wtx.fInMempool = true;   // as TransactionAddedToMempool marks it: ListIssuedCoins offers it
        {
            LOCK2(cs_main, g.w->cs_wallet);
            BOOST_REQUIRE(g.w->AddToWallet(wtx));
        }
        vUnconfirmed.push_back(COutPoint(wtx.GetHash(), 0));
        std::vector<CIssuedWalletCoin> vListed;
        {
            LOCK2(cs_main, g.w->cs_wallet);
            g.w->ListIssuedCoins(tok, vListed);
        }
        BOOST_CHECK(std::any_of(vListed.begin(), vListed.end(), [&](const CIssuedWalletCoin& c) {
            return c.outpoint == vUnconfirmed.back() && c.nDepth == 0;
        }));
    }
    const uint64_t nOwedGold = GuNoteOwedAtMargin(s.v[0], s.Height());
    const uint64_t nCents = (GuNoteOwedAtMargin(s.v[1], s.Height()) * 5000 + 999) / 1000;
    CTransactionRef tx;
    NoteRedeem r;
    std::vector<CDischargeEntryResult> ve;
    BOOST_REQUIRE_EQUAL(GuDischargeNotesEntries(g, 90, tx, r, ve), "");
    CHouse h;
    BOOST_CHECK_EQUAL(GuNoteDeliverVerdict(tx, h), "");
    BOOST_CHECK_EQUAL(h.nGoldChoicePaidShort, 0U);
    BOOST_CHECK_EQUAL(h.nUsdChoicePaidShort, 0U);
    const size_t k0 = s.EntryOf(r, 0), k1 = s.EntryOf(r, 1);
    BOOST_REQUIRE(FindIssuedOut(*tx, ve[k0].nOut) && FindIssuedOut(*tx, ve[k1].nOut));
    BOOST_CHECK(FindIssuedOut(*tx, ve[k0].nOut)->tokenID == gold);
    BOOST_CHECK_EQUAL(FindIssuedOut(*tx, ve[k0].nOut)->nUnits, nOwedGold);
    BOOST_CHECK(FindIssuedOut(*tx, ve[k1].nOut)->tokenID == usd);
    BOOST_CHECK_EQUAL(FindIssuedOut(*tx, ve[k1].nOut)->nUnits, nCents);
    BOOST_CHECK(!ve[k0].fPaidShort && !ve[k1].fPaidShort);
    // Two deliveries and two changes; per token, the units out are the units in.
    BOOST_REQUIRE_EQUAL(tx->vIssuedOut.size(), 4U);
    std::map<uint256, uint64_t> mapOut;
    for (const CIssuedOut& o : tx->vIssuedOut) {
        mapOut[o.tokenID] += o.nUnits;
        if (o.nOut != ve[k0].nOut && o.nOut != ve[k1].nOut) {
            LOCK(g.w->cs_wallet);
            BOOST_CHECK(g.w->IsMine(tx->vout[o.nOut]) & ISMINE_SPENDABLE);   // a change
        }
    }
    BOOST_CHECK_EQUAL(mapOut[gold], 50000U);
    BOOST_CHECK_EQUAL(mapOut[usd], 500000U);
    BOOST_CHECK(GuSpends(tx, cGold) && GuSpends(tx, cUsd));
    for (const COutPoint& c : vUnconfirmed)
        BOOST_CHECK(!GuSpends(tx, c));
}

// Deposit choices: a gold receipt and a protested USD receipt (valued at the USD bid recorded at its demand), each paid
// in a named token, nothing counted; a batch with a receipt without a choice pays that one in sECX; too few tokens pay
// the choice receipt in sECX, counted. The RPC reports the entries.
BOOST_AUTO_TEST_CASE(gu_deliver_deposit)
{
    GuSwitch sw(0);
    GuWallet g(pwalletMain.get());
    GuDepositScene scene(g);
    const int H = scene.pblock->Height();
    GuUsdBidAtDemand(g, 91, H, 7000);
    const uint256 gold = scene.ch.gold.vTokenID[0], usd = scene.ch.usd.vTokenID[0];
    const COutPoint cGold = GuTokenCoin(g, gold, 30000);
    const COutPoint cUsd = GuTokenCoin(g, usd, 300000);
    // What a receipt is owed at the builder's margin (12 clock blocks of delay): principal + interest from origination,
    // rounded up as the builder rounds it at every height.
    int nNext = 0;
    {
        LOCK(cs_main);
        nNext = chainActive.Height() + 1;
    }
    const uint64_t nOwed = GU_DEP_PRINCIPAL + (uint64_t)DepositMaturityInterest(GU_DEP_PRINCIPAL,
        (uint32_t)ClockSince(1, nNext).Value() + GuMargin(12), GU_DEP_RATE, /*fUp=*/true);
    CTransactionRef tx;
    DepositDischarge dc;
    std::vector<CDischargeEntryResult> ve;
    CHouse h;
    BOOST_REQUIRE_EQUAL(GuDischargeDepositsEntries(g, {scene.a.mtx.GetHash()}, tx, dc, ve), "");
    BOOST_CHECK_EQUAL(GuDepositDeliverVerdict(tx, h), "");
    BOOST_CHECK_EQUAL(h.nGoldChoicePaidShort, 0U);
    BOOST_REQUIRE(FindIssuedOut(*tx, 0));
    BOOST_CHECK(FindIssuedOut(*tx, 0)->tokenID == gold);
    BOOST_CHECK_EQUAL(FindIssuedOut(*tx, 0)->nUnits, nOwed);
    BOOST_CHECK(GuSpends(tx, cGold));
    BOOST_CHECK(ve[0].id == scene.a.mtx.GetHash() && ve[0].nMg == nOwed && !ve[0].fPaidShort);
    // The protested USD receipt, through the RPC.
    UniValue res;
    BOOST_REQUIRE_EQUAL(g.Call("dischargedeposit", {scene.protestB.GetHash().GetHex()}, &res), "");
    tx = g.Tx(find_value(res, "txid"));
    BOOST_CHECK_EQUAL(GuDepositDeliverVerdict(tx, h), "");
    BOOST_CHECK_EQUAL(h.nUsdChoicePaidShort, 0U);
    const uint64_t nCents = (nOwed * 7000 + 999) / 1000;
    BOOST_REQUIRE(FindIssuedOut(*tx, 0));
    BOOST_CHECK(FindIssuedOut(*tx, 0)->tokenID == usd);
    BOOST_CHECK_EQUAL(FindIssuedOut(*tx, 0)->nUnits, nCents);
    BOOST_CHECK(GuSpends(tx, cUsd));
    const UniValue& entries = find_value(res, "entries");
    BOOST_REQUIRE_EQUAL(entries.size(), 1U);
    BOOST_CHECK_EQUAL(find_value(entries[0], "txid").get_str(), scene.protestB.GetHash().GetHex());
    BOOST_CHECK_EQUAL(find_value(entries[0], "vout").get_int(), 0);
    BOOST_CHECK(!find_value(entries[0], "paid_short").get_bool());
    const UniValue& tokens = find_value(entries[0], "tokens_delivered");
    BOOST_REQUIRE_EQUAL(tokens.size(), 1U);
    BOOST_CHECK_EQUAL(find_value(tokens[0], "token_id").get_str(), usd.GetHex());
    BOOST_CHECK_EQUAL(find_value(tokens[0], "units").get_int64(), (int64_t)nCents);
    BOOST_CHECK_EQUAL(find_value(tokens[0], "mg").get_int64(), (int64_t)(nCents * 1000 / 7000));
    // A batch: C (no choice) and A again, the wallet's gold now in a fresh coin.
    const COutPoint cGold2 = GuTokenCoin(g, gold, nOwed);
    BOOST_REQUIRE_EQUAL(GuDischargeDepositsEntries(g, {scene.c.mtx.GetHash(), scene.a.mtx.GetHash()}, tx, dc, ve), "");
    BOOST_CHECK_EQUAL(GuDepositDeliverVerdict(tx, h), "");
    BOOST_CHECK_EQUAL(h.nGoldChoicePaidShort, 0U);
    BOOST_CHECK(!FindIssuedOut(*tx, 0) && ve[0].tokenID.IsNull() && !ve[0].fPaidShort);
    BOOST_REQUIRE(FindIssuedOut(*tx, 1));
    BOOST_CHECK_EQUAL(FindIssuedOut(*tx, 1)->nUnits, nOwed);
    BOOST_CHECK_EQUAL(tx->vIssuedOut.size(), 1U);   // the exact coin: no change
    BOOST_CHECK(GuSpends(tx, cGold2));
    // Too few: A with only part of what it is owed in the wallet: sECX, counted.
    const COutPoint cPart = GuTokenCoin(g, gold, nOwed - 1);
    BOOST_REQUIRE_EQUAL(GuDischargeDepositsEntries(g, {scene.a.mtx.GetHash()}, tx, dc, ve), "");
    BOOST_CHECK(tx->vIssuedOut.empty());
    BOOST_CHECK(!GuSpends(tx, cPart));
    BOOST_CHECK_EQUAL(GuDepositDeliverVerdict(tx, h), "");
    BOOST_CHECK_EQUAL(h.nGoldChoicePaidShort, 1U);
    BOOST_CHECK(ve[0].fPaidShort);
}

// Discharges without a choice are as before though the wallet holds tokens: no annex, no token input, the same payload
// and payouts, from the switch and before it.
BOOST_AUTO_TEST_CASE(gu_deliver_no_choice_unchanged)
{
    GuSwitch sw(0);
    GuWallet g(pwalletMain.get());
    GuNoteScene scene(g);
    CTransactionRef txBefore;
    NoteRedeem rBefore;
    BOOST_REQUIRE_EQUAL(GuDischargeNotes(g, 84, txBefore, rBefore), "");
    GuTokenCoin(g, scene.ch.gold.vTokenID[0], 100000);
    GuTokenCoin(g, scene.ch.usd.vTokenID[0], 100000);
    for (const int nSwitch : {0, Consensus::NATIVE_TOKEN_HEIGHT_NEVER}) {
        GuSwitch at(nSwitch);
        CTransactionRef tx;
        NoteRedeem r;
        BOOST_REQUIRE_EQUAL(GuDischargeNotes(g, 84, tx, r), "");
        BOOST_CHECK(tx->vchNotePayload == txBefore->vchNotePayload);
        BOOST_CHECK(tx->vIssuedOut.empty());
        BOOST_CHECK_EQUAL(tx->vin.size(), txBefore->vin.size());
        for (size_t k = 0; k < r.vDischarge.size(); k++)
            BOOST_CHECK(tx->vout[k] == txBefore->vout[k]);
        BOOST_CHECK_EQUAL(GuNoteVerdict(tx), "");
    }
}

// ---- Family refactor OP-3, part 4b: the burned sats on the token paths, a batch of receipts -------------------------
// Part 4 made each discharge payout carry the sats its entry burns (a note entry's custody coins, a deposit receipt's own
// sats) on top of what it is owed, at every height. A payout in tokens then carries a token coin's value plus those sats:
// 2,000 sats here, where both are 1,000. From the family rules' switch consensus counts only what a payout carries beyond
// the burned sats; a token output's tokens count at their grams beside the rest.

namespace {

/** tx as if confirmed in the genesis block: this wallet's (ListIssuedCoins and AvailableCoins offer its outputs), and the
 *  coins view's, its outputs tagged as a connected block tags them (AddCoins: the annex's token units, a pool op's
 *  custody pair). */
void GuConfirm(GuWallet& g, const CTransactionRef& tx)
{
    CWalletTx wtx(g.w, tx);
    LOCK2(cs_main, g.w->cs_wallet);
    wtx.SetMerkleBranch(chainActive.Genesis(), 1);
    BOOST_REQUIRE(g.w->AddToWallet(wtx));
    AddCoins(*pcoinsTip, *tx, 1);
}

/** Frees the coins a transaction this wallet built spends (broadcasting is off: no mempool holds it). */
void GuAbandon(GuWallet& g, const CTransactionRef& tx)
{
    BOOST_REQUIRE(g.w->AbandonTransaction(tx->GetHash()));
}

/** What tx leaves for fees: its inputs' values (the coins view's, else this wallet's outputs) less its outputs'. */
CAmount GuFeeOf(GuWallet& g, const CTransactionRef& tx)
{
    CAmount nIn = 0;
    LOCK2(cs_main, g.w->cs_wallet);
    for (const CTxIn& in : tx->vin) {
        Coin c;
        if (pcoinsTip->GetCoin(in.prevout, c)) {
            nIn += c.out.nValue;
            continue;
        }
        const auto it = g.w->mapWallet.find(in.prevout.hash);
        BOOST_REQUIRE(it != g.w->mapWallet.end() && in.prevout.n < it->second.tx->vout.size());
        nIn += it->second.tx->vout[in.prevout.n].nValue;
    }
    return nIn - tx->GetValueOut();
}

/** tx with output n carrying nValue: consensus's contextual checks read no input signature. */
CTransactionRef GuWithValue(const CTransactionRef& tx, size_t n, CAmount nValue)
{
    CMutableTransaction m(*tx);
    m.vout.at(n).nValue = nValue;
    return MakeTransactionRef(std::move(m));
}

const CAmount GU_FEE = 100000;   // the fee the discharge helpers pass, and the token RPCs' default

} // namespace

// Notes: a gold choice and a USD choice paid in the holder's tokens, and a choice paid in sECX (the house holds none of
// the token named). A token payout carries 2,000 sats, a token coin's value and the custody coin's; the sECX payout what it
// is owed and the custody coin's sats. With the switch off and at the next block consensus takes each discharge, and each
// leaves exactly its fee. With the burned sats taken off: a token payout keeps a token coin's value, which still covers
// them, so it is valid on both sides; one sat less, or an sECX payout without them, is valid below the switch only.
BOOST_AUTO_TEST_CASE(op3_p4b_note_token_choice_discharges_carry_the_burned_sats)
{
    GuSwitch sw(0);
    GuWallet g(pwalletMain.get());
    const std::vector<DemandTokenChoice> vNone = GuOneTokenChoices(g, 1);   // a token this wallet never holds
    GuNoteDeliverScene s(g, {{85, NOTE_DEMAND_MODE_PREAUTH_CHOICE, 20000, 1},
                             {86, NOTE_DEMAND_MODE_PREAUTH_QUEUE_CHOICE, 30001, 2},
                             {87, NOTE_DEMAND_MODE_PREAUTH_CHOICE, 20000, 10}}, vNone);
    GuUsdBidAtDemand(g, 86, s.Height(), 6543);
    const int nNext = GuNextHeight();
    for (const int nSwitch : {(int)Consensus::FAMILY_RULE_HEIGHT_NEVER, nNext}) {
        FamilyRuleScope fr(nSwitch);
        const bool fOn = nSwitch == nNext;
        const std::string strAt = fOn ? " (switch at the next block)" : " (switch off)";
        const std::string strShort = fOn ? "bad-note-redeem-interest-short" : "";
        // This pass's tokens (the last pass's discharges spent its coins).
        GuTokenCoin(g, s.ch.gold.vTokenID[1], 30000);
        GuTokenCoin(g, s.ch.usd.vTokenID[0], 400000);
        for (size_t i = 0; i < s.v.size(); i++) {
            const uint32_t nHouse = s.v[i].dem.nHouseID;
            const std::string strWhat = strprintf("house %u's discharge%s", nHouse, strAt);
            CTransactionRef tx;
            NoteRedeem r;
            std::vector<CDischargeEntryResult> ve;
            BOOST_REQUIRE_EQUAL(GuDischargeNotesEntries(g, nHouse, tx, r, ve), "");
            BOOST_REQUIRE_EQUAL(ve.size(), 1U);
            CHouse h;
            const std::string rTx = GuNoteDeliverVerdict(tx, h);
            BOOST_CHECK_MESSAGE(rTx == "", strWhat + ": " + rTx);
            BOOST_CHECK_EQUAL(GuFeeOf(g, tx), GU_FEE);
            const size_t o = NoteDischargePayoutVout(0, r.fBrassage != 0);
            const CAmount nDust = s.v[i].mtx.vout[0].nValue;   // the one custody coin the entry burns
            BOOST_REQUIRE_EQUAL(nDust, NOTE_DUST_VALUE);
            const bool fToken = nHouse != 87;
            BOOST_CHECK_EQUAL(ve[0].tokenID.IsNull(), !fToken);
            BOOST_CHECK_EQUAL(ve[0].fPaidShort, !fToken);
            if (fToken) {
                BOOST_CHECK(FindIssuedOut(*tx, (uint32_t)o));
                BOOST_CHECK_EQUAL(tx->vout[o].nValue, ISSUED_COIN_VALUE + nDust);
                const std::string rKeep = GuNoteDeliverVerdict(GuWithValue(tx, o, tx->vout[o].nValue - nDust), h);
                BOOST_CHECK_MESSAGE(rKeep == "", strWhat + ", its token coin less the burned sats: " + rKeep);
                const std::string rLess = GuNoteDeliverVerdict(GuWithValue(tx, o, tx->vout[o].nValue - nDust - 1), h);
                BOOST_CHECK_MESSAGE(rLess == strShort, strWhat + ", its token coin a sat short of them: " + rLess);
            } else {
                BOOST_CHECK(tx->vIssuedOut.empty());
                BOOST_CHECK(tx->vout[o].nValue >= (CAmount)s.v[i].dem.vUnits[0] + nDust);
                const std::string rLess = GuNoteDeliverVerdict(GuWithValue(tx, o, tx->vout[o].nValue - nDust), h);
                BOOST_CHECK_MESSAGE(rLess == strShort, strWhat + ", its sECX payout less the burned sats: " + rLess);
            }
        }
    }
}

// Deposits, each receipt alone and then the three in one DISCHARGE: A (the gold choice) and B's protested receipt (the
// USD choice) paid in the saver's tokens, C (no choice) in sECX. Each payout carries its own receipt's sats (a token
// payout 2,000 sats), at its own output; consensus takes each discharge with the switch off and at the next block, and
// each leaves exactly its fee. Entry by entry in the batch, as for notes: a token payout less its receipt's sats is valid
// on both sides, a sat less (or an sECX payout less them) below the switch only (bad-deposit-discharge-underpaid).
BOOST_AUTO_TEST_CASE(op3_p4b_deposit_token_choices_and_a_multi_receipt_discharge)
{
    GuSwitch sw(0);
    GuWallet g(pwalletMain.get());
    GuDepositScene deps(g);
    GuUsdBidAtDemand(g, 91, deps.pblock->Height(), 7000);
    const uint256 gold = deps.ch.gold.vTokenID[0], usd = deps.ch.usd.vTokenID[0];
    const uint256 txidA = deps.a.mtx.GetHash(), txidB = deps.protestB.GetHash(), txidC = deps.c.mtx.GetHash();
    const std::map<uint256, std::pair<std::string, CAmount>> mapReceipt{
        {txidA, {"A", deps.a.mtx.vout[0].nValue}}, {txidB, {"B", deps.protestB.vout[0].nValue}},
        {txidC, {"C", deps.c.mtx.vout[0].nValue}}};
    const int nNext = GuNextHeight();
    for (const int nSwitch : {(int)Consensus::FAMILY_RULE_HEIGHT_NEVER, nNext}) {
        FamilyRuleScope fr(nSwitch);
        const bool fOn = nSwitch == nNext;
        const std::string strAt = fOn ? " (switch at the next block)" : " (switch off)";
        const std::string strShort = fOn ? "bad-deposit-discharge-underpaid" : "";
        const auto fnCheck = [&](const std::vector<uint256>& vTxid) {
            CTransactionRef tx;
            DepositDischarge dc;
            std::vector<CDischargeEntryResult> ve;
            BOOST_REQUIRE_EQUAL(GuDischargeDepositsEntries(g, vTxid, tx, dc, ve), "");
            BOOST_REQUIRE_EQUAL(ve.size(), vTxid.size());
            std::string strWhat = "the discharge of";
            for (const uint256& txid : vTxid)
                strWhat += " " + mapReceipt.at(txid).first;
            strWhat += strAt;
            CHouse h;
            const std::string rTx = GuDepositDeliverVerdict(tx, h);
            BOOST_CHECK_MESSAGE(rTx == "", strWhat + ": " + rTx);
            BOOST_CHECK_EQUAL(GuFeeOf(g, tx), GU_FEE);
            for (size_t i = 0; i < vTxid.size(); i++) {
                const std::string strEntry = strWhat + ", " + mapReceipt.at(vTxid[i]).first + "'s payout";
                const size_t o = DepositDischargePayoutVout(i, dc.fBrassage != 0);
                const CAmount nReceipt = mapReceipt.at(vTxid[i]).second;
                BOOST_REQUIRE_EQUAL(nReceipt, DEPOSIT_DUST_VALUE);
                const bool fToken = vTxid[i] != txidC;
                BOOST_CHECK_MESSAGE(ve[i].tokenID.IsNull() != fToken && !ve[i].fPaidShort, strEntry + ": paid otherwise");
                if (fToken) {
                    BOOST_CHECK(FindIssuedOut(*tx, (uint32_t)o));
                    BOOST_CHECK_EQUAL(tx->vout[o].nValue, ISSUED_COIN_VALUE + nReceipt);
                    const std::string rKeep = GuDepositDeliverVerdict(GuWithValue(tx, o, tx->vout[o].nValue - nReceipt), h);
                    BOOST_CHECK_MESSAGE(rKeep == "", strEntry + " less the receipt's sats: " + rKeep);
                    const std::string rLess = GuDepositDeliverVerdict(GuWithValue(tx, o, tx->vout[o].nValue - nReceipt - 1),
                                                                      h);
                    BOOST_CHECK_MESSAGE(rLess == strShort, strEntry + " a sat short of them: " + rLess);
                } else {
                    BOOST_CHECK(!FindIssuedOut(*tx, (uint32_t)o));
                    BOOST_CHECK(tx->vout[o].nValue >= (CAmount)GU_DEP_PRINCIPAL + nReceipt);
                    const std::string rLess = GuDepositDeliverVerdict(GuWithValue(tx, o, tx->vout[o].nValue - nReceipt), h);
                    BOOST_CHECK_MESSAGE(rLess == strShort, strEntry + " less the receipt's sats: " + rLess);
                }
            }
        };
        // Each alone, then the batch, with fresh token coins for each (a delivery spends confirmed coins only, and the
        // token change of an earlier discharge isn't).
        GuTokenCoin(g, gold, 30000);
        GuTokenCoin(g, usd, 300000);
        fnCheck({txidA});
        fnCheck({txidB});
        fnCheck({txidC});
        GuTokenCoin(g, gold, 30000);
        GuTokenCoin(g, usd, 300000);
        fnCheck({txidC, txidA, txidB});
    }
}

// The coin a token-choice discharge pays its holder (2,000 sats: a token coin's value and the custody coin's) through
// every wallet path that spends a token coin: sendissued, burnissuedoffchain, createtokenpool, addtokenliquidity,
// swaptoken (sell), and another discharge that delivers it; LOCK, UNLOCK and the token claim take no token coin. The
// family rules are on at the next block (a pool op's custody then carries exactly a token coin's value). Each path
// spends that coin, consensus's token checks take what it builds, every token output it makes carries a token coin's
// value (the delivery's payout, the coin's value plus the burned sats), and it leaves exactly the fee asked: the coin's
// 2,000 sats come back as change, none lost to fees and none counted twice.
BOOST_AUTO_TEST_CASE(op3_p4b_a_discharges_token_coin_through_the_token_paths)
{
    GuSwitch sw(0);
    GuWallet g(pwalletMain.get());
    GuNoteDeliverScene s(g, {{85, NOTE_DEMAND_MODE_PREAUTH_CHOICE, 20000, 1},
                             {88, NOTE_DEMAND_MODE_PREAUTH_CHOICE, 10000, 1}});
    const int nNext = GuNextHeight();
    FamilyRuleScope fr(nNext);
    const uint256 tok = s.ch.gold.vTokenID[1];

    // The house holds exactly what house 85's demand is owed: the discharge spends that coin whole, with no token change,
    // so the holder's coin (this wallet's key) is then the token's only coin.
    const uint64_t nOwed = GuNoteOwedAtMargin(s.v[0], s.Height());
    GuTokenCoin(g, tok, nOwed);
    CTransactionRef txDis;
    NoteRedeem r;
    std::vector<CDischargeEntryResult> ve;
    BOOST_REQUIRE_EQUAL(GuDischargeNotesEntries(g, 85, txDis, r, ve), "");
    CHouse h;
    BOOST_REQUIRE_EQUAL(GuNoteDeliverVerdict(txDis, h), "");
    BOOST_REQUIRE_EQUAL(txDis->vIssuedOut.size(), 1U);
    const CIssuedOut* pPaid = FindIssuedOut(*txDis, 0);
    BOOST_REQUIRE(pPaid && pPaid->tokenID == tok && pPaid->nUnits == nOwed);
    BOOST_REQUIRE_EQUAL(txDis->vout[0].nValue, ISSUED_COIN_VALUE + NOTE_DUST_VALUE);
    GuConfirm(g, txDis);
    const COutPoint coin(txDis->GetHash(), 0);
    BOOST_REQUIRE(GuCoinListed(g, tok, coin));
    const uint64_t nPart = nOwed / 2;
    const CPubKey pubTo = g.NewKey();

    // LOCK, UNLOCK and the token claim (TOKEN_CLAIM, TOKEN_COLLECT) are note ops on notes and token records, never on a
    // token coin: consensus refuses an issued coin in any note op but a token-choice discharge, whatever its sats, and
    // the wallet's plain coin selection, which their builders fund from, skips coloured coins. The coin reaches none.
    {
        LOCK2(cs_main, g.w->cs_wallet);
        std::vector<COutput> vAvail;
        g.w->AvailableCoins(vAvail, false);
        for (const COutput& o : vAvail)
            BOOST_CHECK(COutPoint(o.tx->GetHash(), o.i) != coin);
        for (const uint8_t nOp : {NOTE_OP_LOCK, NOTE_OP_UNLOCK, NOTE_OP_TOKEN_CLAIM, NOTE_OP_TOKEN_COLLECT}) {
            CMutableTransaction m;
            m.nVersion = TRANSACTION_NOTE_VERSION;
            m.nNoteOp = nOp;
            m.vin.push_back(CTxIn(coin));
            m.vout.push_back(CTxOut(NOTE_DUST_VALUE, GetScriptForDestination(pubTo.GetID())));
            CValidationState state;
            CAmount nFee = 0;
            BOOST_CHECK(!Consensus::CheckTxInputs(CTransaction(m), state, *pcoinsTip, nNext, nFee));
            BOOST_CHECK_MESSAGE(state.GetRejectReason() == "bad-note-colored-input",
                                strprintf("note op %u: %s", nOp, state.GetRejectReason()));
        }
    }

    const auto fnPath = [&](const std::string& strPath, const uint256& txid) {
        const CTransactionRef tx = g.Tx(txid);
        BOOST_CHECK_MESSAGE(GuSpends(tx, coin), strPath + ": the coin isn't spent");
        const std::string rTx = GuIssuedVerdict(tx);
        BOOST_CHECK_MESSAGE(rTx == "", strPath + ": " + rTx);
        BOOST_CHECK_MESSAGE(GuFeeOf(g, tx) == GU_FEE, strPath + strprintf(": a fee of %d", GuFeeOf(g, tx)));
        for (const CIssuedOut& o : tx->vIssuedOut)
            BOOST_CHECK_MESSAGE(tx->vout[o.nOut].nValue == ISSUED_COIN_VALUE,
                                strPath + strprintf(": output %u carries %d sats", o.nOut, tx->vout[o.nOut].nValue));
        GuAbandon(g, tx);
        BOOST_CHECK_MESSAGE(GuCoinListed(g, tok, coin), strPath + ": the coin isn't offered again");
    };
    std::string strFail;
    uint256 txid;
    {
        LOCK2(cs_main, g.w->cs_wallet);
        BOOST_REQUIRE_MESSAGE(g.w->SendIssued(strFail, txid, tok, nPart, CTxDestination(pubTo.GetID()), GU_FEE), strFail);
    }
    fnPath("sendissued", txid);
    UniValue res;
    BOOST_REQUIRE_EQUAL(g.Call("burnissuedoffchain", {tok.GetHex(), (int64_t)nPart, "op3 p4b"}, &res), "");
    fnPath("burnissuedoffchain", uint256S(find_value(res, "txid").get_str()));
    {
        LOCK2(cs_main, g.w->cs_wallet);
        BOOST_REQUIRE_MESSAGE(g.w->CreateTokenPool(strFail, txid, tok, nPart, 1000000, 30, GU_FEE), strFail);
    }
    fnPath("createtokenpool", txid);
    BOOST_CHECK_EQUAL(g.Tx(txid)->vout[0].nValue, ISSUED_COIN_VALUE);

    // A pool of the token, as a confirmed CREATE leaves one: its record, its LP token, and its custody pair.
    {
        CTokenPool pool;
        pool.tokenID = tok;
        pool.nFeeBps = 30;
        pool.nUnits = 50000;
        pool.nSats = 5000000;
        uint64_t nLp = 0;
        BOOST_REQUIRE(PoolLpMintInitial(pool.nUnits, pool.nSats, nLp, pool.nLpSupply));
        const uint256 txidPool = ArithToUint256(arith_uint256(0x4b0001));
        pool.outToken = COutPoint(txidPool, 0);
        pool.outSats = COutPoint(txidPool, 1);
        pool.nCreateHeight = 1;
        CIssuedToken lp;
        lp.tokenID = LpTokenID(tok);
        lp.nKind = ISSUED_KIND_POOL_LP;
        lp.strTicker = "LP";
        lp.nCreateHeight = 1;
        lp.nSupply = nLp;
        g.Units([&](CUnitsView& v) {
            v.Put(TokenPoolKey(tok), pool);
            v.Put(IssuedTokenKey(lp.tokenID), lp);
        });
        Coin cToken(CTxOut(ISSUED_COIN_VALUE, TokenPoolScript(tok)), 1, false, false, false, uint256());
        cToken.SetIssued(tok, pool.nUnits, 0);
        cToken.SetCustody();
        Coin cSats(CTxOut(pool.nSats, TokenPoolScript(tok)), 1, false, false, false, uint256());
        cSats.SetCustody();
        LOCK(cs_main);
        pcoinsTip->AddCoin(pool.outToken, std::move(cToken), false);
        pcoinsTip->AddCoin(pool.outSats, std::move(cSats), false);
    }
    {
        LOCK2(cs_main, g.w->cs_wallet);
        BOOST_REQUIRE_MESSAGE(g.w->AddTokenLiquidity(strFail, txid, tok, nPart, GU_FEE), strFail);
    }
    fnPath("addtokenliquidity", txid);
    {
        LOCK2(cs_main, g.w->cs_wallet);
        BOOST_REQUIRE_MESSAGE(g.w->SwapToken(strFail, txid, tok, true, nPart, GU_FEE), strFail);
    }
    fnPath("swaptoken sell", txid);

    // House 88's discharge delivers its holder's tokens from that coin: the payout carries a token coin's value and the
    // custody coin's sats, the token change a token coin's value.
    CTransactionRef txDis2;
    BOOST_REQUIRE_EQUAL(GuDischargeNotesEntries(g, 88, txDis2, r, ve), "");
    BOOST_CHECK(GuSpends(txDis2, coin));
    BOOST_CHECK_EQUAL(GuNoteDeliverVerdict(txDis2, h), "");
    BOOST_CHECK_EQUAL(GuFeeOf(g, txDis2), GU_FEE);
    BOOST_REQUIRE(FindIssuedOut(*txDis2, 0) && FindIssuedOut(*txDis2, 0)->tokenID == tok);
    BOOST_CHECK_EQUAL(txDis2->vout[0].nValue, ISSUED_COIN_VALUE + NOTE_DUST_VALUE);
    BOOST_REQUIRE_EQUAL(txDis2->vIssuedOut.size(), 2U);
    for (const CIssuedOut& o : txDis2->vIssuedOut)
        if (o.nOut != 0)
            BOOST_CHECK_EQUAL(txDis2->vout[o.nOut].nValue, ISSUED_COIN_VALUE);
}

// ---- GU-1, the holder files a choice demand (draft 4 A, D-2026-12-23-3): demandnote and demanddeposit "choice" -------
// The builders sign the choice into the demand's id and standing pre-auth (mode 3 or 4 for notes, the trailer for
// deposits), after checking it with consensus's rules. Each filed demand goes through consensus's shape and operation
// checks at the next block.

namespace {

const int64_t GU_CLOCK_NOW = 1800000000;   // the chain clock (monotone time) the tests' charter ages count from

/** House 61 (Open) and 62 (Deferred) with a charter of two gold tokens and a USD token, each 31 days old, and a fourth,
 *  gold, added a day ago; both with a USD bid. House 63 (Open) has the same charter and no USD bid. */
struct GuFileScene {
    uint256 gold1, gold2, usd, goldYoung, goldOutside;
    explicit GuFileScene(GuWallet& g)
    {
        const CPubKey issuer = g.NewKey(), partner = g.NewKey();
        gold1 = g.Token(ISSUED_KIND_GOLD_MG, ISSUED_BURN_OFFCHAIN, 100, issuer, nullptr).tokenID;
        gold2 = g.Token(ISSUED_KIND_GOLD_MG, ISSUED_BURN_OFFCHAIN, 100, issuer, nullptr).tokenID;
        usd = g.Token(ISSUED_KIND_USD_CENTS, ISSUED_BURN_OFFCHAIN, 1000, issuer, nullptr).tokenID;
        goldYoung = g.Token(ISSUED_KIND_GOLD_MG, ISSUED_BURN_OFFCHAIN, 100, issuer, nullptr).tokenID;
        goldOutside = g.Token(ISSUED_KIND_GOLD_MG, ISSUED_BURN_OFFCHAIN, 100, issuer, nullptr).tokenID;
        for (const uint32_t h : {61u, 62u, 63u})
            GuPutHouse(h, partner);
        {
            CHouse house;
            LOCK(cs_main);
            BOOST_REQUIRE(phousetree->GetHouse(62, house));
            house.nDeferInvokedHeight = 1;   // suspended: the queue's modes
            BOOST_REQUIRE(sidedb_test::WriteHouseRecord(*phousetree, house));
        }
        g.Units([&](CUnitsView& v) {
            CChainClock clock;
            clock.nMonoTime = clock.nActiveTime = GU_CLOCK_NOW;
            v.Put(ChainClockKey(), clock);
            CHouseCharter charter;
            const auto Entry = [&](const uint256& id, int64_t nAge) {
                CCharterToken t;
                t.nChainID = CHARTER_CHAIN_NATIVE;
                t.vchContract.assign(id.begin(), id.end());
                t.nRelated = HOUSE_RELATED_NO;
                t.nAddedTime = GU_CLOCK_NOW - nAge;
                charter.vToken.push_back(t);
            };
            Entry(gold1, 31 * 86400);
            Entry(usd, 31 * 86400);
            Entry(gold2, 31 * 86400);
            Entry(goldYoung, 86400);
            CHouseRate usdRate;
            usdRate.nBid = 7500;
            usdRate.nAsk = 7600;
            for (const uint32_t h : {61u, 62u, 63u})
                v.Put(HouseCharterKey(h), charter);
            for (const uint32_t h : {61u, 62u})
                v.Put(HouseRateKey(h, RATE_SERIES_USD), usdRate);
        });
    }
};

/** nUnits of house nHouse's notes on a fresh key of this wallet, minted "in the genesis block". */
void GuNoteCoin(GuWallet& g, uint32_t nHouse, uint64_t nUnits)
{
    NoteMint mint;
    mint.nHouseID = nHouse;
    mint.vUnits.push_back(nUnits);
    CMutableTransaction m;
    m.nVersion = TRANSACTION_NOTE_VERSION;
    m.nNoteOp = NOTE_OP_MINT;
    m.vout.push_back(CTxOut(NOTE_DUST_VALUE, NoteScriptForPubKey(ToByteVector(g.NewKey()))));
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << mint;
    m.vchNotePayload.assign(ss.begin(), ss.end());
    const COutPoint out = g.Confirmed(m);
    // A confirmed note coin is in the coin set, as a connected block would leave it (the wallet's note collector drops
    // a confirmed coin that isn't).
    Coin c(m.vout[0], 0, false, false, false, uint256());
    c.SetNote(nHouse, nUnits);
    LOCK(cs_main);
    pcoinsTip->AddCoin(out, std::move(c), false);
}

/** A matured receipt of house nHouse for nPrincipal on a fresh key of this wallet (originated at 0, matured at 1). */
void GuReceipt(GuWallet& g, uint32_t nHouse, uint64_t nPrincipal)
{
    CMutableTransaction m;
    m.nVersion = TRANSACTION_DEPOSIT_VERSION;
    m.nDepositOp = DEPOSIT_OP_ORIGINATE;
    m.vout.push_back(CTxOut(DEPOSIT_DUST_VALUE, DepositScriptForPubKey(ToByteVector(g.NewKey()))));
    const COutPoint out = g.Confirmed(m);
    Coin c(m.vout[0], 0, false, false, false, uint256());
    c.SetDeposit(nHouse, nPrincipal, GU_DEP_RATE, 1, 0);
    LOCK(cs_main);
    pcoinsTip->AddCoin(out, std::move(c), false);
}

UniValue GuChoiceObj(const std::string& strKind, const std::vector<uint256>& vID)
{
    UniValue o(UniValue::VOBJ);
    o.pushKV("kind", strKind);
    UniValue arr(UniValue::VARR);
    for (const uint256& id : vID)
        arr.push_back(id.GetHex());
    o.pushKV("tokens", arr);
    return o;
}

std::vector<uint256> GuSorted(std::vector<uint256> v)
{
    std::sort(v.begin(), v.end());
    return v;
}

/** demandnote's result: the filed DEMAND, its payload decoded, and consensus's verdict on it at the next block. */
NoteDemand GuFiledNoteDemand(GuWallet& g, const UniValue& r, CTransactionRef& tx)
{
    tx = g.Tx(find_value(r, "txid"));
    NoteDemand dem;
    BOOST_REQUIRE(DecodeNotePayload(tx->vchNotePayload, dem));
    return dem;
}

} // namespace

// demandnote with a choice: mode 3 at an Open house, mode 4 at a suspended one, the choice in the id and the pre-auth;
// "gold" names the charter's gold tokens a demand may name (not the young one); "ecx" files a plain mode 1 demand.
BOOST_AUTO_TEST_CASE(gu_wallet_file_note_choice)
{
    GuSwitch sw(0);
    GuWallet g(pwalletMain.get());
    GuFileScene scene(g);
    for (int i = 0; i < 3; i++)
        GuNoteCoin(g, 61, 20000);
    GuNoteCoin(g, 62, 30000);
    UniValue r;
    CTransactionRef tx;

    // The string form: the wallet names the charter's gold tokens that pass (31 days old, gold), sorted.
    BOOST_REQUIRE_EQUAL(g.Call("demandnote", {61, 20000, "0.001", "", false, "gold"}, &r), "");
    const std::vector<uint256> vGold = GuSorted({scene.gold1, scene.gold2});
    BOOST_CHECK_EQUAL(find_value(find_value(r, "choice"), "kind").get_str(), "gold");
    BOOST_REQUIRE_EQUAL(find_value(find_value(r, "choice"), "tokens").size(), 2U);
    BOOST_CHECK_EQUAL(find_value(find_value(r, "choice"), "tokens")[0].get_str(), vGold[0].GetHex());
    BOOST_CHECK_EQUAL(find_value(find_value(r, "choice"), "tokens")[1].get_str(), vGold[1].GetHex());
    NoteDemand dem = GuFiledNoteDemand(g, r, tx);
    BOOST_CHECK_EQUAL((int)dem.fPreAuth, (int)NOTE_DEMAND_MODE_PREAUTH_CHOICE);
    BOOST_CHECK_EQUAL((int)dem.choice.nKind, (int)ISSUED_KIND_GOLD_MG);
    BOOST_CHECK(dem.choice.vTokenID == vGold);
    {
        const uint256 id = NoteDemandId(*tx, dem.vUnits, dem.vchPayoutScript, dem.choice, dem.nBidHeight);
        BOOST_CHECK(tx->vout[0].scriptPubKey == NoteDemandCustodyScript(dem.vchHolderPubKey, id));
        BOOST_CHECK(FbVerifyStrict(CPubKey(dem.vchHolderPubKey),
                                   NotePreAuthSigHash(61, dem.vUnits, dem.vchPayoutScript, id, dem.choice), dem.vchPreAuthSig));
    }
    BOOST_CHECK_EQUAL(GuNoteVerdict(tx), "");

    // The object form, ids unsorted: signed sorted. A USD choice.
    BOOST_REQUIRE_EQUAL(g.Call("demandnote", {61, 20000, NullUniValue, NullUniValue, NullUniValue,
                                              GuChoiceObj("usd", {scene.usd})}, &r), "");
    dem = GuFiledNoteDemand(g, r, tx);
    BOOST_CHECK_EQUAL((int)dem.fPreAuth, (int)NOTE_DEMAND_MODE_PREAUTH_CHOICE);
    BOOST_CHECK_EQUAL((int)dem.choice.nKind, (int)ISSUED_KIND_USD_CENTS);
    BOOST_CHECK(dem.choice.vTokenID == std::vector<uint256>{scene.usd});
    BOOST_CHECK_EQUAL(GuNoteVerdict(tx), "");

    // A suspended house: the pre-auth queue's mode 2 becomes 4. The object as JSON text (the command line's form).
    BOOST_REQUIRE_EQUAL(g.Call("demandnote", {62, 30000, "0.001", "", false,
                                              GuChoiceObj("gold", {scene.gold2, scene.gold1}).write()}, &r), "");
    dem = GuFiledNoteDemand(g, r, tx);
    BOOST_CHECK_EQUAL((int)dem.fPreAuth, (int)NOTE_DEMAND_MODE_PREAUTH_QUEUE_CHOICE);
    BOOST_CHECK(dem.choice.vTokenID == vGold);
    BOOST_CHECK_EQUAL(GuNoteVerdict(tx), "");

    // "ecx": no choice, mode 1 as before; the result's choice is null.
    BOOST_REQUIRE_EQUAL(g.Call("demandnote", {61, 20000, "0.001", "", false, "ecx"}, &r), "");
    BOOST_CHECK(find_value(r, "choice").isNull());
    dem = GuFiledNoteDemand(g, r, tx);
    BOOST_CHECK_EQUAL((int)dem.fPreAuth, (int)NOTE_DEMAND_MODE_PREAUTH);
    BOOST_CHECK(!dem.choice.IsSet());
    BOOST_CHECK_EQUAL(GuNoteVerdict(tx), "");
}

// demanddeposit with a choice: the trailer, in the id and the pre-auth.
BOOST_AUTO_TEST_CASE(gu_wallet_file_deposit_choice)
{
    GuSwitch sw(0);
    GuWallet g(pwalletMain.get());
    GuFileScene scene(g);
    GuReceipt(g, 61, GU_DEP_PRINCIPAL);
    GuReceipt(g, 61, GU_DEP_PRINCIPAL);
    UniValue r;
    BOOST_REQUIRE_EQUAL(g.Call("demanddeposit", {61, (int64_t)GU_DEP_PRINCIPAL, "", "0.001", "usd"}, &r), "");
    BOOST_CHECK_EQUAL(find_value(find_value(r, "choice"), "kind").get_str(), "usd");
    CTransactionRef tx = g.Tx(find_value(r, "txid"));
    DepositDemand d;
    BOOST_REQUIRE(DecodeDepositPayload(tx->vchDepositPayload, d));
    BOOST_CHECK_EQUAL((int)d.choice.nKind, (int)ISSUED_KIND_USD_CENTS);
    BOOST_CHECK(d.choice.vTokenID == std::vector<uint256>{scene.usd});
    BOOST_CHECK(tx->vout[0].scriptPubKey == NoteDemandCustodyScript(d.vchHolderPubKey, DepositDemandId(tx->vin[0].prevout, d)));
    BOOST_CHECK_EQUAL(GuDepositVerdict(tx), "");
    // Without one: no trailer, as before.
    BOOST_REQUIRE_EQUAL(g.Call("demanddeposit", {61, (int64_t)GU_DEP_PRINCIPAL}, &r), "");
    BOOST_CHECK(find_value(r, "choice").isNull());
    tx = g.Tx(find_value(r, "txid"));
    DepositDemand d2;
    BOOST_REQUIRE(DecodeDepositPayload(tx->vchDepositPayload, d2));
    BOOST_CHECK(!d2.choice.IsSet());
    BOOST_CHECK_EQUAL(GuDepositVerdict(tx), "");
}

// Each refusal names its rule, and nothing is signed.
BOOST_AUTO_TEST_CASE(gu_wallet_file_choice_refusals)
{
    GuSwitch sw(0);
    GuWallet g(pwalletMain.get());
    GuFileScene scene(g);
    GuNoteCoin(g, 61, 20000);
    GuNoteCoin(g, 61, 5000);
    GuNoteCoin(g, 62, 20000);
    GuNoteCoin(g, 63, 20000);
    GuReceipt(g, 61, 5000);
    const auto Note = [&](uint32_t nHouse, int64_t nUnits, const UniValue& choice, bool fPlain = false) {
        return g.Call("demandnote", {(int64_t)nHouse, nUnits, "0.001", "", fPlain, choice});
    };
    const std::string strShape = "choice is \"ecx\", \"gold\", \"usd\" or {\"kind\": \"gold\"|\"usd\", \"tokens\": "
                                 "[\"<token id>\", ...]}";
    BOOST_CHECK_EQUAL(Note(61, 20000, "silver"), strShape);
    BOOST_CHECK_EQUAL(Note(61, 20000, 3), strShape);
    {
        UniValue o = GuChoiceObj("gold", {scene.gold1});
        o.pushKV("extra", 1);
        BOOST_CHECK_EQUAL(Note(61, 20000, o), "Unknown key in choice: extra");
    }
    BOOST_CHECK_EQUAL(Note(61, 20000, GuChoiceObj("gold", {})), "choice's tokens are 1 to 8 token ids");
    BOOST_CHECK_EQUAL(Note(61, 20000, GuChoiceObj("gold", std::vector<uint256>(9, scene.gold1))),
                      "choice's tokens are 1 to 8 token ids");
    BOOST_CHECK_EQUAL(Note(61, 20000, GuChoiceObj("gold", {scene.gold1, scene.gold1})),
                      "Token " + scene.gold1.GetHex() + " is listed twice in the choice");
    BOOST_CHECK_EQUAL(Note(61, 5000, "gold"), "A demand with a token choice is at least 10000 mg (10 g); this one is 5000 mg");
    BOOST_CHECK_EQUAL(Note(61, 20000, GuChoiceObj("gold", {scene.goldOutside})),
                      "Token " + scene.goldOutside.GetHex() + " is not a native gold token in house 61's charter");
    BOOST_CHECK_EQUAL(Note(61, 20000, GuChoiceObj("usd", {scene.gold1})),
                      "Token " + scene.gold1.GetHex() + " is not a native USD token in house 61's charter");
    BOOST_CHECK_EQUAL(Note(61, 20000, GuChoiceObj("gold", {scene.gold1, scene.goldYoung})),
                      "Token " + scene.goldYoung.GetHex() + " has been in house 61's charter for less than 30 days: a "
                      "demand can name it 30 days after it was added");
    const std::string strNoUsd = "House 63 has no USD bid in effect: a USD choice needs one (the house posts it with "
                                 "posthouserate)";
    BOOST_CHECK_EQUAL(Note(63, 20000, "usd"), strNoUsd);
    BOOST_CHECK_EQUAL(Note(63, 20000, GuChoiceObj("usd", {scene.usd})), strNoUsd);
    BOOST_CHECK_EQUAL(Note(62, 20000, "gold", true), "A token choice rides only a pre-authorised demand, so it can't be plain");
    {
        DemandTokenChoice choice;
        choice.nKind = ISSUED_KIND_GOLD_MG;
        std::string strFail;
        uint256 txid;
        BOOST_CHECK(!g.w->DemandNote(strFail, txid, 62, 20000, 100000, CScript(), false, true, &choice));
        BOOST_CHECK_EQUAL(strFail, "A choice can't ride an upgrade: consensus keeps an upgraded demand in the queue's mode "
                                   "2, with no choice");
    }
    BOOST_CHECK_EQUAL(g.Call("demanddeposit", {61, 5000, "", "0.001", "gold"}),
                      "A demand with a token choice is at least 10000 mg (10 g); this one is 5000 mg");
    {
        GuSwitch off(Consensus::NATIVE_TOKEN_HEIGHT_NEVER);
        const std::string strNotYet = "A token choice needs the gold and USD switch, which is not on at the next block on "
                                      "this network";
        BOOST_CHECK_EQUAL(Note(61, 20000, "gold"), strNotYet);
        BOOST_CHECK_EQUAL(g.Call("demanddeposit", {61, 5000, "", "0.001", "gold"}), strNotYet);
    }
    // None of these signed anything.
    LOCK(g.w->cs_wallet);
    for (const auto& kv : g.w->mapWallet)
        BOOST_CHECK(kv.second.tx->nNoteOp != NOTE_OP_DEMAND && kv.second.tx->nDepositOp != DEPOSIT_OP_DEMAND);
}

// ===========================================================================
// D-2026-12-23-9 (the expiry half): from the gold and USD switch every demand the wallet files carries S (the next block
// by default, or the caller's within the last 12), and its result says what it was priced at. One that can no longer
// confirm (in no block and past S + 11 at the next block) is a lasting refusal: the wallet abandons it and the notes or
// receipt come back, including after a reorg that takes it out of a block; if that block returns, it is taken back.
// ===========================================================================
namespace {
struct GuRateOverride {
    const uint64_t nBefore;
    explicit GuRateOverride(uint64_t n) : nBefore(g_nHouseRateTestOverride) { g_nHouseRateTestOverride = n; }
    ~GuRateOverride() { g_nHouseRateTestOverride = nBefore; }
};

/** Block indexes for the wallet's view of a chain (depths, the next block's height): in mapBlockIndex, none connected.
 *  Extend adds blocks, Connect makes one the tip and tells the wallet it connected. Undone at the end of the scope (the
 *  wallet told the old tip). */
struct GuChain {
    CWallet* const w;
    CBlockIndex* const pBase;
    std::vector<std::unique_ptr<CBlockIndex>> vIndex;
    std::vector<std::unique_ptr<uint256>> vHash;

    explicit GuChain(CWallet* pwallet) : w(pwallet), pBase([] { LOCK(cs_main); return chainActive.Tip(); }()) {}
    ~GuChain()
    {
        SyncWithValidationInterfaceQueue();
        LOCK(cs_main);
        chainActive.SetTip(pBase);
        for (const auto& p : vIndex)
            mapBlockIndex.erase(p->GetBlockHash());
        w->BlockConnected({}, std::make_shared<const CBlock>(Params().GenesisBlock()), chainActive.Tip(), {});
    }
    CBlockIndex* Extend(CBlockIndex* pParent, int n)
    {
        static int nSeq = 0;
        LOCK(cs_main);
        for (int i = 0; i < n; i++) {
            vHash.emplace_back(new uint256(ArithToUint256(arith_uint256(0x6c000000 + ++nSeq))));
            vIndex.emplace_back(new CBlockIndex());
            CBlockIndex* const p = vIndex.back().get();
            p->phashBlock = vHash.back().get();
            p->pprev = pParent;
            p->nHeight = pParent->nHeight + 1;
            p->nTime = pParent->nTime + 1;
            p->BuildSkip();
            mapBlockIndex.emplace(*p->phashBlock, p);
            pParent = p;
        }
        return pParent;
    }
    static std::shared_ptr<const CBlock> Block(const std::vector<CTransactionRef>& vtx)
    {
        CBlock block;
        CMutableTransaction cb;
        cb.vin.resize(1);
        cb.vout.push_back(CTxOut(0, CScript() << OP_TRUE));
        block.vtx.push_back(MakeTransactionRef(std::move(cb)));
        for (const CTransactionRef& ptx : vtx)
            block.vtx.push_back(ptx);
        return std::make_shared<const CBlock>(block);
    }
    std::map<uint256, std::vector<std::pair<COutPoint, Coin>>> mapUndo;   // the coins each connected tx spent
    /** The block's txs reach the coin set too, as ConnectBlock leaves it (inputs spent, outputs added with their tags):
     *  the wallet's note collector drops a confirmed coin that isn't there. */
    void Connect(CBlockIndex* p, const std::vector<CTransactionRef>& vtx = {})
    {
        LOCK(cs_main);
        chainActive.SetTip(p);
        for (const CTransactionRef& ptx : vtx) {
            std::vector<std::pair<COutPoint, Coin>>& vUndo = mapUndo[ptx->GetHash()];
            for (const CTxIn& in : ptx->vin) {
                Coin c;
                if (pcoinsTip->SpendCoin(in.prevout, &c))
                    vUndo.emplace_back(in.prevout, std::move(c));
            }
            bool fStamped = false;   // a test that stamps the outputs itself (GuStampNote) keeps its own tags
            for (uint32_t i = 0; i < ptx->vout.size() && !fStamped; i++)
                fStamped = pcoinsTip->HaveCoin(COutPoint(ptx->GetHash(), i));
            if (!fStamped)
                AddCoins(*pcoinsTip, *ptx, p->nHeight);
        }
        w->BlockConnected({}, Block(vtx), p, {});
    }
    void Disconnect(const std::vector<CTransactionRef>& vtx)
    {
        {
            LOCK(cs_main);
            for (auto it = vtx.rbegin(); it != vtx.rend(); ++it) {
                for (uint32_t i = 0; i < (*it)->vout.size(); i++)
                    pcoinsTip->SpendCoin(COutPoint((*it)->GetHash(), i));
                for (std::pair<COutPoint, Coin>& e : mapUndo[(*it)->GetHash()])
                    pcoinsTip->AddCoin(e.first, std::move(e.second), true);
                mapUndo.erase((*it)->GetHash());
            }
        }
        w->BlockDisconnected(Block(vtx));
    }
};

struct GuWtxState {
    bool fAbandoned;
    int nDepth;
};
GuWtxState GuState(GuWallet& g, const CTransactionRef& tx)
{
    LOCK2(cs_main, g.w->cs_wallet);
    const CWalletTx& wtx = g.w->mapWallet.at(tx->GetHash());
    return {wtx.isAbandoned(), wtx.GetDepthInMainChain()};
}
bool GuSpent(GuWallet& g, const COutPoint& o)
{
    LOCK2(cs_main, g.w->cs_wallet);
    return g.w->IsSpent(o.hash, o.n);
}
/** gettransaction's demand fields: demand_bid_height (-1 if absent) and demand_expired. */
std::pair<int64_t, bool> GuTxDemandFields(GuWallet& g, const CTransactionRef& tx)
{
    UniValue t;
    BOOST_REQUIRE_EQUAL(g.Call("gettransaction", {tx->GetHash().GetHex()}, &t), "");
    const UniValue& h = find_value(t, "demand_bid_height");
    if (h.isNull())
        return {-1, false};
    return {h.get_int64(), find_value(t, "demand_expired").get_bool()};
}
/** listnotecoins' row for outpoint o of house nHouse, null if none. */
UniValue GuNoteRow(GuWallet& g, uint32_t nHouse, const COutPoint& o)
{
    UniValue rows;
    BOOST_REQUIRE_EQUAL(g.Call("listnotecoins", {(int64_t)nHouse}, &rows), "");
    for (size_t i = 0; i < rows.size(); i++)
        if (find_value(rows[i], "txid").get_str() == o.hash.GetHex() && find_value(rows[i], "vout").get_int() == (int)o.n)
            return rows[i];
    return NullUniValue;
}
void GuCheckPricing(const UniValue& r, int64_t nBid, int64_t nPriced, const std::string& strUnit)
{
    BOOST_CHECK_EQUAL(find_value(r, "bid_height").get_int64(), nBid);
    BOOST_CHECK_EQUAL(find_value(r, "expires_height").get_int64(), nBid + 11);
    BOOST_CHECK_EQUAL(find_value(r, "priced_bid").get_int64(), nPriced);
    BOOST_CHECK_EQUAL(find_value(r, "priced_bid_unit").get_str(), strUnit);
}
} // namespace

// Security's condition 5: demandnote and demanddeposit sign S (bid_height, default the next block) and report it, the
// last block it can confirm in and the bid in effect at S for its series; outside the last 12 blocks it is refused; before
// the switch there is none.
BOOST_AUTO_TEST_CASE(gu_wallet_demand_bid_height_and_pricing)
{
    GuSwitch sw(0);
    GuRateOverride ro(0);
    GuWallet g(pwalletMain.get());
    GuFileScene scene(g);
    g.Units([&](CUnitsView& v) {
        CHouseRate ecx;
        ecx.nBid = 90000;
        ecx.nAsk = 91000;
        v.Put(HouseRateKey(61, RATE_SERIES_ECX), ecx);
    });
    for (int i = 0; i < 6; i++)
        GuNoteCoin(g, 61, 20000);
    GuReceipt(g, 61, GU_DEP_PRINCIPAL);
    GuReceipt(g, 61, GU_DEP_PRINCIPAL);
    const int nNext = [] { LOCK(cs_main); return chainActive.Height() + 1; }();
    UniValue r;
    CTransactionRef tx;

    // ECX, the default S: the ECX bid at S, S signed into the demand, which consensus takes
    BOOST_REQUIRE_EQUAL(g.Call("demandnote", {61, 20000}, &r), "");
    GuCheckPricing(r, nNext, 90000, "sat_per_g");
    NoteDemand dem = GuFiledNoteDemand(g, r, tx);
    BOOST_CHECK_EQUAL(dem.nBidHeight, (uint32_t)nNext);
    BOOST_CHECK_EQUAL(GuNoteVerdict(tx), "");
    BOOST_CHECK(GuTxDemandFields(g, tx) == std::make_pair((int64_t)nNext, false));
    // A gold choice: the ECX bid stands in. A USD choice: the USD bid, in cents (S given explicitly).
    BOOST_REQUIRE_EQUAL(g.Call("demandnote", {61, 20000, "0.001", "", false, "gold"}, &r), "");
    GuCheckPricing(r, nNext, 90000, "sat_per_g");
    BOOST_REQUIRE_EQUAL(g.Call("demandnote", {61, 20000, "0.001", "", false, "usd", nNext}, &r), "");
    GuCheckPricing(r, nNext, 7500, "cents_per_g");
    dem = GuFiledNoteDemand(g, r, tx);
    BOOST_CHECK_EQUAL(dem.nBidHeight, (uint32_t)nNext);
    BOOST_CHECK_EQUAL(GuNoteVerdict(tx), "");

    // demanddeposit: the same fields, S in the trailer
    BOOST_REQUIRE_EQUAL(g.Call("demanddeposit", {61, (int64_t)GU_DEP_PRINCIPAL}, &r), "");
    GuCheckPricing(r, nNext, 90000, "sat_per_g");
    tx = g.Tx(find_value(r, "txid"));
    {
        DepositDemand d;
        BOOST_REQUIRE(DecodeDepositPayload(tx->vchDepositPayload, d));
        BOOST_CHECK_EQUAL(d.nBidHeight, (uint32_t)nNext);
        BOOST_CHECK(tx->vout[0].scriptPubKey == NoteDemandCustodyScript(d.vchHolderPubKey, DepositDemandId(tx->vin[0].prevout, d)));
    }
    BOOST_CHECK_EQUAL(GuDepositVerdict(tx), "");
    BOOST_CHECK(GuTxDemandFields(g, tx) == std::make_pair((int64_t)nNext, false));
    BOOST_REQUIRE_EQUAL(g.Call("demanddeposit", {61, (int64_t)GU_DEP_PRINCIPAL, "", "0.001", "usd", nNext}, &r), "");
    GuCheckPricing(r, nNext, 7500, "cents_per_g");
    BOOST_CHECK_EQUAL(GuDepositVerdict(g.Tx(find_value(r, "txid"))), "");

    // Outside [next - 11, next]: refused before anything is signed
    const std::string strWindow = "bid_height must be within the last 12 blocks";
    BOOST_CHECK_EQUAL(g.Call("demandnote", {61, 20000, "0.001", "", false, "ecx", nNext + 1}), strWindow);
    BOOST_CHECK_EQUAL(g.Call("demandnote", {61, 20000, "0.001", "", false, "ecx", 0}), strWindow);
    BOOST_CHECK_EQUAL(g.Call("demanddeposit", {61, (int64_t)GU_DEP_PRINCIPAL, "", "0.001", "ecx", nNext + 1}), strWindow);
    {
        // On a taller chain: next - 11 is the oldest S
        GuChain chain(g.w);
        chain.Connect(chain.Extend(chain.pBase, 20));
        const int nNext2 = nNext + 20;
        BOOST_CHECK_EQUAL(g.Call("demandnote", {61, 20000, "0.001", "", false, "ecx", nNext2 - 12}), strWindow);
        BOOST_REQUIRE_EQUAL(g.Call("demandnote", {61, 20000, "0.001", "", false, "ecx", nNext2 - 11}, &r), "");
        GuCheckPricing(r, nNext2 - 11, 90000, "sat_per_g");
        BOOST_CHECK_EQUAL(GuNoteVerdict(g.Tx(find_value(r, "txid"))), "");
    }

    // Before the switch: no S, the four fields null, and a requested S refused
    {
        GuSwitch off(Consensus::NATIVE_TOKEN_HEIGHT_NEVER);
        BOOST_CHECK_EQUAL(g.Call("demandnote", {61, 20000, "0.001", "", false, "ecx", nNext}),
                          "A bid height rides a demand only from the gold and USD switch, which is not on at the next block "
                          "on this network");
        BOOST_REQUIRE_EQUAL(g.Call("demandnote", {61, 20000}, &r), "");
        for (const char* key : {"bid_height", "expires_height", "priced_bid", "priced_bid_unit"})
            BOOST_CHECK(find_value(r, key).isNull());
        dem = GuFiledNoteDemand(g, r, tx);
        BOOST_CHECK_EQUAL(dem.nBidHeight, 0U);
        BOOST_CHECK_EQUAL(GuNoteVerdict(tx), "");
        BOOST_CHECK_EQUAL(GuTxDemandFields(g, tx).first, -1);
    }
}

// Security's condition 4: a demand that never confirmed is abandoned once the next block is past S + 11 (not before),
// and the notes and the receipt it spent come back; a new demand can spend them.
BOOST_AUTO_TEST_CASE(gu_wallet_expired_demand_frees_its_notes)
{
    GuSwitch sw(0);
    GuWallet g(pwalletMain.get());
    GuFileScene scene(g);
    GuNoteCoin(g, 61, 20000);
    GuReceipt(g, 61, GU_DEP_PRINCIPAL);
    UniValue r;
    BOOST_REQUIRE_EQUAL(g.Call("demandnote", {61, 20000}, &r), "");
    const CTransactionRef txNote = g.Tx(find_value(r, "txid"));
    const int S = find_value(r, "bid_height").get_int();
    BOOST_REQUIRE_EQUAL(g.Call("demanddeposit", {61, (int64_t)GU_DEP_PRINCIPAL}, &r), "");
    const CTransactionRef txDep = g.Tx(find_value(r, "txid"));
    BOOST_REQUIRE_EQUAL(find_value(r, "bid_height").get_int(), S);
    const COutPoint noteIn = txNote->vin[0].prevout, receiptIn = txDep->vin[0].prevout;
    BOOST_REQUIRE(GuSpent(g, noteIn) && GuSpent(g, receiptIn));
    BOOST_CHECK(GuNoteRow(g, 61, noteIn).isNull());

    GuChain chain(g.w);
    // The next block is S + 11: it can still confirm
    CBlockIndex* const pLast = chain.Extend(chain.pBase, S + 10 - chain.pBase->nHeight);
    chain.Connect(pLast);
    BOOST_CHECK(!GuState(g, txNote).fAbandoned && !GuState(g, txDep).fAbandoned);
    BOOST_CHECK(GuSpent(g, noteIn) && GuSpent(g, receiptIn));
    BOOST_CHECK(GuTxDemandFields(g, txNote) == std::make_pair((int64_t)S, false));
    // The next block is S + 12: it can't, so the wallet abandons both and frees what they spent
    chain.Connect(chain.Extend(pLast, 1));
    BOOST_CHECK(GuState(g, txNote).fAbandoned);
    BOOST_CHECK(GuState(g, txDep).fAbandoned);
    BOOST_CHECK(!GuSpent(g, noteIn));
    BOOST_CHECK(!GuSpent(g, receiptIn));
    BOOST_CHECK(GuTxDemandFields(g, txNote) == std::make_pair((int64_t)S, true));
    BOOST_CHECK(GuTxDemandFields(g, txDep) == std::make_pair((int64_t)S, true));
    const UniValue row = GuNoteRow(g, 61, noteIn);
    BOOST_REQUIRE(!row.isNull());
    BOOST_CHECK_EQUAL(find_value(row, "demand_bid_height").get_int(), 0);
    BOOST_CHECK(!find_value(row, "demand_expired").get_bool());
    // A fresh demand spends the same notes, with the new next block's S
    BOOST_REQUIRE_EQUAL(g.Call("demandnote", {61, 20000}, &r), "");
    BOOST_CHECK_EQUAL(find_value(r, "bid_height").get_int(), S + 12);
    BOOST_CHECK(g.Tx(find_value(r, "txid"))->vin[0].prevout == noteIn);
}

// Security's condition 4, the reorg: a demand confirmed at S stays (whatever the height); a reorg to a chain without it
// abandons it only once that chain's next block is past S + 11, and the notes come back; the reorg back takes it back.
BOOST_AUTO_TEST_CASE(gu_wallet_expired_demand_across_a_reorg)
{
    GuSwitch sw(0);
    GuWallet g(pwalletMain.get());
    GuFileScene scene(g);
    GuNoteCoin(g, 61, 20000);
    UniValue r;
    BOOST_REQUIRE_EQUAL(g.Call("demandnote", {61, 20000}, &r), "");
    const CTransactionRef tx = g.Tx(find_value(r, "txid"));
    const int S = find_value(r, "bid_height").get_int();
    const COutPoint noteIn = tx->vin[0].prevout;
    const COutPoint custody(tx->GetHash(), 0);
    GuChain chain(g.w);
    BOOST_REQUIRE_EQUAL(chain.pBase->nHeight + 1, S);

    // Chain A: in A's block at S, and still confirmed with the tip far past S + 11
    CBlockIndex* const a1 = chain.Extend(chain.pBase, 1);
    chain.Connect(a1, {tx});
    CBlockIndex* const a13 = chain.Extend(a1, 12);
    chain.Connect(a13);
    BOOST_CHECK(!GuState(g, tx).fAbandoned);
    BOOST_CHECK_EQUAL(GuState(g, tx).nDepth, 13);
    BOOST_CHECK(GuTxDemandFields(g, tx) == std::make_pair((int64_t)S, false));
    {
        const UniValue row = GuNoteRow(g, 61, custody);
        BOOST_REQUIRE(!row.isNull());
        BOOST_CHECK_EQUAL(find_value(row, "demand_bid_height").get_int(), S);
        BOOST_CHECK(!find_value(row, "demand_expired").get_bool());
    }

    // A reorg to chain B, without it: at B's block S + 10 the next is S + 11, so it can still confirm there
    chain.Disconnect({});
    chain.Disconnect({tx});
    CBlockIndex* const b11 = chain.Extend(chain.pBase, S + 10 - chain.pBase->nHeight);
    chain.Connect(b11);
    BOOST_CHECK(!GuState(g, tx).fAbandoned);
    BOOST_CHECK_EQUAL(GuState(g, tx).nDepth, 0);
    BOOST_CHECK(GuSpent(g, noteIn));
    // One more block: past its window, abandoned, the notes back
    CBlockIndex* const b12 = chain.Extend(b11, 1);
    chain.Connect(b12);
    BOOST_CHECK(GuState(g, tx).fAbandoned);
    BOOST_CHECK(!GuSpent(g, noteIn));
    BOOST_CHECK(GuTxDemandFields(g, tx) == std::make_pair((int64_t)S, true));
    BOOST_CHECK(!GuNoteRow(g, 61, noteIn).isNull());

    // The reorg back to A, longer: its block at S returns and the wallet takes the demand back
    chain.Disconnect({});
    chain.Connect(a1, {tx});
    CBlockIndex* const a14 = chain.Extend(a13, 1);
    chain.Connect(a14);
    BOOST_CHECK(!GuState(g, tx).fAbandoned);
    BOOST_CHECK_EQUAL(GuState(g, tx).nDepth, 14);
    BOOST_CHECK(GuSpent(g, noteIn));
    BOOST_CHECK(GuTxDemandFields(g, tx) == std::make_pair((int64_t)S, false));
    BOOST_CHECK(GuNoteRow(g, 61, noteIn).isNull());
}

// ===========================================================================
// Draft 4 A with D-2026-12-23-9 (security's checks on the holder side): the "gold" / "usd" shorthand names only entries
// that consensus still takes at any block of the demand's window (30 days and 2 hours old, not leaving within 2 hours);
// a token the choice names that leaves the charter, or comes back young, before the demand confirms is a lasting
// refusal: the wallet abandons the demand and frees its notes or receipt, also after a reorg.
// ===========================================================================
namespace {
/** Edits house nHouse's charter in the units DB. */
void GuEditCharter(GuWallet& g, uint32_t nHouse, const std::function<void(CHouseCharter&)>& fn)
{
    g.Units([&](CUnitsView& v) {
        CHouseCharter charter;
        BOOST_REQUIRE(v.Get(HouseCharterKey(nHouse), charter));
        fn(charter);
        v.Put(HouseCharterKey(nHouse), charter);
    });
}
CCharterToken* GuEntry(CHouseCharter& charter, const uint256& id)
{
    for (CCharterToken& t : charter.vToken)
        if (t.vchContract == std::vector<unsigned char>(id.begin(), id.end()))
            return &t;
    BOOST_REQUIRE_MESSAGE(false, "no charter entry " + id.GetHex());
    return nullptr;
}
CCharterToken GuNativeEntry(const uint256& id, int64_t nAddedTime, int64_t nRemoveAt = 0)
{
    CCharterToken t;
    t.nChainID = CHARTER_CHAIN_NATIVE;
    t.vchContract.assign(id.begin(), id.end());
    t.nRelated = HOUSE_RELATED_NO;
    t.nAddedTime = nAddedTime;
    t.nRemoveAt = nRemoveAt;
    return t;
}
std::vector<uint256> GuChoiceIds(const UniValue& r)
{
    std::vector<uint256> v;
    const UniValue& a = find_value(find_value(r, "choice"), "tokens");
    for (size_t i = 0; i < a.size(); i++)
        v.push_back(uint256S(a[i].get_str()));
    return v;
}
} // namespace

// Security's check 2: the shorthand leaves out an entry within 2 hours of 30 days old and one due to leave within 2 hours;
// a list naming either is held to consensus's rule at the next block only, so it is taken.
BOOST_AUTO_TEST_CASE(gu_wallet_choice_shorthand_margin)
{
    GuSwitch sw(0);
    GuWallet g(pwalletMain.get());
    GuFileScene scene(g);
    const CPubKey issuer = g.NewKey();
    const uint256 goldEdge = g.Token(ISSUED_KIND_GOLD_MG, ISSUED_BURN_OFFCHAIN, 100, issuer, nullptr).tokenID;
    const uint256 goldLeaving = g.Token(ISSUED_KIND_GOLD_MG, ISSUED_BURN_OFFCHAIN, 100, issuer, nullptr).tokenID;
    const int64_t DAY = 86400;
    GuEditCharter(g, 61, [&](CHouseCharter& c) {
        c.vToken.push_back(GuNativeEntry(goldEdge, GU_CLOCK_NOW - 30 * DAY - 3600));            // 30 days and 1 hour old
        c.vToken.push_back(GuNativeEntry(goldLeaving, GU_CLOCK_NOW - 31 * DAY, GU_CLOCK_NOW + 3600));   // leaves in 1 hour
    });
    for (int i = 0; i < 4; i++)
        GuNoteCoin(g, 61, 20000);
    GuNoteCoin(g, 63, 20000);
    UniValue r;
    BOOST_REQUIRE_EQUAL(g.Call("demandnote", {61, 20000, "0.001", "", false, "gold"}, &r), "");
    BOOST_CHECK(GuChoiceIds(r) == GuSorted({scene.gold1, scene.gold2}));
    // Named explicitly, each is consensus's to judge at the next block, which takes it
    for (const uint256& id : {goldEdge, goldLeaving}) {
        BOOST_REQUIRE_EQUAL(g.Call("demandnote", {61, 20000, "0.001", "", false, GuChoiceObj("gold", {id})}, &r), "");
        BOOST_CHECK_EQUAL(GuNoteVerdict(g.Tx(find_value(r, "txid"))), "");
    }
    // A charter with only those: the shorthand finds none and says why
    GuEditCharter(g, 63, [&](CHouseCharter& c) {
        c.vToken = {GuNativeEntry(goldEdge, GU_CLOCK_NOW - 30 * DAY - 3600),
                    GuNativeEntry(goldLeaving, GU_CLOCK_NOW - 31 * DAY, GU_CLOCK_NOW + 3600)};
    });
    BOOST_CHECK_EQUAL(g.Call("demandnote", {63, 20000, "0.001", "", false, "gold"}),
                      "House 63's charter has no native gold token a demand can name now (an entry must be live, of that "
                      "kind, and in the charter for at least 30 days; \"gold\" also leaves out one within 2 hours of either "
                      "limit, so it still qualifies when the demand confirms)");
}

// Security's check 1: a token the choice names leaves the charter (or is re-added, young) before the demand confirms:
// at the next block the wallet abandons the note and the deposit demand and frees what they spent.
BOOST_AUTO_TEST_CASE(gu_wallet_choice_token_gone_frees_its_notes)
{
    GuSwitch sw(0);
    GuWallet g(pwalletMain.get());
    GuFileScene scene(g);
    GuNoteCoin(g, 61, 20000);
    GuNoteCoin(g, 61, 20000);
    GuReceipt(g, 61, GU_DEP_PRINCIPAL);
    UniValue r;
    BOOST_REQUIRE_EQUAL(g.Call("demandnote", {61, 20000, "0.001", "", false, GuChoiceObj("gold", {scene.gold1})}, &r), "");
    const CTransactionRef txGone = g.Tx(find_value(r, "txid"));
    BOOST_REQUIRE_EQUAL(g.Call("demanddeposit", {61, (int64_t)GU_DEP_PRINCIPAL, "", "0.001", GuChoiceObj("gold", {scene.gold1})}, &r), "");
    const CTransactionRef txDep = g.Tx(find_value(r, "txid"));
    BOOST_REQUIRE_EQUAL(g.Call("demandnote", {61, 20000, "0.001", "", false, GuChoiceObj("gold", {scene.gold2})}, &r), "");
    const CTransactionRef txYoung = g.Tx(find_value(r, "txid"));
    GuChain chain(g.w);
    // Nothing changed: a block connects, all three stand
    CBlockIndex* const p1 = chain.Extend(chain.pBase, 1);
    chain.Connect(p1);
    for (const CTransactionRef& tx : {txGone, txDep, txYoung})
        BOOST_CHECK(!GuState(g, tx).fAbandoned);
    // gold1 leaves the charter; gold2 is removed and added again (young for 30 days)
    GuEditCharter(g, 61, [&](CHouseCharter& c) {
        GuEntry(c, scene.gold1)->nRemoveAt = GU_CLOCK_NOW;
        GuEntry(c, scene.gold2)->nAddedTime = GU_CLOCK_NOW;
    });
    {
        LOCK(cs_main);
        DemandTokenChoice one;
        one.nKind = ISSUED_KIND_GOLD_MG;
        std::string strReject;
        one.vTokenID = {scene.gold1};
        BOOST_CHECK(!DemandChoiceAllowedForChecks(ReadView::BlockStart, 61, one, chainActive.Height() + 1, strReject));
        BOOST_CHECK_EQUAL(strReject, "token");
        one.vTokenID = {scene.gold2};
        BOOST_CHECK(!DemandChoiceAllowedForChecks(ReadView::BlockStart, 61, one, chainActive.Height() + 1, strReject));
        BOOST_CHECK_EQUAL(strReject, "young");
    }
    // The wallet behind the tip (a later block's notification still queued, which may hold the demand): nothing yet
    CBlockIndex* const p2 = chain.Extend(p1, 1);
    CBlockIndex* const p3 = chain.Extend(p2, 1);
    {
        LOCK(cs_main);
        chainActive.SetTip(p3);
        g.w->BlockConnected({}, GuChain::Block({}), p2, {});
    }
    for (const CTransactionRef& tx : {txGone, txDep, txYoung})
        BOOST_CHECK(!GuState(g, tx).fAbandoned);
    // Caught up: freed
    chain.Connect(p3);
    for (const CTransactionRef& tx : {txGone, txDep, txYoung})
        BOOST_CHECK(GuState(g, tx).fAbandoned);
    BOOST_CHECK(!GuSpent(g, txGone->vin[0].prevout));
    BOOST_CHECK(!GuSpent(g, txDep->vin[0].prevout));
    BOOST_CHECK(!GuSpent(g, txYoung->vin[0].prevout));
    // An ECX demand on the same notes is not affected by the charter
    BOOST_REQUIRE_EQUAL(g.Call("demandnote", {61, 20000}, &r), "");
    chain.Connect(chain.Extend(p3, 1));
    BOOST_CHECK(!GuState(g, g.Tx(find_value(r, "txid"))).fAbandoned);
}

// Security's check 1, the reorg: a choice demand confirmed, then a reorg to a chain where its token has left the
// charter: abandoned at that chain's first block (well inside its window), its notes back; the reorg back takes it back.
BOOST_AUTO_TEST_CASE(gu_wallet_choice_token_gone_across_a_reorg)
{
    GuSwitch sw(0);
    GuWallet g(pwalletMain.get());
    GuFileScene scene(g);
    GuNoteCoin(g, 61, 20000);
    UniValue r;
    BOOST_REQUIRE_EQUAL(g.Call("demandnote", {61, 20000, "0.001", "", false, GuChoiceObj("gold", {scene.gold1})}, &r), "");
    const CTransactionRef tx = g.Tx(find_value(r, "txid"));
    const COutPoint noteIn = tx->vin[0].prevout;
    GuChain chain(g.w);
    CBlockIndex* const a1 = chain.Extend(chain.pBase, 1);
    chain.Connect(a1, {tx});
    CBlockIndex* const a2 = chain.Extend(a1, 1);
    chain.Connect(a2);
    BOOST_CHECK_EQUAL(GuState(g, tx).nDepth, 2);
    // Confirmed: the charter changing later doesn't touch it
    GuEditCharter(g, 61, [&](CHouseCharter& c) { GuEntry(c, scene.gold1)->nRemoveAt = GU_CLOCK_NOW; });
    chain.Connect(chain.Extend(a2, 1));
    BOOST_CHECK(!GuState(g, tx).fAbandoned);
    // The reorg to B, where gold1 is gone: abandoned at B's first block
    chain.Disconnect({});
    chain.Disconnect({});
    chain.Disconnect({tx});
    chain.Connect(chain.Extend(chain.pBase, 1));
    BOOST_CHECK(GuState(g, tx).fAbandoned);
    BOOST_CHECK(!GuSpent(g, noteIn));
    // And back to A: taken back
    chain.Disconnect({});
    chain.Connect(a1, {tx});
    BOOST_CHECK(!GuState(g, tx).fAbandoned);
    BOOST_CHECK(GuSpent(g, noteIn));
}

// ===========================================================================
// The app's demand fields, from chain data only: listnotecoins names each demanded coin's DEMAND (through a PROTEST)
// and the choice it signed; listmynotes splits the demanded units by choice. A fresh wallet with the same keys, given
// the same blocks as a rescan reads them, shows the same.
// ===========================================================================
namespace {
/** As connecting tx at nHeight leaves the coin set: note output i of house nHouse, nUnits, with demand tag nTag. */
void GuStampNote(const CTransactionRef& tx, size_t i, uint32_t nHouse, uint64_t nUnits, uint32_t nTag, int nHeight)
{
    Coin c(tx->vout[i], nHeight, false, false, false, uint256());
    c.SetNote(nHouse, nUnits, nTag);
    LOCK(cs_main);
    pcoinsTip->AddCoin(COutPoint(tx->GetHash(), i), std::move(c), true);   // over GuChain::Connect's coin, if it ran first
}
/** A note DEMAND's outputs as its block at nHeight leaves them. */
void GuStampDemand(const CTransactionRef& tx, int nHeight)
{
    NoteDemand d;
    BOOST_REQUIRE(DecodeNotePayload(tx->vchNotePayload, d));
    for (size_t i = 0; i < d.vUnits.size(); i++)
        GuStampNote(tx, i, d.nHouseID, d.vUnits[i], NoteDemandTag(nHeight, d.fPreAuth), nHeight);
}
/** The RPCs answer for w alone in this scope. */
struct GuOnlyWallet {
    std::vector<CWallet*> vBefore;
    explicit GuOnlyWallet(CWallet* w)
    {
        LOCK(cs_wallets);
        vBefore = vpwallets;
        vpwallets = {w};
    }
    ~GuOnlyWallet()
    {
        LOCK(cs_wallets);
        vpwallets = vBefore;
    }
};
/** w's keys, into the fresh wallet w2 (a wallet restored from its words holds the same keys). */
void GuCopyKeys(CWallet* w, CWallet& w2)
{
    LOCK2(w->cs_wallet, w2.cs_wallet);
    for (const CKeyID& id : w->GetKeys()) {
        CKey key;
        BOOST_REQUIRE(w->GetKey(id, key));
        BOOST_REQUIRE(w2.AddKeyPubKey(key, key.GetPubKey()));
    }
}
/** w's transactions "in the genesis block" (GuWallet::Confirmed), for a rescan to read. */
std::vector<CTransactionRef> GuGenesisTxs(CWallet* w)
{
    std::vector<CTransactionRef> v;
    LOCK2(cs_main, w->cs_wallet);
    for (const auto& item : w->mapWallet)
        if (item.second.hashBlock == chainActive.Genesis()->GetBlockHash())
            v.push_back(item.second.tx);
    return v;
}
/** The rescan's path for one block: each tx through AddToWalletIfInvolvingMe (CWallet::BlockConnected). */
void GuRescanBlock(CWallet& w2, const CBlockIndex* p, const std::vector<CTransactionRef>& vtx)
{
    LOCK(cs_main);
    w2.BlockConnected({}, GuChain::Block(vtx), p, {});
}
/** listmynotes' row for house nHouse. */
UniValue GuMyNotes(GuWallet& g, uint32_t nHouse)
{
    UniValue rows;
    BOOST_REQUIRE_EQUAL(g.Call("listmynotes", {}, &rows), "");
    for (size_t i = 0; i < rows.size(); i++)
        if (find_value(rows[i], "house_id").get_int64() == nHouse)
            return rows[i];
    BOOST_REQUIRE_MESSAGE(false, "no listmynotes row for the house");
    return NullUniValue;
}
} // namespace

BOOST_AUTO_TEST_CASE(gu_wallet_demand_listing_fields_and_rescan)
{
    GuSwitch sw(0);
    GuWallet g(pwalletMain.get());
    GuFileScene scene(g);
    for (int i = 0; i < 5; i++)
        GuNoteCoin(g, 61, 20000);
    UniValue r;
    BOOST_REQUIRE_EQUAL(g.Call("demandnote", {61, 20000}, &r), "");
    const CTransactionRef txEcx = g.Tx(find_value(r, "txid"));
    BOOST_REQUIRE_EQUAL(g.Call("demandnote", {61, 20000, "0.001", "", false, "gold"}, &r), "");
    const CTransactionRef txGold = g.Tx(find_value(r, "txid"));
    const std::string strGold = find_value(r, "choice").write();
    BOOST_REQUIRE_EQUAL(g.Call("demandnote", {61, 20000, "0.001", "", false, GuChoiceObj("usd", {scene.usd})}, &r), "");
    const CTransactionRef txUsd = g.Tx(find_value(r, "txid"));
    BOOST_REQUIRE_EQUAL(g.Call("demandnote", {61, 20000, "0.001", "", false, GuChoiceObj("gold", {scene.gold1})}, &r), "");
    const CTransactionRef txProtested = g.Tx(find_value(r, "txid"));
    const std::string strGold1 = find_value(r, "choice").write();
    BOOST_CHECK_EQUAL(strGold1, GuChoiceObj("gold", {scene.gold1}).write());
    CMutableTransaction mPlain;   // the protest's fee coin, made after the demands so none of them spends it
    mPlain.vout.push_back(CTxOut(COIN, GetScriptForDestination(g.NewKey().GetID())));
    const COutPoint plain = g.Confirmed(mPlain);

    // The four in a block at 1; then a PROTEST re-issuing the last one's coin, at 2
    GuChain chain(g.w);
    CBlockIndex* const a1 = chain.Extend(chain.pBase, 1);
    const std::vector<CTransactionRef> vDemand = {txEcx, txGold, txUsd, txProtested};
    chain.Connect(a1, vDemand);
    for (const CTransactionRef& tx : vDemand)
        GuStampDemand(tx, 1);
    NoteDemand dProtested;
    BOOST_REQUIRE(DecodeNotePayload(txProtested->vchNotePayload, dProtested));
    CMutableTransaction mProtest;
    mProtest.nVersion = TRANSACTION_NOTE_VERSION;
    mProtest.nNoteOp = NOTE_OP_PROTEST;
    mProtest.vin.push_back(CTxIn(COutPoint(txProtested->GetHash(), 0)));
    mProtest.vin.push_back(CTxIn(plain));   // its fee, from this wallet: what makes a rescan find it
    mProtest.vout.push_back(txProtested->vout[0]);
    const uint32_t nProtestTag = NoteDemandTag(1, dProtested.fPreAuth) | NOTE_DEMAND_PROTESTED_BIT;
    {
        NoteProtest p;
        p.nHouseID = 61;
        p.vUnits = {20000};
        p.nDemandTag = nProtestTag;
        CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
        ss << p;
        mProtest.vchNotePayload.assign(ss.begin(), ss.end());
    }
    const CTransactionRef txProtest = MakeTransactionRef(mProtest);
    CBlockIndex* const a2 = chain.Extend(a1, 1);
    chain.Connect(a2, {txProtest});
    GuStampNote(txProtest, 0, 61, 20000, nProtestTag, 2);

    const auto Check = [&](const std::string& strWhich) {
        BOOST_TEST_MESSAGE(strWhich);
        const auto Row = [&](const CTransactionRef& tx) {
            const UniValue row = GuNoteRow(g, 61, COutPoint(tx->GetHash(), 0));
            BOOST_REQUIRE_MESSAGE(!row.isNull(), strWhich + ": no row for " + tx->GetHash().GetHex());
            return row;
        };
        BOOST_CHECK_EQUAL(find_value(Row(txEcx), "demand_txid").get_str(), txEcx->GetHash().GetHex());
        BOOST_CHECK(find_value(Row(txEcx), "demand_choice").isNull());
        BOOST_CHECK_EQUAL(find_value(Row(txGold), "demand_txid").get_str(), txGold->GetHash().GetHex());
        BOOST_CHECK_EQUAL(find_value(Row(txGold), "demand_choice").write(), strGold);
        BOOST_CHECK_EQUAL(find_value(Row(txUsd), "demand_txid").get_str(), txUsd->GetHash().GetHex());
        BOOST_CHECK_EQUAL(find_value(Row(txUsd), "demand_choice").write(), GuChoiceObj("usd", {scene.usd}).write());
        // The protest's re-issue: its DEMAND one input back, and that demand's choice and bid height
        BOOST_CHECK(GuNoteRow(g, 61, COutPoint(txProtested->GetHash(), 0)).isNull());
        BOOST_CHECK_EQUAL(find_value(Row(txProtest), "demand_txid").get_str(), txProtested->GetHash().GetHex());
        BOOST_CHECK_EQUAL(find_value(Row(txProtest), "demand_choice").write(), strGold1);
        BOOST_CHECK_EQUAL(find_value(Row(txProtest), "demand_bid_height").get_int64(), (int64_t)dProtested.nBidHeight);
        // The undemanded coin: neither
        UniValue rows;
        BOOST_REQUIRE_EQUAL(g.Call("listnotecoins", {61}, &rows), "");
        BOOST_REQUIRE_EQUAL(rows.size(), 5U);
        size_t nUndemanded = 0;
        for (size_t i = 0; i < rows.size(); i++) {
            if (!find_value(rows[i], "demand_txid").isNull())
                continue;
            nUndemanded++;
            BOOST_CHECK(find_value(rows[i], "demand_choice").isNull());
            BOOST_CHECK_EQUAL(find_value(rows[i], "demand_height").get_int64(), 0);
        }
        BOOST_CHECK_EQUAL(nUndemanded, 1U);
        // listmynotes: 100000 held, 80000 demanded: 20000 ECX, 40000 gold (one protested), 20000 USD
        const UniValue my = GuMyNotes(g, 61);
        BOOST_CHECK_EQUAL(find_value(my, "units").get_int64(), 100000);
        BOOST_CHECK_EQUAL(find_value(my, "demanded_units").get_int64(), 80000);
        const UniValue& by = find_value(my, "demanded_units_by_choice");
        BOOST_CHECK_EQUAL(find_value(by, "ecx").get_int64(), 20000);
        BOOST_CHECK_EQUAL(find_value(by, "gold").get_int64(), 40000);
        BOOST_CHECK_EQUAL(find_value(by, "usd").get_int64(), 20000);
    };
    Check("the wallet that filed them");

    // A fresh wallet with the same keys, given the same blocks as a rescan reads them: the same
    CWallet w2;
    GuCopyKeys(g.w, w2);
    GuRescanBlock(w2, chainActive.Genesis(), GuGenesisTxs(g.w));
    GuRescanBlock(w2, a1, vDemand);
    GuRescanBlock(w2, a2, {txProtest});
    {
        LOCK(w2.cs_wallet);
        for (const CTransactionRef& tx : vDemand)
            BOOST_REQUIRE_MESSAGE(w2.mapWallet.count(tx->GetHash()), "the rescan found the demand");
        BOOST_REQUIRE_MESSAGE(w2.mapWallet.count(txProtest->GetHash()), "the rescan found the protest");
    }
    {
        GuOnlyWallet only(&w2);
        Check("a fresh wallet after a rescan");
    }
}

namespace {
/** Writes block p's undo data (vTxSpent[i]: the coins its tx i + 1 spent) to a rev file in the test's data directory,
 *  laid out as UndoWriteToDisk writes it (the checksum over the parent's hash), and points p at it. */
void GuWriteUndo(CBlockIndex* p, const std::vector<std::vector<Coin>>& vTxSpent)
{
    static int nFile = 9000;
    CBlockUndo blockundo;
    for (const std::vector<Coin>& v : vTxSpent) {
        blockundo.vtxundo.emplace_back();
        blockundo.vtxundo.back().vprevout = v;
    }
    const CDiskBlockPos pos(++nFile, 0);
    {
        CAutoFile fileout(fsbridge::fopen(GetBlockPosFilename(pos, "rev"), "wb"), SER_DISK, CLIENT_VERSION);
        BOOST_REQUIRE(!fileout.IsNull());
        CHashWriter hasher(SER_GETHASH, PROTOCOL_VERSION);
        hasher << p->pprev->GetBlockHash();
        hasher << blockundo;
        fileout << blockundo;
        fileout << hasher.GetHash();
    }
    LOCK(cs_main);
    p->nFile = pos.nFile;
    p->nUndoPos = pos.nPos;
    p->nStatus |= BLOCK_HAVE_UNDO;
}
Coin GuUndoCoin(const CTxOut& out, uint64_t nNoteUnits)
{
    Coin coin(out, 1, false, false, false, uint256());
    if (nNoteUnits != 0)
        coin.SetNote(61, nNoteUnits, 1);
    return coin;
}
} // namespace

// The app's discharge view (draft 4 A, B, H): gettransaction and listtransactions show what a note discharge and a
// deposit discharge paid this wallet's demands, one entry per such demand (another holder's entry left out): the
// restated choice, the tokens and sats at its output, and paid_short as consensus counts it. The same after a rescan.
BOOST_AUTO_TEST_CASE(gu_wallet_discharge_view_and_rescan)
{
    GuSwitch sw(0);
    GuWallet g(pwalletMain.get());
    GuFileScene scene(g);
    for (int i = 0; i < 3; i++)
        GuNoteCoin(g, 61, 20000);
    GuReceipt(g, 61, GU_DEP_PRINCIPAL);
    UniValue r;
    BOOST_REQUIRE_EQUAL(g.Call("demandnote", {61, 20000, "0.001", "", false, "gold"}, &r), "");
    const CTransactionRef txGold = g.Tx(find_value(r, "txid"));
    const std::string strGold = find_value(r, "choice").write();
    BOOST_REQUIRE_EQUAL(g.Call("demandnote", {61, 20000, "0.001", "", false, GuChoiceObj("usd", {scene.usd})}, &r), "");
    const CTransactionRef txUsd = g.Tx(find_value(r, "txid"));
    BOOST_REQUIRE_EQUAL(g.Call("demandnote", {61, 20000}, &r), "");
    const CTransactionRef txEcx = g.Tx(find_value(r, "txid"));
    BOOST_REQUIRE_EQUAL(g.Call("demanddeposit", {61, (int64_t)GU_DEP_PRINCIPAL, "", "0.001", "gold"}, &r), "");
    const CTransactionRef txDep = g.Tx(find_value(r, "txid"));
    const std::string strDepChoice = find_value(r, "choice").write();
    // The USD bid recorded when the USD demand connected (block 1): 75.00 dollars a gram
    g.Units([&](CUnitsView& v) { v.Put(DemandUsdBidKey(61, 1), (uint64_t)7500); });

    GuChain chain(g.w);
    CBlockIndex* const a1 = chain.Extend(chain.pBase, 1);
    const std::vector<CTransactionRef> vDemand = {txGold, txUsd, txEcx, txDep};
    chain.Connect(a1, vDemand);

    // The note discharge (the form that restates choices): gold paid in full in gold tokens (not short), USD paid 100.00
    // dollars (1333 mg at 75.00: short) with sats, ECX paid in sats; and another holder's entry, not this wallet's.
    struct Entry { NoteDischargeEntry e; DemandTokenChoice c; COutPoint in; };
    std::vector<Entry> vEntry;
    for (const CTransactionRef& tx : {txGold, txUsd, txEcx}) {
        NoteDemand d;
        BOOST_REQUIRE(DecodeNotePayload(tx->vchNotePayload, d));
        Entry x;
        BOOST_REQUIRE(NoteCustodyDemandId(tx->vout[0].scriptPubKey, x.e.demandId));
        x.e.vchHolderPubKey = d.vchHolderPubKey;
        x.e.vPreAuthUnits = d.vUnits;
        x.e.vchPayoutScript = d.vchPayoutScript;
        x.e.vchPreAuthSig = d.vchPreAuthSig;
        if (NoteDemandModeHasChoice(d.fPreAuth))
            x.c = d.choice;
        x.in = COutPoint(tx->GetHash(), 0);
        vEntry.push_back(x);
    }
    {
        Entry x;   // another holder's
        x.e.demandId = uint256S("f00d");
        CKey keyOther;
        keyOther.MakeNewKey(true);
        x.e.vchHolderPubKey = ToByteVector(keyOther.GetPubKey());
        x.e.vPreAuthUnits = {20000};
        const CScript scriptOther = CScript() << OP_TRUE;
        x.e.vchPayoutScript.assign(scriptOther.begin(), scriptOther.end());
        x.in = COutPoint(uint256S("f00e"), 0);
        vEntry.push_back(x);
    }
    std::sort(vEntry.begin(), vEntry.end(), [](const Entry& a, const Entry& b) { return a.e.demandId < b.e.demandId; });
    NoteRedeem redeem;
    redeem.nHouseID = 61;
    redeem.fPreAuthDischarge = NOTE_DISCHARGE_CHOICE;
    CMutableTransaction mNote;
    mNote.nVersion = TRANSACTION_NOTE_VERSION;
    mNote.nNoteOp = NOTE_OP_REDEEM;
    std::map<uint256, std::pair<size_t, CAmount>> mapPaid;   // demand txid -> its output, its sats
    for (size_t k = 0; k < vEntry.size(); k++) {
        redeem.vDischarge.push_back(vEntry[k].e);
        redeem.vDischargeChoice.push_back(vEntry[k].c);
        mNote.vin.push_back(CTxIn(vEntry[k].in));
        const CScript scriptPayout(vEntry[k].e.vchPayoutScript.begin(), vEntry[k].e.vchPayoutScript.end());
        CAmount nSats = 2000000;
        CIssuedOut o;
        o.nOut = (uint32_t)k;   // NoteDischargePayoutVout, no spread
        if (vEntry[k].in.hash == txGold->GetHash()) {
            nSats = ISSUED_COIN_VALUE;
            o.tokenID = scene.gold1;
            o.nUnits = 20000;   // the 20000 mg owed: not short
            mNote.vIssuedOut.push_back(o);
        } else if (vEntry[k].in.hash == txUsd->GetHash()) {
            nSats = 3000000;
            o.tokenID = scene.usd;
            o.nUnits = 10000;   // 100.00 dollars: 1333 mg at 75.00, short of 20000
            mNote.vIssuedOut.push_back(o);
        }
        mNote.vout.push_back(CTxOut(nSats, scriptPayout));
        mapPaid[vEntry[k].in.hash] = std::make_pair(k, nSats);
    }
    {
        CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
        ss << redeem;
        mNote.vchNotePayload.assign(ss.begin(), ss.end());
    }
    const CTransactionRef txNoteDischarge = MakeTransactionRef(mNote);

    // The deposit discharge: the gold receipt paid 100 mg in gold tokens and sats: short of the principal
    DepositDemand dDep;
    BOOST_REQUIRE(DecodeDepositPayload(txDep->vchDepositPayload, dDep));
    DepositDischarge dc;
    dc.nHouseID = 61;
    DepositDischargeEntry de;
    de.vchHolderPubKey = dDep.vchHolderPubKey;
    de.vchPayoutScript = dDep.vchPayoutScript;
    de.vchPreAuthSig = dDep.vchPreAuthSig;
    dc.vEntries.push_back(de);
    dc.vChoice.push_back(dDep.choice);
    CMutableTransaction mDep;
    mDep.nVersion = TRANSACTION_DEPOSIT_VERSION;
    mDep.nDepositOp = DEPOSIT_OP_DISCHARGE;
    mDep.vin.push_back(CTxIn(COutPoint(txDep->GetHash(), 0)));
    mDep.vout.push_back(CTxOut(4000000, CScript(dDep.vchPayoutScript.begin(), dDep.vchPayoutScript.end())));
    {
        CIssuedOut o;
        o.nOut = 0;
        o.tokenID = scene.gold1;
        o.nUnits = 100;
        mDep.vIssuedOut.push_back(o);
        CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
        ss << dc;
        mDep.vchDepositPayload.assign(ss.begin(), ss.end());
    }
    const CTransactionRef txDepDischarge = MakeTransactionRef(mDep);

    CBlockIndex* const a2 = chain.Extend(a1, 1);
    chain.Connect(a2, {txNoteDischarge, txDepDischarge});

    const auto Discharge = [&](const CTransactionRef& tx) {
        UniValue t;
        BOOST_REQUIRE_EQUAL(g.Call("gettransaction", {tx->GetHash().GetHex()}, &t), "");
        return find_value(t, "discharge");
    };
    const auto Check = [&](const std::string& strWhich) {
        BOOST_TEST_MESSAGE(strWhich);
        const UniValue note = Discharge(txNoteDischarge);
        BOOST_REQUIRE_MESSAGE(note.isObject(), strWhich + ": the note discharge shows its entries");
        BOOST_CHECK_EQUAL(find_value(note, "house_id").get_int64(), 61);
        const UniValue& entries = find_value(note, "entries");
        BOOST_REQUIRE_EQUAL(entries.size(), 3U);   // not the other holder's
        for (size_t i = 0; i < entries.size(); i++) {
            const UniValue& e = entries[i];
            const uint256 demand = uint256S(find_value(e, "demand_txid").get_str());
            BOOST_REQUIRE(mapPaid.count(demand));
            BOOST_CHECK_EQUAL(find_value(e, "demand_kind").get_str(), "note");
            BOOST_CHECK_EQUAL(find_value(e, "paid_sats").get_int64(), mapPaid[demand].second);
            const UniValue& tokens = find_value(e, "paid_tokens");
            if (demand == txGold->GetHash()) {
                BOOST_CHECK_EQUAL(find_value(e, "choice").write(), strGold);
                BOOST_REQUIRE_EQUAL(tokens.size(), 1U);
                BOOST_CHECK_EQUAL(find_value(tokens[0], "token_id").get_str(), scene.gold1.GetHex());
                BOOST_CHECK_EQUAL(find_value(tokens[0], "units").get_int64(), 20000);
                BOOST_CHECK_EQUAL(find_value(e, "paid_short").write(), "false");
            } else if (demand == txUsd->GetHash()) {
                BOOST_CHECK_EQUAL(find_value(e, "choice").write(), GuChoiceObj("usd", {scene.usd}).write());
                BOOST_REQUIRE_EQUAL(tokens.size(), 1U);
                BOOST_CHECK_EQUAL(find_value(tokens[0], "token_id").get_str(), scene.usd.GetHex());
                BOOST_CHECK_EQUAL(find_value(tokens[0], "units").get_int64(), 10000);
                BOOST_CHECK_EQUAL(find_value(e, "paid_short").write(), "true");
            } else {
                BOOST_CHECK(demand == txEcx->GetHash());
                BOOST_CHECK(find_value(e, "choice").isNull());
                BOOST_CHECK_EQUAL(tokens.size(), 0U);
                BOOST_CHECK_EQUAL(find_value(e, "paid_short").write(), "false");
            }
        }
        const UniValue dep = Discharge(txDepDischarge);
        BOOST_REQUIRE_MESSAGE(dep.isObject(), strWhich + ": the deposit discharge shows its entry");
        BOOST_CHECK_EQUAL(find_value(dep, "house_id").get_int64(), 61);
        const UniValue& depEntries = find_value(dep, "entries");
        BOOST_REQUIRE_EQUAL(depEntries.size(), 1U);
        BOOST_CHECK_EQUAL(find_value(depEntries[0], "demand_txid").get_str(), txDep->GetHash().GetHex());
        BOOST_CHECK_EQUAL(find_value(depEntries[0], "demand_kind").get_str(), "deposit");
        BOOST_CHECK_EQUAL(find_value(depEntries[0], "choice").write(), strDepChoice);
        BOOST_CHECK_EQUAL(find_value(depEntries[0], "paid_sats").get_int64(), 4000000);
        BOOST_REQUIRE_EQUAL(find_value(depEntries[0], "paid_tokens").size(), 1U);
        BOOST_CHECK_EQUAL(find_value(find_value(depEntries[0], "paid_tokens")[0], "units").get_int64(), 100);
        BOOST_CHECK_EQUAL(find_value(depEntries[0], "paid_short").write(), "true");
        // listtransactions shows the same on the discharge's rows; a demand's own rows have none
        UniValue rows;
        BOOST_REQUIRE_EQUAL(g.Call("listtransactions", {"*", 1000}, &rows), "");
        size_t nNoteRows = 0;
        for (size_t i = 0; i < rows.size(); i++) {
            const std::string strTxid = find_value(rows[i], "txid").get_str();
            if (strTxid == txNoteDischarge->GetHash().GetHex()) {
                nNoteRows++;
                BOOST_CHECK_EQUAL(find_value(rows[i], "discharge").write(), note.write());
            } else if (strTxid == txGold->GetHash().GetHex()) {
                BOOST_CHECK(find_value(rows[i], "discharge").isNull());
            }
        }
        BOOST_CHECK(nNoteRows >= 1);
        return note.write() + dep.write();
    };
    // The other holder's coin is in no tx this wallet holds, and could carry units of an entry here: until the block's
    // undo data is read, the choice entries' paid_short is null (the ECX entry's false, as for any entry with no choice)
    {
        const UniValue note = Discharge(txNoteDischarge);
        const UniValue& entries = find_value(note, "entries");
        BOOST_REQUIRE_EQUAL(entries.size(), 3U);
        for (size_t i = 0; i < entries.size(); i++) {
            const bool fEcx = find_value(entries[i], "demand_txid").get_str() == txEcx->GetHash().GetHex();
            BOOST_CHECK_EQUAL(find_value(entries[i], "paid_short").write(), fEcx ? "false" : "null");
        }
    }
    std::vector<Coin> vNoteSpent;
    for (const CTxIn& in : txNoteDischarge->vin) {
        CTxOut out(20000, NoteDemandCustodyScript(redeem.vDischarge[vNoteSpent.size()].vchHolderPubKey, uint256S("f00d")));
        for (const CTransactionRef& t : vDemand)
            if (t->GetHash() == in.prevout.hash)
                out = t->vout[in.prevout.n];
        vNoteSpent.push_back(GuUndoCoin(out, 20000));
    }
    GuWriteUndo(a2, {vNoteSpent, {GuUndoCoin(txDep->vout[0], 0)}});
    const std::string strFiled = Check("the wallet that filed them");
    // Neither a demand nor an ordinary transaction shows one
    BOOST_CHECK(Discharge(txGold).isNull());

    // A fresh wallet with the same keys, given the same blocks as a rescan reads them: the same
    CWallet w2;
    GuCopyKeys(g.w, w2);
    GuRescanBlock(w2, chainActive.Genesis(), GuGenesisTxs(g.w));
    GuRescanBlock(w2, a1, vDemand);
    GuRescanBlock(w2, a2, {txNoteDischarge, txDepDischarge});
    {
        GuOnlyWallet only(&w2);
        BOOST_CHECK_EQUAL(Check("a fresh wallet after a rescan"), strFiled);
    }
}

// upgradedemand reports the same pricing fields as demandnote (D-2026-12-23-9): the bid height it signed (the next
// block), the last block it can confirm in, and the ECX bid in effect at it.
BOOST_AUTO_TEST_CASE(gu_wallet_upgradedemand_pricing)
{
    GuSwitch sw(0);
    GuRateOverride rate(90000);
    GuWallet g(pwalletMain.get());
    GuFileScene scene(g);
    GuNoteCoin(g, 62, 30000);
    UniValue r;
    BOOST_REQUIRE_EQUAL(g.Call("demandnote", {62, 30000, "0.001", "", true}, &r), "");   // plain, at the suspended house
    const CTransactionRef txPlain = g.Tx(find_value(r, "txid"));
    GuChain chain(g.w);
    CBlockIndex* const a1 = chain.Extend(chain.pBase, 1);
    chain.Connect(a1, {txPlain});
    GuStampDemand(txPlain, 1);
    BOOST_REQUIRE_EQUAL(g.Call("upgradedemand", {62, 30000}, &r), "");
    const CTransactionRef txUp = g.Tx(find_value(r, "txid"));
    NoteDemand d;
    BOOST_REQUIRE(DecodeNotePayload(txUp->vchNotePayload, d));
    BOOST_CHECK_EQUAL(d.nPriorDemandHeight, 1U);
    BOOST_CHECK_EQUAL(d.nBidHeight, 2U);   // the next block
    GuCheckPricing(r, 2, 90000, "sat_per_g");
}

// paid_short is never a value that could be wrong: null where the wallet can't know it exactly (a discharge with a
// spread, one not yet in a block, a note discharge on a house that reopened or was suspended since its block), false
// for an entry with no choice whatever the house did, and exact otherwise.
namespace {
/** A note discharge paying each demand in vDemand at its output: `units` of gold token `gold` for a choice demand, sats
 *  for one with none. fBrassage: vout[1] is the spread, so entry i >= 1 moves to vout[i + 1]. */
CTransactionRef GuNoteDischarge(const std::vector<CTransactionRef>& vDemand, bool fBrassage, const uint256& gold, uint64_t nUnits)
{
    std::vector<std::pair<NoteDischargeEntry, DemandTokenChoice>> v;
    std::vector<COutPoint> vIn;
    for (const CTransactionRef& tx : vDemand) {
        NoteDemand d;
        BOOST_REQUIRE(DecodeNotePayload(tx->vchNotePayload, d));
        NoteDischargeEntry e;
        BOOST_REQUIRE(NoteCustodyDemandId(tx->vout[0].scriptPubKey, e.demandId));
        e.vchHolderPubKey = d.vchHolderPubKey;
        e.vPreAuthUnits = d.vUnits;
        e.vchPayoutScript = d.vchPayoutScript;
        e.vchPreAuthSig = d.vchPreAuthSig;
        v.emplace_back(e, NoteDemandModeHasChoice(d.fPreAuth) ? d.choice : DemandTokenChoice());
    }
    std::sort(v.begin(), v.end(), [](const std::pair<NoteDischargeEntry, DemandTokenChoice>& a,
                                     const std::pair<NoteDischargeEntry, DemandTokenChoice>& b) { return a.first.demandId < b.first.demandId; });
    NoteRedeem redeem;
    redeem.nHouseID = 61;
    redeem.fBrassage = fBrassage ? 1 : 0;
    redeem.fPreAuthDischarge = NOTE_DISCHARGE_CHOICE;
    CMutableTransaction m;
    m.nVersion = TRANSACTION_NOTE_VERSION;
    m.nNoteOp = NOTE_OP_REDEEM;
    for (size_t k = 0; k < v.size(); k++) {
        redeem.vDischarge.push_back(v[k].first);
        redeem.vDischargeChoice.push_back(v[k].second);
        for (const CTransactionRef& tx : vDemand) {
            uint256 id;
            if (NoteCustodyDemandId(tx->vout[0].scriptPubKey, id) && id == v[k].first.demandId)
                m.vin.push_back(CTxIn(COutPoint(tx->GetHash(), 0)));
        }
        const size_t o = NoteDischargePayoutVout(k, fBrassage);
        if (m.vout.size() < o + 1)
            m.vout.resize(o + 1, CTxOut(1000, CScript() << OP_TRUE));   // vout[1]: the spread's place
        const bool fChoice = v[k].second.IsSet();
        m.vout[o] = CTxOut(fChoice ? ISSUED_COIN_VALUE : 2000000,
                           CScript(v[k].first.vchPayoutScript.begin(), v[k].first.vchPayoutScript.end()));
        if (fChoice) {
            CIssuedOut io;
            io.nOut = (uint32_t)o;
            io.tokenID = gold;
            io.nUnits = nUnits;
            m.vIssuedOut.push_back(io);
        }
    }
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << redeem;
    m.vchNotePayload.assign(ss.begin(), ss.end());
    return MakeTransactionRef(m);
}
/** gettransaction's discharge entry for demand tx, null if none. */
UniValue GuDischargeEntry(GuWallet& g, const CTransactionRef& txDischarge, const CTransactionRef& txDemand)
{
    UniValue t;
    BOOST_REQUIRE_EQUAL(g.Call("gettransaction", {txDischarge->GetHash().GetHex()}, &t), "");
    const UniValue& entries = find_value(find_value(t, "discharge"), "entries");
    for (size_t i = 0; i < entries.size(); i++)
        if (find_value(entries[i], "demand_txid").get_str() == txDemand->GetHash().GetHex())
            return entries[i];
    return NullUniValue;
}
std::string GuShort(GuWallet& g, const CTransactionRef& txDischarge, const CTransactionRef& txDemand)
{
    const UniValue e = GuDischargeEntry(g, txDischarge, txDemand);
    BOOST_REQUIRE_MESSAGE(!e.isNull(), "the discharge shows the demand's entry");
    return find_value(e, "paid_short").write();
}
void GuSetSuspensionHeights(uint32_t nHouse, uint32_t nEnded, uint32_t nInvoked)
{
    CHouse house;
    LOCK(cs_main);
    BOOST_REQUIRE(phousetree->GetHouse(nHouse, house));
    house.nDeferEndedHeight = nEnded;
    house.nDeferInvokedHeight = nInvoked;
    BOOST_REQUIRE(sidedb_test::WriteHouseRecord(*phousetree, house));
}
} // namespace

BOOST_AUTO_TEST_CASE(gu_wallet_discharge_paid_short_null_when_not_exact)
{
    GuSwitch sw(0);
    GuWallet g(pwalletMain.get());
    GuFileScene scene(g);
    for (int i = 0; i < 3; i++)
        GuNoteCoin(g, 61, 20000);
    GuReceipt(g, 61, GU_DEP_PRINCIPAL);
    UniValue r;
    const auto Demand = [&](const UniValue& vChoice) {
        UniValue rr;
        if (vChoice.isNull())
            BOOST_REQUIRE_EQUAL(g.Call("demandnote", {61, 20000}, &rr), "");
        else
            BOOST_REQUIRE_EQUAL(g.Call("demandnote", {61, 20000, "0.001", "", false, vChoice}, &rr), "");
        return g.Tx(find_value(rr, "txid"));
    };
    const CTransactionRef txGoldA = Demand(GuChoiceObj("gold", {scene.gold1}));
    const CTransactionRef txEcxA = Demand(NullUniValue);
    const CTransactionRef txGoldB = Demand(GuChoiceObj("gold", {scene.gold1}));
    BOOST_REQUIRE_EQUAL(g.Call("demanddeposit", {61, (int64_t)GU_DEP_PRINCIPAL, "", "0.001", GuChoiceObj("gold", {scene.gold1})}, &r), "");
    const CTransactionRef txDep = g.Tx(find_value(r, "txid"));
    GuChain chain(g.w);
    CBlockIndex* const a1 = chain.Extend(chain.pBase, 1);
    chain.Connect(a1, {txGoldA, txEcxA, txGoldB, txDep});

    // With a spread: the choice entry null, the ECX entry false; the tokens and sats still shown, from the right output
    const CTransactionRef txSpread = GuNoteDischarge({txGoldA, txEcxA}, true, scene.gold1, 20000);
    // The deposit discharge with a spread: null
    CTransactionRef txDepSpread;
    {
        DepositDemand d;
        BOOST_REQUIRE(DecodeDepositPayload(txDep->vchDepositPayload, d));
        DepositDischarge dc;
        dc.nHouseID = 61;
        dc.fBrassage = 1;
        DepositDischargeEntry de;
        de.vchHolderPubKey = d.vchHolderPubKey;
        de.vchPayoutScript = d.vchPayoutScript;
        de.vchPreAuthSig = d.vchPreAuthSig;
        dc.vEntries.push_back(de);
        dc.vChoice.push_back(d.choice);
        CMutableTransaction m;
        m.nVersion = TRANSACTION_DEPOSIT_VERSION;
        m.nDepositOp = DEPOSIT_OP_DISCHARGE;
        m.vin.push_back(CTxIn(COutPoint(txDep->GetHash(), 0)));
        m.vout.push_back(CTxOut(ISSUED_COIN_VALUE, CScript(d.vchPayoutScript.begin(), d.vchPayoutScript.end())));
        m.vout.push_back(CTxOut(1000, CScript() << OP_TRUE));   // the spread
        CIssuedOut io;
        io.nOut = 0;
        io.tokenID = scene.gold1;
        io.nUnits = 30000;   // more than it is owed, yet not exact: null
        m.vIssuedOut.push_back(io);
        CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
        ss << dc;
        m.vchDepositPayload.assign(ss.begin(), ss.end());
        txDepSpread = MakeTransactionRef(m);
    }
    // Without a spread, paying gold B in full: not yet in a block, null
    const CTransactionRef txB = GuNoteDischarge({txGoldB}, false, scene.gold1, 20000);
    g.w->TransactionAddedToMempool(txB);
    BOOST_CHECK_EQUAL(GuShort(g, txB, txGoldB), "null");

    CBlockIndex* const a2 = chain.Extend(a1, 1);
    chain.Connect(a2, {txSpread, txDepSpread, txB});
    BOOST_CHECK_EQUAL(GuShort(g, txSpread, txGoldA), "null");
    BOOST_CHECK_EQUAL(GuShort(g, txSpread, txEcxA), "false");
    {
        const UniValue e = GuDischargeEntry(g, txSpread, txGoldA);
        BOOST_REQUIRE_EQUAL(find_value(e, "paid_tokens").size(), 1U);
        BOOST_CHECK_EQUAL(find_value(find_value(e, "paid_tokens")[0], "units").get_int64(), 20000);
        BOOST_CHECK_EQUAL(find_value(e, "paid_sats").get_int64(), ISSUED_COIN_VALUE);
        BOOST_CHECK_EQUAL(find_value(GuDischargeEntry(g, txSpread, txEcxA), "paid_sats").get_int64(), 2000000);
    }
    BOOST_CHECK_EQUAL(GuShort(g, txDepSpread, txDep), "null");
    // In its block (2), no spread, the house unchanged: exact, and paid in full
    BOOST_CHECK_EQUAL(GuShort(g, txB, txGoldB), "false");
    // A reopen or a suspension before its block leaves it exact
    GuSetSuspensionHeights(61, 1, 0);
    BOOST_CHECK_EQUAL(GuShort(g, txB, txGoldB), "false");
    GuSetSuspensionHeights(61, 0, 1);
    BOOST_CHECK_EQUAL(GuShort(g, txB, txGoldB), "false");
    // The house reopened at or after its block, or was suspended then: the interest may have read other heights: null
    for (const auto& h : std::vector<std::pair<uint32_t, uint32_t>>{{2, 0}, {3, 0}, {0, 2}, {0, 3}, {1, 3}}) {
        GuSetSuspensionHeights(61, h.first, h.second);
        BOOST_CHECK_MESSAGE(GuShort(g, txB, txGoldB) == "null", strprintf("ended %u invoked %u", h.first, h.second));
    }
    GuSetSuspensionHeights(61, 0, 0);
    BOOST_CHECK_EQUAL(GuShort(g, txB, txGoldB), "false");
}

// paid_short owes an entry the units of the coins the discharge burns for it (consensus's vEntryUnits), not its
// pre-auth's list. A gold-choice demand re-issued as two coins (12000 and 8000 mg): with the 12000 redeemed, a discharge
// of the 8000 coin paid 8000 mg in tokens is not short, and one paid 7999 is; a discharge burning both coins sums them.
BOOST_AUTO_TEST_CASE(gu_wallet_discharge_paid_short_partial)
{
    GuSwitch sw(0);
    GuWallet g(pwalletMain.get());
    GuFileScene scene(g);
    // Three demands of two coins each, built from a wallet demand's payload (the view reads payloads, not validity)
    std::vector<CTransactionRef> vDem;
    for (int i = 0; i < 3; i++) {
        GuNoteCoin(g, 61, 20000);
        UniValue r;
        BOOST_REQUIRE_EQUAL(g.Call("demandnote", {61, 20000, "0.001", "", false, GuChoiceObj("gold", {scene.gold1})}, &r), "");
        const CTransactionRef txFiled = g.Tx(find_value(r, "txid"));
        NoteDemand d;
        BOOST_REQUIRE(DecodeNotePayload(txFiled->vchNotePayload, d));
        d.vUnits = {12000, 8000};
        CMutableTransaction mFee;
        mFee.vout.push_back(CTxOut(COIN, GetScriptForDestination(g.NewKey().GetID())));
        CMutableTransaction m;
        m.nVersion = TRANSACTION_NOTE_VERSION;
        m.nNoteOp = NOTE_OP_DEMAND;
        m.vin.push_back(CTxIn(g.Confirmed(mFee)));   // this wallet's coin: the wallet tracks the demand
        m.vout.push_back(txFiled->vout[0]);
        m.vout.push_back(txFiled->vout[0]);
        CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
        ss << d;
        m.vchNotePayload.assign(ss.begin(), ss.end());
        vDem.push_back(MakeTransactionRef(m));
    }
    GuChain chain(g.w);
    CBlockIndex* const a1 = chain.Extend(chain.pBase, 1);
    chain.Connect(a1, vDem);

    // A discharge of demand tx's coins at vOut, paying `units` of gold at vout[0]; its entry restates the full pre-auth
    const auto Discharge = [&](const CTransactionRef& txDem, const std::vector<uint32_t>& vOut, uint64_t nUnits) {
        NoteDemand d;
        BOOST_REQUIRE(DecodeNotePayload(txDem->vchNotePayload, d));
        NoteDischargeEntry e;
        BOOST_REQUIRE(NoteCustodyDemandId(txDem->vout[0].scriptPubKey, e.demandId));
        e.vchHolderPubKey = d.vchHolderPubKey;
        e.vPreAuthUnits = d.vUnits;   // still {12000, 8000}
        e.vchPayoutScript = d.vchPayoutScript;
        e.vchPreAuthSig = d.vchPreAuthSig;
        NoteRedeem redeem;
        redeem.nHouseID = 61;
        redeem.fPreAuthDischarge = NOTE_DISCHARGE_CHOICE;
        redeem.vDischarge = {e};
        redeem.vDischargeChoice = {d.choice};
        CMutableTransaction m;
        m.nVersion = TRANSACTION_NOTE_VERSION;
        m.nNoteOp = NOTE_OP_REDEEM;
        for (const uint32_t n : vOut)
            m.vin.push_back(CTxIn(COutPoint(txDem->GetHash(), n)));
        m.vout.push_back(CTxOut(ISSUED_COIN_VALUE, CScript(d.vchPayoutScript.begin(), d.vchPayoutScript.end())));
        CIssuedOut io;
        io.nOut = 0;
        io.tokenID = scene.gold1;
        io.nUnits = nUnits;
        m.vIssuedOut.push_back(io);
        CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
        ss << redeem;
        m.vchNotePayload.assign(ss.begin(), ss.end());
        return MakeTransactionRef(m);
    };
    const CTransactionRef txRest = Discharge(vDem[0], {1}, 8000);       // the 12000 coin redeemed; the rest in full
    const CTransactionRef txRestShort = Discharge(vDem[1], {1}, 7999);  // one mg short
    const CTransactionRef txBoth = Discharge(vDem[2], {0, 1}, 19999);   // both coins: 20000 owed
    CBlockIndex* const a2 = chain.Extend(a1, 1);
    chain.Connect(a2, {txRest, txRestShort, txBoth});
    BOOST_CHECK_EQUAL(GuShort(g, txRest, vDem[0]), "false");
    BOOST_CHECK_EQUAL(GuShort(g, txRestShort, vDem[1]), "true");
    BOOST_CHECK_EQUAL(GuShort(g, txBoth, vDem[2]), "true");
}

// paid_short counts every coin a discharge burns for an entry, including a coin from a tx the wallet doesn't hold. Take
// a partial protest made outside the wallet: the holder's key signed it, someone else built and funded it, and it
// re-issued one of the demand's two coins. That coin's units come from the block's undo data where this node holds it,
// else paid_short is null, never the count of the coins the wallet happens to see. A protest the wallet does hold
// counts too, even one whose fee input comes first (the wallet can't walk it back to the DEMAND).
BOOST_AUTO_TEST_CASE(gu_wallet_discharge_paid_short_partial_protest)
{
    GuSwitch sw(0);
    GuWallet g(pwalletMain.get());
    GuFileScene scene(g);
    // Four demands of two coins each (12000 and 8000 mg), built from a wallet demand's payload as in the test above
    std::vector<CTransactionRef> vDem;
    for (int i = 0; i < 4; i++) {
        GuNoteCoin(g, 61, 20000);
        UniValue r;
        BOOST_REQUIRE_EQUAL(g.Call("demandnote", {61, 20000, "0.001", "", false, GuChoiceObj("gold", {scene.gold1})}, &r), "");
        const CTransactionRef txFiled = g.Tx(find_value(r, "txid"));
        NoteDemand d;
        BOOST_REQUIRE(DecodeNotePayload(txFiled->vchNotePayload, d));
        d.vUnits = {12000, 8000};
        CMutableTransaction mFee;
        mFee.vout.push_back(CTxOut(COIN, GetScriptForDestination(g.NewKey().GetID())));
        CMutableTransaction m;
        m.nVersion = TRANSACTION_NOTE_VERSION;
        m.nNoteOp = NOTE_OP_DEMAND;
        m.vin.push_back(CTxIn(g.Confirmed(mFee)));
        m.vout.push_back(txFiled->vout[0]);
        m.vout.push_back(txFiled->vout[0]);
        CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
        ss << d;
        m.vchNotePayload.assign(ss.begin(), ss.end());
        vDem.push_back(MakeTransactionRef(m));
    }
    GuChain chain(g.w);
    CBlockIndex* const a1 = chain.Extend(chain.pBase, 1);
    chain.Connect(a1, vDem);

    // Each demand's 8000 coin protested, the fee input first: for demands 0, 1 and 3 by someone else, from their own
    // coin (the wallet never holds that protest); for demand 2 from this wallet's coin (the wallet holds it)
    const auto Protest = [&](int i, const COutPoint& feeIn) {
        NoteDemand d;
        BOOST_REQUIRE(DecodeNotePayload(vDem[i]->vchNotePayload, d));
        NoteProtest p;
        p.nHouseID = 61;
        p.vUnits = {8000};
        p.vchHolderPubKey = d.vchHolderPubKey;
        CMutableTransaction m;
        m.nVersion = TRANSACTION_NOTE_VERSION;
        m.nNoteOp = NOTE_OP_PROTEST;
        m.vin.push_back(CTxIn(feeIn));
        m.vin.push_back(CTxIn(COutPoint(vDem[i]->GetHash(), 1)));
        m.vout.push_back(vDem[i]->vout[1]);   // re-issued onto the same custody
        CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
        ss << p;
        m.vchNotePayload.assign(ss.begin(), ss.end());
        return MakeTransactionRef(m);
    };
    std::vector<CTransactionRef> vProtest;
    for (int i = 0; i < 4; i++) {
        if (i == 2) {
            CMutableTransaction mFee;
            mFee.vout.push_back(CTxOut(COIN, GetScriptForDestination(g.NewKey().GetID())));
            vProtest.push_back(Protest(i, g.Confirmed(mFee)));
        } else {
            vProtest.push_back(Protest(i, COutPoint(ArithToUint256(arith_uint256(0x7e000000 + i)), 0)));
        }
    }
    CBlockIndex* const a2 = chain.Extend(a1, 1);
    chain.Connect(a2, vProtest);
    {
        LOCK(g.w->cs_wallet);
        for (int i = 0; i < 4; i++)
            BOOST_REQUIRE_EQUAL(g.w->mapWallet.count(vProtest[i]->GetHash()), i == 2 ? 1U : 0U);
    }

    // Each discharge burns the demand's 12000 coin and the protest's 8000 coin (20000 owed) and spends the house's
    // funding coin, paying `units` of gold at vout[0]. Discharge 2 has no funding coin, so the wallet holds every
    // input's tx and reads the units itself.
    const CTxOut outFunding(COIN, CScript() << OP_TRUE);
    const auto Discharge = [&](int i, uint64_t nUnits) {
        NoteDemand d;
        BOOST_REQUIRE(DecodeNotePayload(vDem[i]->vchNotePayload, d));
        NoteDischargeEntry e;
        BOOST_REQUIRE(NoteCustodyDemandId(vDem[i]->vout[0].scriptPubKey, e.demandId));
        e.vchHolderPubKey = d.vchHolderPubKey;
        e.vPreAuthUnits = d.vUnits;
        e.vchPayoutScript = d.vchPayoutScript;
        e.vchPreAuthSig = d.vchPreAuthSig;
        NoteRedeem redeem;
        redeem.nHouseID = 61;
        redeem.fPreAuthDischarge = NOTE_DISCHARGE_CHOICE;
        redeem.vDischarge = {e};
        redeem.vDischargeChoice = {d.choice};
        CMutableTransaction m;
        m.nVersion = TRANSACTION_NOTE_VERSION;
        m.nNoteOp = NOTE_OP_REDEEM;
        m.vin.push_back(CTxIn(COutPoint(vDem[i]->GetHash(), 0)));
        m.vin.push_back(CTxIn(COutPoint(vProtest[i]->GetHash(), 0)));
        if (i != 2)
            m.vin.push_back(CTxIn(COutPoint(ArithToUint256(arith_uint256(0x7f000000 + i)), 0)));
        m.vout.push_back(CTxOut(ISSUED_COIN_VALUE, CScript(d.vchPayoutScript.begin(), d.vchPayoutScript.end())));
        CIssuedOut io;
        io.nOut = 0;
        io.tokenID = scene.gold1;
        io.nUnits = nUnits;
        m.vIssuedOut.push_back(io);
        CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
        ss << redeem;
        m.vchNotePayload.assign(ss.begin(), ss.end());
        return MakeTransactionRef(m);
    };
    const std::vector<CTransactionRef> vDischarge = {
        Discharge(0, 12000),   // short: paid for the coin the wallet sees
        Discharge(1, 20000),   // in full
        Discharge(2, 12000),   // short, the protest in the wallet, no funding coin
        Discharge(3, 20000),   // its undo below doesn't match the wallet's coin
    };
    CBlockIndex* const a3 = chain.Extend(a2, 1);
    chain.Connect(a3, vDischarge);
    // Without the block's undo: an outside protest's coin, or the funding coin, leaves the units unknown: null, not the
    // 12000 the wallet sees. With every input's tx in the wallet, the protest's units come from its payload: exact.
    BOOST_CHECK_EQUAL(GuShort(g, vDischarge[0], vDem[0]), "null");
    BOOST_CHECK_EQUAL(GuShort(g, vDischarge[1], vDem[1]), "null");
    BOOST_CHECK_EQUAL(GuShort(g, vDischarge[2], vDem[2]), "true");
    BOOST_CHECK_EQUAL(GuShort(g, vDischarge[3], vDem[3]), "null");

    // With it: every burned coin's units as consensus summed them (the funding coin, not a note, counts none)
    std::vector<std::vector<Coin>> vSpent;
    for (int i = 0; i < 4; i++) {
        const CTxOut outOwn = i == 3 ? CTxOut(vDem[i]->vout[0].nValue, CScript() << OP_TRUE) : vDem[i]->vout[0];
        vSpent.push_back({GuUndoCoin(outOwn, 12000), GuUndoCoin(vProtest[i]->vout[0], 8000)});
        if (i != 2)
            vSpent.back().push_back(GuUndoCoin(outFunding, 0));
    }
    GuWriteUndo(a3, vSpent);
    BOOST_CHECK_EQUAL(GuShort(g, vDischarge[0], vDem[0]), "true");
    BOOST_CHECK_EQUAL(GuShort(g, vDischarge[1], vDem[1]), "false");
    BOOST_CHECK_EQUAL(GuShort(g, vDischarge[2], vDem[2]), "true");
    // An undo whose coin for an input the wallet holds isn't that coin is not this tx's undo: null
    BOOST_CHECK_EQUAL(GuShort(g, vDischarge[3], vDem[3]), "null");
}

// RULE-A S9 (R5-37): the wallet's tag checks over a tx's outputs share one cache per tx (IsCreditTaggedOutput's
// CreditTagCache, and the note collector's and LP collector's tagger caches), so a padded credit op's payload is
// decoded once, not once per output. The answers are the uncached ones: a DISCOUNT (bill tagger), a note MINT, a
// deposit ORIGINATE (the wallet's own enumerations) and a pool CREATE (pool tagger), each with 300 plain outputs.
template <typename T>
static std::vector<unsigned char> S9Ser(const T& payload)
{
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << payload;
    return std::vector<unsigned char>(ss.begin(), ss.end());
}

BOOST_AUTO_TEST_CASE(rulea_s9_wallet_tags_decode_once_per_tx)
{
    const size_t K = 4, PAD = 300;
    const CScript script = GetScriptForDestination(CKeyID(uint160(std::vector<unsigned char>(20, 0x01))));
    struct Case { const char* name; CMutableTransaction m; size_t nWantTagged; uint64_t (*fnDecodes)(); size_t nUncached; };
    std::vector<Case> vCase;
    {
        BillDiscount d;
        d.nHouseID = 7;
        d.nNoteOutputs = K;
        d.vUnits.assign(K, 100);
        CMutableTransaction m;
        m.nVersion = TRANSACTION_BILL_VERSION;
        m.nBillOp = BILL_OP_DISCOUNT;
        m.vchBillPayload = S9Ser(d);
        m.vout.assign(1 + K + PAD, CTxOut(1000, script));
        vCase.push_back({"bill DISCOUNT", m, 1 + K, &BillTagDecodesForTest, K + PAD});   // vout[0] needs no decode
    }
    {
        NoteMint n;
        n.nHouseID = 7;
        n.vUnits.assign(K, 100);
        CMutableTransaction m;
        m.nVersion = TRANSACTION_NOTE_VERSION;
        m.nNoteOp = NOTE_OP_MINT;
        m.vchNotePayload = S9Ser(n);
        m.vout.assign(K + PAD, CTxOut(1000, script));
        vCase.push_back({"note MINT", m, K, &WalletTagDecodesForTest, K + PAD});
    }
    {
        DepositOriginate o;
        o.nHouseID = 7;
        o.vPrincipal.assign(K, 100);
        CMutableTransaction m;
        m.nVersion = TRANSACTION_DEPOSIT_VERSION;
        m.nDepositOp = DEPOSIT_OP_ORIGINATE;
        m.vchDepositPayload = S9Ser(o);
        m.vout.assign(K + PAD, CTxOut(1000, script));
        vCase.push_back({"deposit ORIGINATE", m, K, &WalletTagDecodesForTest, K + PAD});
    }
    {
        PoolCreate c;
        c.nPoolID = 7;
        c.nInitNoteUnits = 4000;
        c.amountInitBtx = 4000;
        c.nNoteChangeUnits = 5;
        CMutableTransaction m;
        m.nVersion = TRANSACTION_POOL_VERSION;
        m.nPoolOp = POOL_OP_CREATE;
        m.vchPoolPayload = S9Ser(c);
        m.vout.assign(4 + PAD, CTxOut(1000, script));
        vCase.push_back({"pool CREATE", m, 4, &PoolTagDecodesForTest, 4 + PAD});
    }
    LOCK2(cs_main, pwalletMain->cs_wallet);
    for (const Case& c : vCase) {
        BOOST_TEST_MESSAGE(c.name);
        const CWalletTx wtx(pwalletMain.get(), MakeTransactionRef(c.m));
        uint64_t n0 = c.fnDecodes();
        std::vector<bool> vPlain;
        for (unsigned int i = 0; i < wtx.tx->vout.size(); i++)
            vPlain.push_back(pwalletMain->IsCreditTaggedOutput(wtx, i));
        BOOST_CHECK_EQUAL(c.fnDecodes() - n0, c.nUncached);
        n0 = c.fnDecodes();
        const std::vector<bool> vCached = pwalletMain->CreditTaggedOutputsForTest(wtx);
        BOOST_CHECK_EQUAL(c.fnDecodes() - n0, 1u);
        BOOST_CHECK(vCached == vPlain);
        BOOST_CHECK_EQUAL((size_t)std::count(vPlain.begin(), vPlain.end(), true), c.nWantTagged);
    }
}

// D-2026-12-24-4 (from the family switch): the wallet's two-step claims. claimnote and claimdeposit build a registration
// (the burn at vout[0], the burn and the fee from the burned coins' dust first); consensus takes it as built and writes
// the record it names. collectclaims pays the unpaid records oldest first, and consensus takes that too. As the GU tests
// above: the builders run for real with broadcasting off, and nothing is mined.

namespace {

struct R4Switch {
    const int nBefore;
    explicit R4Switch(int nHeight) : nBefore(Params().GetConsensus().nFamilyRuleHeight) { UpdateFamilyRuleHeight(nHeight); }
    ~R4Switch() { UpdateFamilyRuleHeight(nBefore); }
};

const uint32_t R4H = 97;

/** House R4H, insolvent from block 1 with its snapshot taken (the pot, the units and principal, nPrice sats a gram), one
 *  partner whose pledge coin, the whole pot, is in the coin set. */
CHouse R4PutHouse(CAmount pot, uint64_t nUnits, uint64_t nPrincipal, uint64_t nPrice, unsigned __int128 nWt,
                  uint32_t nRegs = 0, uint32_t nPaid = 0)
{
    CHouse h;
    h.nHouseID = R4H;
    h.houseID = ArithToUint256(arith_uint256(0x7e0000 + R4H));
    h.nTier = HOUSE_TIER_MULTI_PARTNER;
    h.nThresholdM = 1;
    h.strClassID = "r4";
    h.nDenomMgGold = 1000;
    h.status = HOUSE_STATUS_INSOLVENT;
    h.nRegisteredHeight = 1;
    h.nLastAttestHeight = 1;
    h.nNoCureHeight = 1;
    h.nInsolventHeight = 1;
    h.nMintedUnits = nUnits;
    h.nDepositUnits = nPrincipal;
    h.SetDepositWtMaturity(nWt);
    h.nInsolventUnits = nUnits;
    h.amountInsolventPot = pot;
    h.nInsolventDepositPrincipal = nPrincipal;
    h.nInsolventSatsPerGram = nPrice;
    h.nInsolventGoldMg = 0;
    h.nFailedClaimRegs = nRegs;
    h.nFailedClaimPaid = nPaid;
    HousePartner p;
    p.vchPubKey = std::vector<unsigned char>(33, 0x02);
    p.amountPledge = pot;
    p.status = HOUSE_PARTNER_ACTIVE;
    const COutPoint outPledge(ArithToUint256(arith_uint256(0xe50000 + R4H)), 0);
    p.vOutPledge.push_back(outPledge);
    h.vPartner.Add(p);
    Coin c(CTxOut(pot, HouseEscrowScript(h.houseID)), 1, false, false, false, uint256());
    c.SetHouseEscrow(R4H);
    LOCK(cs_main);
    pcoinsTip->AddCoin(outPledge, std::move(c), true);
    BOOST_REQUIRE(sidedb_test::WriteHouseRecord(*phousetree, h));
    return h;
}

/** A confirmed note tx paying pub one note coin of house R4H for each of vUnits; its coins in the coin set. */
uint256 R4Notes(GuWallet& g, const CPubKey& pub, const std::vector<uint64_t>& vUnits)
{
    CMutableTransaction m;
    m.nVersion = TRANSACTION_NOTE_VERSION;
    m.nNoteOp = NOTE_OP_MINT;
    NoteMint mint;
    mint.nHouseID = R4H;
    mint.vUnits = vUnits;
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << mint;
    m.vchNotePayload.assign(ss.begin(), ss.end());
    for (size_t i = 0; i < vUnits.size(); i++)
        m.vout.push_back(CTxOut(NOTE_DUST_VALUE, NoteScriptForPubKey(ToByteVector(pub))));
    const uint256 txid = g.Confirmed(m).hash;
    for (size_t i = 0; i < vUnits.size(); i++) {
        Coin c(m.vout[i], 1, false, false, false, uint256());
        c.SetNote(R4H, vUnits[i]);
        LOCK(cs_main);
        pcoinsTip->AddCoin(COutPoint(txid, i), std::move(c), true);
    }
    return txid;
}

/** A confirmed receipt of house R4H paying pub, its coin in the coin set. */
COutPoint R4Receipt(GuWallet& g, const CPubKey& pub, uint64_t nPrincipal, uint32_t nOrigination, uint32_t nMaturity)
{
    CMutableTransaction m;
    m.nVersion = TRANSACTION_DEPOSIT_VERSION;
    m.nDepositOp = DEPOSIT_OP_TRANSFER;
    m.vout.push_back(CTxOut(DEPOSIT_DUST_VALUE, DepositScriptForPubKey(ToByteVector(pub))));
    const COutPoint out = g.Confirmed(m);
    Coin c(m.vout[0], 1, false, false, false, uint256());
    c.SetDeposit(R4H, nPrincipal, 500, nMaturity, nOrigination);
    LOCK(cs_main);
    pcoinsTip->AddCoin(out, std::move(c), true);
    return out;
}

/** Consensus at the next block (1) on a registration the wallet built: the shape, the inputs (the coin set's, and this
 *  wallet's plain coins, which live only in the wallet here: so the fee floor is checked on real values), then the
 *  registration's own check, which writes the record (*pRec, under *pKey). "" or the first refusal. */
std::string R4RegisterVerdict(GuWallet& g, const CTransactionRef& tx, CAmount* pFee, COutPoint* pKey, CFailedClaim* pRec)
{
    CValidationState state;
    const bool fNote = tx->nVersion == TRANSACTION_NOTE_VERSION;
    if (!(fNote ? CheckNoteTransactionShape(*tx, state) : CheckDepositTransactionShape(*tx, state)))
        return "shape: " + state.GetRejectReason();
    LOCK(cs_main);
    CCoinsViewCache view(pcoinsTip.get());
    for (const CTxIn& in : tx->vin) {
        if (view.HaveCoin(in.prevout))
            continue;
        LOCK(g.w->cs_wallet);
        const auto it = g.w->mapWallet.find(in.prevout.hash);
        BOOST_REQUIRE(it != g.w->mapWallet.end());
        view.AddCoin(in.prevout, Coin(it->second.tx->vout[in.prevout.n], 1, false, false, false, uint256()), true);
    }
    CAmount nFee = 0;
    if (!Consensus::CheckTxInputs(*tx, state, view, 1, nFee))
        return "inputs: " + state.GetRejectReason();
    if (pFee)
        *pFee = nFee;
    TokenEffects eff;
    if (!CheckFailedClaimRegister(*tx, state, 1, [](uint32_t n, CHouse& h) { return phousetree->GetHouse(n, h); },
                                  [&](const COutPoint& out, Coin& c) { return view.GetCoin(out, c); }, eff, OpPath::BLOCK,
                                  false))
        return state.GetRejectReason();
    BOOST_REQUIRE_EQUAL(eff.mapFailedClaim.size(), 1U);
    if (pKey)
        *pKey = eff.mapFailedClaim.begin()->first.second;
    if (pRec)
        *pRec = eff.mapFailedClaim.begin()->second;
    return "";
}

CScript R4Script(const std::vector<unsigned char>& v) { return CScript(v.begin(), v.end()); }

} // namespace

// claimnote with the switch on: one coin's dust pays the 700-sat burn and the 300-sat fee floor exactly (no other input,
// no change); two coins leave the second's dust as change; a fee above the dust takes plain coins. Each is taken by
// consensus as built, the holder's signature included, and the record names the payout, the relayer's terms and the
// first burned coin. fromaddress picks the holder; the terms are refused with the switch off.
BOOST_AUTO_TEST_CASE(r4_wallet_note_registration_pays_from_dust)
{
    R4Switch sw(0);
    GuWallet g(pwalletMain.get());
    R4PutHouse(50 * COIN, 900000, 0, 1000, 0);
    const CPubKey holderA = g.NewKey(), holderB = g.NewKey();
    const uint256 txA = R4Notes(g, holderA, {300000});
    const uint256 txB = R4Notes(g, holderB, {200000, 150000});   // a holder's coins burn together: B's sum to 350,000
    UniValue r;

    // One coin: the dust is the price.
    BOOST_CHECK_EQUAL(g.Call("claimnote", {(int)R4H, 300000}, &r), "");
    CTransactionRef tx = g.Tx(find_value(r, "txid"));
    BOOST_CHECK_EQUAL(tx->nNoteOp, NOTE_OP_CLAIM_REGISTER);
    BOOST_REQUIRE_EQUAL(tx->vin.size(), 1U);
    BOOST_CHECK(tx->vin[0].prevout == COutPoint(txA, 0));
    BOOST_REQUIRE_EQUAL(tx->vout.size(), 1U);
    BOOST_CHECK(tx->vout[0].scriptPubKey == (CScript() << OP_RETURN));
    BOOST_CHECK_EQUAL(tx->vout[0].nValue, FAILED_CLAIM_REGISTER_BURN);
    BOOST_CHECK_EQUAL(find_value(r, "claim").get_str(), txA.ToString() + ":0");
    CAmount nFee = 0;
    COutPoint outKey;
    CFailedClaim rec;
    BOOST_CHECK_EQUAL(R4RegisterVerdict(g, tx, &nFee, &outKey, &rec), "");
    BOOST_CHECK_EQUAL(nFee, FAILED_CLAIM_REGISTER_FEE);
    BOOST_CHECK(outKey == COutPoint(txA, 0));
    BOOST_CHECK_EQUAL(rec.nKind, FAILED_CLAIM_NOTE);
    BOOST_CHECK_EQUAL(rec.nAmount, 300000U);
    const CTxDestination destPay = DecodeDestination(find_value(r, "payout").get_str());
    BOOST_REQUIRE(IsValidDestination(destPay));
    BOOST_CHECK(R4Script(rec.vchPayoutScript) == GetScriptForDestination(destPay));
    BOOST_CHECK(IsMine(*g.w, GetScriptForDestination(destPay)) & ISMINE_SPENDABLE);   // a new address of this wallet

    // Two coins of one holder, named by its address (holder C's one coin sums to the same), the payout and a relayer
    // named: the second coin's dust is change.
    const CPubKey holderC = g.NewKey();
    R4Notes(g, holderC, {350000});
    const CPubKey payee = g.NewKey(), relayer = g.NewKey();
    const std::string strPayee = EncodeDestination(payee.GetID()), strRelayer = EncodeDestination(relayer.GetID());
    BOOST_CHECK_EQUAL(g.Call("claimnote", {(int)R4H, 350000, NullUniValue, NullUniValue, strPayee, 150, strRelayer,
                                           EncodeDestination(holderB.GetID())}, &r), "");
    tx = g.Tx(find_value(r, "txid"));
    BOOST_REQUIRE_EQUAL(tx->vin.size(), 2U);
    BOOST_CHECK(tx->vin[0].prevout.hash == txB && tx->vin[1].prevout.hash == txB);
    BOOST_REQUIRE_EQUAL(tx->vout.size(), 2U);
    BOOST_CHECK_EQUAL(tx->vout[1].nValue, 2 * NOTE_DUST_VALUE - FAILED_CLAIM_REGISTER_BURN - FAILED_CLAIM_REGISTER_FEE);
    BOOST_CHECK_EQUAL(R4RegisterVerdict(g, tx, &nFee, &outKey, &rec), "");
    BOOST_CHECK_EQUAL(nFee, FAILED_CLAIM_REGISTER_FEE);
    BOOST_CHECK(outKey == tx->vin[0].prevout);
    BOOST_CHECK(R4Script(rec.vchPayoutScript) == GetScriptForDestination(payee.GetID()));
    BOOST_CHECK_EQUAL(rec.nFeeBps, 150);
    BOOST_CHECK(R4Script(rec.vchRelayerScript) == GetScriptForDestination(relayer.GetID()));
    BOOST_CHECK_EQUAL(find_value(r, "payout").get_str(), strPayee);

    // A fee above the dust: plain coins pay the rest, change returns.
    const uint256 txC = R4Notes(g, holderA, {50000});
    BOOST_CHECK_EQUAL(g.Call("claimnote", {(int)R4H, 50000, ValueFromAmount(100000)}, &r), "");
    tx = g.Tx(find_value(r, "txid"));
    BOOST_REQUIRE_GE(tx->vin.size(), 2U);
    BOOST_CHECK(tx->vin[0].prevout == COutPoint(txC, 0));
    BOOST_CHECK_EQUAL(R4RegisterVerdict(g, tx, &nFee, nullptr, nullptr), "");
    BOOST_CHECK_EQUAL(nFee, 100000);

    // What the wallet refuses before building: a fee under the floor, an amount no holder's coins sum to, a holder
    // that doesn't hold them; and with the switch off, the two-step terms.
    R4Notes(g, holderA, {7000});
    BOOST_CHECK_EQUAL(g.Call("claimnote", {(int)R4H, 7000, ValueFromAmount(299)}), "A claim registration's fee is at least 0.000003!");
    BOOST_CHECK_EQUAL(g.Call("claimnote", {(int)R4H, 6999}),
                      "No holder's confirmed note coins sum exactly to the claim amount (transfer to consolidate first)!");
    BOOST_CHECK_EQUAL(g.Call("claimnote", {(int)R4H, 7000, NullUniValue, NullUniValue, NullUniValue, NullUniValue,
                                           NullUniValue, EncodeDestination(holderB.GetID())}),
                      "That address's confirmed note coins of this house don't sum exactly to the claim amount (transfer to "
                      "consolidate first)!");
    BOOST_CHECK_EQUAL(g.Call("claimnote", {(int)R4H, 7000, NullUniValue, NullUniValue, NullUniValue, 10}),
                      "A relayer fee (feebps 1 to 10000) goes with a relayer address, and no address without a fee!");
    {
        R4Switch off(Consensus::FAMILY_RULE_HEIGHT_NEVER);
        BOOST_CHECK_EQUAL(g.Call("claimnote", {(int)R4H, 7000, NullUniValue, NullUniValue, strPayee}),
                          "payoutaddress, feebps, relayeraddress and fromaddress are for two-step claims (the family rules), "
                          "which are not on at the next block on this network");
        BOOST_CHECK_EQUAL(g.Call("collectclaims", {(int)R4H}),
                          "Two-step claims (the family rules) are not on at the next block on this network!");
    }
}

// claimdeposit with the switch on: the receipt's dust pays the price; the record holds the principal and the receipt's
// clock-weighted maturity, as the one-step claim weighs it.
BOOST_AUTO_TEST_CASE(r4_wallet_deposit_registration)
{
    R4Switch sw(0);
    GuWallet g(pwalletMain.get());
    R4PutHouse(50 * COIN, 0, 2000000, 1000, (unsigned __int128)2000000 * 1000);
    const CPubKey holder = g.NewKey();
    const COutPoint receipt = R4Receipt(g, holder, 2000000, 1, 1001);
    UniValue r;
    BOOST_CHECK_EQUAL(g.Call("claimdeposit", {(int)R4H, 1999999}), "No receipt of that house and principal is held by this wallet!");
    BOOST_CHECK_EQUAL(g.Call("claimdeposit", {(int)R4H, 2000000}, &r), "");
    const CTransactionRef tx = g.Tx(find_value(r, "txid"));
    BOOST_CHECK_EQUAL(tx->nDepositOp, DEPOSIT_OP_CLAIM_REGISTER);
    BOOST_REQUIRE_EQUAL(tx->vin.size(), 1U);
    BOOST_CHECK(tx->vin[0].prevout == receipt);
    BOOST_REQUIRE_EQUAL(tx->vout.size(), 1U);
    BOOST_CHECK_EQUAL(tx->vout[0].nValue, FAILED_CLAIM_REGISTER_BURN);
    CAmount nFee = 0;
    COutPoint outKey;
    CFailedClaim rec;
    BOOST_CHECK_EQUAL(R4RegisterVerdict(g, tx, &nFee, &outKey, &rec), "");
    BOOST_CHECK_EQUAL(nFee, FAILED_CLAIM_REGISTER_FEE);
    BOOST_CHECK(outKey == receipt);
    BOOST_CHECK_EQUAL(rec.nKind, FAILED_CLAIM_DEPOSIT);
    BOOST_CHECK_EQUAL(rec.nAmount, 2000000U);
    BOOST_CHECK_EQUAL(rec.nWeight, TermClockMaturity(1, 1001).Value());
}

// collectclaims' pick: the unpaid records, oldest registration first, key order within a height, at most 100; named
// claims as named. The COLLECT it builds pays each record its entitlement at the snapshot (a relayer's share apart) and
// returns the escrow change at vout[0]; consensus takes it as built, and the senior counters move by the records.
BOOST_AUTO_TEST_CASE(r4_wallet_collect_picks_oldest_first)
{
    R4Switch sw(0);
    GuWallet g(pwalletMain.get());
    const uint64_t nPrice = 600000;
    const CPubKey payA = g.NewKey(), payB = g.NewKey(), relayer = g.NewKey();
    auto rec = [&](uint8_t nKind, uint64_t nAmount, uint32_t nHeight, const CPubKey& pay, uint16_t nBps, uint32_t nPaid) {
        CFailedClaim c;
        c.nKind = nKind;
        c.nAmount = nAmount;
        c.nWeight = nKind == FAILED_CLAIM_DEPOSIT ? 1000 : 0;
        const CScript s = GetScriptForDestination(pay.GetID());
        c.vchPayoutScript.assign(s.begin(), s.end());
        c.nFeeBps = nBps;
        if (nBps) {
            const CScript sr = GetScriptForDestination(relayer.GetID());
            c.vchRelayerScript.assign(sr.begin(), sr.end());
        }
        c.nHeight = nHeight;
        c.nCollectHeight = nPaid;
        return c;
    };
    // Keys 1..5 (key order); heights 3, 1, 3, 2, 1 with key 5 paid already.
    std::vector<std::pair<COutPoint, CFailedClaim>> vAll;
    vAll.emplace_back(COutPoint(ArithToUint256(arith_uint256(0xc1)), 0), rec(FAILED_CLAIM_NOTE, 400000, 3, payA, 0, 0));
    vAll.emplace_back(COutPoint(ArithToUint256(arith_uint256(0xc2)), 0), rec(FAILED_CLAIM_DEPOSIT, 900000, 1, payB, 0, 0));
    vAll.emplace_back(COutPoint(ArithToUint256(arith_uint256(0xc3)), 0), rec(FAILED_CLAIM_NOTE, 100000, 3, payB, 200, 0));
    vAll.emplace_back(COutPoint(ArithToUint256(arith_uint256(0xc4)), 0), rec(FAILED_CLAIM_NOTE, 250000, 2, payA, 0, 0));
    vAll.emplace_back(COutPoint(ArithToUint256(arith_uint256(0xc5)), 0), rec(FAILED_CLAIM_NOTE, 50000, 1, payA, 0, 1));
    TokenEffects eff;
    for (const auto& kv : vAll)
        eff.mapFailedClaim[std::make_pair(R4H, kv.first)] = kv.second;
    {
        LOCK(cs_main);
        BOOST_REQUIRE(sidedb_test::WriteTokenRecords(*phousetree, eff, chainActive.Tip()->GetBlockHash()));
    }
    // The records as the DB lists them: key order, all five.
    std::vector<std::pair<COutPoint, CFailedClaim>> vListed;
    {
        LOCK(cs_main);
        vListed = phousetree->ListFailedClaims(R4H, COutPoint(uint256(), 0), 1000);
    }
    BOOST_REQUIRE_EQUAL(vListed.size(), 5U);
    std::vector<std::pair<COutPoint, CFailedClaim>> vSorted = vAll;
    std::sort(vSorted.begin(), vSorted.end(), [](const std::pair<COutPoint, CFailedClaim>& a,
                                                 const std::pair<COutPoint, CFailedClaim>& b) { return a.first < b.first; });
    for (size_t i = 0; i < 5; i++)
        BOOST_CHECK(vListed[i].first == vSorted[i].first && vListed[i].second == vSorted[i].second);

    // The pick: c2 (h1), c4 (h2), then c1 and c3 at h3 in key order; c5 is paid. At most nMax.
    const std::vector<std::pair<COutPoint, CFailedClaim>> vPick = PickFailedClaimsToCollect(vListed, 100);
    BOOST_REQUIRE_EQUAL(vPick.size(), 4U);
    BOOST_CHECK(vPick[0].first == vAll[1].first && vPick[1].first == vAll[3].first);
    BOOST_CHECK(vPick[0].second.nHeight <= vPick[1].second.nHeight && vPick[1].second.nHeight <= vPick[2].second.nHeight);
    BOOST_CHECK(vPick[2].first < vPick[3].first);
    BOOST_CHECK_EQUAL(PickFailedClaimsToCollect(vListed, 2).size(), 2U);

    // The house: insolvent, snapshot taken, 5 registered of which 1 paid; the escrow is the pot.
    const CHouse house = R4PutHouse(50 * COIN, 900000, 900000, nPrice, (unsigned __int128)900000 * 1000, 5, 1);
    UniValue r;
    BOOST_CHECK_EQUAL(g.Call("collectclaims", {(int)R4H}, &r), "");
    const CTransactionRef tx = g.Tx(find_value(r, "txid"));
    FailedClaimCollect col;
    BOOST_REQUIRE(DecodeNotePayload(tx->vchNotePayload, col));
    BOOST_REQUIRE_EQUAL(col.vClaim.size(), 4U);
    for (size_t i = 0; i < 4; i++)
        BOOST_CHECK(col.vClaim[i] == vPick[i].first);
    BOOST_CHECK_EQUAL(find_value(r, "collected").get_int(), 4);
    // The outputs: the escrow change at vout[0], then each record's payout (and fee), in entry order.
    BOOST_REQUIRE_EQUAL(col.fEscrowChange, 1);
    BOOST_CHECK(tx->vout[0].scriptPubKey == HouseEscrowScript(house.houseID));
    size_t o = 1;
    CAmount amountDue = 0;
    for (const auto& kv : vPick) {
        const CAmount amountEnt = FailedClaimEntitlement(house, kv.second);
        CAmount amountPay = 0, amountFee = 0;
        TokenCollectSplit(amountEnt, kv.second.nFeeBps, R4Script(kv.second.vchRelayerScript), amountPay, amountFee);
        BOOST_REQUIRE(amountPay > 0);
        BOOST_REQUIRE_LT(o, tx->vout.size());
        BOOST_CHECK(tx->vout[o].scriptPubKey == R4Script(kv.second.vchPayoutScript));
        BOOST_CHECK_EQUAL(tx->vout[o].nValue, amountPay);
        o++;
        if (amountFee > 0) {
            BOOST_CHECK(tx->vout[o].scriptPubKey == R4Script(kv.second.vchRelayerScript));
            BOOST_CHECK_EQUAL(tx->vout[o].nValue, amountFee);
            o++;
        }
        amountDue += amountEnt;
    }
    BOOST_CHECK_EQUAL(tx->vout[0].nValue, 50 * COIN - amountDue);
    BOOST_CHECK_EQUAL(AmountFromValue(find_value(r, "paid")), amountDue);
    // Consensus at block 1: valid, the records paid at 1, the counters moved by them, paid 1 -> 5.
    CValidationState state;
    BOOST_CHECK(CheckNoteTransactionShape(*tx, state));
    TokenEffects effCol;
    CHouse houseOut;
    bool fChanged = false;
    size_t nPinned = 0;
    {
        LOCK(cs_main);
        BOOST_CHECK_MESSAGE(CheckFailedClaimCollect(*tx, state, 1, [](uint32_t n, CHouse& h) { return phousetree->GetHouse(n, h); },
                                                    [](const COutPoint& out, Coin& c) { return pcoinsTip->GetCoin(out, c); },
                                                    ConfirmedFailedClaim, effCol, houseOut, fChanged, OpPath::BLOCK,
                                                    &nPinned),
                            state.GetRejectReason());
    }
    BOOST_CHECK_EQUAL(nPinned, o);
    BOOST_CHECK_EQUAL(houseOut.nFailedClaimPaid, 5U);
    BOOST_CHECK_EQUAL(houseOut.nMintedUnits, 900000U - 400000 - 100000 - 250000);
    BOOST_CHECK_EQUAL(houseOut.nDepositUnits, 0U);
    BOOST_CHECK_EQUAL(effCol.mapFailedClaim.size(), 4U);

    // Named claims: as named, each confirmed and unpaid (the wallet's own COLLECT above was never sent).
    auto keys = [](const std::vector<COutPoint>& v) {
        UniValue a(UniValue::VARR);
        for (const COutPoint& out : v)
            a.push_back(strprintf("%s:%u", out.hash.ToString(), out.n));
        return a;
    };
    BOOST_CHECK_EQUAL(g.Call("collectclaims", {(int)R4H, keys({vAll[2].first})}, &r), "");
    BOOST_REQUIRE(DecodeNotePayload(g.Tx(find_value(r, "txid"))->vchNotePayload, col));
    BOOST_REQUIRE_EQUAL(col.vClaim.size(), 1U);
    BOOST_CHECK(col.vClaim[0] == vAll[2].first);
    BOOST_CHECK_EQUAL(g.Call("collectclaims", {(int)R4H, keys({vAll[4].first})}),
                      vAll[4].first.hash.ToString() + ":0 was paid at block 1!");
    const COutPoint outNone(ArithToUint256(arith_uint256(0xc9)), 0);
    BOOST_CHECK_EQUAL(g.Call("collectclaims", {(int)R4H, keys({outNone})}),
                      outNone.hash.ToString() + ":0 is not a confirmed claim of this house (a registration counts from its "
                      "block)!");
    BOOST_CHECK_EQUAL(g.Call("collectclaims", {(int)R4H, keys({vAll[0].first, vAll[0].first})}), "A claim is named twice!");
}

// FR-1 RULE-A S10: from the family rules' switch a bill's chain holds at most BILL_ENDORSE_MAX_LINKS links, and the
// wallet's builders refuse the next link before they build: EndorseBill and ProposeDiscount on a bill whose chain is
// full. One link short, or with the switch never, the builders go past that check (and on to their other checks).
BOOST_AUTO_TEST_CASE(rulea_s10_wallet_refuses_to_build_a_bills_47th_link)
{
    GuWallet g(pwalletMain.get());
    const CPubKey pubHolder = g.NewKey();
    const CPubKey pubTo = g.NewKey();
    const std::vector<unsigned char> vchTo(pubTo.begin(), pubTo.end());
    {
        LOCK(cs_main);
        std::vector<CBill> vBill;
        for (const uint32_t nLinks : {(uint32_t)BILL_ENDORSE_MAX_LINKS - 1, (uint32_t)BILL_ENDORSE_MAX_LINKS}) {
            CBill bill;
            bill.nBillID = 80 + nLinks;                 // 125: 45 links; 126: 46
            bill.billID = ArithToUint256(arith_uint256(0x5a1000 + nLinks));
            bill.amount = 10 * COIN;
            bill.status = BILL_STATUS_ACTIVE;
            bill.nIssuedHeight = 0;
            bill.nMaturityHeight = (uint32_t)chainActive.Height() + 1000;
            bill.vchHolderPubKey.assign(pubHolder.begin(), pubHolder.end());
            bill.outTitle = COutPoint(uint256S("5a10"), nLinks);
            BillEndorsement link;
            link.vchFrom = bill.vchHolderPubKey;
            link.vchTo = bill.vchHolderPubKey;
            bill.vEndorsement.assign(nLinks, link);
            vBill.push_back(bill);
        }
        BOOST_REQUIRE(sidedb_test::WriteBillRecords(*pbilltree, vBill));
    }
    const uint32_t nShort = 80 + BILL_ENDORSE_MAX_LINKS - 1, nFull = 80 + BILL_ENDORSE_MAX_LINKS;
    auto fnEndorse = [&](uint32_t nBill) -> std::string {
        std::string strFail;
        uint256 txid;
        return pwalletMain->EndorseBill(strFail, txid, nBill, vchTo, COIN) ? "built" : strFail;
    };
    auto fnPropose = [&](uint32_t nBill) -> std::string {
        std::string strFail, strHex;
        return pwalletMain->ProposeDiscount(strFail, strHex, nBill, 3, COIN, 0) ? "built" : strFail;
    };
    auto fnFull = [](const std::string& str) { return str.find("endorsement chain is full") != std::string::npos; };
    {
        struct SwitchOn {   // on from genesis for this scope; never again after it
            SwitchOn() { UpdateFamilyRuleHeight(0); }
            ~SwitchOn() { UpdateFamilyRuleHeight(Consensus::FAMILY_RULE_HEIGHT_NEVER); }
        } on;
        const std::string strEndorse = fnEndorse(nFull), strPropose = fnPropose(nFull);
        BOOST_CHECK_MESSAGE(fnFull(strEndorse), "EndorseBill on a full chain: " << strEndorse);
        BOOST_CHECK_MESSAGE(fnFull(strPropose), "ProposeDiscount on a full chain: " << strPropose);
        const std::string strEndorseShort = fnEndorse(nShort), strProposeShort = fnPropose(nShort);
        BOOST_CHECK_MESSAGE(!fnFull(strEndorseShort), "EndorseBill on the 46th link: " << strEndorseShort);
        BOOST_CHECK_MESSAGE(!fnFull(strProposeShort), "ProposeDiscount on the 46th link: " << strProposeShort);
    }
    // The switch never: no cap
    const std::string strEndorse = fnEndorse(nFull), strPropose = fnPropose(nFull);
    BOOST_CHECK_MESSAGE(!fnFull(strEndorse), "EndorseBill below the switch: " << strEndorse);
    BOOST_CHECK_MESSAGE(!fnFull(strPropose), "ProposeDiscount below the switch: " << strPropose);
}

// FR-1 RULE-A S4 (gateway docs/freebank/fr1/rulea_ban.md 3.1.5, 3.1.6, RAB-8): every pair of reasons S4's moves reorder
// (house_tests' rulea_s4_*), with both reasons' wallet classes as IsFreeBankProofGoneRefusal reads them at an Open house.
// A LASTING reason now behind a CURABLE one would keep a doomed op pending; each such pair is the house's status (-closed,
// insolvent or wound down) behind a reason checked before it, and the wallet re-reads the status on that reason: at a
// closed house (insolvent, or wound down) it is lasting, at an Open one it still cures.
BOOST_AUTO_TEST_CASE(rulea_s4_moved_pairs_wallet_classes)
{
    GuWallet g(pwalletMain.get());
    const CPubKey partner = g.NewKey();
    GuPutHouse(97, partner);
    GuPutHouse(98, partner);
    GuPutHouse(99, partner);
    {
        LOCK(cs_main);
        CHouse house;
        BOOST_REQUIRE(phousetree->GetHouse(98, house));
        house.status = HOUSE_STATUS_INSOLVENT;
        BOOST_REQUIRE(sidedb_test::WriteHouseRecord(*phousetree, house));
        BOOST_REQUIRE(phousetree->GetHouse(99, house));
        house.status = HOUSE_STATUS_WOUNDDOWN;
        BOOST_REQUIRE(sidedb_test::WriteHouseRecord(*phousetree, house));
    }
    auto fnOp = [](uint8_t nOp, uint32_t nHouse) {
        CMutableTransaction mtx;
        mtx.nVersion = TRANSACTION_HOUSE_VERSION;
        mtx.nHouseOp = nOp;
        CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
        switch (nOp) {
        case HOUSE_OP_TOPUP: { HouseTopup p; p.nHouseID = nHouse; ss << p; break; }
        case HOUSE_OP_EXIT: { HouseExit p; p.nHouseID = nHouse; ss << p; break; }
        case HOUSE_OP_WINDDOWN: { HouseWinddown p; p.nHouseID = nHouse; ss << p; break; }
        case HOUSE_OP_RECLAIM: { HouseReclaim p; p.nHouseID = nHouse; ss << p; break; }
        case HOUSE_OP_ATTEST: { HouseAttest p; p.nHouseID = nHouse; ss << p; break; }
        case HOUSE_OP_DEFER: { HouseDefer p; p.nHouseID = nHouse; ss << p; break; }
        case HOUSE_OP_CHARTER: { HouseCharter p; p.nHouseID = nHouse; ss << p; break; }
        case HOUSE_OP_VAULT: { HouseVault p; p.nHouseID = nHouse; ss << p; break; }
        case HOUSE_OP_RATE: { HouseRate p; p.nHouseID = nHouse; p.nKind = HOUSE_RATE_SETKEY; ss << p; break; }
        case HOUSE_OP_RELEASE: { HouseRelease p; p.nHouseID = nHouse; ss << p; break; }
        default: { HouseMemberOp p; p.nHouseID = nHouse; ss << p; break; }
        }
        mtx.vchHousePayload.assign(ss.begin(), ss.end());
        return CTransaction(mtx);
    };
    struct MovedPair {
        uint8_t nOp;
        const char* pszFirst;       // reported now
        bool fFirstLasting;
        const char* pszDisplaced;   // reported before S4
        bool fDisplacedLasting;
        bool fReread;               // LASTING behind CURABLE: the wallet re-reads the house's status
    };
    const MovedPair PAIRS[] = {
        {HOUSE_OP_TOPUP, "bad-house-topup-sig", true, "bad-house-topup-closed", true, false},
        {HOUSE_OP_TOPUP, "bad-house-topup-partner", false, "bad-house-topup-closed", true, true},
        {HOUSE_OP_TOPUP, "bad-house-topup-sig", true, "bad-house-topup-merge-required", false, false},
        {HOUSE_OP_EXIT, "bad-house-exit-sig", true, "bad-house-exit-closed", false, false},
        {HOUSE_OP_EXIT, "bad-house-exit-approver", false, "bad-house-exit-closed", false, false},
        {HOUSE_OP_WINDDOWN, "bad-house-winddown-approver", false, "bad-house-winddown-closed", false, false},
        {HOUSE_OP_WINDDOWN, "bad-house-winddown-approver", false, "bad-house-winddown-liabilities", false, false},
        {HOUSE_OP_WINDDOWN, "bad-house-winddown-approver", false, "bad-house-winddown-shortfall", false, false},
        {HOUSE_OP_WINDDOWN, "bad-house-winddown-book-open", false, "bad-house-winddown-closed", false, false},
        // S4's merge with EC-1: the escrow inputs before the status (house_tests' rulea_s4_winddown_escrow_checks_*)
        {HOUSE_OP_WINDDOWN, "bad-house-winddown-escrow-input", false, "bad-house-winddown-closed", false, false},
        {HOUSE_OP_WINDDOWN, "bad-house-winddown-pledge", true, "bad-house-winddown-closed", false, false},
        {HOUSE_OP_RECLAIM, "bad-house-reclaim-sig", true, "bad-house-reclaim-stressed", false, false},
        {HOUSE_OP_RECLAIM, "bad-house-reclaim-sig", true, "bad-house-reclaim-early", false, false},
        {HOUSE_OP_RECLAIM, "bad-house-reclaim-sig", true, "bad-house-reclaim-not-tail", false, false},
        {HOUSE_OP_RECLAIM, "bad-house-reclaim-sig", true, "bad-house-settle-collecting", false, false},
        {HOUSE_OP_RECLAIM, "bad-house-settle-book-open", false, "bad-house-settle-swaps-outstanding", false, false},
        {HOUSE_OP_ATTEST, "bad-house-attest-approver", false, "bad-house-attest-closed", true, true},
        {HOUSE_OP_ATTEST, "bad-house-attest-future", false, "bad-house-attest-closed", true, true},
        {HOUSE_OP_ATTEST, "bad-house-attest-priors", true, "bad-house-attest-closed", true, false},
        {HOUSE_OP_DEFER, "bad-house-defer-priors", true, "bad-house-defer-not-stressed", false, false},
        {HOUSE_OP_DEFER, "bad-house-defer-lock-script", true, "bad-house-defer-attest-stale", false, false},
        {HOUSE_OP_DEFER, "bad-house-defer-approver", false, "bad-house-defer-not-stressed", false, false},
        {HOUSE_OP_DEFER, "bad-house-defer-approver", false, "bad-house-defer-episode-cap", false, false},
        {HOUSE_OP_DEFER, "bad-house-defer-approver", false, "bad-house-defer-attest-stale", false, false},
        {HOUSE_OP_DEFER, "bad-house-defer-approver", false, "bad-house-defer-lock-short", false, false},
        {HOUSE_OP_DEFER, "bad-house-defer-stray-escrow", true, "bad-house-defer-lock-short", false, false},
        {HOUSE_OP_CHARTER, "bad-house-charter-approver", false, "bad-house-charter-closed", true, true},
        {HOUSE_OP_VAULT, "bad-house-vault-approver", false, "bad-house-vault-closed", true, true},
        {HOUSE_OP_RATE, "bad-house-rate-approver", false, "bad-house-rate-closed", true, true},
        {HOUSE_OP_RELEASE, "bad-house-release-approver", false, "bad-house-release-not-open", false, false},
        {HOUSE_OP_RELEASE, "bad-house-release-nothing-locked", false, "bad-house-release-not-open", false, false},
        {HOUSE_OP_MEMBER_ADD, "bad-house-member-approver", false, "bad-house-member-prior-count", false, false},
    };
    LOCK2(cs_main, g.w->cs_wallet);
    for (const MovedPair& m : PAIRS) {
        const CTransaction txOpen = fnOp(m.nOp, 97);
        const std::string strPair = std::string(m.pszFirst) + " before " + m.pszDisplaced;
        BOOST_CHECK_MESSAGE(IsFreeBankProofGoneRefusal(g.w, txOpen, m.pszFirst) == m.fFirstLasting,
                            strPair + ": the first reason's class");
        BOOST_CHECK_MESSAGE(IsFreeBankProofGoneRefusal(g.w, txOpen, m.pszDisplaced) == m.fDisplacedLasting,
                            strPair + ": the displaced reason's class");
        const bool fDangerous = !m.fFirstLasting && m.fDisplacedLasting;
        BOOST_CHECK_MESSAGE(fDangerous == m.fReread, strPair + ": LASTING behind CURABLE must be handled");
        if (m.fReread) {
            BOOST_CHECK_MESSAGE(IsFreeBankProofGoneRefusal(g.w, fnOp(m.nOp, 98), m.pszFirst),
                                strPair + ": at an insolvent house the wallet must treat it as lasting");
            BOOST_CHECK_MESSAGE(IsFreeBankProofGoneRefusal(g.w, fnOp(m.nOp, 99), m.pszFirst),
                                strPair + ": at a wound-down house the wallet must treat it as lasting");
        }
    }
}

// FR-1 RULE-A S5 (gateway docs/freebank/fr1/rulea_ban.md 3.1.5, 3.1.6, RAB-8): every pair of reasons S5's moves
// reorder (discount_tests' and deposit_tests' rulea_s5_*), with both reasons' wallet classes as
// IsFreeBankProofGoneRefusal reads them. A LASTING reason now behind a CURABLE one would keep a doomed op pending.
// DISCOUNT's -matured behind -no-house and -approvers: the wallet re-reads the bill's maturity on those two, lasting
// once the bill has matured at the next block, curable before. The other two are kept out by the wallet's own
// builders: an ORIGINATE's receipt scripts (MembersOnlyRecipientOK) and a discharge's pre-auths (DischargeDeposit
// verifies each before it builds).
/** A clock hook that reads as the node's does (its records are units reads, which -checkdamagescope wants inside a
 *  scope) and gives the height, as the fixture's clock. */
static Readout<int64_t> ClockAtAssertingScope(int nHeight)
{
    DamageScope::AssertOpen("units read");
    return Readout<int64_t>::Known(nHeight);
}

BOOST_AUTO_TEST_CASE(rulea_s5_moved_pairs_wallet_classes)
{
    GuWallet g(pwalletMain.get());
    {
        LOCK(cs_main);
        CBill bMatured;
        bMatured.nBillID = 71;
        bMatured.billID = uint256S("5571");
        bMatured.status = BILL_STATUS_ACTIVE;
        bMatured.nIssuedHeight = 0;
        bMatured.nMaturityHeight = (uint32_t)chainActive.Height() + 1;   // matured at the next block
        CBill bLive = bMatured;
        bLive.nBillID = 72;
        bLive.billID = uint256S("5572");
        bLive.nMaturityHeight = (uint32_t)chainActive.Height() + 1000;
        BOOST_REQUIRE(sidedb_test::WriteBillRecords(*pbilltree, {bMatured, bLive}));
    }
    auto fnBill = [](uint8_t nOp, uint32_t nBill) {
        CMutableTransaction mtx;
        mtx.nVersion = TRANSACTION_BILL_VERSION;
        mtx.nBillOp = nOp;
        CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
        if (nOp == BILL_OP_DISCOUNT) {
            BillDiscount d;
            d.nBillID = nBill;
            d.nHouseID = 3;
            ss << d;
        } else {
            ss << nBill;
        }
        mtx.vchBillPayload.assign(ss.begin(), ss.end());
        return CTransaction(mtx);
    };
    auto fnDeposit = [](uint8_t nOp) {
        CMutableTransaction mtx;
        mtx.nVersion = TRANSACTION_DEPOSIT_VERSION;
        mtx.nDepositOp = nOp;
        return CTransaction(mtx);
    };
    struct MovedPair {
        CTransaction tx;
        const char* pszFirst;       // reported now
        bool fFirstLasting;         // (for DISCOUNT: at a bill not yet matured)
        const char* pszDisplaced;   // reported before S5
        bool fDisplacedLasting;
        const char* pszHandled;     // LASTING behind CURABLE: how ("reread": the maturity; "builder": the builder)
    };
    const CTransaction txDiscount = fnBill(BILL_OP_DISCOUNT, 72);
    const MovedPair PAIRS[] = {
        {txDiscount, "bad-bill-discount-approvers", false, "bad-bill-discount-matured", true, "reread"},
        {txDiscount, "bad-bill-discount-no-house", false, "bad-bill-discount-matured", true, "reread"},
        {txDiscount, "bad-bill-discount-seller-sig", true, "bad-bill-discount-matured", true, nullptr},
        {txDiscount, "bad-bill-discount-approvers", false, "bad-bill-discount-house-status", false, nullptr},
        {txDiscount, "bad-bill-discount-custody-key", true, "bad-bill-discount-house-status", false, nullptr},
        {txDiscount, "bad-bill-discount-approvers", false, "bad-bill-discount-tenor", false, nullptr},
        {txDiscount, "bad-bill-discount-approvers", false, "bad-bill-discount-rate-stale", false, nullptr},
        {fnBill(BILL_OP_RECOURSE, 72), "bad-bill-recourse-payer-sig", true, "bad-bill-recourse-early", false, nullptr},
        {fnBill(BILL_OP_RECOURSE, 72), "bad-bill-recourse-payer-sig", true, "bad-bill-recourse-payment", false,
         nullptr},
        {fnBill(BILL_OP_RECOURSE, 72), "bad-bill-recourse-payer-sig", true, "bad-bill-recourse-no-deficiency", true,
         nullptr},
        {fnBill(BILL_OP_RECOURSE, 72), "bad-bill-recourse-payer-sig", true, "bad-bill-recourse-house-closed", true,
         nullptr},
        {fnBill(BILL_OP_RECOURSE, 72), "bad-bill-recourse-stray-escrow", false, "bad-bill-recourse-payment", false,
         nullptr},
        {fnBill(BILL_OP_CLAIM, 72), "bad-bill-claim-sig", true, "bad-bill-claim-early", false, nullptr},
        {fnBill(BILL_OP_HRETIRE, 72), "bad-bill-hretire-sig", true, "bad-bill-hretire-house-failed", false, nullptr},
        {fnBill(BILL_OP_HCLAIM, 72), "bad-bill-hclaim-approvers", false, "bad-bill-hclaim-house-failed", false,
         nullptr},
        {fnBill(BILL_OP_HCLAIM, 72), "bad-bill-hclaim-approvers", false, "bad-bill-hclaim-early", false, nullptr},
        {fnBill(BILL_OP_HRETIRE_NOTES, 72), "bad-bill-hretirenotes-sig", true, "bad-bill-hretirenotes-house-failed",
         false, nullptr},
        {fnBill(BILL_OP_HRETIRE_ESCROW, 72), "bad-bill-hretireescrow-sig", true,
         "bad-bill-hretireescrow-house-not-failed", false, nullptr},
        {fnDeposit(DEPOSIT_OP_ORIGINATE), "bad-deposit-originate-approver", false,
         "bad-deposit-originate-house-not-open", false, nullptr},
        {fnDeposit(DEPOSIT_OP_ORIGINATE), "bad-deposit-originate-approver", false, "bad-house-members-only-script",
         true, "builder"},
        {fnDeposit(DEPOSIT_OP_WITHDRAW), "bad-deposit-withdraw-sig", true, "bad-deposit-withdraw-house-not-open", false,
         nullptr},
        {fnDeposit(DEPOSIT_OP_WITHDRAW), "bad-deposit-withdraw-sig", true, "bad-deposit-not-matured", false, nullptr},
        {fnDeposit(DEPOSIT_OP_WITHDRAW), "bad-deposit-withdraw-sig", true, "bad-deposit-withdraw-underpaid", true,
         nullptr},
        {fnDeposit(DEPOSIT_OP_PROTEST), "bad-deposit-protest-sig", true, "bad-deposit-protest-house-status", false,
         nullptr},
        {fnDeposit(DEPOSIT_OP_PROTEST), "bad-deposit-protest-sig", true, "bad-deposit-protest-early", false, nullptr},
        {fnDeposit(DEPOSIT_OP_PROTEST), "bad-deposit-protest-custody", false, "bad-deposit-protest-house-status", false,
         nullptr},
        {fnDeposit(DEPOSIT_OP_PROTEST), "bad-deposit-protest-payout-script", true, "bad-deposit-protest-house-status",
         false, nullptr},
        {fnDeposit(DEPOSIT_OP_DISCHARGE), "bad-deposit-discharge-prior", false, "bad-deposit-discharge-house-status",
         false, nullptr},
        {fnDeposit(DEPOSIT_OP_DISCHARGE), "bad-deposit-discharge-no-receipt", false,
         "bad-deposit-discharge-house-status", false, nullptr},
        {fnDeposit(DEPOSIT_OP_DISCHARGE), "bad-deposit-discharge-payout-script", true,
         "bad-deposit-discharge-house-status", false, nullptr},
        {fnDeposit(DEPOSIT_OP_DISCHARGE), "bad-deposit-discharge-house-auth", true,
         "bad-deposit-discharge-house-status", false, nullptr},
        {fnDeposit(DEPOSIT_OP_DISCHARGE), "bad-deposit-discharge-rate", false, "bad-deposit-discharge-preauth-sig",
         true, "builder"},
        {fnDeposit(DEPOSIT_OP_CLAIM), "bad-deposit-claim-no-receipt", false, "bad-deposit-claim-not-insolvent", false,
         nullptr},
        {fnDeposit(DEPOSIT_OP_CLAIM), "bad-deposit-claim-sig", true, "bad-deposit-claim-not-insolvent", false, nullptr},
        {fnDeposit(DEPOSIT_OP_CLAIM), "bad-deposit-claim-sig", true, "bad-deposit-claim-collecting", false, nullptr},
    };
    LOCK2(cs_main, g.w->cs_wallet);
    for (const MovedPair& m : PAIRS) {
        const std::string strPair = std::string(m.pszFirst) + " before " + m.pszDisplaced;
        BOOST_CHECK_MESSAGE(IsFreeBankProofGoneRefusal(g.w, m.tx, m.pszFirst) == m.fFirstLasting,
                            strPair + ": the first reason's class");
        BOOST_CHECK_MESSAGE(IsFreeBankProofGoneRefusal(g.w, m.tx, m.pszDisplaced) == m.fDisplacedLasting,
                            strPair + ": the displaced reason's class");
        const bool fDangerous = !m.fFirstLasting && m.fDisplacedLasting;
        BOOST_CHECK_MESSAGE(fDangerous == (m.pszHandled != nullptr),
                            strPair + ": LASTING behind CURABLE must be handled");
        if (m.pszHandled && std::string(m.pszHandled) == "reread") {
            // The re-read runs on the resend and reaccept paths, outside any RPC, so it opens its own damage scope:
            // with the strict suite's -checkdamagescope an unscoped read would assert. The node's clock records are
            // units reads; the fixture's clock is the height, so a hook stands in for them (the same values).
            const bool fCheckWas = g_fCheckDamageScope;
            const ClockAtFn fnClockWas = g_fnClockAt;
            g_fCheckDamageScope = true;
            g_fnClockAt = &ClockAtAssertingScope;
            const bool fMatured = IsFreeBankProofGoneRefusal(g.w, fnBill(BILL_OP_DISCOUNT, 71), m.pszFirst);
            const bool fUnknown = IsFreeBankProofGoneRefusal(g.w, fnBill(BILL_OP_DISCOUNT, 99), m.pszFirst);
            g_fnClockAt = fnClockWas;
            g_fCheckDamageScope = fCheckWas;
            BOOST_CHECK_MESSAGE(fMatured,
                                strPair + ": on a bill matured at the next block the wallet must treat it as lasting");
            BOOST_CHECK_MESSAGE(!fUnknown, strPair + ": on an unknown bill it still cures");
        }
    }
}

// FR-1 RULE-A S5 (RAB-8): consensus verifies a deposit discharge's standing pre-auths after the house's status, the
// token freezes and the rate, so a bad one (lasting) could sit behind a reason that cures. The wallet verifies each
// receipt's pre-auth before it builds: a receipt whose pre-auth doesn't verify is never put in a discharge, alone or
// beside a good one; the good one alone still builds, and consensus takes it.
BOOST_AUTO_TEST_CASE(rulea_s5_wallet_refuses_a_receipt_whose_pre_auth_fails)
{
    GuWallet g(pwalletMain.get());
    GuPutHouse(93, g.NewKey());
    GuDepositDemandTx good = GuDepositDemand(93, GuWalletKey(g), DemandTokenChoice(), 11);
    GuDepositDemandTx bad = GuDepositDemand(93, GuWalletKey(g), DemandTokenChoice(), 12);
    bad.d.vchPreAuthSig = good.d.vchPreAuthSig;   // well formed, by another holder over another demand
    {
        CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
        ss << bad.d;
        bad.mtx.vchDepositPayload.assign(ss.begin(), ss.end());
    }
    int nHeight = 0;
    {
        LOCK(cs_main);
        nHeight = chainActive.Height() + 1;
    }
    GuDemandBlock block({good.mtx, bad.mtx});
    BOOST_REQUIRE_EQUAL(block.Height(), nHeight);
    const uint32_t nTag = NoteDemandTag((uint32_t)nHeight, NOTE_DEMAND_MODE_PREAUTH);
    GuDepositCustody(good.mtx, good.d, nTag, nHeight);
    GuDepositCustody(bad.mtx, bad.d, nTag, nHeight);
    CTransactionRef tx;
    DepositDischarge dc;
    const std::string strAlone = GuDischargeDeposits(g, {bad.mtx.GetHash()}, tx, dc);
    BOOST_CHECK_MESSAGE(strAlone.find("pre-authorisation doesn't verify") != std::string::npos, strAlone);
    const std::string strBeside = GuDischargeDeposits(g, {good.mtx.GetHash(), bad.mtx.GetHash()}, tx, dc);
    BOOST_CHECK_MESSAGE(strBeside.find("pre-authorisation doesn't verify") != std::string::npos, strBeside);
    BOOST_REQUIRE_EQUAL(GuDischargeDeposits(g, {good.mtx.GetHash()}, tx, dc), "");
    BOOST_CHECK_EQUAL(GuDepositVerdict(tx), "");
}

// The ATTEST's proof slots: the sECX come first, and a token coin takes an sECX coin's slot only when it
// counts for more mg and the till grows, so dust anyone can send a house's public keys pushes nothing out.
BOOST_AUTO_TEST_CASE(attest_token_slots_keep_the_deepest_value)
{
    const uint64_t nAsk = 1000;   // sats per gram: 1 sat = 1 mg
    const uint256 tokA = uint256S("0a"), tokB = uint256S("0b");
    auto fnSecx = [](size_t n, CAmount v) { return std::vector<CAmount>(n, v); };
    auto fnTok = [](size_t n, uint64_t nValueMg, const uint256& a, const uint256& b) {
        std::vector<WalletTokenProofCand> v;
        for (size_t i = 0; i < n; i++)   // alternating tokens, as two issuers' coins of one value sort
            v.push_back(WalletTokenProofCand{COutPoint(uint256S("c0"), (uint32_t)i), CKeyID(), i % 2 ? b : a, nValueMg, nValueMg});
        return v;
    };
    // 64 sECX coins of 100 g and 32 token dust coins: no token coin is proved
    BOOST_CHECK_EQUAL(AttestTokenSlots(fnSecx(64, 100000), fnTok(32, 1, tokA, tokB), nAsk), 0U);
    // Free slots: 10 sECX coins leave 54, and the tokens take at most half the proof list
    BOOST_CHECK_EQUAL(AttestTokenSlots(fnSecx(10, 100000), fnTok(40, 5, tokA, tokB), nAsk), MAX_ATTEST_PROOFS / 2);
    BOOST_CHECK_EQUAL(AttestTokenSlots(fnSecx(0, 0), fnTok(50, 5, tokA, tokB), nAsk), MAX_ATTEST_PROOFS / 2);
    BOOST_CHECK_EQUAL(AttestTokenSlots(fnSecx(60, 100000), fnTok(10, 5, tokA, tokB), nAsk), 4U);
    // sECX dust (54 coins of 546 sats beside 10 real ones) is pushed out by tokens worth more: all 32 token slots
    std::vector<CAmount> vMixed = fnSecx(10, 1000000);
    vMixed.insert(vMixed.end(), 54, 546);
    BOOST_CHECK_EQUAL(AttestTokenSlots(vMixed, fnTok(32, 100000, tokA, tokB), nAsk), MAX_ATTEST_PROOFS / 2);
    // ...but only as far as the dust goes: 60 real coins and 4 dust coins give 4 slots
    std::vector<CAmount> vFour = fnSecx(60, 1000000);
    vFour.insert(vFour.end(), 4, 546);
    BOOST_CHECK_EQUAL(AttestTokenSlots(vFour, fnTok(32, 100000, tokA, tokB), nAsk), 4U);
    // A token coin worth no more than the sECX coin it would push out stays out
    BOOST_CHECK_EQUAL(AttestTokenSlots(fnSecx(64, 1000), fnTok(5, 1000, tokA, tokB), nAsk), 0U);
    // One issuer's coins count half (draft 4 F): 1,000 mg of one token for a 600 mg sECX coin lowers the till, so no swap
    BOOST_CHECK_EQUAL(AttestTokenSlots(fnSecx(64, 600), fnTok(5, 1000, tokA, tokA), nAsk), 0U);
    // No ask in effect: only the free slots
    BOOST_CHECK_EQUAL(AttestTokenSlots(fnSecx(64, 100000), fnTok(5, 1000000, tokA, tokB), 0), 0U);
    BOOST_CHECK_EQUAL(AttestTokenSlots(fnSecx(62, 100000), fnTok(5, 1000000, tokA, tokB), 0), 2U);
}

BOOST_AUTO_TEST_SUITE_END()
