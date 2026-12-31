// Copyright (c) 2015-2017 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_TEST_TEST_BITCOIN_H
#define BITCOIN_TEST_TEST_BITCOIN_H

#include <chainparamsbase.h>
#include <fs.h>
#include <key.h>
#include <pubkey.h>
#include <random.h>
#include <scheduler.h>
#include <txdb.h>
#include <txmempool.h>

#include <boost/thread.hpp>

extern uint256 insecure_rand_seed;
extern FastRandomContext insecure_rand_ctx;

static inline void SeedInsecureRand(bool fDeterministic = false)
{
    if (fDeterministic) {
        insecure_rand_seed = uint256();
    } else {
        insecure_rand_seed = GetRandHash();
    }
    insecure_rand_ctx = FastRandomContext(insecure_rand_seed);
}

static inline uint32_t InsecureRand32() { return insecure_rand_ctx.rand32(); }
static inline uint256 InsecureRand256() { return insecure_rand_ctx.rand256(); }
static inline uint64_t InsecureRandBits(int bits) { return insecure_rand_ctx.randbits(bits); }
static inline uint64_t InsecureRandRange(uint64_t range) { return insecure_rand_ctx.randrange(range); }
static inline bool InsecureRandBool() { return insecure_rand_ctx.randbool(); }

/** Basic testing setup.
 * This just configures logging and chain parameters.
 */
/** test_bitcoin_main.cpp: clear a shutdown request (AbortNode's) that a test made on purpose and checked. */
void ClearTestShutdownRequest();

/** FR-1 DAMAGED step 3-pre: the typed units reads and writes since the last call that used a type other than the one
 *  their key's prefix holds (sidedb_records.h); true if any. The fixture fails the test on any left at its end. */
bool UnitsTypeMismatchesTake(std::vector<std::string>& vOut);

struct BasicTestingSetup {
    ECCVerifyHandle globalVerifyHandle;

    // v0.2.19: BETA, the network "main" was until mainnet got its own (dormant) params
    explicit BasicTestingSetup(const std::string& chainName = CBaseChainParams::BETA);
    ~BasicTestingSetup();
};

extern CCriticalSection cs_main;   // validation.h

/** BasicTestingSetup holding cs_main for each case's life, as ConnectBlock and the mempool hold it: for suites that
 *  call the consensus checks directly, whose units reads assert the lock (ReadViewScope). Not for a case that waits on
 *  another thread taking cs_main. */
struct CsMainTestingSetup : public BasicTestingSetup {
    CsMainTestingSetup() { ENTER_CRITICAL_SECTION(cs_main); }
    ~CsMainTestingSetup() { LEAVE_CRITICAL_SECTION(cs_main); }
};

/** Testing setup that configures a complete environment.
 * Included are data directory, coins database, script check threads setup.
 */
class CConnman;
class CNode;
struct CConnmanTest {
    static void AddNode(CNode& node);
    static void ClearNodes();
};

class PeerLogicValidation;
struct TestingSetup: public BasicTestingSetup {
    fs::path pathTemp;
    boost::thread_group threadGroup;
    CConnman* connman;
    CScheduler scheduler;
    std::unique_ptr<PeerLogicValidation> peerLogic;

    explicit TestingSetup(const std::string& chainName = CBaseChainParams::BETA);
    ~TestingSetup();
};

class CBlock;
struct CMutableTransaction;
class CScript;

//
// Testing fixture that pre-creates a
// 100-block REGTEST-mode block chain
//
struct TestChain100Setup : public TestingSetup {
    TestChain100Setup();

    // Create a new block with coinbase paying to scriptPubKey, and try to add
    // it to the current chain.
    // (The vtx-taking overload was removed in C2b — it silently dropped vtx and
    // the miner branch it needs is broken; see docs-local/TEST_BASELINE.md C2b.)
    CBlock CreateAndProcessBlock(const CScript& scriptPubKey);

    CScript GetCoinbaseScript() const;

    ~TestChain100Setup();

    std::vector<CTransaction> coinbaseTxns; // For convenience, coinbase transactions
    CKey coinbaseKey; // private/public key needed to spend coinbase transactions
};

class CTxMemPoolEntry;

struct TestMemPoolEntryHelper
{
    // Default values
    CAmount nFee;
    int64_t nTime;
    unsigned int nHeight;
    bool spendsCoinbase;
    bool fWithdrawalRefund;
    uint256 wtID;
    unsigned int sigOpCost;
    LockPoints lp;

    TestMemPoolEntryHelper() :
        nFee(0), nTime(0), nHeight(1),
        spendsCoinbase(false), fWithdrawalRefund(false), wtID(uint256()), sigOpCost(4) { }

    CTxMemPoolEntry FromTx(const CMutableTransaction &tx);
    CTxMemPoolEntry FromTx(const CTransaction &tx);

    // Change the default value
    TestMemPoolEntryHelper &Fee(CAmount _fee) { nFee = _fee; return *this; }
    TestMemPoolEntryHelper &Time(int64_t _time) { nTime = _time; return *this; }
    TestMemPoolEntryHelper &Height(unsigned int _height) { nHeight = _height; return *this; }
    TestMemPoolEntryHelper &SpendsCoinbase(bool _flag) { spendsCoinbase = _flag; return *this; }
    TestMemPoolEntryHelper &SigOpsCost(unsigned int _sigopsCost) { sigOpCost = _sigopsCost; return *this; }
};

CBlock getBlock13b8a();

#endif
