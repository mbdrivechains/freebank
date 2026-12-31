// Copyright (c) 2026 The FreeBank developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// The highest recorded deposit's mark, kept in memory for each of the last FreeBank blocks the sidechain DB stood at
// (CSidechainTreeDB::LastRecordedDepositPos): when the mark at the tip holds, it gives what reading every deposit row
// gives (the highest BMM cache height of a recorded deposit's L1 block); when it doesn't, the rows are read and the
// mark made again. Here against that read, through blocks, their disconnects and reorgs, blocks staged and never
// written, BMM cache changes (an L1 reorg, a cache that starts elsewhere, an L1 block the cache doesn't know), the
// bound on the blocks kept and start-ups; and two nodes' side DBs, one making marks and one not, against each other.

#include <arith_uint256.h>
#include <bmmcache.h>
#include <random.h>
#include <sidechain.h>
#include <test/sidechain_test_util.h>
#include <test/sidedb_test_access.h>
#include <test/test_bitcoin.h>
#include <tinyformat.h>
#include <txdb.h>
#include <validation.h>

#include <deque>

#include <boost/test/unit_test.hpp>

BOOST_FIXTURE_TEST_SUITE(deposit_high_mark_tests, BasicTestingSetup)

namespace {

/** L1 block i of branch ch ('a' the main one, 'b' a fork, 'c' blocks the cache mostly doesn't know) */
uint256 L1(char ch, int i)
{
    return ArithToUint256(arith_uint256((uint64_t)(unsigned char)ch * 0x100000 + i));
}

/** The cache's L1 chain: branch a's blocks 0..n-1, then the others given; block k of the list is at height k - 1 */
std::deque<uint256> Chain(int n, const std::vector<uint256>& vAfter = {})
{
    std::deque<uint256> deq;
    for (int i = 0; i < n; i++)
        deq.push_back(L1('a', i));
    deq.insert(deq.end(), vAfter.begin(), vAfter.end());
    return deq;
}

/** Every height up 2: the cache starting two blocks earlier */
std::deque<uint256> Shifted(int n)
{
    std::deque<uint256> deq = Chain(n);
    deq.push_front(L1('p', 1));
    deq.push_front(L1('p', 0));
    return deq;
}

struct CacheScope {
    explicit CacheScope(const std::deque<uint256>& deq) { bmmCache.ReplaceMainBlockCache(deq); }
    ~CacheScope() { bmmCache.ResetMainBlockCache(); }
    void Set(const std::deque<uint256>& deq) { bmmCache.ReplaceMainBlockCache(deq); }
};

SidechainDeposit Dep(uint32_t n, const uint256& hashL1)
{
    SidechainDeposit d;
    d.nSidechain = THIS_SIDECHAIN;
    d.strDest = strprintf("dest%u", n);
    d.amtUserPayout = COIN;
    d.nBurnIndex = n;
    d.nTx = n;
    d.hashMainchainBlock = hashL1;
    return d;
}

/** The rows' answer: every deposit row read, the cache's height of each one's L1 block, the highest */
int Walk(CSidechainTreeDB& db)
{
    int nPos = -1;
    db.ForEachDeposit([&](const SidechainDeposit& d) {
        nPos = std::max(nPos, bmmCache.GetMainchainBlockHeight(d.hashMainchainBlock));
        return true;
    });
    return nPos;
}

std::vector<std::pair<uint256, const SidechainObj*>> Objects(const std::vector<SidechainDeposit>& v)
{
    std::vector<std::pair<uint256, const SidechainObj*>> vObject;
    for (const SidechainDeposit& d : v)
        vObject.emplace_back(d.GetID(), &d);
    return vObject;
}

/** The chain of blocks on a DB of its own: each connect a block's deposits, each disconnect its undo */
struct Blocks {
    CSidechainTreeDB& db;
    std::vector<std::pair<uint256, std::vector<SidechainDeposit>>> vBlock;
    uint32_t nNext = 0;
    const uint256 hashBase = uint256S("b0");

    explicit Blocks(CSidechainTreeDB& dbIn) : db(dbIn)
    {
        BOOST_REQUIRE(SideDBTestAccess::WriteBestBlock(db, hashBase));
    }
    uint256 Tip() const { return vBlock.empty() ? hashBase : vBlock.back().first; }
    uint256 NewHash() { return ArithToUint256(arith_uint256(0xf0000000ULL + ++nNext)); }
    void Connect(const std::vector<SidechainDeposit>& vDeposit)
    {
        const uint256 hash = NewHash();
        vBlock.emplace_back(hash, vDeposit);
        BOOST_REQUIRE(SideDBTestAccess::WriteBlockEffects(db, {}, {}, Objects(vBlock.back().second), hash));
    }
    /** A block that fails after its stage: its batch is never written */
    void StageOnly(const std::vector<SidechainDeposit>& vDeposit)
    {
        WriteSetBatch batch(db);
        BOOST_REQUIRE(db.StageBlockEffects(batch, NewHash(), Tip(), {}, {}, Objects(vDeposit), {}, {}));
    }
    std::vector<SidechainDeposit> Disconnect()
    {
        BOOST_REQUIRE(!vBlock.empty());
        const uint256 hash = vBlock.back().first;
        const uint256 hashParent = vBlock.size() > 1 ? vBlock[vBlock.size() - 2].first : hashBase;
        std::string strError;
        BOOST_REQUIRE_MESSAGE(RestoreSideDBBlockUndo(db, hash, hashParent, strError), strError);
        std::vector<SidechainDeposit> v = vBlock.back().second;
        vBlock.pop_back();
        return v;
    }
};

int Pos(Blocks& chain, uint64_t& nRows)
{
    LOCK(cs_main);
    nRows = 0;
    return chain.db.LastRecordedDepositPos(chain.Tip(), &nRows);
}

bool HaveMark(const Blocks& chain)
{
    DepositHighMark mark;
    return SideDBTestAccess::HighMarkAt(chain.db, chain.Tip(), mark);
}

DepositHighMark Mark(const Blocks& chain)
{
    DepositHighMark mark;
    BOOST_REQUIRE(SideDBTestAccess::HighMarkAt(chain.db, chain.Tip(), mark));
    return mark;
}
} // namespace

// The mark's block reorged out by one block: the new branch's block records the deposit again (1), or records none
// (1b). Either way the next read takes the parent's mark and reads no rows.
BOOST_AUTO_TEST_CASE(a_reorg_of_the_marks_block_reads_no_rows)
{
    CSidechainTreeDB db(1 << 20, true, true);
    CacheScope cache(Chain(30));
    Blocks chain(db);
    const uint64_t nDropped = DepositHighMarksDropped();
    uint64_t nRows = 0;
    const SidechainDeposit d1 = Dep(1, L1('a', 5)), x = Dep(2, L1('a', 9));
    chain.Connect({d1});
    BOOST_CHECK_EQUAL(Pos(chain, nRows), 4);
    BOOST_CHECK_EQUAL(nRows, 1U);
    chain.Connect({x});
    BOOST_CHECK_EQUAL(Pos(chain, nRows), 8);
    BOOST_CHECK_EQUAL(nRows, 0U);

    chain.Disconnect();
    chain.Connect({x});   // (1)
    BOOST_CHECK_EQUAL(Pos(chain, nRows), 8);
    BOOST_CHECK_EQUAL(nRows, 0U);

    chain.Disconnect();
    chain.Connect({});    // (1b)
    BOOST_CHECK_EQUAL(Pos(chain, nRows), 4);
    BOOST_CHECK_EQUAL(nRows, 0U);
    chain.Connect({x});   // and the next block records it
    BOOST_CHECK_EQUAL(Pos(chain, nRows), 8);
    BOOST_CHECK_EQUAL(nRows, 0U);
    BOOST_CHECK_EQUAL(DepositHighMarksDropped(), nDropped);
}

// (2) A block that fails after its stage (its batch never written) raises nothing the tip reads: the next read at the
// parent reads no rows, and so does the one after the next block.
BOOST_AUTO_TEST_CASE(a_block_staged_and_never_written_reads_no_rows)
{
    CSidechainTreeDB db(1 << 20, true, true);
    CacheScope cache(Chain(30));
    Blocks chain(db);
    uint64_t nRows = 0;
    chain.Connect({Dep(1, L1('a', 5))});
    BOOST_CHECK_EQUAL(Pos(chain, nRows), 4);
    BOOST_CHECK_EQUAL(nRows, 1U);
    chain.StageOnly({Dep(2, L1('a', 9))});
    BOOST_CHECK_EQUAL(Pos(chain, nRows), 4);
    BOOST_CHECK_EQUAL(nRows, 0U);
    chain.Connect({Dep(3, L1('a', 7))});
    BOOST_CHECK_EQUAL(Pos(chain, nRows), 6);
    BOOST_CHECK_EQUAL(nRows, 0U);
    BOOST_CHECK_EQUAL(Walk(db), 6);
}

// Blocks raise the parent's mark or keep it; each disconnect finds the parent's. A block connected before any mark
// has none: the read there reads the rows once.
BOOST_AUTO_TEST_CASE(mark_raised_in_blocks_and_found_again_after_their_disconnect)
{
    CSidechainTreeDB db(1 << 20, true, true);
    CacheScope cache(Chain(30));
    Blocks chain(db);
    const uint64_t nDropped = DepositHighMarksDropped();
    uint64_t nRows = 0;

    const SidechainDeposit d0 = Dep(0, L1('a', 3)), d1 = Dep(1, L1('a', 6)), d2 = Dep(2, L1('a', 10));
    chain.Connect({d0});
    chain.Connect({d1});   // no mark at the parent: none at these blocks
    BOOST_CHECK(!HaveMark(chain));
    BOOST_CHECK_EQUAL(Pos(chain, nRows), 5);
    BOOST_CHECK_EQUAL(nRows, 2U);           // the rows read, the mark made from them
    BOOST_CHECK(Mark(chain).id == d1.GetID());
    BOOST_CHECK_EQUAL(Pos(chain, nRows), 5);
    BOOST_CHECK_EQUAL(nRows, 0U);

    // A block with a higher deposit and a lower one: raised
    chain.Connect({d2, Dep(3, L1('a', 8))});
    BOOST_CHECK_EQUAL(Mark(chain).nHeight, 9);
    BOOST_CHECK_EQUAL(Pos(chain, nRows), Walk(db));
    BOOST_CHECK_EQUAL(nRows, 0U);
    // A lower one alone, then a block with none: kept
    chain.Connect({Dep(4, L1('a', 2))});
    chain.Connect({});
    BOOST_CHECK_EQUAL(Pos(chain, nRows), 9);
    BOOST_CHECK_EQUAL(nRows, 0U);

    chain.Disconnect();
    chain.Disconnect();
    BOOST_CHECK(Mark(chain).id == d2.GetID());
    BOOST_CHECK_EQUAL(Pos(chain, nRows), 9);
    BOOST_CHECK_EQUAL(nRows, 0U);
    chain.Disconnect();
    BOOST_CHECK(Mark(chain).id == d1.GetID());
    BOOST_CHECK_EQUAL(Pos(chain, nRows), Walk(db));
    BOOST_CHECK_EQUAL(Walk(db), 5);
    BOOST_CHECK_EQUAL(nRows, 0U);

    chain.Disconnect();   // d0's block, connected before the first mark
    BOOST_CHECK(!HaveMark(chain));
    BOOST_CHECK_EQUAL(Pos(chain, nRows), 2);
    BOOST_CHECK_EQUAL(nRows, 1U);
    BOOST_CHECK(Mark(chain).id == d0.GetID());
    BOOST_CHECK_EQUAL(Pos(chain, nRows), 2);
    BOOST_CHECK_EQUAL(nRows, 0U);
    BOOST_CHECK_EQUAL(DepositHighMarksDropped(), nDropped);
}

// The parent's mark doesn't hold (the cache now starts two blocks earlier: every height up 2) and the block records a
// deposit above the mark's old height but below the mark's row now. Raised, the mark would hold and give the deposit's
// height below the mark's row: the block has none instead.
BOOST_AUTO_TEST_CASE(a_block_whose_parent_mark_does_not_hold_has_none)
{
    CSidechainTreeDB db(1 << 20, true, true);
    CacheScope cache(Chain(30));
    Blocks chain(db);
    uint64_t nRows = 0;
    const SidechainDeposit d = Dep(1, L1('a', 5));
    chain.Connect({d});
    BOOST_CHECK_EQUAL(Pos(chain, nRows), 4);
    cache.Set(Shifted(30));
    const uint64_t nDropped = DepositHighMarksDropped();
    chain.Connect({Dep(2, L1('a', 4))});   // at 5 now: above d's old 4, below d's 6
    BOOST_CHECK(!HaveMark(chain));
    BOOST_CHECK_EQUAL(DepositHighMarksDropped(), nDropped + 1);
    BOOST_CHECK_EQUAL(Pos(chain, nRows), 6);
    BOOST_CHECK_EQUAL(Walk(db), 6);
    BOOST_CHECK_EQUAL(nRows, 2U);
    BOOST_CHECK(Mark(chain).id == d.GetID());
    chain.Disconnect();   // the parent's mark, which doesn't hold either: the rows read there
    BOOST_CHECK_EQUAL(Pos(chain, nRows), 6);
    BOOST_CHECK_EQUAL(nRows, 1U);
}

// The cache moves, then the tip's block is disconnected. Either the cache starts two blocks earlier (the parent's mark
// no longer holds: the rows read there), or the L1 reorged the tip's deposit away (that read keeps no mark, the parent's
// still holds).
BOOST_AUTO_TEST_CASE(a_disconnect_after_a_cache_move)
{
    for (const bool fShift : {true, false}) {
        CSidechainTreeDB db(1 << 20, true, true);
        CacheScope cache(Chain(30));
        Blocks chain(db);
        uint64_t nRows = 0;
        chain.Connect({Dep(1, L1('a', 5))});
        BOOST_CHECK_EQUAL(Pos(chain, nRows), 4);
        chain.Connect({Dep(2, L1('a', 9))});
        BOOST_CHECK_EQUAL(Mark(chain).nHeight, 8);
        if (fShift) {
            cache.Set(Shifted(30));
            BOOST_CHECK_EQUAL(Pos(chain, nRows), 10);
            BOOST_CHECK_EQUAL(nRows, 2U);
            BOOST_CHECK_EQUAL(Mark(chain).nHeight, 10);
            chain.Disconnect();
            BOOST_CHECK_EQUAL(Pos(chain, nRows), Walk(db));
            BOOST_CHECK_EQUAL(Walk(db), 6);
            BOOST_CHECK_EQUAL(nRows, 1U);
        } else {
            cache.Set(Chain(8, {L1('b', 8), L1('b', 9), L1('b', 10)}));   // a9 gone
            BOOST_CHECK_EQUAL(Pos(chain, nRows), 4);
            BOOST_CHECK_EQUAL(nRows, 2U);
            BOOST_CHECK(!HaveMark(chain));
            chain.Disconnect();
            BOOST_CHECK_EQUAL(Pos(chain, nRows), 4);
            BOOST_CHECK_EQUAL(nRows, 0U);
        }
    }
}

// A block that records a deposit whose L1 block the cache doesn't know has no mark: the walk would count that deposit
// once the cache knows the block, at a height no mark saw. Until then each read reads the rows and keeps none.
BOOST_AUTO_TEST_CASE(a_deposit_the_cache_does_not_place_leaves_no_mark)
{
    CSidechainTreeDB db(1 << 20, true, true);
    CacheScope cache(Chain(20));
    Blocks chain(db);
    uint64_t nRows = 0;
    chain.Connect({Dep(1, L1('a', 5))});
    BOOST_CHECK_EQUAL(Pos(chain, nRows), 4);
    const uint64_t nDropped = DepositHighMarksDropped();
    chain.Connect({Dep(2, L1('c', 1))});
    BOOST_CHECK(!HaveMark(chain));
    BOOST_CHECK_EQUAL(DepositHighMarksDropped(), nDropped + 1);
    const uint64_t nSkipped = DepositHighMarkRemakesSkipped();
    BOOST_CHECK_EQUAL(Pos(chain, nRows), 4);
    BOOST_CHECK_EQUAL(nRows, 2U);
    BOOST_CHECK(!HaveMark(chain));           // c1 unknown: not made, and counted
    BOOST_CHECK_EQUAL(DepositHighMarkRemakesSkipped(), nSkipped + 1);
    BOOST_CHECK_EQUAL(Pos(chain, nRows), 4);
    BOOST_CHECK_EQUAL(nRows, 2U);
    BOOST_CHECK_EQUAL(DepositHighMarkRemakesSkipped(), nSkipped + 2);
    cache.Set(Chain(20, {L1('c', 1)}));      // the cache learns c1, at 19
    BOOST_CHECK_EQUAL(Pos(chain, nRows), 19);
    BOOST_CHECK_EQUAL(nRows, 2U);
    BOOST_CHECK_EQUAL(Pos(chain, nRows), 19);
    BOOST_CHECK_EQUAL(nRows, 0U);
    BOOST_CHECK_EQUAL(DepositHighMarkRemakesSkipped(), nSkipped + 2);
}

// A tip the DB doesn't stand at: the rows read, nothing kept for it
BOOST_AUTO_TEST_CASE(a_tip_the_db_is_not_at_keeps_no_mark)
{
    CSidechainTreeDB db(1 << 20, true, true);
    CacheScope cache(Chain(20));
    Blocks chain(db);
    chain.Connect({Dep(1, L1('a', 5))});
    const uint256 hashOther = uint256S("0e");
    uint64_t nRows = 0;
    {
        LOCK(cs_main);
        BOOST_CHECK_EQUAL(db.LastRecordedDepositPos(hashOther, &nRows), 4);
    }
    BOOST_CHECK_EQUAL(nRows, 1U);
    DepositHighMark mark;
    BOOST_CHECK(!SideDBTestAccess::HighMarkAt(db, hashOther, mark));
    BOOST_CHECK(!HaveMark(chain));
}

// Marks are kept for the last HIGH_MARK_BLOCKS blocks set; a disconnect past them reads the rows once
BOOST_AUTO_TEST_CASE(marks_kept_for_the_last_blocks)
{
    CSidechainTreeDB db(1 << 22, true, true);
    CacheScope cache(Chain(20));
    Blocks chain(db);
    const size_t nBound = SideDBTestAccess::HighMarkBound();
    uint64_t nRows = 0;
    chain.Connect({Dep(1, L1('a', 5))});
    BOOST_CHECK_EQUAL(Pos(chain, nRows), 4);   // the mark at block 1
    for (size_t i = 0; i < nBound + 5; i++)
        chain.Connect({});                     // blocks 2 .. nBound + 6 keep it: the last nBound (7 on) stay
    BOOST_CHECK_EQUAL(SideDBTestAccess::HighMarkEntries(db), nBound);
    BOOST_CHECK_EQUAL(SideDBTestAccess::HighMarksEvicted(db), 6U);
    BOOST_CHECK_EQUAL(Pos(chain, nRows), 4);
    BOOST_CHECK_EQUAL(nRows, 0U);
    while (chain.vBlock.size() > 7)
        chain.Disconnect();
    BOOST_CHECK_EQUAL(Pos(chain, nRows), 4);
    BOOST_CHECK_EQUAL(nRows, 0U);
    chain.Disconnect();                        // block 6: gone from the kept ones
    BOOST_CHECK(!HaveMark(chain));
    BOOST_CHECK_EQUAL(Pos(chain, nRows), 4);
    BOOST_CHECK_EQUAL(nRows, 1U);
    BOOST_CHECK_EQUAL(SideDBTestAccess::HighMarkEntries(db), nBound);
    BOOST_CHECK_EQUAL(SideDBTestAccess::HighMarksEvicted(db), 7U);   // block 6 set again: block 7 out
}

// The node's side DBs as HashSideDBs gives them, in every form the gates use (0 to 4): making a mark, and a block
// raising it, change no hash a node without marks would give
BOOST_FIXTURE_TEST_CASE(a_mark_made_leaves_every_side_db_hash, TestingSetup)
{
    sidechain_test::SideDBScope scope;
    CacheScope cache(Chain(20));
    Blocks chain(*psidechaintree);
    chain.Connect({Dep(1, L1('a', 5)), Dep(2, L1('a', 7))});
    chain.Connect({Dep(3, L1('a', 3))});
    std::vector<std::vector<SideDBHash>> vBefore;
    for (int nForm = 0; nForm <= 4; nForm++)
        vBefore.push_back(HashSideDBs(nForm));
    uint64_t nRows = 0;
    BOOST_CHECK(!HaveMark(chain));
    BOOST_CHECK_EQUAL(Pos(chain, nRows), 6);
    BOOST_CHECK_EQUAL(nRows, 3U);
    BOOST_CHECK(HaveMark(chain));
    for (int nForm = 0; nForm <= 4; nForm++) {
        const std::vector<SideDBHash> v = HashSideDBs(nForm);
        BOOST_REQUIRE_EQUAL(v.size(), vBefore[nForm].size());
        for (size_t i = 0; i < v.size(); i++)
            BOOST_CHECK_MESSAGE(v[i].hash == vBefore[nForm][i].hash && v[i].nRecords == vBefore[nForm][i].nRecords,
                                strprintf("form %d, %s", nForm, v[i].pszName));
    }
}

// Two nodes through the same blocks, reorgs, failed blocks and cache moves: the producer reads its marks at random
// steps, the follower never. Their sidechain DBs, every byte and every undo record, are the same after every step.
BOOST_AUTO_TEST_CASE(producer_and_follower_side_dbs_are_the_same)
{
    FastRandomContext rng(uint256S("7477696e"));
    CSidechainTreeDB dbP(1 << 22, true, true), dbF(1 << 22, true, true);
    std::deque<uint256> deqMain = Chain(41);
    CacheScope cache(deqMain);
    Blocks chainP(dbP), chainF(dbF);
    uint32_t nDeposit = 0;
    uint64_t nMarked = 0, nCalls = 0;
    for (int nStep = 0; nStep < 600; nStep++) {
        const int r = rng.randrange(100);
        std::vector<SidechainDeposit> v;
        const int n = rng.randrange(4);
        for (int i = 0; i < n; i++)
            v.push_back(Dep(++nDeposit, deqMain[1 + rng.randrange(deqMain.size() - 1)]));
        if (r < 50) {
            chainP.Connect(v);
            chainF.Connect(v);
        } else if (r < 75) {
            if (!chainP.vBlock.empty()) {
                chainP.Disconnect();
                chainF.Disconnect();
            }
        } else if (r < 85) {
            const int k = rng.randrange(3);
            deqMain = k == 0 ? Chain(41) : k == 1 ? Chain(10 + rng.randrange(31)) : Shifted(41);
            cache.Set(deqMain);
        } else {
            chainP.StageOnly(v);
            chainF.StageOnly(v);
        }
        if (rng.randbool()) {
            uint64_t nRows = 0;
            nCalls++;
            BOOST_REQUIRE_EQUAL(Pos(chainP, nRows), Walk(dbP));
        }
        if (HaveMark(chainP))
            nMarked++;
        BOOST_REQUIRE(!HaveMark(chainF));
        size_t nP = 0, nF = 0;
        BOOST_REQUIRE_MESSAGE(dbP.HashAllRecords(nP) == dbF.HashAllRecords(nF), strprintf("step %d", nStep));
        BOOST_REQUIRE_EQUAL(nP, nF);
    }
    BOOST_TEST_MESSAGE(strprintf("twin: %u steps with a mark at the producer's tip, %u calls", nMarked, nCalls));
    BOOST_CHECK(nMarked > 100);
}

// Random histories, shaped as a node meets them: a block's deposits sit in L1 blocks on the cache's chain (a few
// outside it: a cache that moved between the check and the block's batch), deposits come back after their block's
// disconnect, blocks fail after their stage, and an L1 reorg is followed, most times, by the disconnect of every
// FreeBank block whose deposits it took off the chain (HandleMainchainReorg), else left so for a while. The cache moves
// between branch a, branch b (forked at a20), a shorter a, a chain two blocks earlier (every height up 2), and a with
// c's blocks after it; start-ups; more blocks set than are kept. After every step a mark at the tip that holds gives
// the rows' answer; at random steps LastRecordedDepositPos gives it (reading the rows when it must).
BOOST_AUTO_TEST_CASE(mark_matches_the_rows_through_random_histories)
{
    FastRandomContext rng(uint256S("4d61726b"));
    CSidechainTreeDB db(1 << 22, true, true);
    std::deque<uint256> deqMain = Chain(41);
    CacheScope cache(deqMain);
    Blocks chain(db);
    std::vector<SidechainDeposit> vGone;   // deposits whose block was disconnected or failed, not recorded now
    uint32_t nDeposit = 0;
    uint64_t nHeld = 0, nCalls = 0, nRowReads = 0, nAgain = 0, nCacheMoves = 0, nReorgsFollowed = 0, nStarts = 0;
    uint64_t nFailed = 0;
    const uint64_t nDroppedStart = DepositHighMarksDropped(), nSkippedStart = DepositHighMarkRemakesSkipped();
    const auto fnPlaced = [](const SidechainDeposit& d) { return bmmCache.GetMainchainBlockHeight(d.hashMainchainBlock) >= 0; };
    const auto fnBlock = [&]() {
        if (rng.randrange(20) == 0)
            return L1('q', 1 + rng.randrange(5));   // a block outside every chain here
        uint256 hash;
        while (hash.IsNull())
            hash = deqMain[1 + rng.randrange(deqMain.size() - 1)];
        return hash;
    };
    for (int nStep = 0; nStep < 5000; nStep++) {
        const int r = rng.randrange(100);
        if (r < 55) {
            std::vector<SidechainDeposit> v;
            const int n = rng.randrange(4);
            for (int i = 0; i < n; i++) {
                size_t j = vGone.size();
                if (!vGone.empty() && rng.randrange(4) == 0) {
                    j = rng.randrange(vGone.size());
                    if (!fnPlaced(vGone[j]))
                        j = vGone.size();
                }
                if (j < vGone.size()) {
                    v.push_back(vGone[j]);
                    vGone.erase(vGone.begin() + j);
                    nAgain++;
                } else {
                    v.push_back(Dep(++nDeposit, fnBlock()));
                }
            }
            if (rng.randrange(10) == 0) {
                chain.StageOnly(v);   // fails after its stage: its deposits stay unrecorded
                for (const SidechainDeposit& d : v)
                    vGone.push_back(d);
                nFailed++;
            } else {
                chain.Connect(v);
            }
        } else if (r < 75) {
            if (!chain.vBlock.empty())
                for (const SidechainDeposit& d : chain.Disconnect())
                    vGone.push_back(d);
        } else if (r < 87) {
            nCacheMoves++;
            const int k = rng.randrange(5);
            if (k == 0) {
                deqMain = Chain(41);
            } else if (k == 1) {
                std::vector<uint256> vB;
                for (int i = 21; i <= 40; i++)
                    vB.push_back(L1('b', i));
                deqMain = Chain(21, vB);
            } else if (k == 2) {
                deqMain = Chain(10 + rng.randrange(31));
            } else if (k == 3) {
                deqMain = Shifted(41);
            } else {
                deqMain = Chain(41, {L1('c', 1), L1('c', 2), L1('c', 3), L1('c', 4), L1('c', 5)});
            }
            cache.Set(deqMain);
            if (rng.randrange(4) != 0) {
                // The reorg followed: every block from the lowest one holding a deposit off the chain, disconnected
                size_t nLowest = chain.vBlock.size();
                for (size_t b = 0; b < chain.vBlock.size() && nLowest == chain.vBlock.size(); b++)
                    for (const SidechainDeposit& d : chain.vBlock[b].second)
                        if (!fnPlaced(d))
                            nLowest = b;
                if (nLowest < chain.vBlock.size())
                    nReorgsFollowed++;
                while (chain.vBlock.size() > nLowest)
                    for (const SidechainDeposit& d : chain.Disconnect())
                        vGone.push_back(d);
            }
        } else if (r < 90 && nStep < 2000) {   // none later, so more blocks are set than are kept
            nStarts++;
            SideDBTestAccess::ForgetHighMarks(db);
            BOOST_REQUIRE(db.BuildDepositOutpointIndex());
        }

        const int nWalk = Walk(db);
        DepositHighMark mark;
        if (SideDBTestAccess::HighMarkAt(db, chain.Tip(), mark) &&
            db.Exists(std::make_pair(DB_SIDECHAIN_DEPOSIT_OP, mark.id)) &&
            bmmCache.GetMainchainBlockHeight(mark.hashL1) == mark.nHeight) {
            nHeld++;
            BOOST_REQUIRE_MESSAGE(mark.nHeight == nWalk, strprintf("step %d: a mark that holds gives %d, the rows %d",
                                                                   nStep, mark.nHeight, nWalk));
        }
        if (rng.randbool()) {
            uint64_t nRows = 0;
            nCalls++;
            const int nPos = Pos(chain, nRows);
            BOOST_REQUIRE_MESSAGE(nPos == nWalk, strprintf("step %d: LastRecordedDepositPos %d, the rows %d", nStep,
                                                           nPos, nWalk));
            if (nRows > 0)
                nRowReads++;
        }
        BOOST_REQUIRE(SideDBTestAccess::HighMarkEntries(db) <= SideDBTestAccess::HighMarkBound());
    }
    const uint64_t nEvicted = SideDBTestAccess::HighMarksEvicted(db);
    const uint64_t nDropped = DepositHighMarksDropped() - nDroppedStart;
    const uint64_t nSkipped = DepositHighMarkRemakesSkipped() - nSkippedStart;
    BOOST_TEST_MESSAGE(strprintf("random histories: %u steps held, %u calls, %u read the rows, %u remakes skipped, %u "
                                 "deposits recorded again, %u blocks dropped the mark, %u failed blocks, %u cache moves "
                                 "(%u reorgs followed), %u start-ups, %u kept marks pushed out by the bound, %u blocks at the end",
                                 nHeld, nCalls, nRowReads, nSkipped, nAgain, nDropped, nFailed, nCacheMoves,
                                 nReorgsFollowed, nStarts, nEvicted, chain.vBlock.size()));
    // Each path ran
    BOOST_CHECK(nHeld > 300);
    BOOST_CHECK(nRowReads > 20 && nCalls - nRowReads > 100);
    BOOST_CHECK(nSkipped > 5);
    BOOST_CHECK(nAgain > 20);
    BOOST_CHECK(nDropped > 5);
    BOOST_CHECK(nFailed > 50);
    BOOST_CHECK(nReorgsFollowed > 10);
    BOOST_CHECK(nStarts > 20);
    BOOST_CHECK(nEvicted > 20);
}

BOOST_AUTO_TEST_SUITE_END()
