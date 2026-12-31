// Copyright (c) 2026 The FreeBank developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// ===========================================================================
// Refactor 2 (one side DB, gateway docs/freebank/REFACTOR2_ONE_SIDEDB_DESIGN.md, "Tests that must pass"):
//   - a block's side DB writes commit in one batch: a test hook fails the commit, and no namespace (nor the shared
//     bookkeeping) changes; the block connects once the hook is off, every view's marker in step;
//   - the start-up roll-back of the coins to the side DBs' block (FinishInterruptedSideDBDisconnect) is bounded at
//     -sidedbundodepth: further behind, it refuses before anything moves; within it, it rolls the coins back to the
//     side DBs' block, on the coins' chain or on another branch (to the fork), and the chain reconnects;
//   - (design item 10, security's change 2) no side DB commits by itself: the six classes have no accessible Write,
//     Erase, WriteBatch or Sync, nor their old per-DB block writers (checked at compile time below); a view's own
//     commit reached through a CDBWrapper& is refused and writes nothing; a named write outside any block
//     (CommitSideDBOutsideBlock) commits through the root, and is refused while a block's batch is open.
// ===========================================================================

#include <chainparams.h>
#include <consensus/merkle.h>
#include <consensus/validation.h>
#include <init.h>   // ShutdownRequested (CR1-7: AbortNode asks for a shutdown)
#include <miner.h>
#include <test/sidechain_test_util.h>
#include <test/test_bitcoin.h>
#include <txdb.h>
#include <validation.h>

#include <boost/test/unit_test.hpp>

#include <memory>
#include <string>
#include <type_traits>
#include <vector>

namespace {

// Compile-time: which of these calls a type allows from outside (an inaccessible member is a substitution failure).
template <typename T, typename = void> struct CanWriteBatch : std::false_type {};
template <typename T> struct CanWriteBatch<T, decltype(void(std::declval<T&>().WriteBatch(std::declval<CDBBatch&>(), true)))> : std::true_type {};
template <typename T, typename = void> struct CanWrite : std::false_type {};
template <typename T> struct CanWrite<T, decltype(void(std::declval<T&>().Write('x', uint32_t(1))))> : std::true_type {};
template <typename T, typename = void> struct CanErase : std::false_type {};
template <typename T> struct CanErase<T, decltype(void(std::declval<T&>().Erase('x')))> : std::true_type {};
template <typename T, typename = void> struct CanSync : std::false_type {};
template <typename T> struct CanSync<T, decltype(void(std::declval<T&>().Sync()))> : std::true_type {};
template <typename T, typename = void> struct CanWriteBestBlock : std::false_type {};
template <typename T> struct CanWriteBestBlock<T, decltype(void(std::declval<T&>().WriteBestBlock(uint256())))> : std::true_type {};
template <typename T, typename = void> struct CanRestoreBlockUndo : std::false_type {};
template <typename T> struct CanRestoreBlockUndo<T, decltype(void(std::declval<T&>().RestoreBlockUndo(uint256(), uint256(), std::declval<std::string&>())))> : std::true_type {};
template <typename T, typename = void> struct CanUndoBlock : std::false_type {};
template <typename T> struct CanUndoBlock<T, decltype(void(std::declval<T&>().UndoBlock(uint256(), uint256())))> : std::true_type {};

template <typename T>
constexpr bool CommitsByItself()
{
    return CanWriteBatch<T>::value || CanWrite<T>::value || CanErase<T>::value || CanSync<T>::value;
}
// The detection works: a DB of its own (the coins, the block index) commits by itself.
static_assert(CommitsByItself<CDBWrapper>(), "the detection is broken: CDBWrapper commits by itself");
static_assert(CanWriteBatch<CBlockTreeDB>::value, "the detection is broken: CBlockTreeDB commits by itself");
// Refactor 2 (security's change 2): no side DB does, nor keeps a per-DB block writer callable outside the tests' friend.
static_assert(!CommitsByItself<CSideDBView>(), "a side DB view commits by itself");
static_assert(!CommitsByItself<CSidechainTreeDB>() && !CanWriteBestBlock<CSidechainTreeDB>::value, "the sidechain DB commits by itself");
static_assert(!CommitsByItself<BitAssetDB>(), "the asset index commits by itself");
static_assert(!CommitsByItself<HouseDB>() && !CanWriteBestBlock<HouseDB>::value && !CanRestoreBlockUndo<HouseDB>::value, "the house DB commits by itself");
static_assert(!CommitsByItself<BillDB>() && !CanWriteBestBlock<BillDB>::value && !CanRestoreBlockUndo<BillDB>::value, "the bill DB commits by itself");
static_assert(!CommitsByItself<PoolDB>() && !CanWriteBestBlock<PoolDB>::value, "the pool DB commits by itself");
static_assert(!CommitsByItself<CUnitsDB>() && !CanUndoBlock<CUnitsDB>::value, "the units DB commits by itself");

struct Rf2Setup : public TestChain100Setup {
    sidechain_test::RegtestFamilyScope family;
    sidechain_test::SideDBScope sideDBs;
    const uint32_t nDepthSaved;
    static const uint32_t K = 5;

    Rf2Setup() : nDepthSaved(g_nSideDBUndoDepth)
    {
        g_nSideDBUndoDepth = K;
        for (int i = 0; i < 3; i++)
            BOOST_REQUIRE(MineOne());
    }
    ~Rf2Setup()
    {
        g_fTestFailSideDBCommit = false;
        g_nSideDBUndoDepth = nDepthSaved;
    }

    /** One empty BMM block on the tip; true if it connected. cs_main not held. scriptCoinbase tells a second branch's
     *  blocks from the first's (same parent, same time: otherwise the same block). */
    bool MineOne(const CScript& scriptCoinbase = CScript() << OP_TRUE, std::shared_ptr<const CBlock>* ppblock = nullptr)
    {
        CBlock block;
        std::string strError;
        BOOST_REQUIRE_MESSAGE(BlockAssembler(Params()).GenerateBMMBlock(block, strError, nullptr,
            std::vector<CMutableTransaction>(), uint256(), scriptCoinbase), strError);
        {
            LOCK(cs_main);
            block.nTime = chainActive.Tip()->GetMedianTimePast() + 1;
        }
        block.hashMerkleRoot = BlockMerkleRoot(block);
        const std::shared_ptr<const CBlock> pblock = std::make_shared<const CBlock>(block);
        if (ppblock)
            *ppblock = pblock;
        return Connect(pblock);
    }
    /** Connect one block as the new tip (the fixture skips its L1 checks: one block per call); true if it is the tip. */
    bool Connect(const std::shared_ptr<const CBlock>& pblock)
    {
        sidechain_test::ProcessBlockWithoutMainchain(pblock);
        LOCK(cs_main);
        return chainActive.Tip()->GetBlockHash() == pblock->GetHash();
    }
    std::shared_ptr<const CBlock> BlockOf(const CBlockIndex* pindex)
    {
        auto pblock = std::make_shared<CBlock>();
        BOOST_REQUIRE(ReadBlockFromDisk(*pblock, pindex, Params().GetConsensus()));
        return pblock;
    }
    /** Every side DB's bytes, the shared bookkeeping included (getsidedbhashes 3). */
    std::string AllSideDBBytes()
    {
        std::string s;
        for (const SideDBHash& d : HashSideDBs(3))
            s += strprintf("%s %d %s %u;", d.pszName, d.fOpen, d.hash.ToString(), (unsigned)d.nRecords);
        return s;
    }
    std::vector<std::string> ViewMarkers()
    {
        return SideDBViewMarkerKeys(std::vector<const CDBWrapper*>{psidechaintree.get(), pbilltree.get(),
                                                                   phousetree.get(), ppooltree.get()}, punitsdb.get());
    }
    uint256 SharedMarker()
    {
        uint256 h;
        BOOST_REQUIRE(GetSharedSideDBMarker(*psidedbroot, h));
        return h;
    }
    void CheckInStep(const std::string& strWhere)
    {
        std::string strError;
        BOOST_CHECK_MESSAGE(CheckSideDBViewMarkers(*psidedbroot, ViewMarkers(), strError), strWhere << ": " << strError);
        LOCK(cs_main);
        BOOST_CHECK_MESSAGE(SharedMarker() == chainActive.Tip()->GetBlockHash(), strWhere << ": the shared marker is "
                            "not at the tip");
    }
};

} // namespace

BOOST_FIXTURE_TEST_SUITE(rf2_sidedb_tests, Rf2Setup)

BOOST_AUTO_TEST_CASE(rf2_a_failed_commit_changes_no_namespace)
{
    CheckInStep("before");
    const std::string strBefore = AllSideDBBytes();
    int nHeight;
    uint256 hashTip;
    {
        LOCK(cs_main);
        nHeight = chainActive.Height();
        hashTip = chainActive.Tip()->GetBlockHash();
    }

    std::shared_ptr<const CBlock> pblock;
    g_fTestFailSideDBCommit = true;
    BOOST_CHECK_MESSAGE(!MineOne(CScript() << OP_TRUE, &pblock), "the block connected although its side DB commit failed");
    g_fTestFailSideDBCommit = false;
    {
        LOCK(cs_main);
        BOOST_CHECK_EQUAL(chainActive.Height(), nHeight);
        BOOST_CHECK(chainActive.Tip()->GetBlockHash() == hashTip);
    }
    BOOST_CHECK_MESSAGE(AllSideDBBytes() == strBefore, "a side DB changed although the commit failed");
    BOOST_CHECK(SharedMarker() == hashTip);
    CheckInStep("after the failed commit");

    // The block was not marked invalid (a write failure, not a rule): it connects once the commit can.
    BOOST_CHECK(Connect(pblock));
    {
        LOCK(cs_main);
        BOOST_CHECK_EQUAL(chainActive.Height(), nHeight + 1);
    }
    BOOST_CHECK(AllSideDBBytes() != strBefore);
    CheckInStep("after the retry");
}

// CR1-7: a disk error throws out of the side DB commit or restore (WriteBatch never returns false). The connect and the
// disconnect stop the node (AbortNode: a shutdown request) and the throw doesn't escape; nothing moves.
BOOST_AUTO_TEST_CASE(cr1_7_a_throwing_side_db_write_stops_the_node)
{
    CheckInStep("before");
    const std::string strBefore = AllSideDBBytes();
    const CBlockIndex* pTip;
    {
        LOCK(cs_main);
        pTip = chainActive.Tip();
    }

    // connect: -testcrashpoint=connect-sidedb-throw
    g_strTestCrashPoint = "connect-sidedb-throw";
    g_nTestCrashHeight = -1;
    bool fConnected = true;
    BOOST_CHECK_NO_THROW(fConnected = MineOne());
    g_strTestCrashPoint.clear();
    BOOST_CHECK_MESSAGE(!fConnected, "the block connected although its side DB commit threw");
    BOOST_CHECK_MESSAGE(ShutdownRequested(), "the throwing commit did not stop the node");
    ClearTestShutdownRequest();
    {
        LOCK(cs_main);
        BOOST_CHECK(chainActive.Tip() == pTip);
    }
    BOOST_CHECK_MESSAGE(AllSideDBBytes() == strBefore, "a side DB changed although the commit threw");
    CheckInStep("after the throwing commit");

    // disconnect: -testcrashpoint=disconnect-sidedb-throw, through invalidateblock on the tip
    g_strTestCrashPoint = "disconnect-sidedb-throw";
    bool fInvalidated = true;
    {
        CValidationState state;
        LOCK(cs_main);
        BOOST_CHECK_NO_THROW(fInvalidated = InvalidateBlock(state, Params(), const_cast<CBlockIndex*>(pTip)));
    }
    g_strTestCrashPoint.clear();
    BOOST_CHECK_MESSAGE(!fInvalidated, "invalidateblock went ahead although the side DB restore threw");
    BOOST_CHECK_MESSAGE(ShutdownRequested(), "the throwing restore did not stop the node");
    ClearTestShutdownRequest();
    {
        LOCK(cs_main);
        BOOST_CHECK(chainActive.Tip() == pTip);
        ResetBlockFailureFlags(const_cast<CBlockIndex*>(pTip));   // invalidateblock marked it before the disconnect
    }
    BOOST_CHECK_MESSAGE(AllSideDBBytes() == strBefore, "a side DB changed although the restore threw");
    CheckInStep("after the throwing restore");
}

/** CR1-6: after a hard stop the side DBs stand ahead of the coins (they commit with each block, the coins flush later).
 *  If the chain then takes another branch (the L1 orphaned an anchor while the node was down), the side DBs roll back
 *  with their own undo records before the first block of that branch connects, instead of the node stopping ("out of
 *  sync ... -reindex") on every start. The crash state is made by hand: a dummy shared marker makes each DisconnectBlock
 *  skip the side undo, so invalidateblock moves the coins alone. */
BOOST_AUTO_TEST_CASE(cr1_6_side_dbs_left_ahead_roll_back_with_their_undo_records)
{
    g_nSideDBUndoDepth = 50;   // every record of this test kept (the fixture restores the depth)
    BOOST_REQUIRE(MineOne());  // Q
    const std::string strAtQ = AllSideDBBytes();
    BOOST_REQUIRE(MineOne());  // P
    const std::string strAtP = AllSideDBBytes();
    for (int i = 0; i < 3; i++)
        BOOST_REQUIRE(MineOne());   // b1, b2, b3 = S
    const CBlockIndex *pS, *pP, *pQ;
    {
        LOCK(cs_main);
        pS = chainActive.Tip();
        pP = pS->GetAncestor(pS->nHeight - 3);
        pQ = pP->pprev;
    }
    const uint256 hashDummy = uint256S("0101010101010101010101010101010101010101010101010101010101010101");
    // the coins back to pTo, the side DBs left where they are (their marker kept)
    const auto LeaveSideDBsAhead = [&](const CBlockIndex* pFirstOff) {
        const uint256 hashSide = SharedMarker();
        BOOST_REQUIRE(WriteSharedSideDBMarker(*psidedbroot, hashDummy));
        {
            CValidationState state;
            LOCK(cs_main);
            BOOST_REQUIRE(InvalidateBlock(state, Params(), const_cast<CBlockIndex*>(pFirstOff)));
        }
        BOOST_REQUIRE(WriteSharedSideDBMarker(*psidedbroot, hashSide));
    };
    LeaveSideDBsAhead(pS->GetAncestor(pP->nHeight + 1));
    {
        LOCK(cs_main);
        BOOST_REQUIRE(chainActive.Tip() == pP);
    }
    BOOST_REQUIRE(SharedMarker() == pS->GetBlockHash());

    // (1) a record between S and P missing: no roll-back at all (the up-front check), and ConnectBlock's stop stands
    const uint256 hashRecord = pS->pprev->GetBlockHash();
    std::string strRecord, strWhy;
    BOOST_REQUIRE(ReadSideDBUndoRecordBytes(*psidedbroot, hashRecord, strRecord, strWhy) == ReadResult::Found);
    {
        CDBBatch batch(*psidedbroot);
        BOOST_REQUIRE(StageEraseSideDBUndoRecord(batch, *psidedbroot, hashRecord) > 0);
        BOOST_REQUIRE(psidedbroot->WriteBatch(batch, true));
    }
    const std::string strCrash = AllSideDBBytes();
    std::shared_ptr<const CBlock> pblockP2;
    bool fConnected = true;
    BOOST_CHECK_NO_THROW(fConnected = MineOne(CScript() << OP_2, &pblockP2));
    BOOST_CHECK_MESSAGE(!fConnected, "P' connected although the side DBs could not roll back");
    BOOST_CHECK_MESSAGE(ShutdownRequested(), "the side DBs ahead with a record missing did not stop the node");
    ClearTestShutdownRequest();
    BOOST_CHECK_MESSAGE(AllSideDBBytes() == strCrash, "the side DBs moved although a record was missing");
    {
        CDBBatch batch(*psidedbroot);
        StageSideDBUndoRecordBytes(batch, *psidedbroot, hashRecord, strRecord);
        BOOST_REQUIRE(psidedbroot->WriteBatch(batch, true));
    }

    // (2) the fork at the coins' tip: P' on P rolls the side DBs back S -> P, then connects
    BOOST_REQUIRE_MESSAGE(Connect(pblockP2), "P' did not connect over the side DBs left ahead");
    CheckInStep("after P' (the roll-back to the tip)");
    {
        CValidationState state;
        LOCK(cs_main);
        BOOST_REQUIRE(InvalidateBlock(state, Params(), const_cast<CBlockIndex*>(chainActive.Tip())));
        BOOST_REQUIRE(chainActive.Tip() == pP);
    }
    BOOST_CHECK_MESSAGE(AllSideDBBytes() == strAtP, "the roll-back to P left the side DBs other than at P");
    CheckInStep("P' disconnected");

    // (3) the fork below the coins' tip (security 12-04): the side DBs ahead again, then P itself leaves the chain.
    // DisconnectBlock(P) skips the side undo (the marker is not at P), so the roll-back before Q' restores P too.
    for (int i = 0; i < 3; i++)
        BOOST_REQUIRE(MineOne(CScript() << OP_3));
    const CBlockIndex* pS2;
    {
        LOCK(cs_main);
        pS2 = chainActive.Tip();
    }
    LeaveSideDBsAhead(pS2->GetAncestor(pP->nHeight + 1));
    {
        CValidationState state;
        LOCK(cs_main);
        BOOST_REQUIRE(InvalidateBlock(state, Params(), const_cast<CBlockIndex*>(pP)));
        BOOST_REQUIRE(chainActive.Tip() == pQ);
    }
    BOOST_REQUIRE_MESSAGE(SharedMarker() == pS2->GetBlockHash(), "DisconnectBlock(P) undid the side DBs left ahead");
    BOOST_REQUIRE_MESSAGE(MineOne(CScript() << OP_2), "Q' did not connect over the side DBs left ahead past the fork");
    CheckInStep("after Q' (the roll-back past the coins' tip)");
    {
        CValidationState state;
        LOCK(cs_main);
        BOOST_REQUIRE(InvalidateBlock(state, Params(), const_cast<CBlockIndex*>(chainActive.Tip())));
        BOOST_REQUIRE(chainActive.Tip() == pQ);
    }
    BOOST_CHECK_MESSAGE(AllSideDBBytes() == strAtQ, "the roll-back to Q left the side DBs other than at Q");
    CheckInStep("Q' disconnected");
}

BOOST_AUTO_TEST_CASE(rf2_start_up_roll_back_is_bounded_by_the_depth)
{
    for (unsigned i = 0; i < K + 3; i++)
        BOOST_REQUIRE(MineOne());
    CheckInStep("before");
    const CBlockIndex* pTip;
    {
        LOCK(cs_main);
        pTip = chainActive.Tip();
    }

    // (a) the side DBs K + 1 blocks behind the coins: refused, nothing moves
    {
        const CBlockIndex* pBehind = pTip->GetAncestor(pTip->nHeight - (int)K - 1);
        BOOST_REQUIRE(WriteSharedSideDBMarker(*psidedbroot, pBehind->GetBlockHash()));
        BOOST_CHECK_MESSAGE(!FinishInterruptedSideDBDisconnect(Params()), "a roll-back deeper than the depth went ahead");
        LOCK(cs_main);
        BOOST_CHECK(chainActive.Tip() == pTip);
    }

    // (b) 2 blocks behind on the coins' chain: the coins roll back to the side DBs' block, then the chain reconnects
    {
        const CBlockIndex* pBehind = pTip->GetAncestor(pTip->nHeight - 2);
        BOOST_REQUIRE(WriteSharedSideDBMarker(*psidedbroot, pBehind->GetBlockHash()));
        BOOST_REQUIRE(FinishInterruptedSideDBDisconnect(Params()));
        {
            LOCK(cs_main);
            BOOST_CHECK(chainActive.Tip() == pBehind);
        }
        // the empty blocks' side effects are their markers and records alone, so the views follow the shared marker
        // back for the reconnect (a real crash leaves them there: one batch moves them all)
        std::string strError;
        const std::vector<std::string> vMarkers = ViewMarkers();
        CDBBatch batch(*psidedbroot);
        CDataStream ss(SER_DISK, CLIENT_VERSION);
        ss << pBehind->GetBlockHash();
        for (const std::string& strKey : vMarkers)
            batch.WriteSerialized(strKey, std::string(ss.begin(), ss.end()));
        BOOST_REQUIRE(psidedbroot->WriteBatch(batch, true));
        // one block at a time (the fixture skips one block's L1 checks per call): the tip held back while its parent
        // connects
        const CBlockIndex* pMid = pTip->pprev;
        {
            CValidationState state;
            LOCK(cs_main);
            BOOST_REQUIRE(InvalidateBlock(state, Params(), const_cast<CBlockIndex*>(pTip)));
        }
        BOOST_REQUIRE(Connect(BlockOf(pMid)));
        {
            LOCK(cs_main);
            ResetBlockFailureFlags(const_cast<CBlockIndex*>(pTip));
        }
        BOOST_REQUIRE(Connect(BlockOf(pTip)));
    }
    CheckInStep("after (b)");

    // (c) on another branch: the coins roll back to the fork with the side DBs' block
    {
        const CBlockIndex* pFork = pTip->GetAncestor(pTip->nHeight - 2);
        // a second branch from pFork (the old tip's two blocks invalidated, two new ones mined), then the old tip back
        {
            CValidationState state;
            LOCK(cs_main);
            BOOST_REQUIRE(InvalidateBlock(state, Params(), const_cast<CBlockIndex*>(pTip->GetAncestor(pFork->nHeight + 1))));
        }
        const CScript scriptBranch = CScript() << OP_2;
        BOOST_REQUIRE(MineOne(scriptBranch));
        BOOST_REQUIRE(MineOne(scriptBranch));
        BOOST_REQUIRE(MineOne(scriptBranch));
        {
            LOCK(cs_main);
            BOOST_REQUIRE(chainActive.FindFork(pTip) == pFork);
            BOOST_REQUIRE_EQUAL(chainActive.Height(), pFork->nHeight + 3);
        }
        CheckInStep("on the new branch");
        // The crash state: the side DBs on the old branch's tip, the coins on the new branch
        BOOST_REQUIRE(WriteSharedSideDBMarker(*psidedbroot, pTip->GetBlockHash()));
        BOOST_REQUIRE(FinishInterruptedSideDBDisconnect(Params()));
        LOCK(cs_main);
        BOOST_CHECK_MESSAGE(chainActive.Tip() == pFork, "the coins did not roll back to the fork (tip at height "
                            << chainActive.Height() << ", the fork at " << pFork->nHeight << ")");
    }
}

BOOST_AUTO_TEST_CASE(rf2_a_view_never_commits_by_itself)
{
    const auto key = std::make_pair('Q', uint32_t(7));
    uint32_t n = 0;

    // A view's own commit, reached through a CDBWrapper&: refused, nothing written.
    {
        CDBWrapper& w = *phousetree;
        CDBBatch batch(w);
        batch.Write(key, uint32_t(1));
        BOOST_CHECK_MESSAGE(!w.WriteBatch(batch, true), "a side DB view committed by itself");
        BOOST_CHECK(!phousetree->Read(key, n));
    }

    // A named write outside any block, while a block's batch is open: refused, nothing written.
    {
        SideDBBlockBatch blockBatch(*psidedbroot);
        CDBBatch batch(*phousetree);
        batch.Write(key, uint32_t(2));
        BOOST_CHECK_MESSAGE(!CommitSideDBOutsideBlock(*phousetree, batch, "rf2 test, inside a block's window", true),
                            "a write outside the block's batch went ahead while the block's batch was open");
        BOOST_CHECK(!phousetree->Read(key, n));
    }

    // Once the block's batch is gone: it commits, through the root, in the view's namespace only.
    {
        CDBBatch batch(*phousetree);
        batch.Write(key, uint32_t(3));
        BOOST_CHECK(CommitSideDBOutsideBlock(*phousetree, batch, "rf2 test, outside any block", true));
        BOOST_CHECK(phousetree->Read(key, n) && n == 3);
        BOOST_CHECK(!pbilltree->Read(key, n));
        BOOST_CHECK(!psidedbroot->Read(key, n));
        CDBBatch erase(*phousetree);
        erase.Erase(key);
        BOOST_CHECK(CommitSideDBOutsideBlock(*phousetree, erase, "rf2 test, outside any block", true));
        BOOST_CHECK(!phousetree->Read(key, n));
    }
    CheckInStep("after");
}

BOOST_AUTO_TEST_SUITE_END()
