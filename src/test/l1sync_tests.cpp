// Copyright (c) 2026 The FreeBank developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// The chain-work sync test (l1sync.cpp; gateway docs/freebank/CHAIN_WORK_DESIGN.md, security's six changes 12-04)

#include <l1sync.h>

#include <bmmcache.h>
#include <chain.h>
#include <test/test_bitcoin.h>
#include <tinyformat.h>
#include <utiltime.h>
#include <validation.h>

#include <memory>

#include <boost/test/unit_test.hpp>

BOOST_FIXTURE_TEST_SUITE(l1sync_tests, TestingSetup)

namespace {
L1SyncInputs FreshInputs(size_t nListTipPos)
{
    L1SyncInputs in;
    in.fListFresh = true;
    in.nListTipPos = nListTipPos;
    return in;
}

L1SyncCommitment Commitment(size_t nPos, L1SyncCommitment::Kind kind)
{
    L1SyncCommitment c;
    c.nL1Pos = nPos;
    c.kind = kind;
    return c;
}

/** Index entries made for one test and removed after it (cs_main held by the caller) */
struct FakeIndex {
    std::vector<uint256> vHash;
    ~FakeIndex()
    {
        LOCK(cs_main);
        for (const uint256& hash : vHash) {
            const auto it = mapBlockIndex.find(hash);
            if (it != mapBlockIndex.end()) {
                delete it->second;
                mapBlockIndex.erase(it);
            }
        }
    }
    CBlockIndex* Add(CBlockIndex* pprev, uint32_t nStatus, const uint256& hashMain = uint256())
    {
        AssertLockHeld(cs_main);
        uint256 hash;
        hash.SetHex(strprintf("%064x", 0xf00d0000 + vHash.size()));
        CBlockIndex* p = new CBlockIndex();
        p->pprev = pprev;
        p->nHeight = pprev->nHeight + 1;
        p->nStatus = nStatus;
        p->hashMainBlock = hashMain;
        const auto it = mapBlockIndex.emplace(hash, p).first;
        p->phashBlock = &it->first;
        vHash.push_back(hash);
        return p;
    }
};
} // namespace

BOOST_AUTO_TEST_CASE(classify_cases)
{
    L1SyncCounts counts;
    const int k = L1SYNC_UNKNOWN_WINDOW;

    // A quiet chain: nothing recorded after our tip's anchor
    BOOST_CHECK(ClassifyL1Sync(FreshInputs(100), k, counts) == L1SyncState::SYNCED);

    // A stale list never reads synced
    L1SyncInputs in = FreshInputs(100);
    in.fListFresh = false;
    BOOST_CHECK(ClassifyL1Sync(in, k, counts) == L1SyncState::CANT_TELL);

    // A header above our tip: behind
    in = FreshInputs(100);
    in.nHeadersAboveTip = 3;
    BOOST_CHECK(ClassifyL1Sync(in, k, counts) == L1SyncState::BEHIND);
    BOOST_CHECK_EQUAL(counts.nBlocksBehind, 3);

    // The JSON-RPC transport (regtest only) can't name commitments: the header test alone
    in = FreshInputs(100);
    in.fScanAvailable = false;
    in.vCommitment.push_back(Commitment(100, L1SyncCommitment::Kind::UNKNOWN));
    BOOST_CHECK(ClassifyL1Sync(in, k, counts) == L1SyncState::SYNCED);

    // Our tip's anchor off the list, or an L1 block unanswered: can't tell
    in = FreshInputs(100);
    in.fTipAnchorOnList = false;
    BOOST_CHECK(ClassifyL1Sync(in, k, counts) == L1SyncState::CANT_TELL);
    in = FreshInputs(100);
    in.fAnswered = false;
    BOOST_CHECK(ClassifyL1Sync(in, k, counts) == L1SyncState::CANT_TELL);

    // Case 2 in the window (the last k L1 blocks): a block on its way
    in = FreshInputs(100);
    in.vCommitment.push_back(Commitment(100 - k + 1, L1SyncCommitment::Kind::UNKNOWN));
    BOOST_CHECK(ClassifyL1Sync(in, k, counts) == L1SyncState::BEHIND);
    BOOST_CHECK_EQUAL(counts.nBidsPending, 1);
    BOOST_CHECK_EQUAL(counts.nUnknownOld, 0);

    // Case 2 just older than k: can't tell (security's rule), never behind and never synced
    in = FreshInputs(100);
    in.vCommitment.push_back(Commitment(100 - k, L1SyncCommitment::Kind::UNKNOWN));
    BOOST_CHECK(ClassifyL1Sync(in, k, counts) == L1SyncState::CANT_TELL);
    BOOST_CHECK_EQUAL(counts.nUnknownOld, 1);
    BOOST_CHECK_EQUAL(counts.nOldestUnknownPos, 100 - k);

    // An old unknown and an in-window one: behind (something is on its way)
    in.vCommitment.push_back(Commitment(100, L1SyncCommitment::Kind::UNKNOWN));
    BOOST_CHECK(ClassifyL1Sync(in, k, counts) == L1SyncState::BEHIND);

    // Case 1 (a header above our tip carries it): behind, at any age (k applies to case 2 only: change 5)
    in = FreshInputs(100);
    in.vCommitment.push_back(Commitment(10, L1SyncCommitment::Kind::HEADER_ABOVE_TIP));
    BOOST_CHECK(ClassifyL1Sync(in, k, counts) == L1SyncState::BEHIND);

    // Case 3 (held invalid) or a header not above our tip: never counts
    in = FreshInputs(100);
    in.vCommitment.push_back(Commitment(10, L1SyncCommitment::Kind::OTHER));
    in.vCommitment.push_back(Commitment(100, L1SyncCommitment::Kind::OTHER));
    BOOST_CHECK(ClassifyL1Sync(in, k, counts) == L1SyncState::SYNCED);
}

BOOST_AUTO_TEST_CASE(no_peer_input_makes_synced)
{
    // The construction rule: a peer can only add headers. Adding a header above our tip to any input turns the state
    // to behind or leaves it can't tell; it never turns anything into synced.
    L1SyncCounts counts;
    std::vector<L1SyncInputs> vIn;
    vIn.push_back(FreshInputs(50));
    L1SyncInputs in = FreshInputs(50);
    in.fListFresh = false;
    vIn.push_back(in);
    in = FreshInputs(50);
    in.vCommitment.push_back(Commitment(1, L1SyncCommitment::Kind::UNKNOWN));
    vIn.push_back(in);
    in = FreshInputs(50);
    in.fAnswered = false;
    vIn.push_back(in);
    for (L1SyncInputs x : vIn) {
        x.nHeadersAboveTip = 1;
        BOOST_CHECK(ClassifyL1Sync(x, L1SYNC_UNKNOWN_WINDOW, counts) != L1SyncState::SYNCED);
    }
}

BOOST_AUTO_TEST_CASE(older_result_never_replaces_newer_and_never_latches)
{
    ResetL1SyncForTests();
    const CBlockIndex* pTip = nullptr;
    {
        LOCK(cs_main);
        pTip = chainActive.Tip();
    }
    BOOST_REQUIRE(pTip);

    // Security's change 4: a result computed from older inputs (a lower sequence) is dropped
    L1SyncResult rNew;
    rNew.nSeq = 10;
    rNew.state = L1SyncState::BEHIND;
    rNew.hashTip = pTip->GetBlockHash();
    rNew.nComputedMs = GetTimeMillis();
    BOOST_CHECK(StoreL1SyncResult(rNew));
    L1SyncResult rOld = rNew;
    rOld.nSeq = 9;
    rOld.state = L1SyncState::SYNCED;
    BOOST_CHECK(!StoreL1SyncResult(rOld));
    L1SyncResult r;
    BOOST_REQUIRE(GetL1SyncResult(r));
    BOOST_CHECK(r.state == L1SyncState::BEHIND);
    BOOST_CHECK(!L1SyncAllowsIBDExit(pTip));

    // Synced, but for another tip: no exit (the latch is permanent)
    L1SyncResult rOther = rNew;
    rOther.nSeq = 11;
    rOther.state = L1SyncState::SYNCED;
    rOther.hashTip = uint256S("01");
    BOOST_CHECK(StoreL1SyncResult(rOther));
    BOOST_CHECK(!L1SyncAllowsIBDExit(pTip));

    // Synced for this tip, but stale: reads can't tell, no exit
    L1SyncResult rStale = rNew;
    rStale.nSeq = 12;
    rStale.state = L1SyncState::SYNCED;
    rStale.nComputedMs = GetTimeMillis() - L1SYNC_MAX_AGE_MS - 1000;
    BOOST_CHECK(StoreL1SyncResult(rStale));
    BOOST_REQUIRE(GetL1SyncResult(r));
    BOOST_CHECK(r.state == L1SyncState::CANT_TELL);
    BOOST_CHECK(!L1SyncAllowsIBDExit(pTip));

    // Synced, fresh, for this tip: the exit
    L1SyncResult rOk = rNew;
    rOk.nSeq = 13;
    rOk.state = L1SyncState::SYNCED;
    BOOST_CHECK(StoreL1SyncResult(rOk));
    BOOST_CHECK(L1SyncAllowsIBDExit(pTip));
    ResetL1SyncForTests();
}

BOOST_AUTO_TEST_CASE(higher_failed_branch_does_not_hide_a_valid_header)
{
    // Security's change 1: the best-header pointer on a higher FAILED branch must not hide a lower valid header that
    // is still above our tip
    FakeIndex fake;
    LOCK(cs_main);
    CBlockIndex* pTip = chainActive.Tip();
    CBlockIndex* const pSavedBest = pindexBestHeader;

    CBlockIndex* pValid = fake.Add(pTip, BLOCK_VALID_TREE);          // tip + 1, valid, no data
    CBlockIndex* pBad = fake.Add(pTip, BLOCK_VALID_TREE | BLOCK_FAILED_VALID);
    CBlockIndex* pBad2 = fake.Add(pBad, BLOCK_VALID_TREE | BLOCK_FAILED_CHILD);
    CBlockIndex* pBad3 = fake.Add(pBad2, BLOCK_VALID_TREE | BLOCK_FAILED_CHILD);
    pindexBestHeader = pBad3;
    BOOST_CHECK(!L1SyncCountsAsValid(pBad3));
    BOOST_CHECK(L1SyncCountsAsValid(pValid));
    BOOST_CHECK_EQUAL(L1SyncValidHeadersAboveTip(pTip), 1);

    // With no valid header above our tip, only the failed branch: none
    pValid->nStatus |= BLOCK_FAILED_VALID;
    BOOST_CHECK_EQUAL(L1SyncValidHeadersAboveTip(pTip), 0);

    // The cheap test: a valid best header answers without the walk
    pindexBestHeader = pBad;
    pBad->nStatus = BLOCK_VALID_TREE;
    pBad2->nStatus = BLOCK_VALID_TREE;
    pBad3->nStatus = BLOCK_VALID_TREE;
    pindexBestHeader = pBad3;
    BOOST_CHECK_EQUAL(L1SyncValidHeadersAboveTip(pTip), 3);

    pindexBestHeader = pSavedBest;
}

BOOST_AUTO_TEST_CASE(orphaned_l1_mark_with_its_anchor_back_counts)
{
    // Security's change 2: a block marked only because its L1 anchor was orphaned, while that anchor is on our list
    // again (a missed NX-46-class clear), counts as a header above our tip; with its anchor off the list, or with a
    // verdict of its own, it doesn't
    FakeIndex fake;
    const uint256 hashAnchor = uint256S("a1");
    bmmCache.ResetMainBlockCache();
    LOCK(cs_main);
    CBlockIndex* pTip = chainActive.Tip();
    CBlockIndex* const pSavedBest = pindexBestHeader;

    CBlockIndex* pT = fake.Add(pTip, BLOCK_VALID_TREE | BLOCK_FAILED_VALID | BLOCK_FAILED_ORPHAN_L1, hashAnchor);
    CBlockIndex* pChild = fake.Add(pT, BLOCK_VALID_TREE | BLOCK_FAILED_CHILD);
    pindexBestHeader = pChild;

    // Anchor not on the list: the mark stands
    BOOST_CHECK(!L1SyncCountsAsValid(pChild));
    BOOST_CHECK_EQUAL(L1SyncValidHeadersAboveTip(pTip), 0);

    // Anchor back on the list: counts (behind)
    bmmCache.CacheMainBlockHash(hashAnchor);
    BOOST_CHECK(L1SyncCountsAsValid(pT));
    BOOST_CHECK(L1SyncCountsAsValid(pChild));
    BOOST_CHECK_EQUAL(L1SyncValidHeadersAboveTip(pTip), 2);

    // A verdict of its own on the way down: doesn't count
    pChild->nStatus = BLOCK_VALID_TREE | BLOCK_FAILED_VALID;
    BOOST_CHECK(!L1SyncCountsAsValid(pChild));
    BOOST_CHECK_EQUAL(L1SyncValidHeadersAboveTip(pTip), 1);

    pindexBestHeader = pSavedBest;
    bmmCache.ResetMainBlockCache();
}

BOOST_AUTO_TEST_SUITE_END()
