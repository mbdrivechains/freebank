// Copyright (c) 2026 The FreeBank developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <l1sync.h>

#include <bmmcache.h>
#include <chain.h>
#include <l1client.h>
#include <sync.h>
#include <util.h>
#include <utiltime.h>
#include <validation.h>

#include <atomic>
#include <map>
#include <mutex>

#include <boost/thread.hpp>

// The timer's L1 refresh and the producer's won-bid step (rpc/misc.cpp, beside the BMM RPCs' mutex)
bool BMMTimerTick();

namespace {
std::mutex g_csL1Sync;               //!< a leaf lock: guards g_l1sync and g_fHaveL1Sync
L1SyncResult g_l1sync;
bool g_fHaveL1Sync = false;
std::atomic<uint64_t> g_nL1SyncSeq{0};
std::atomic<bool> g_fL1SyncTracking{false};
std::atomic<bool> g_fL1SyncWake{false};
std::atomic<int> g_nLoggedState{-1};
} // namespace

std::string L1SyncStateName(L1SyncState state)
{
    switch (state) {
    case L1SyncState::SYNCED: return "synced";
    case L1SyncState::BEHIND: return "behind";
    case L1SyncState::CANT_TELL: return "cant_tell";
    }
    return "cant_tell";
}

L1SyncState ClassifyL1Sync(const L1SyncInputs& in, int nWindow, L1SyncCounts& counts)
{
    counts = L1SyncCounts();
    counts.nBlocksBehind = std::max(0, in.nHeadersAboveTip);
    if (!in.fListFresh)
        return L1SyncState::CANT_TELL;
    if (in.nHeadersAboveTip > 0)
        return L1SyncState::BEHIND;
    if (!in.fScanAvailable)
        return L1SyncState::SYNCED;
    if (!in.fTipAnchorOnList || !in.fAnswered)
        return L1SyncState::CANT_TELL;
    for (const L1SyncCommitment& c : in.vCommitment) {
        switch (c.kind) {
        case L1SyncCommitment::Kind::HEADER_ABOVE_TIP:
            counts.nBlocksBehind++;
            break;
        case L1SyncCommitment::Kind::UNKNOWN:
            // k applies to case 2 only (security's change 5)
            if (c.nL1Pos + (size_t)std::max(0, nWindow) > in.nListTipPos) {
                counts.nBidsPending++;
            } else {
                counts.nUnknownOld++;
                if (counts.nOldestUnknownPos < 0 || (int64_t)c.nL1Pos < counts.nOldestUnknownPos)
                    counts.nOldestUnknownPos = c.nL1Pos;
            }
            break;
        case L1SyncCommitment::Kind::OTHER:
            break;
        }
    }
    if (counts.nBlocksBehind > 0 || counts.nBidsPending > 0)
        return L1SyncState::BEHIND;
    if (counts.nUnknownOld > 0)
        return L1SyncState::CANT_TELL;
    return L1SyncState::SYNCED;
}

bool StoreL1SyncResult(const L1SyncResult& r)
{
    std::lock_guard<std::mutex> lock(g_csL1Sync);
    // An older computation (lower sequence) never replaces a newer one (security's change 4)
    if (g_fHaveL1Sync && r.nSeq < g_l1sync.nSeq)
        return false;
    g_l1sync = r;
    g_fHaveL1Sync = true;
    return true;
}

bool GetL1SyncResult(L1SyncResult& r)
{
    std::lock_guard<std::mutex> lock(g_csL1Sync);
    if (!g_fHaveL1Sync)
        return false;
    r = g_l1sync;
    const int64_t nAge = GetTimeMillis() - r.nComputedMs;
    if (nAge < 0 || nAge > L1SYNC_MAX_AGE_MS) {
        r.state = L1SyncState::CANT_TELL;
        r.strReason = "the last check is stale";
    }
    return true;
}

bool L1SyncAllowsIBDExit(const CBlockIndex* pindexTip)
{
    if (!pindexTip)
        return false;
    L1SyncResult r;
    if (!GetL1SyncResult(r))
        return false;
    return r.state == L1SyncState::SYNCED && r.hashTip == pindexTip->GetBlockHash();
}

bool L1SyncTracking()
{
    return g_fL1SyncTracking.load();
}

void L1SyncStartTracking()
{
    g_fL1SyncTracking = true;
}

void L1SyncNotify()
{
    g_fL1SyncWake = true;
}

void ResetL1SyncForTests()
{
    std::lock_guard<std::mutex> lock(g_csL1Sync);
    g_l1sync = L1SyncResult();
    g_fHaveL1Sync = false;
    g_fL1SyncTracking = false;
    g_nLoggedState = -1;
}

bool L1SyncCountsAsValid(const CBlockIndex* pindex)
{
    AssertLockHeld(cs_main);
    // A header is on "a branch with no failed block" when no block on its way down to the first unfailed ancestor
    // carries a verdict of its own (FAILED_CHILD alone is inherited, not a verdict). A mark made only because the
    // block's L1 anchor was orphaned, while that anchor is on our list again (a missed NX-46-class clear), is no
    // verdict either (security's change 2).
    for (const CBlockIndex* p = pindex; p != nullptr && (p->nStatus & BLOCK_FAILED_MASK); p = p->pprev) {
        if (!(p->nStatus & BLOCK_FAILED_VALID))
            continue;
        const bool fOrphanOnlyAndBack = (p->nStatus & BLOCK_FAILED_ORPHAN_L1) && !p->hashMainBlock.IsNull() &&
                                        bmmCache.HaveMainBlock(p->hashMainBlock);
        if (!fOrphanOnlyAndBack)
            return false;
    }
    return true;
}

int L1SyncValidHeadersAboveTip(const CBlockIndex* pindexTip)
{
    AssertLockHeld(cs_main);
    if (!pindexTip)
        return 0;
    // The cheap test first: during a catch-up the best header is higher and valid, and no walk runs (change 3)
    if (pindexBestHeader && pindexBestHeader->nHeight > pindexTip->nHeight && L1SyncCountsAsValid(pindexBestHeader))
        return pindexBestHeader->nHeight - pindexTip->nHeight;
    // Not pindexBestHeader's chain alone: a higher failed branch would hide real headers (security's change 1)
    int nMax = pindexTip->nHeight;
    for (const auto& item : mapBlockIndex) {
        const CBlockIndex* p = item.second;
        if (p->nHeight > nMax && L1SyncCountsAsValid(p))
            nMax = p->nHeight;
    }
    return nMax - pindexTip->nHeight;
}

static void StoreAndLog(L1SyncResult& r, L1SyncInputs& in)
{
    r.state = ClassifyL1Sync(in, L1SYNC_UNKNOWN_WINDOW, r.counts);
    if (r.strReason.empty()) {
        if (r.state == L1SyncState::SYNCED)
            r.strReason = in.fScanAvailable ? "no FreeBank block recorded on the L1 after our tip" :
                                              "no header above our tip (this L1 transport can't name commitments)";
        else if (!in.fListFresh)
            r.strReason = "our L1 list is not fresh";
        else if (r.counts.nBlocksBehind > 0)
            r.strReason = "blocks exist that we lack";
        else if (r.counts.nBidsPending > 0)
            r.strReason = "a block is on its way";
        else if (!in.fTipAnchorOnList)
            r.strReason = "our tip's L1 anchor is not on our L1 list";
        else if (!in.fAnswered)
            r.strReason = "the L1 did not answer";
        else
            r.strReason = "a FreeBank block was bid for on the L1 but nobody has shown it to us";
    }
    r.nComputedMs = GetTimeMillis();
    if (!StoreL1SyncResult(r))
        return;
    const int nState = (int)r.state;
    if (g_nLoggedState.exchange(nState) != nState)
        LogPrintf("L1 sync: %s (%s; tip %s, L1 list tip %s)\n", L1SyncStateName(r.state), r.strReason,
                  r.hashTip.ToString(), r.hashListTip.ToString());
}

void ComputeL1SyncState(bool fRefreshOk)
{
    L1SyncResult r;
    r.nSeq = ++g_nL1SyncSeq;   // taken before any input is read: a later start wins (change 4)
    L1SyncInputs in;
    in.fListFresh = fRefreshOk && MainBlockCacheAtTipWithinMs(L1SYNC_MAX_AGE_MS);
    r.hashListTip = bmmCache.GetLastMainBlockHash();

    uint256 hashTipAnchor;
    int nTipHeight = 0;
    {
        LOCK(cs_main);
        const CBlockIndex* pTip = chainActive.Tip();
        if (fImporting || fReindex || !pTip) {
            r.strReason = pTip ? "importing or reindexing blocks" : "no chain yet";
            in.fListFresh = false;
            if (pTip)
                r.hashTip = pTip->GetBlockHash();
            StoreAndLog(r, in);
            return;
        }
        r.hashTip = pTip->GetBlockHash();
        r.nTipTime = pTip->GetBlockTime();
        nTipHeight = pTip->nHeight;
        hashTipAnchor = pTip->hashMainBlock;
        in.nHeadersAboveTip = L1SyncValidHeadersAboveTip(pTip);
    }
    if (in.nHeadersAboveTip > 0 || !in.fListFresh) {   // behind (or can't tell) without a scan
        StoreAndLog(r, in);
        return;
    }
    in.fScanAvailable = GetL1Transport() == L1Transport::ENFORCER;
    if (!in.fScanAvailable) {
        StoreAndLog(r, in);
        return;
    }
    if (L1AnswersHeld()) {
        in.fAnswered = false;
        StoreAndLog(r, in);
        return;
    }

    std::vector<std::pair<size_t, uint256>> vAfter;
    size_t nListTipPos = 0;
    if (!bmmCache.GetMainBlocksAfter(hashTipAnchor, vAfter, nListTipPos)) {
        in.fTipAnchorOnList = false;
        StoreAndLog(r, in);
        return;
    }
    in.nListTipPos = nListTipPos;
    r.nTipAnchorDepth = hashTipAnchor.IsNull() ? -1 : (int64_t)vAfter.size();

    // What each L1 block after our tip's anchor carries for slot 130: the kept answers first, then the enforcer
    // (ReadBmmCommitment reads ahead in batches of BMM_AHEAD_BATCH), outside cs_main
    std::map<uint256, std::pair<size_t, uint256>> mapCommitted;   // L1 block -> (its position, the h* it carries)
    for (const auto& entry : vAfter) {
        bool fCommitted = false;
        uint256 hashCommitment;
        if (!bmmCache.GetMainBlockCommitment(entry.second, fCommitted, hashCommitment)) {
            const L1Client::Commitment answer = GetL1Client().ReadBmmCommitment(entry.second, hashCommitment);
            if (answer == L1Client::Commitment::COMMITTED) {
                fCommitted = true;
                bmmCache.CacheMainBlockCommitment(entry.second, true, hashCommitment);
            } else if (answer == L1Client::Commitment::NONE) {
                bmmCache.CacheMainBlockCommitment(entry.second, false, uint256());
            } else {
                in.fAnswered = false;
                StoreAndLog(r, in);
                return;
            }
        }
        if (fCommitted)
            mapCommitted[entry.second] = std::make_pair(entry.first, hashCommitment);
    }

    // Match each commitment against the headers anchored in its L1 block (one walk of the index, under cs_main)
    {
        LOCK(cs_main);
        const CBlockIndex* pTip = chainActive.Tip();
        if (!pTip || pTip->GetBlockHash() != r.hashTip) {
            L1SyncNotify();   // the tip moved while the L1 answered: compute again for the new tip
            return;
        }
        in.nHeadersAboveTip = L1SyncValidHeadersAboveTip(pTip);
        if (!mapCommitted.empty()) {
            std::map<uint256, std::vector<const CBlockIndex*>> mapAnchored;
            for (const auto& item : mapBlockIndex) {
                const CBlockIndex* p = item.second;
                if (!p->hashMainBlock.IsNull() && mapCommitted.count(p->hashMainBlock))
                    mapAnchored[p->hashMainBlock].push_back(p);
            }
            for (const auto& c : mapCommitted) {
                L1SyncCommitment sc;
                sc.nL1Pos = c.second.first;
                sc.kind = L1SyncCommitment::Kind::UNKNOWN;
                const auto it = mapAnchored.find(c.first);
                if (it != mapAnchored.end()) {
                    for (const CBlockIndex* p : it->second) {
                        if (BMMCommitment(p->GetBlockHeader()) != c.second.second)
                            continue;
                        sc.kind = p->nHeight > nTipHeight && L1SyncCountsAsValid(p) ?
                                      L1SyncCommitment::Kind::HEADER_ABOVE_TIP : L1SyncCommitment::Kind::OTHER;
                        break;
                    }
                }
                in.vCommitment.push_back(sc);
            }
        }
    }
    StoreAndLog(r, in);
}

static std::mutex g_mutexL1SyncThread;
static boost::thread::id g_idL1SyncThread;   // set once, at the thread's start

bool L1SyncOnThisThread()
{
    std::lock_guard<std::mutex> lock(g_mutexL1SyncThread);
    return g_idL1SyncThread != boost::thread::id() && g_idL1SyncThread == boost::this_thread::get_id();
}

void ThreadL1Sync()
{
    RenameThread("freebank-l1sync");
    {
        std::lock_guard<std::mutex> lock(g_mutexL1SyncThread);
        g_idL1SyncThread = boost::this_thread::get_id();
    }
    L1SyncStartTracking();
    int64_t nLastTimerMs = 0;
    bool fLastRefreshOk = false;
    bool fTickHeldByImport = false;   // the last tick found the import (or a reindex) running and did nothing
    while (true) {
        boost::this_thread::interruption_point();
        const int64_t nNow = GetTimeMillis();
        const bool fImport = fImporting || fReindex;
        // A tick the import held runs again as soon as the import ends, not a whole timer period later. At startup the
        // first tick races the import thread; losing it kept a restarted node in IBD (bids refused) with its won block
        // unconnected for up to 30 s (nightly CI 12-13: the random-ops harness's restart check, the quiet-chain gate's leg 3).
        const bool fTimer = nNow - nLastTimerMs >= L1SYNC_TIMER_MS || nNow < nLastTimerMs || (fTickHeldByImport && !fImport);
        const bool fWake = g_fL1SyncWake.exchange(false);
        if (fTimer) {
            nLastTimerMs = nNow;
            fTickHeldByImport = fImport;
            fLastRefreshOk = BMMTimerTick();
        }
        if (fTimer || fWake)
            ComputeL1SyncState(fLastRefreshOk || MainBlockCacheAtTipWithinMs(L1SYNC_MAX_AGE_MS));
        MilliSleep(250);
    }
}
