// Copyright (c) 2026 The FreeBank developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_L1SYNC_H
#define BITCOIN_L1SYNC_H

#include <uint256.h>

#include <stdint.h>
#include <string>
#include <vector>

class CBlockIndex;

/** The chain-work sync test (gateway docs/freebank/CHAIN_WORK_DESIGN.md; CR1-14 and the app's status).
 *
 *  Every FreeBank block is committed on the L1: its bid's L1 block carries BMMCommitment(header), at most one per L1
 *  block, and anchors rise strictly along a chain. So the L1 blocks after our tip's anchor record every block built
 *  since, on any branch. The test reads only our own inputs (the L1 list, the enforcer's answers, our block index):
 *  NOTHING A PEER SAYS CAN MAKE IT READ SYNCED. Peers can only add headers, which push it toward behind. */

enum class L1SyncState { SYNCED, BEHIND, CANT_TELL };

/** A slot-130 commitment in an L1 block after our tip's anchor, matched against our block index. */
struct L1SyncCommitment {
    enum class Kind {
        UNKNOWN,          //!< case 2: no header we hold carries it (a block on its way, or one nobody has shown us)
        HEADER_ABOVE_TIP, //!< case 1: a header higher than our tip, on a branch with no failed block
        OTHER,            //!< case 3 (a block held invalid) or a header not above our tip: never counts
    };
    size_t nL1Pos = 0;    //!< its L1 block's position in our list
    Kind kind = Kind::UNKNOWN;
};

struct L1SyncInputs {
    bool fListFresh = false;        //!< our L1 list was brought to the L1's tip recently (the refresh just made)
    bool fScanAvailable = true;     //!< false on the JSON-RPC transport (regtest only): it can't name an L1 block's
                                    //!< commitment, so the header test alone decides
    bool fTipAnchorOnList = true;   //!< our tip's anchor is on our list (else the scan has no start)
    bool fAnswered = true;          //!< the L1 answered for every L1 block after our tip's anchor
    int nHeadersAboveTip = 0;       //!< blocks a valid branch holds above our tip (security's change 1 and 2)
    size_t nListTipPos = 0;         //!< the list tip's position
    std::vector<L1SyncCommitment> vCommitment;
};

struct L1SyncCounts {
    int nBlocksBehind = 0;          //!< blocks exist that we lack: headers above our tip plus case-1 commitments
    int nBidsPending = 0;           //!< case 2 within the last k L1 blocks: a block on its way
    int nUnknownOld = 0;            //!< case 2 older than k: can't tell
    int64_t nOldestUnknownPos = -1; //!< the oldest of those, by list position
};

//! The window for case 2: an unknown commitment counts as "a block on its way" within the last k L1 blocks
//! (security 12-04: about an hour of L1, generous for a block to arrive after its bid)
static const int L1SYNC_UNKNOWN_WINDOW = 6;
//! The state a reader sees reads "can't tell" when it was computed longer ago than this (the timer refreshes every
//! 30 s; a stuck thread or a long-failing refresh never leaves an old "synced" standing)
static const int64_t L1SYNC_MAX_AGE_MS = 90 * 1000;
//! How often the sync thread refreshes the L1 list on its own (an isolated node gets no headers, blocks or tip changes)
static const int64_t L1SYNC_TIMER_MS = 30 * 1000;

/** The classification from fixed inputs (pure; the unit tests drive it directly). Order: a stale list, an unanswered
 *  L1 block or a tip anchor off the list is can't tell; then a header or case-1 commitment above our tip, or an
 *  in-window case-2 commitment, is behind; then an old case-2 commitment is can't tell; else synced. */
L1SyncState ClassifyL1Sync(const L1SyncInputs& in, int nWindow, L1SyncCounts& counts);

/** The stored result. */
struct L1SyncResult {
    L1SyncState state = L1SyncState::CANT_TELL;
    std::string strReason;          //!< why, in a few words
    uint256 hashTip;                //!< the tip the result was computed for
    uint256 hashListTip;            //!< the L1 list tip it read
    int64_t nComputedMs = 0;        //!< when (GetTimeMillis); 0 = never
    uint64_t nSeq = 0;              //!< a result with a lower sequence never replaces a higher one
    L1SyncCounts counts;
    int64_t nTipAnchorDepth = -1;   //!< L1 blocks after our tip's anchor (-1: unknown)
    int64_t nTipTime = 0;           //!< our tip's time (an anchor's L1 block time)
};

/** Store r unless a newer result (a higher nSeq) is already stored (security's change 4). True when stored. */
bool StoreL1SyncResult(const L1SyncResult& r);
/** The stored result. A result older than L1SYNC_MAX_AGE_MS reads can't tell ("stale"). False before the first. */
bool GetL1SyncResult(L1SyncResult& r);
/** IsInitialBlockDownload's exit (cs_main held): the stored result reads synced, is fresh, and was computed for this
 *  very tip (the latch is permanent, so a stale result must never flip it). */
bool L1SyncAllowsIBDExit(const CBlockIndex* pindexTip);
/** False until the sync thread has started (the unit-test harness never starts it: IsInitialBlockDownload keeps the
 *  old tip-age rule there). */
bool L1SyncTracking();
/** Set early in init (before blocks load), so the IBD latch never falls back to the tip-age rule on a real node. */
void L1SyncStartTracking();
/** cs_main held: the header is on a branch with no failed block, an orphaned-L1-only mark whose anchor is back on our
 *  list not counting as failed (security's changes 1 and 2). */
bool L1SyncCountsAsValid(const CBlockIndex* pindex);
/** cs_main held: how far a header on a valid branch reaches above our tip (0: none). */
int L1SyncValidHeadersAboveTip(const CBlockIndex* pindexTip);
/** Ask the sync thread to recompute now (after a tip change or an L1 list refresh). Cheap; any thread. */
void L1SyncNotify();
/** Compute the state now and store it (the sync thread; tests). fRefreshOk: the L1 list refresh just made worked. */
void ComputeL1SyncState(bool fRefreshOk);
/** The sync thread: every L1SYNC_TIMER_MS it refreshes the L1 list (and the reorg and flip-back handling with it),
 *  connects a won bid of ours (the producer's last block), then recomputes; on a notify it recomputes. A dedicated
 *  thread, never a CScheduler task: HandleL1ListRefresh can reach ActivateBestChain, which waits on the
 *  validation-interface queue, and that queue runs on the scheduler's one thread. */
void ThreadL1Sync();
/** True on the sync thread (ThreadL1Sync), for the log: testing's deadlock gate shows ActivateBestChain waited for
 *  the validation queue there (security's condition, 12-04). */
bool L1SyncOnThisThread();
/** For tests: forget the stored result and the tracking flag. */
void ResetL1SyncForTests();

std::string L1SyncStateName(L1SyncState state);

#endif // BITCOIN_L1SYNC_H
