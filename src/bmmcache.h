#ifndef BITCOIN_BMMCACHE_H
#define BITCOIN_BMMCACHE_H

#include "uint256.h"

#include <deque>
#include <map>
#include <mutex>
#include <set>
#include <vector>

class CBlock;

struct MainBlockIndex
{
    size_t index;
    uint256 hash;
};

class CBlockHeader;

/** fbrules: the rules program's eCash list (null in the node). The program holds E, the block that committed to the block it judges, and
 *  what it has asked about. Every reader of the list comes here instead: a block it doesn't hold is asked for, never taken as absent (C3). */
struct ProofsL1List {
    virtual size_t Count() = 0;                                                  // the list's size: E's height + 1
    virtual bool Pos(const uint256& hash, size_t& nPos, const char* who) = 0;    // its height, if on eCash at or below E
    virtual uint256 At(size_t nPos, const char* who) = 0;                        // the hash at a height up to E
    [[noreturn]] virtual void Unsupported(const char* who) = 0;                  // a reader the program doesn't serve: CANTTELL
};
extern ProofsL1List* g_pProofsL1;

/** The hash a FreeBank block's BMM bid carries on the L1 (h*, the M8 "critical hash"), at every height - a tagged
 *  hash of the network (genesis hash) and nVersion, hashPrevBlock, hashMerkleRoot and hashWithdrawalBundle. The L1
 *  block E the bid lands in fixes the two fields left out (hashMainchainBlock = E, nTime pinned to E's), so one paid
 *  bid admits one header. (A hash of hashMerkleRoot alone would let one bid admit any number of headers that vary the
 *  other fields.) */
uint256 BMMCommitment(const CBlockHeader& header);

class BMMCache
{
public:
    BMMCache();

    bool StoreBMMBlock(const CBlock& block);

    bool GetBMMBlock(const uint256& hashCommitment, CBlock& block);   // keyed by BMMCommitment

    std::vector<CBlock> GetBMMBlockCache() const;

    std::vector<uint256> GetBroadcastedWithdrawalBundleCache() const;

    std::vector<uint256> GetMainBlockHashCache() const;

    std::vector<uint256> GetRecentMainBlockHashes() const;

    // Up to n of the newest cached mainchain block hashes, oldest first
    std::vector<uint256> GetLastMainBlockHashes(size_t n) const;

    // The cached mainchain block whose parent is hashBlock (null if
    // hashBlock is not cached or is the cached tip)
    uint256 GetMainChildBlockHash(const uint256& hashBlock) const;

    void ClearBMMBlocks();

    void StoreBroadcastedWithdrawalBundle(const uint256& hashWithdrawalBundle);

    void StorePrevBlockBMMCreated(const uint256& hashPrevBlock);

    bool HaveBroadcastedWithdrawalBundle(const uint256& hashWithdrawalBundle) const;

    // A bundle undone by a reorg is sent again once re-created
    void ForgetBroadcastedWithdrawalBundle(const uint256& hashWithdrawalBundle);

    // Check if we already verified BMM for this sidechain block
    bool HaveVerifiedBMM(const uint256& hashBlock) const;

    // Cache that we verified BMM for this sidechain block
    void CacheVerifiedBMM(const uint256& hashBlock);

    // The header time of an L1 block, by hash (it never changes
    // for a hash). Memory only; cleared when it reaches MAX_MAIN_BLOCK_TIMES.
    bool GetMainBlockTime(const uint256& hashMainBlock, uint32_t& nTime) const;
    void CacheMainBlockTime(const uint256& hashMainBlock, uint32_t nTime);

    // (L1 block, h*) pairs the L1 confirmed carry the bid. A fact
    // about the L1 block's contents, so copies of a header (same pair, another
    // parent) cost no L1 call. Memory only; cleared at MAX_MAIN_BLOCK_TIMES.
    bool HaveBmmPair(const uint256& hashMainBlock, const uint256& hashBMM) const;
    void CacheBmmPair(const uint256& hashMainBlock, const uint256& hashBMM);
    /** An L1 block carries at most one slot-130 commitment, and its content never
     *  changes. The first DEFINITE answer for E (its h*, or none) is kept; then any header naming E is answered here,
     *  with no L1 call: YES only for E's own h*. Never filled from a "can't tell". Memory only, never written to
     *  disk: a wrong answer from a faulty enforcer goes at the next restart. */
    void CacheMainBlockCommitment(const uint256& hashMainBlock, bool fCommitted, const uint256& hashCommitment);
    bool GetMainBlockCommitmentAnswer(const uint256& hashMainBlock, const uint256& hashBMM, bool& fYes) const;
    /** E's kept definite answer itself (the chain-work sync test reads what E carries, not a yes/no for one h*). */
    bool GetMainBlockCommitment(const uint256& hashMainBlock, bool& fCommitted, uint256& hashCommitment) const;

    // Check if we already verified deposit
    bool HaveVerifiedDeposit(const uint256& txid) const;

    // Cache that we verified a deposit with the mainchain
    void CacheVerifiedDeposit(const uint256& txid);

    std::vector<uint256> GetVerifiedBMMCache() const;

    std::vector<uint256> GetVerifiedDepositCache() const;

    void CacheMainBlockHash(const uint256& hash);

    void CacheMainBlockHash(const std::vector<uint256>& vHash);

    bool UpdateMainBlockCache(std::deque<uint256>& deqHashNew, bool& fReorg, std::vector<uint256>& vOrphan);

    uint256 GetLastMainBlockHash() const;

    uint256 GetMainPrevBlockHash(const uint256& hashBlock) const;

    int GetCachedBlockCount() const;

    int GetMainchainBlockHeight(const uint256& hash) const;

    // GetMainchainBlockHeight of two blocks, read under ONE lock (PB1-11): -1 for a block not in the list. Two
    // separate calls can straddle a list refresh and pair positions from two different lists.
    void GetMainchainBlockHeights(const uint256& hashA, const uint256& hashB, int& nA, int& nB) const;

    // Positions of two blocks in the list, read under ONE lock (the
    // list changes under refreshbmm between separate calls). False unless both
    // are in the list.
    bool GetMainBlockPositions(const uint256& hashA, const uint256& hashB, size_t& nA, size_t& nB) const;

    bool HaveMainBlock(const uint256& hash) const;

    bool HaveBMMRequestForPrevBlock(const uint256& hashPrevBlock) const;
    // The L1 tips bid on (saved with the bid blocks at a clean stop, bmmbids.dat, so a restart neither loses a won
    // block nor bids a second time on the same tip)
    std::vector<uint256> GetPrevBlocksBMMCreated() const;

    // A bid on L1 tip hashPrevBlock refused by the L1's own node as a conflict with another bid from the same wallet
    // (L1Client::LastBMMRequestConflicted): RefreshBMM resends the same block's bid on the next call, at most
    // MAX_BID_RESENDS times per tip. Cleared with the bid blocks (a new tip) or by ClearBidResend.
    static const int MAX_BID_RESENDS = 6;
    void MarkBidResend(const uint256& hashPrevBlock, const uint256& hashMerkleRoot);
    bool GetBidResend(const uint256& hashPrevBlock, uint256& hashMerkleRoot) const;
    void ClearBidResend();

    void AddCheckedMainBlock(const uint256& hashBlock);

    bool MainBlockChecked(const uint256& hashMainBlock) const;

    void ResetMainBlockCache();

    // Replace the whole main block cache (hashes oldest first, from
    // the genesis block) in one step under the cache mutex
    void ReplaceMainBlockCache(const std::deque<uint256>& deqHash);

    // The n cached main block hashes from height nHeight up
    bool GetMainBlockHashesFrom(int nHeight, size_t n, std::vector<uint256>& vHash) const;

    // The chain-work sync test (l1sync.cpp), under one lock: the list's blocks after hashFrom up to the list's tip,
    // oldest first, with each one's list position and the tip's position. A null hashFrom (a tip with no anchor:
    // genesis) gives every listed block (placeholders below the pin left out). False when hashFrom is not on the list.
    bool GetMainBlocksAfter(const uint256& hashFrom, std::vector<std::pair<size_t, uint256>>& vAfter, size_t& nTipPos) const;

    // In one step: hashMain if it is cached as the child of
    // hashPrevMain, otherwise hashPrevMain's cached child (null if none)
    uint256 GetMainBlockThroughT(const uint256& hashMain, const uint256& hashPrevMain) const;

    void CacheWithdrawalID(const uint256& wtid);

    std::set<uint256> GetCachedWithdrawalID();

    bool IsMyWT(const uint256& wtid);

private:
    void CacheMainBlockHashLocked(const uint256& hash);
    uint256 GetMainChildBlockHashLocked(const uint256& hashBlock) const;

    // Guards mapMainBlock and vMainBlockHash (a leaf lock). Every other
    // member has its own lock below (csVerified or csBid).
    mutable std::mutex csMainBlockCache;

    // Guards setBMMVerified, setDepositVerified and the L1 block facts
    // (mapMainBlockTime, setBmmPair, mapMainBlockCommitment; a leaf lock). CheckBlockBMM reads and writes them
    // outside cs_main (ProcessNewBlock), while AcceptBlockHeader and the
    // block-submit RPC write them from other threads.
    mutable std::mutex csVerified;

    // Guards mapBMMBlocks, the resend state, setWithdrawalBundleBroadcasted,
    // setPrevBlockBMMCreated, setMainBlockChecked and setWITHDRAWALIDCache (a leaf lock: no method that holds it calls
    // out). RPC bid paths also hold csBMMRpc, but createwithdrawal, listmywithdrawals and refundallwithdrawals read
    // and write the withdrawal-ID cache from separate RPC threads without it.
    mutable std::mutex csBid;

    // BMM blocks that we have created with the intention of connecting to the
    // side blockchain once the BMM h* hash is included on the mainchain
    std::map<uint256 /* BMMCommitment */, CBlock> mapBMMBlocks;

    // The bid to resend (MarkBidResend): its L1 tip, its block's merkle root, and how often it was refused on that tip
    uint256 hashResendPrev;
    uint256 hashResendRoot;
    int nResendRefusals = 0;

    // Cache of sidechain block hashes which we have already verified with the
    // mainchain as having the BMM h* hash included.
    std::set<uint256 /* hashBlock */> setBMMVerified;

    // Cache of deposit txid which we have already verified with the mainchain
    std::set<uint256 /* txid */> setDepositVerified;

    // L1 block header times (guarded by csVerified)
    std::map<uint256 /* hashMainchainBlock */, uint32_t> mapMainBlockTime;
    std::set<std::pair<uint256, uint256>> setBmmPair; // (hashMainchainBlock, h*), guarded by csVerified
    std::map<uint256, std::pair<bool, uint256>> mapMainBlockCommitment; // E -> (has one, its h*); csVerified

    // WithdrawalBundle(s) that we have already broadcasted to the mainchain.
    std::set<uint256> setWithdrawalBundleBroadcasted;

    // Index of mainchain block hash in vMainBlockHash
    std::map<uint256 /* hashMainchainBlock */, MainBlockIndex> mapMainBlock;

    // List of all known mainchain block hashes in order
    std::vector<uint256> vMainBlockHash;

    // TODO we could also cache a map of mainchain block hashes that we created
    // BMM requests for. That way, to check for BMM commitments we can just
    // check recent blocks that we created a commitment for instead of scanning
    // all of them.
    //
    // Set of hashes for which we've created a BMM request with this mainchain
    // prevblock. (Meaning the BMM request was created when the hash was the
    // mainchain tip)
    std::set<uint256> setPrevBlockBMMCreated;

    // Set of main block hashes that we've already checked for our BMM requests
    std::set<uint256> setMainBlockChecked;

    // WithdrawalIDs for WT(s) created by the user
    std::set<uint256> setWITHDRAWALIDCache;
};

#endif // BITCOIN_BMMCACHE_H
