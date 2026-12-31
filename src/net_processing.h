// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2017 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_NET_PROCESSING_H
#define BITCOIN_NET_PROCESSING_H

#include <net.h>
#include <validationinterface.h>
#include <consensus/params.h>

/** Default for -maxorphantx, maximum number of orphan transactions kept in memory */
static const unsigned int DEFAULT_MAX_ORPHAN_TRANSACTIONS = 100;
/** Expiration time for orphan transactions in seconds */
static const int64_t ORPHAN_TX_EXPIRE_TIME = 20 * 60;
/** Minimum time between orphan transactions expire time checks in seconds */
static const int64_t ORPHAN_TX_EXPIRE_INTERVAL = 5 * 60;
/** Default number of orphan+recently-replaced txn to keep around for block reconstruction */
static const unsigned int DEFAULT_BLOCK_RECONSTRUCTION_EXTRA_TXN = 100;
/** Headers download timeout expressed in microseconds
 *  Timeout = base + per_header * (expected number of headers) */
static constexpr int64_t HEADERS_DOWNLOAD_TIMEOUT_BASE = 15 * 60 * 1000000; // 15 minutes
static constexpr int64_t HEADERS_DOWNLOAD_TIMEOUT_PER_HEADER = 1000; // 1ms/header
/** Protect at least this many outbound peers from disconnection due to slow/
 * behind headers chain.
 */
static constexpr int32_t MAX_OUTBOUND_PEERS_TO_PROTECT_FROM_DISCONNECT = 4;
/** Timeout for (unprotected) outbound peers to sync to our chainwork, in seconds */
static constexpr int64_t CHAIN_SYNC_TIMEOUT = 20 * 60; // 20 minutes
/** How frequently to check for stale tips, in seconds */
static constexpr int64_t STALE_CHECK_INTERVAL = 10 * 60; // 10 minutes
/** How frequently to check for extra outbound peers and disconnect, in seconds */
static constexpr int64_t EXTRA_PEER_CHECK_INTERVAL = 45;
/** Minimum time an outbound-peer-eviction candidate must be connected for, in order to evict, in seconds */
static constexpr int64_t MINIMUM_CONNECT_TIME = 30;

class PeerLogicValidation : public CValidationInterface, public NetEventsInterface {
private:
    CConnman* const connman;

public:
    explicit PeerLogicValidation(CConnman* connman, CScheduler &scheduler);

    void BlockConnected(const std::map<uint256, BitAssetTransactionData>& mapAssetData, const std::shared_ptr<const CBlock>& pblock, const CBlockIndex* pindexConnected, const std::vector<CTransactionRef>& vtxConflicted) override;
    void UpdatedBlockTip(const CBlockIndex *pindexNew, const CBlockIndex *pindexFork, bool fInitialDownload) override;
    void BlockChecked(const CBlock& block, const CValidationState& state) override;
    void NewPoWValidBlock(const CBlockIndex *pindex, const std::shared_ptr<const CBlock>& pblock) override;


    void InitializeNode(CNode* pnode) override;
    void FinalizeNode(NodeId nodeid, bool& fUpdateConnectionTime) override;
    /** Process protocol messages received from a given node */
    bool ProcessMessages(CNode* pfrom, std::atomic<bool>& interrupt) override;
    /**
    * Send queued protocol messages to be sent to a give node.
    *
    * @param[in]   pto             The node which we are sending messages to.
    * @param[in]   interrupt       Interrupt condition for processing threads
    * @return                      True if there is more work to be done
    */
    bool SendMessages(CNode* pto, std::atomic<bool>& interrupt) override;

    void ConsiderEviction(CNode *pto, int64_t time_in_seconds);
    void CheckForStaleTipAndEvictPeers(const Consensus::Params &consensusParams);
    void EvictExtraOutboundPeers(int64_t time_in_seconds);

private:
    int64_t m_stale_tip_check_time; //! Next time to check for stale tip
};

struct CNodeStateStats {
    int nMisbehavior;
    int nSyncHeight;
    int nCommonHeight;
    std::vector<int> vHeightInFlight;
    int nUnconnectingHeaders;   // the peer's unconnecting announcements since its last good headers batch
};

/** Get statistics from node state */
bool GetNodeStateStats(NodeId nodeid, CNodeStateStats &stats);

/** What the connected peers say about how far our active chain is behind. */
struct PeerTipEvidence {
    //! Fully connected peers.
    int nPeers = 0;
    //! Height of the best block a peer has announced, if above our tip (side blocks carry no
    //! work; height decides) with no failed block between it and our active chain, or -1.
    int nBestKnownHeight = -1;
    //! Highest version-message starting height above our tip from a peer whose announced blocks
    //! do not reach it yet, or -1. A claim, not a proof.
    int nStartingHeight = -1;
    //! The same, from peers connected less than nRecentSeconds ago only, or -1.
    int nRecentStartingHeight = -1;
};

/** Gather PeerTipEvidence. Takes cs_main, then the node list. */
PeerTipEvidence GetPeerTipEvidence(CConnman& connman, int64_t nRecentSeconds);

/** Why a BMM block template must not be handed out now. */
enum class BMMBehind {
    NO,     //!< at the tip as far as this node can tell
    IBD,    //!< in initial block download (RPC -10)
    PEER,   //!< a peer has, or claims, a better chain (RPC -40; bounded by the caller's per-tip budget)
    HEADER, //!< a better header that no peer vouches for, within its time box (RPC -40)
};

/** The "behind" judgement for get_block_template. Pure, unit-tested.
 *  fIBD: IsInitialBlockDownload() (import and reindex are refused before this).
 *  fHeaderBoxOpen: a better, not-failed header than the tip is known and its time box is open.
 *  A peer's announced better block refuses with no time box of its own. A starting height alone
 *  refuses only while that peer is new (nRecentStartingHeight), so a peer that lies about its
 *  height cannot stop bidding for good. In IBD the answer is IBD unless the node has peers and
 *  none of them has or claims anything above the tip: the whole network stalled for longer than
 *  -maxtipage, and refusing then would stop every engine node that restarted, so no side
 *  block could ever be made again. The caller (rpc/misc.cpp BMMBehindVerdict) bounds every
 *  refusal but IBD with no peers by one budget per tip: a tip that has stood still for it gets
 *  a bid. */
BMMBehind JudgeBMMBehind(bool fIBD, const PeerTipEvidence& evidence, bool fHeaderBoxOpen);
/** True if a block between pindex and the active chain (pindex included) is marked failed. cs_main held. */
bool BranchHasFailedBlock(const CBlockIndex* pindex);
/** Increase a node's misbehavior score. */
void Misbehaving(NodeId nodeid, int howmuch, const std::string& message="");

#endif // BITCOIN_NET_PROCESSING_H
