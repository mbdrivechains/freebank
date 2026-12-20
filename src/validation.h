// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2017 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_VALIDATION_H
#define BITCOIN_VALIDATION_H

#if defined(HAVE_CONFIG_H)
#include <config/bitcoin-config.h>
#endif

#include <amount.h>
#include <cashu.h>
#include <coins.h>
#include <fs.h>
#include <protocol.h> // For CMessageHeader::MessageStartChars
#include <policy/feerate.h>
#include <script/script_error.h>
#include <sidechain.h>
#include <sync.h>
#include <versionbits.h>

#include <algorithm>
#include <deque>
#include <exception>
#include <functional>
#include <list>
#include <map>
#include <mutex>
#include <set>
#include <stdint.h>
#include <string>
#include <utility>
#include <vector>

#include <atomic>

class BMMCache;
class BitAssetDB;
class BillDB;
class CDBWrapper;
class HouseDB;
struct CHouse;
class PoolDB;
class CUnitsDB;
class ConnectTrace;
class CBlockIndex;
class CBlockTreeDB;
class CSidechainTreeDB;
class CChainParams;
class CCoinsViewDB;
class CInv;
class CConnman;
class CScriptCheck;
class CBlockPolicyEstimator;
class CTxMemPool;
class CTxUndo;
class CBlockUndo;
class CValidationState;
struct ChainTxData;

struct PrecomputedTransactionData;
struct LockPoints;

struct BitAssetTransactionData {
    uint256 txid;
    CAmount amountAssetIn;
    int nControlN;
    uint32_t nAssetID;
};

/** Default for -whitelistrelay. */
static const bool DEFAULT_WHITELISTRELAY = true;
/** Default for -whitelistforcerelay. */
static const bool DEFAULT_WHITELISTFORCERELAY = true;
/** Default for -minrelaytxfee, minimum relay fee for transactions.
 * 100 sat/kvB (0.1 sat/vB), as Bitcoin Core 29.1+ and the eCash node
 * (v31.1.0). Node policy, not consensus: a node on Core's older default relays
 * only >= 1000 sat/kvB, so the wallet's own floor (-mintxfee,
 * DEFAULT_TRANSACTION_MINFEE) is 1000 and wallet transactions relay through it too. */
static const unsigned int DEFAULT_MIN_RELAY_TX_FEE = 100;
//! -maxtxfee default
static const CAmount DEFAULT_TRANSACTION_MAXFEE = 0.1 * COIN;
//! Discourage users to set fees higher than this amount (in satoshis) per kB
static const CAmount HIGH_TX_FEE_PER_KB = 0.01 * COIN;
//! -maxtxfee will warn if called with a higher fee than this amount (in satoshis)
static const CAmount HIGH_MAX_TX_FEE = 100 * HIGH_TX_FEE_PER_KB;
/** Default for -limitancestorcount, max number of in-mempool ancestors */
static const unsigned int DEFAULT_ANCESTOR_LIMIT = 25;
/** Default for -limitancestorsize, maximum kilobytes of tx + all in-mempool ancestors */
static const unsigned int DEFAULT_ANCESTOR_SIZE_LIMIT = 101;
/** Default for -limitdescendantcount, max number of in-mempool descendants */
static const unsigned int DEFAULT_DESCENDANT_LIMIT = 25;
/** Default for -limitdescendantsize, maximum kilobytes of in-mempool descendants */
static const unsigned int DEFAULT_DESCENDANT_SIZE_LIMIT = 101;
/** Default for -mempoolexpiry, expiration time for mempool transactions in hours */
static const unsigned int DEFAULT_MEMPOOL_EXPIRY = 336;
/** Maximum kilobytes for transactions to store for processing during reorg */
static const unsigned int MAX_DISCONNECTED_TX_POOL_SIZE = 20000;
/** The maximum size of a blk?????.dat file (since 0.8) */
static const unsigned int MAX_BLOCKFILE_SIZE = 0x8000000; // 128 MiB
/** The pre-allocation chunk size for blk?????.dat files (since 0.8) */
static const unsigned int BLOCKFILE_CHUNK_SIZE = 0x1000000; // 16 MiB
/** The pre-allocation chunk size for rev?????.dat files (since 0.8) */
static const unsigned int UNDOFILE_CHUNK_SIZE = 0x100000; // 1 MiB

/** Maximum number of script-checking threads allowed */
static const int MAX_SCRIPTCHECK_THREADS = 16;
/** -par default (number of script-checking threads, 0 = auto) */
static const int DEFAULT_SCRIPTCHECK_THREADS = 0;
/** Number of blocks that can be requested at any given time from a single peer. */
static const int MAX_BLOCKS_IN_TRANSIT_PER_PEER = 16;
/** Timeout in seconds during which a peer must stall block download progress before being disconnected. */
static const unsigned int BLOCK_STALLING_TIMEOUT = 2;
/** Number of headers sent in one getheaders result. We rely on the assumption that if a peer sends
 *  less than this number, we reached its tip. Changing this value is a protocol upgrade. */
static const unsigned int MAX_HEADERS_RESULTS = 2000;
/** Maximum depth of blocks we're willing to serve as compact blocks to peers
 *  when requested. For older blocks, a regular BLOCK response will be sent. */
static const int MAX_CMPCTBLOCK_DEPTH = 5;
/** Maximum depth of blocks we're willing to respond to GETBLOCKTXN requests for. */
static const int MAX_BLOCKTXN_DEPTH = 10;
/** Size of the "block download window": how far ahead of our current height do we fetch?
 *  Larger windows tolerate larger download speed differences between peer, but increase the potential
 *  degree of disordering of blocks on disk (which make reindexing and pruning harder). We'll probably
 *  want to make this a per-peer adaptive value at some point. */
static const unsigned int BLOCK_DOWNLOAD_WINDOW = 1024;
/** Time to wait (in seconds) between writing blocks/block index to disk. */
static const unsigned int DATABASE_WRITE_INTERVAL = 60 * 60;
/** Time to wait (in seconds) between flushing chainstate to disk. */
static const unsigned int DATABASE_FLUSH_INTERVAL = 24 * 60 * 60;
/** Maximum length of reject messages. */
static const unsigned int MAX_REJECT_MESSAGE_LENGTH = 111;
/** Average delay between local address broadcasts in seconds. */
static const unsigned int AVG_LOCAL_ADDRESS_BROADCAST_INTERVAL = 24 * 60 * 60;
/** Average delay between peer address broadcasts in seconds. */
static const unsigned int AVG_ADDRESS_BROADCAST_INTERVAL = 30;
/** Average delay between trickled inventory transmissions in seconds.
 *  Blocks and whitelisted receivers bypass this, outbound peers get half this delay. */
static const unsigned int INVENTORY_BROADCAST_INTERVAL = 5;
/** Maximum number of inventory items to send per transmission.
 *  Limits the impact of low-fee transaction floods. */
static const unsigned int INVENTORY_BROADCAST_MAX = 7 * INVENTORY_BROADCAST_INTERVAL;
/** Average delay between feefilter broadcasts in seconds. */
static const unsigned int AVG_FEEFILTER_BROADCAST_INTERVAL = 10 * 60;
/** Maximum feefilter broadcast delay after significant change. */
static const unsigned int MAX_FEEFILTER_CHANGE_DELAY = 5 * 60;
/** Block download timeout base, expressed in millionths of the block interval (i.e. 10 min) */
static const int64_t BLOCK_DOWNLOAD_TIMEOUT_BASE = 1000000;
/** Additional block download timeout per parallel downloading peer (i.e. 5 min) */
static const int64_t BLOCK_DOWNLOAD_TIMEOUT_PER_PEER = 500000;

/** -maxtipage default on regtest (Core's 24 h; the bench and tests rely on it) */
static const int64_t DEFAULT_MAX_TIP_AGE = 24 * 60 * 60;
/** -maxtipage default on FreeBank's own network. Side blocks come about every 20
 *  minutes, so Core's 24 h would leave initial block download about 70 blocks behind. */
static const int64_t DEFAULT_MAX_TIP_AGE_FREEBANK = 2 * 60 * 60;
/** Maximum age of our tip in seconds for us to be considered current for fee estimation */
static const int64_t MAX_FEE_ESTIMATION_TIP_AGE = 3 * 60 * 60;

/** Default for -permitbaremultisig */
static const bool DEFAULT_PERMIT_BAREMULTISIG = true;
static const bool DEFAULT_CHECKPOINTS_ENABLED = true;
static const bool DEFAULT_TXINDEX = false;
static const unsigned int DEFAULT_BANSCORE_THRESHOLD = 100;
/** Default for -persistmempool */
static const bool DEFAULT_PERSIST_MEMPOOL = true;
/** Default for -mempoolreplacement */
static const bool DEFAULT_ENABLE_REPLACEMENT = true;
/** Default for using fee filter */
static const bool DEFAULT_FEEFILTER = true;

/** Maximum number of headers to announce when relaying blocks with headers message.*/
static const unsigned int MAX_BLOCKS_TO_ANNOUNCE = 8;

/** Maximum number of unconnecting headers announcements before DoS score */
static const int MAX_UNCONNECTING_HEADERS = 10;

static const bool DEFAULT_PEERBLOOMFILTERS = true;

/** Default for -stopatheight */
static const int DEFAULT_STOPATHEIGHT = 0;

struct BlockHasher
{
    size_t operator()(const uint256& hash) const { return hash.GetCheapHash(); }
};

extern CScript COINBASE_FLAGS;
extern CCriticalSection cs_main;
extern CBlockPolicyEstimator feeEstimator;
extern CTxMemPool mempool;
typedef std::unordered_map<uint256, CBlockIndex*, BlockHasher> BlockMap;
extern BlockMap& mapBlockIndex;
extern uint64_t nLastBlockTx;
extern uint64_t nLastBlockWeight;
extern const std::string strMessageMagic;
extern const std::string strRefundMessageMagic;
extern CWaitableCriticalSection csBestBlock;
extern CConditionVariable cvBlockChange;
extern std::atomic_bool fImporting;
extern std::atomic_bool fReindex;
extern int nScriptCheckThreads;
extern bool fTxIndex;
/** The sidechain DB keeps its index and marker (always true; the connect and the start-up marker check read it). */
extern bool fSidechainIndex;
extern bool fIsBareMultisigStd;
extern bool fRequireStandard;
extern bool fCheckBlockIndex;
extern bool fCheckpointsEnabled;
extern size_t nCoinCacheUsage;
/** A fee rate smaller than this is considered zero fee (for relaying, mining and transaction creation) */
extern CFeeRate minRelayTxFee;
/** Absolute maximum transaction fee (in satoshis) used by wallet and mempool (rejects high fee in sendrawtransaction) */
extern CAmount maxTxFee;
/** If the tip is older than this (in seconds), the node is considered to be in initial block download. */
extern int64_t nMaxTipAge;
extern bool fEnableReplacement;

/** Block hash whose ancestors we will assume to have valid scripts without checking them. */
extern uint256 hashAssumeValid;

/** Best header we've seen so far (used for getheaders queries' starting points). */
extern CBlockIndex *pindexBestHeader;

/** Minimum disk space required - used in CheckDiskSpace() */
static const uint64_t nMinDiskSpace = 52428800;

/** Pruning-related variables and constants */
/** True if any block files have ever been pruned. */
extern bool fHavePruned;
/** True if we're running in -prune mode. */
extern bool fPruneMode;
/** Number of MiB of block files that we're trying to stay below. */
extern uint64_t nPruneTarget;
/** Block files containing a block-height within MIN_BLOCKS_TO_KEEP of chainActive.Tip() will not be pruned. */
static const unsigned int MIN_BLOCKS_TO_KEEP = 288;
/** Minimum blocks required to signal NODE_NETWORK_LIMITED */
static const unsigned int NODE_NETWORK_LIMITED_MIN_BLOCKS = 288;

static const signed int DEFAULT_CHECKBLOCKS = 6;
static const unsigned int DEFAULT_CHECKLEVEL = 4;

// Require that user allocate at least 550MB for block & undo files (blk???.dat and rev???.dat)
// At 1MB per block, 288 blocks = 288MB.
// Add 15% for Undo data = 331MB
// Add 20% for Orphan block rate = 397MB
// We want the low water mark after pruning to be at least 397 MB and since we prune in
// full block file chunks, we need the high water mark which triggers the prune to be
// one 128MB block file + added 15% undo data = 147MB greater for a total of 545MB
// Setting the target to > than 550MB will make it likely we can respect the target.
static const uint64_t MIN_DISK_SPACE_FOR_BLOCK_FILES = 550 * 1024 * 1024;

/** Sidechain keys */
static const char* const SIDECHAIN_CHANGE_KEY = "09c1fbf0ad3047fb825e0bc5911528596b7d7f49";
static const char* const SIDECHAIN_TEST_SCRIPT_HEX = "76a914497f7d6b59281591c50b5e82fb4730adf0fbc10988ac";

static const bool DEFAULT_VERIFY_WITHDRAWAL_BUNDLE_ACCEPT_BLOCK = true;

extern BMMCache bmmCache;

extern std::timed_mutex mainBlockCacheMutex;
extern std::mutex mainBlockCacheReorgMutex;

/**
 * Process an incoming block. This only returns after the best known valid
 * block is made active. Note that it does not, however, guarantee that the
 * specific block passed to it has been checked for validity!
 *
 * If you want to *possibly* get feedback on whether pblock is valid, you must
 * install a CValidationInterface (see validationinterface.h) - this will have
 * its BlockChecked method called whenever *any* block completes validation.
 *
 * Note that we guarantee that either the proof-of-work is valid on pblock, or
 * (and possibly also) BlockChecked will have been called.
 *
 * Call without cs_main held.
 *
 * @param[in]   pblock  The block we want to process.
 * @param[in]   fForceProcessing Process this block even if unrequested; used for non-network block sources and whitelisted peers.
 * @param[out]  fNewBlock A boolean which is set to indicate if the block was first received via this call
 * @param[out]  pstateRefused If set, the state of a CheckBlock or AcceptBlock refusal (IsInvalid: refused for good;
 *              an Error, e.g. the L1 can't tell yet, may pass later); left untouched otherwise
 * @return True if state.IsValid()
 */
bool ProcessNewBlock(const CChainParams& chainparams, const std::shared_ptr<const CBlock> pblock, bool fForceProcessing, bool* fNewBlock, bool fUnitTest = false, CValidationState* pstateRefused = nullptr);

/**
 * Process incoming block headers.
 *
 * Call without cs_main held.
 *
 * @param[in]  block The block headers themselves
 * @param[out] state This may be set to an Error state if any error occurred processing them
 * @param[in]  chainparams The params for the chain we want to connect to
 * @param[out] ppindex If set, the pointer will be set to point to the last new block index object for the given headers
 * @param[out] first_invalid First header that fails validation, if one exists
 * @param[in,out] pnPeerL1RefreshMs The sending peer's stamp: when its last refresh of our L1 list left one of its
 *                anchors off the list (CR1-12). With it, a header on an L1 block not on our list refreshes the list
 *                unless the list is fresh and this peer was stamped within L1_ANSWER_FRESH_MS; nullptr (a local
 *                caller) refreshes as needed.
 */
bool ProcessNewBlockHeaders(const std::vector<CBlockHeader>& block, CValidationState& state, const CChainParams& chainparams, const CBlockIndex** ppindex=nullptr, CBlockHeader *first_invalid=nullptr, std::atomic<int64_t>* pnPeerL1RefreshMs=nullptr);

/** Check whether enough disk space is available for an incoming block */
bool CheckDiskSpace(uint64_t nAdditionalBytes = 0);
/** Open a block file (blk?????.dat) */
FILE* OpenBlockFile(const CDiskBlockPos &pos, bool fReadOnly = false);
/** Translation to a filesystem path */
fs::path GetBlockPosFilename(const CDiskBlockPos &pos, const char *prefix);
/** Import blocks from an external file */
bool LoadExternalBlockFile(const CChainParams& chainparams, FILE* fileIn, CDiskBlockPos *dbp = nullptr);
/** Ensures we have a genesis block in the block tree, possibly writing one to disk. */
bool LoadGenesisBlock(const CChainParams& chainparams);
/** Load the block tree and coins database from disk,
 * initializing state if we're running with -reindex. */
bool LoadBlockIndex(const CChainParams& chainparams);
/** Update the chain tip based on database information. */
bool LoadChainTip(const CChainParams& chainparams);
/** Unload database information */
void UnloadBlockIndex();
/** Run an instance of the script checking thread */
void ThreadScriptCheck();
/** Check whether we are doing an initial block download (synchronizing from disk or network) */
bool IsInitialBlockDownload();
/** The -maxtipage default for a network: DEFAULT_MAX_TIP_AGE on regtest, DEFAULT_MAX_TIP_AGE_FREEBANK otherwise. */
int64_t GetDefaultMaxTipAge(const std::string& strNetworkID);
/** Retrieve a transaction (from memory pool, or from disk, if possible) */
bool GetTransaction(const uint256& hash, CTransactionRef& tx, const Consensus::Params& params, uint256& hashBlock, bool fAllowSlow = false, CBlockIndex* blockIndex = nullptr);
/** Find the best known block, and make it the tip of the block chain */
bool ActivateBestChain(CValidationState& state, const CChainParams& chainparams, std::shared_ptr<const CBlock> pblock = std::shared_ptr<const CBlock>());
CAmount GetBlockSubsidy(int nHeight, const Consensus::Params& consensusParams);

/** Guess verification progress (as a fraction between 0.0=genesis and 1.0=current tip). */
double GuessVerificationProgress(const ChainTxData& data, const CBlockIndex* pindex);

/** Calculate the amount of disk space the block & undo files currently use */
uint64_t CalculateCurrentUsage();

/**
 *  Mark one block file as pruned.
 */
void PruneOneBlockFile(const int fileNumber);

/**
 *  Actually unlink the specified files
 */
void UnlinkPrunedFiles(const std::set<int>& setFilesToPrune);

/** Flush all state, indexes and buffers to disk. */
void FlushStateToDisk();
/** Prune block files and flush state to disk. */
void PruneAndFlush();
/** Prune block files up to a given height */
void PruneBlockFilesManual(int nManualPruneHeight);

/** (try to) add transaction to memory pool
 * plTxnReplaced will be appended to with all transactions replaced from mempool **/
/** Run a token claim op's shape and contextual checks against the tip, as the mempool would (the wallet
 *  asks before committing: this Core's CommitTransaction keeps a tx the mempool refused). Needs cs_main. */
bool CheckTokenOperationAtTip(const CTransaction& tx, CValidationState& state);
/** Does a token CLAIM share a token (Y) with a pooled claim of the same house? (The mempool refuses it.) */
bool TokenClaimConflictsMempool(const CTransaction& tx);
/** The tokens (Y ids) a NOTE_OP_TOKEN_CLAIM claims, and its house; false on a bad payload or secret. */
bool TokenClaimYs(const CTransaction& tx, uint32_t& nHouseID, std::set<uint256>& setY);
/** Tests only (MP5-2): the stale sweep's cache of pooled CLAIMs' Ys - its entry count, and whether txid has one.
 *  Under cs_main. */
size_t PooledClaimYEntriesForTest();
bool HasPooledClaimYForTest(const uint256& txid);

/** Is mtx a house rate POST (HOUSE_OP_RATE, kind POST)? A pooled POST yields to any other op
 *  on its house: ATMP evicts it rather than refuse the op, and the wallet's fail-fast doesn't count it. */
bool IsHouseRatePostTx(const CTransaction& mtx);
/** Every house slot a transaction takes (none for a rate op: those have their own slot, D-2026-11-11-3). The one list
 *  the mempool guards, the template and the wallet's fail-fasts all read. */
bool GetHouseSlotSet(const CTransaction& mtx, std::vector<uint32_t>& vHouse);
/** Is mtx a PROTECTIVE house-slot op? In the house slot a protective op takes priority over a non-protective holder
 *  whatever the fees, and a non-protective incomer never displaces a pooled protective op; like against like goes by
 *  the house slot's fee priority. nHeight: the spend height (a RECLAIM is protective only at an insolvent house). The
 *  ATMP guards and the wallet's fail-fasts read this one list. */
bool IsHouseSlotProtective(const CTransaction& mtx, int nHeight);
/** The house whose STAGED effective status an op reads without taking its slot (note DEMAND, deposit DEMAND, pool
 *  CREATE). False for every other tx. */
bool GetHouseStatusReaderID(const CTransaction& mtx, uint32_t& nHouse);
/** What a tx holds on house state in the mempool: the house slots it takes, or the house whose status it reads. */
struct HouseStateKeys {
    std::vector<uint32_t> vSlot;   // GetHouseSlotSet
    uint32_t nStatusReader = 0;    // GetHouseStatusReaderID (0 when it takes a slot or reads none)
    bool Any() const { return !vSlot.empty() || nStatusReader != 0; }
};
HouseStateKeys GetHouseStateKeys(const CTransaction& mtx);
/** Can't share a template on house state: both take one house's slot, or one takes the slot of the house whose
 *  status the other reads. Symmetric; two readers never conflict. Every house-slot scan in ATMP goes through this. */
bool HouseStateKeysConflict(const HouseStateKeys& a, const HouseStateKeys& b);

struct SidechainDeposit;
struct SidechainWithdrawal;
/** A deposit FreeBank does not credit becomes a withdrawal row paid to an L1 script (D-2026-11-19-1). */
static const std::string DEPOSIT_REFUND_TAG = "refund:";            // strRefundDestination sentinel prefix
static const CAmount DEPOSIT_REFUND_MAINCHAIN_FEE = 10000;          // to the eCash miners, as the row's mainchainFee
static const unsigned int DEPOSIT_REFUND_MAX_INDEX = 1000000;       // the sentinel's index field is 6 digits
static const unsigned int MAX_REFUNDS_PER_BUNDLE = 20;              // refunds ride after user withdrawals, FIFO
CScript WithdrawalPayoutScript(const SidechainWithdrawal& w);
bool WithdrawalPayoutRefused(const SidechainWithdrawal& w);
bool IsDepositRefund(const SidechainWithdrawal& w);
bool MakeDepositRefund(const SidechainDeposit& d, int nHeight, unsigned int nIndex, SidechainWithdrawal& refund);
void OrderWithdrawalsForBundle(std::vector<SidechainWithdrawal>& vWithdrawal);
uint32_t WithdrawalBundleLockTime(const uint256& hashPrevBundle);

class CPubKey;
/** Every FreeBank payload signature check (house approvals, holder, drawer, issuer, rate-key and presenter
 *  signatures). Exactly pubkey.VerifyStrict(hash, sig) outside an FbSigCacheScope. Inside one (ATMP, the mempool
 *  sweeps and the block template's token pass; never ConnectBlock) a signature the script signature cache already
 *  holds as valid is not verified again, and one that verifies is added: the sweep re-runs every pooled op's full
 *  contextual check at each tip change, which would otherwise cost an ECDSA verification per signature. The
 *  strict-encoding checks always run. The cache key is (hash,
 *  pubkey, sig), so a changed approver set needs no special case: a different key is a different entry. ConnectBlock
 *  and TestBlockValidity never open a scope, so block validation runs the plain check. */
bool FbVerifyStrict(const CPubKey& pubkey, const uint256& hash, const std::vector<unsigned char>& vchSig);
/** Opens the FreeBank signature cache for this thread until it goes out of scope (nests). */
class FbSigCacheScope {
public:
    FbSigCacheScope();
    ~FbSigCacheScope();
    FbSigCacheScope(const FbSigCacheScope&) = delete;
    FbSigCacheScope& operator=(const FbSigCacheScope&) = delete;
private:
    bool fPrev;
};
/** Is an FbSigCacheScope open on this thread? (Unit tests.) */
bool FbSigCacheScopeOpen();
/** A token CLAIM's NUT-12 DLEQ check: exactly CashuVerifyDLEQ outside an FbSigCacheScope; inside one, a DLEQ that
 *  verified is remembered (keyed by a hash of A, B_, C_, e, s) and not verified again. */
bool FbVerifyDLEQ(const CPubKey& A, const CPubKey& B_, const CPubKey& C_, const CashuScalar& e, const CashuScalar& s);
/** D-2026-11-11-3: a house rate op (POST or SETKEY) and its house, by byte reads (no decode). False for any other tx. */
bool HouseRateOpOf(const CTransaction& mtx, uint32_t& nHouseID, bool& fSetKey);

bool AcceptToMemoryPool(CTxMemPool& pool, CValidationState &state, const CTransactionRef &tx,
                        bool* pfMissingInputs, std::list<CTransactionRef>* plTxnReplaced,
                        bool bypass_limits, const CAmount nAbsurdFee);

/** Convert CValidationState to a human-readable message for logging */
std::string FormatStateMessage(const CValidationState &state);

/** Get the BIP9 state for a given deployment at the current tip. */
ThresholdState VersionBitsTipState(const Consensus::Params& params, Consensus::DeploymentPos pos);

/** Get the numerical statistics for the BIP9 state for a given deployment at the current tip. */
BIP9Stats VersionBitsTipStatistics(const Consensus::Params& params, Consensus::DeploymentPos pos);

/** Get the block height at which the BIP9 deployment switched into the state for the block building on the current tip. */
int VersionBitsTipStateSinceHeight(const Consensus::Params& params, Consensus::DeploymentPos pos);


/** Apply the effects of this transaction on the UTXO set represented by view */
/** Spend tx's inputs and add its outputs. The asset colour of the outputs is
 *  computed from the spent coins (ComputeAssetTags; the caller has validated
 *  the tx) and returned in pAssetTagsOut when given. */
/** Apply tx to the coins view. Returns false (and logs) if the asset colour of its outputs breaks an asset rule, which
 * CheckTxInputs should already have refused (the caller rejects the block; the node does not abort). The view is then
 * part-updated: the caller must discard it. */
bool UpdateCoins(const CTransaction& tx, CCoinsViewCache& inputs, CTxUndo& undo, int nHeight, AssetTags* pAssetTagsOut = nullptr, const uint32_t nNewBillIDIn = 0, const uint32_t nNewHouseIDIn = 0);

/** Transaction validation functions */

/**
 * Check if transaction will be final in the next block to be created.
 *
 * Calls IsFinalTx() with current block height and appropriate block time.
 *
 * See consensus/consensus.h for flag definitions.
 */
bool CheckFinalTx(const CTransaction &tx, int flags = -1);

/**
 * Test whether the LockPoints height and time are still valid on the current chain
 */
bool TestLockPointValidity(const LockPoints* lp);

/**
 * Check if transaction will be BIP 68 final in the next block to be created.
 *
 * Simulates calling SequenceLocks() with data from the tip of the current active chain.
 * Optionally stores in LockPoints the resulting height and time calculated and the hash
 * of the block needed for calculation or skips the calculation and uses the LockPoints
 * passed in for evaluation.
 * The LockPoints should not be considered valid if CheckSequenceLocks returns false.
 *
 * See consensus/consensus.h for flag definitions.
 */
bool CheckSequenceLocks(const CTransaction &tx, int flags, LockPoints* lp = nullptr, bool useExistingLockPoints = false);

/**
 * Closure representing one script verification
 * Note that this stores references to the spending transaction
 */
class CScriptCheck
{
private:
    CTxOut m_tx_out;
    const CTransaction *ptxTo;
    unsigned int nIn;
    unsigned int nFlags;
    bool cacheStore;
    ScriptError error;
    PrecomputedTransactionData *txdata;

public:
    CScriptCheck(): ptxTo(nullptr), nIn(0), nFlags(0), cacheStore(false), error(SCRIPT_ERR_UNKNOWN_ERROR) {}
    CScriptCheck(const CTxOut& outIn, const CTransaction& txToIn, unsigned int nInIn, unsigned int nFlagsIn, bool cacheIn, PrecomputedTransactionData* txdataIn) :
        m_tx_out(outIn), ptxTo(&txToIn), nIn(nInIn), nFlags(nFlagsIn), cacheStore(cacheIn), error(SCRIPT_ERR_UNKNOWN_ERROR), txdata(txdataIn) { }

    bool operator()();

    void swap(CScriptCheck &check) {
        std::swap(ptxTo, check.ptxTo);
        std::swap(m_tx_out, check.m_tx_out);
        std::swap(nIn, check.nIn);
        std::swap(nFlags, check.nFlags);
        std::swap(cacheStore, check.cacheStore);
        std::swap(error, check.error);
        std::swap(txdata, check.txdata);
    }

    ScriptError GetScriptError() const { return error; }
};

/** Initializes the script-execution cache */
void InitScriptExecutionCache();


/** Functions for disk access for blocks */
bool ReadBlockFromDisk(CBlock& block, const CDiskBlockPos& pos, const Consensus::Params& consensusParams);
bool ReadBlockFromDisk(CBlock& block, const CBlockIndex* pindex, const Consensus::Params& consensusParams);
/** Read a connected block's undo data (rev*.dat); false if absent or corrupt. RPC read path only. */
bool UndoReadFromDisk(CBlockUndo& blockundo, const CBlockIndex* pindex);

/** Does tx spend a pooled tx's house-escrow output, or (a note REDEEM or PROTEST) a pooled tx's note
 * output? ATMP refuses it (unconfirmed-credit-parent); UpdateMempoolForReorg drops one already pooled. */
bool SpendsPooledCreditOutput(const CTransaction& tx, const CTxMemPool& pool, const CCoinsViewCache* pView = nullptr);
/** How many of a tx's leading outputs carry a connect-height stamp the mempool can't know (a fresh note
 *  DEMAND's note outputs, an ORIGINATE's receipts); kept per pooled tx at admission. */
uint32_t PooledStampedOutputCount(const CTransaction& parent);
/** A tx's token slots (the issuer's MINT / FREEZE / UNFREEZE of a token; a POST per (house, B) and
 *  (house, Y); a KEYSET per (house, keyset id)), shared by the block rule and the mempool's identity index. */
void TokenSlotKeys(const CTransaction& tx, std::vector<uint256>& vKeys);
/** The block's credit slots (the definition's comment lists them); not static so consensus_ops_tests.cpp can compare it
 *  with its frozen copy (F_CheckBlockCreditSlots). */
bool CheckBlockCreditSlots(const CBlock& block, CValidationState& state);

/** Functions for validating blocks and updating the block tree */

/** No forks (D-2026-11-05-3): is a later rule on for a block at nHeight on the active chain? True when the median time
 *  past of its parent (chainActive[nHeight - 1]) is at or after nSwitchTime; 0 = from genesis, LATER_RULE_NEVER = never.
 *  Median time past never falls along a chain, so once on, a rule stays on. Callers pass the height of the block being
 *  connected (its parent is the active tip in ConnectTip, TestBlockValidity and VerifyDB) or tip + 1 (mempool, wallet,
 *  RPC). Needs cs_main unless nSwitchTime is 0 or LATER_RULE_NEVER. */
bool LaterRuleOn(int64_t nSwitchTime, int nHeight);

/** Verify BMM for this block with the mainchain */
/** The BMM check of a (non-genesis) block, with its coinbase's
 *  PrevBlockCommit. True, or false with state: invalid for a definite no,
 *  state.Error when the L1 cannot tell yet (the block is neither stored nor
 *  marked, no penalty; it is fetched again). */
bool CheckBlockBMM(const CBlock& block, CValidationState& state);
/** CheckBlockBMM's two parts (CR2-14). The header part (the bid, the L1 list, the time; it reads no transaction, except
 *  an import's coinbase hint) gives hashMainPrev, the bid's L1 block's parent. The coinbase's prev-block commit is
 *  checked against it only once the merkle tree has tied the body to the header. CheckBlockBMM runs both. */
bool CheckBlockBMMHeader(const CBlock& block, CValidationState& state, uint256& hashMainPrev);
bool CheckBlockPrevCommit(const CBlock& block, CValidationState& state, const uint256& hashMainPrev);

/** When this node last could not tell a header's or block's BMM (its
 *  L1 view lags). Headers that fail to connect meanwhile are this node's doing,
 *  not the peer's (net_processing). */
extern std::atomic<int64_t> g_nLastBmmUnknown;

/** HR2-4: set while the side DBs and the coins tip disagree (an unclean stop left the side DBs ahead; the reconnects
 *  replay those blocks). Set at start-up (NoteSideDBsAheadOfCoins), cleared by the connect that brings the tip to the
 *  side DBs' block. While set, the admission pledge cache (HousePledgesAt) neither carries nor stores a spent set:
 *  a pledge the side DBs list but the coins tip doesn't hold yet is not a spent one. */
extern std::atomic<bool> g_fSideDBsAheadOfCoins;
/** Start-up (init, after the side-DB marker checks): set g_fSideDBsAheadOfCoins from the shared marker and the tip. */
void NoteSideDBsAheadOfCoins();
/** How many asks, 5 s apart, each of the import's L1 waits makes - the L1 list, the bid answer and the L1 block time -
 *  all under cs_main (unit tests: 1; the startup import's retry loop, which waits outside the lock: 1). */
extern std::atomic<int> g_nImportL1WaitTries;
/** Is this L1 block on our list below the chain's deposit start height? False when the
 *  start is 0 or the block is not on the list (CheckDepositWithL1 then decides). */
bool L1BlockBelowDepositStart(const uint256& hashMainBlock);

/** Send the pending withdrawal bundle to the enforcer again while eCash has not seen it (scheduled). */
void MaybeReproposeWithdrawalBundle();

enum class L1Answer;
/** The pending bundle's outcome on the L1 as of hashMainBlock
 *  (see validation.cpp). Used by ConnectBlock and the block builder. */
L1Answer GetBundleOutcomeOnL1(const SidechainWithdrawalBundle& bundle, const CBlockIndex* pindexPrev,
                              const uint256& hashMainBlock, char& cOutcome, uint256* pHashPaidL1 = nullptr);
struct L1WithdrawalEvent;
/** The coinbase commit that counts an L1 payout from slot 130 FreeBank did not expect (D-2026-11-13-3): any 'S' that
 *  isn't the pending bundle's own payment (IsUnexpectedPayout). 77 bytes: OP_RETURN, the header FC 5F 41 4C, the
 *  m6id, the L1 block that carries the event, the payouts' total (8 bytes LE). */
CScript GenerateUnexpectedPayoutCommit(const uint256& m6id, const uint256& hashL1Block, CAmount amount);
bool ParseUnexpectedPayoutCommit(const CScript& script, uint256& m6id, uint256& hashL1Block, CAmount& amount);
/** The payouts' total of a paid event's M6 (vout[1..]: vout[0] is the treasury's change); 0 if the event has no M6. */
CAmount UnexpectedPayoutAmount(const L1WithdrawalEvent& ev);
/** Is this L1 'S' event a payout FreeBank did not expect? Not for the pending bundle (that is its paid mark);
 *  yes for an m6id FreeBank never made and for a FAILED bundle; for a paid bundle, yes in any L1 block other than the
 *  one its paid mark recorded. */
bool IsUnexpectedPayout(const L1WithdrawalEvent& ev, const std::set<uint256>& setPendingM6id);
/** The m6id of the pending (latest, CREATED) bundle, if any. */
std::set<uint256> PendingBundleM6ids();
/** Is deposit record d what the L1 recorded, and
 *  what does it credit (see validation.cpp)? For a block whose own L1 block is
 *  hashBlockMain. Used by ConnectBlock and the block builder. */
L1Answer CheckDepositWithL1(const SidechainDeposit& d, const uint256& hashBlockMain, CAmount& nCredit,
                            std::string& strWhy);

/** Context-independent validity checks */
bool CheckBlock(const CBlock& block, CValidationState& state, const Consensus::Params& consensusParams, bool fCheckMerkleRoot = true, bool fCheckBMM = true);

/** Check a block is completely valid from start to finish (only works on top of our current best block, with cs_main held) */
bool TestBlockValidity(CValidationState& state, const CChainParams& chainparams, const CBlock& block, CBlockIndex* pindexPrev, bool fCheckMerkleRoot = true, bool fChekBMM = false, bool fReorg = false);

/** Check whether witness commitments are required for block. */
bool IsWitnessEnabled(const CBlockIndex* pindexPrev, const Consensus::Params& params);

/** When there are blocks in the active chain with missing data, rewind the chainstate and remove them from the block index */
bool RewindBlockIndex(const CChainParams& params);

/** At startup (refactor 2: the side DB against the coins, the one seam left): the side DBs commit every block and the
 *  coins flush later, so a crash can leave the shared side marker behind the coins tip on its chain, or on another
 *  branch (a reorg's disconnects and connects committed, the coins not). Roll the coins back to the fork with the side
 *  DBs' block (each DisconnectBlock skips the side undo: the marker isn't at the block) and let ActivateBestChain
 *  reconnect from there (up to the marker, ConnectBlock replays without writing the side DBs). At most
 *  -sidedbundodepth blocks: further apart, false with the -reindex message, before anything changes. A no-op when
 *  the marker is at the tip, ahead of it on its chain, or on a block the node doesn't know (the next ConnectBlock then
 *  stops with -reindex: SideDBReplayStatus finds the marker on no known block). */
bool FinishInterruptedSideDBDisconnect(const CChainParams& params);


/** The mempool's size limit in bytes: -maxmempool (MB), or the regtest-only -maxmempoolbytes test hook. */
int64_t MaxMempoolBytes();
/** Regtest-only test hooks (inert on every public network; init refuses them there). */
extern int64_t g_nMaxMempoolBytesOverride;   // -maxmempoolbytes; 0 = unset
extern std::string g_strTestCrashPoint;      // -testcrashpoint; empty = unset
extern int g_nTestCrashHeight;               // -testcrashpoint=<name>@<height>; -1 = the first hit at any height
/** The -testcrashpoint names, and the hook: _exit(1) at the named point when it is set (regtest only), at the block of
 *  height nHeight when a height was given. */
bool IsKnownTestCrashPoint(const std::string& strName);
void TestCrashPoint(const char* pszName, int nHeight);
/** -replaylog (regtest only): lines in <datadir>/replay.log for the record/replay harness, no timestamps, one format
 *  each:
 *    FBREJ txid=<hex> fam=<v> op=<n> origin=mempool|block verdict=accept|reject str=<s> dos=<n>
 *      (fam = tx version, op = the credit op byte or 0; str "-" when empty; a block refused outside ConnectBlock's
 *      per-tx loop logs its block hash as txid with fam=- op=-)
 *    FBDBH conn|disc|roll h=<n> hash=<hex> house=<hex>:<n> pool=... bill=... units=... asset=... sidechain=...
 *      (HashSideDBs; with -replaylogbymeaning=1 or =2, house=, bill= and pool= in that form, as getsidedbhashes 1 or 2)
 *    FBEVICT sweep=<name> txid=<hex> reason=<s>
 *    FBTPL h=<n> txids=<hex>,<hex>,...
 *  Logging only: nothing it adds changes a verdict, a write or a flush. */
extern bool g_fReplayLog;
bool ReplayLogOpen();                         // init: open <datadir>/replay.log for appending
void ReplayLogLine(const std::string& strLine);   // one line; a no-op until ReplayLogOpen succeeded
/** -replaylogbymeaning (regtest only), the form of FBDBH's hashes (HashSideDBs' nByMeaning): 0 byte for byte; 1 (a
 *  bare switch) the bill and house last-id record left out while it holds 0; 2 also the undo bookkeeping records, by
 *  key prefix. */
extern int g_nReplayLogByMeaning;

/** The reject reason's prefix when InvalidateBlock refuses a disconnect deeper than the kept side-DB undo records. */
static const char* const SIDEDB_UNDO_PRUNED = "sidedb-undo-pruned";

/** The reject reason's prefix when ConnectBlock waits for an L1 answer about a peg event it carries (a deposit, a
 *  bundle mark, a shortfall commit): a state.Error, not a refusal. Like "bmm-unknown" (the block's own BMM), a wait:
 *  start-up keeps retrying instead of stopping the node (CR2-9). */
static const char* const L1_UNKNOWN = "l1-unknown";

/** The reject reason when an import finds a block's L1 block off the L1's main chain (CheckBlockBMM): DoS(0), and the
 *  block is marked failed for that reason only (BLOCK_FAILED_ORPHAN_L1), so an L1 flip-back clears it (CR2-3). */
static const char* const L1_OFF_MAIN_CHAIN = "bad-mc-prev-orphaned";

/** A reject reason that means "the L1 can't answer yet" (bmm-unknown or l1-unknown), not a refusal or a node error. */
bool IsL1WaitReason(const std::string& strReason);

/** One side DB's record hash, for getsidedbhashes and -replaylog's FBDBH line. fOpen is false when the DB isn't open
 *  (hash null, no records). pszLeftOut, the key prefixes form 2 leaves out of this DB, and nLeftOut, how many records
 *  it left out (outside the hash and nRecords). */
struct SideDBHash {
    const char* pszName;
    bool fOpen;
    uint256 hash;
    size_t nRecords;
    const char* pszLeftOut;
    size_t nLeftOut;
};
/** The side DBs' record hashes (CDBWrapper::HashAllRecords), in the order house, pool, bill, units, asset, sidechain.
 *  nByMeaning 1: the bill and house DBs' last-id record is also left out while it holds 0, which every reader takes
 *  the same as no record. 2: also every record whose key starts with a bookkeeping prefix, which a binary with the
 *  payload undo and one with the block's snapshot undo record can't hash alike: house 'N' (the payload undo's
 *  per-block episode-end record) and 'u' (the per-block snapshot undo record), bill 'u' and 'r' (its undo and redo
 *  records), pool 'u'. Any other record stays byte for byte. 3 (getsidedbhashes only): byte for byte, J/K and every
 *  undo record included, with only bill 'r' (the newest block's redo record, path-dependent by design) left out.
 *  getsidedbhashes and FBDBH both call this, so their forms can't drift. */
std::vector<SideDBHash> HashSideDBs(int nByMeaning);

/** Update uncommitted block structures (currently: only the witness nonce). This is safe for submitted blocks. */
void UpdateUncommittedBlockStructures(CBlock& block, const CBlockIndex* pindexPrev, const Consensus::Params& consensusParams);

/** Produce the necessary coinbase commitment for a block (modifies the hash, don't call for mined blocks). */
std::vector<unsigned char> GenerateCoinbaseCommitment(CBlock& block, const CBlockIndex* pindexPrev, const Consensus::Params& consensusParams);
/** CVE-2025-46598: the most legacy signature operations an unconfirmed
 *  transaction may run (in its scriptSigs, the scripts it spends and their P2SH
 *  redeem scripts), as Core 30's policy. */
static const unsigned int MAX_TX_LEGACY_SIGOPS = 2500;
/** The legacy signature operations tx runs, counted accurately (inputs in view). */
unsigned int GetSpentLegacySigOps(const CTransaction& tx, const CCoinsViewCache& view);
/** The coinbase output index of the witness commitment, or -1 if there is none. */
int GetWitnessCommitmentIndex(const CBlock& block);

/** Produce withdrawal bundle status commitment for a block */
CScript GenerateWithdrawalBundleFailCommit(const uint256& hashWithdrawalBundle);
CScript GenerateWithdrawalBundleSpentCommit(const uint256& hashWithdrawalBundle);

/** Produce withdrawal refund request */
CScript GenerateWithdrawalRefundRequest(const uint256& id, const std::vector<unsigned char>& vchSig);

/** Produce prev block commit (prev mainchain & prev sidechain block hash) */
CScript GeneratePrevBlockCommit(const uint256& hashPrevMain, const uint256& hashPrevSide);

/** Produce current Withdrawal Bundle hash commit */
CScript GenerateWithdrawalBundleHashCommit(const uint256& hashWithdrawalBundle);

/** Produce block version commit */
CScript GenerateBlockVersionCommit(const int32_t nVersion);

/** Verify the status of withdrawal to refund & check refund signature */
/** fRequireUnspent=false only for VerifyDB's level-4 reconnect, where the
 *  refunded row is already SPENT because level 3 left the sidechain DB alone. */
bool VerifyWithdrawalRefundRequest(const uint256& id, const std::vector<unsigned char>& vchSig, SidechainWithdrawal& withdrawal, bool fRequireUnspent = true);

/** RAII wrapper for VerifyDB: Verify consistency of the block and coin databases */
class CVerifyDB {
public:
    CVerifyDB();
    ~CVerifyDB();
    bool VerifyDB(const CChainParams& chainparams, CCoinsView *coinsview, int nCheckLevel, int nCheckDepth);
};

/** Replay blocks that aren't fully applied to the database. */
bool ReplayBlocks(const CChainParams& params, CCoinsView* view);

/** Find the last common block between the parameter chain and a locator. */
CBlockIndex* FindForkInGlobalIndex(const CChain& chain, const CBlockLocator& locator);

/** Mark a block as precious and reorganize. */
bool PreciousBlock(CValidationState& state, const CChainParams& params, CBlockIndex *pindex);

/** Mark a block as invalid. fForOrphanedL1: the reason is that its L1 block was orphaned (HandleMainchainReorg), so
 *  BLOCK_FAILED_ORPHAN_L1 is set with BLOCK_FAILED_VALID before the closing flush, and an L1 flip-back can clear both
 *  (CR2-4); otherwise the reason is cleared (CR1-11). */
bool InvalidateBlock(CValidationState& state, const CChainParams& chainparams, CBlockIndex *pindex,
                     bool fForOrphanedL1 = false);

/** Remove invalidity status from a block and its descendants. */
bool ResetBlockFailureFlags(CBlockIndex *pindex);

/** The currently-connected chain of blocks (protected by cs_main). */
extern CChain& chainActive;

/** Global variable that points to the coins database (protected by cs_main) */
extern std::unique_ptr<CCoinsViewDB> pcoinsdbview;

/** Global variable that points to the active CCoinsView (protected by cs_main) */
extern std::unique_ptr<CCoinsViewCache> pcoinsTip;

/** Global variable that points to the active block tree (protected by cs_main) */
extern std::unique_ptr<CBlockTreeDB> pblocktree;

/** Global variable that points to the active sidechain tree (protected by cs_main) */
/** Refactor 2: the one LevelDB the six side DBs are views on (blocks/sidedb). Reset after them. */
extern std::unique_ptr<CDBWrapper> psidedbroot;
extern std::unique_ptr<CSidechainTreeDB> psidechaintree;
/** Global variable that points to the active BitAsset tree (protected by cs_main) */
extern std::unique_ptr<BitAssetDB> passettree;

/** Global variable that points to the active bill tree (protected by cs_main) */
extern std::unique_ptr<BillDB> pbilltree;

/** The bills in a house's book unpaid GramParams::nBillOverdueBlocks past maturity at nHeight (sorted, at most
 *  MAX_OVERDUE_BILLS_LISTED). Information for the RPCs and the explorer only - never complete as a measure of loan
 *  quality, since a house can repay a bill for its borrower (D-2026-11-07-3); no consensus rule reads it. */
std::vector<uint32_t> HouseOverdueBills(const CHouse& house, int nHeight);
extern std::unique_ptr<HouseDB> phousetree;
extern std::unique_ptr<PoolDB> ppooltree;
/** Global variable that points to the units DB (blocks/Units/) */
extern std::unique_ptr<CUnitsDB> punitsdb;

/**
 * Return the spend height, which is one more than the inputs.GetBestBlock().
 * While checking, GetBestBlock() refers to the parent block. (protected by cs_main)
 * This is also true for mempool checks.
 */
int GetSpendHeight(const CCoinsViewCache& inputs);

extern VersionBitsCache versionbitscache;

/**
 * Determine what nVersion a new block should use.
 */
int32_t ComputeBlockVersion(const CBlockIndex* pindexPrev, const Consensus::Params& params);

/** Reject codes greater or equal to this can be returned by AcceptToMemPool
 * for transactions, to signal internal conditions. They cannot and should not
 * be sent over the P2P network.
 */
static const unsigned int REJECT_INTERNAL = 0x100;
/** Too high fee. Can not be triggered by P2P transactions */
static const unsigned int REJECT_HIGHFEE = 0x100;

/** Get block file info entry for one block file */
CBlockFileInfo* GetBlockFileInfo(size_t n);

/** Dump the mempool to disk. */
bool DumpMempool();

/** Load the mempool from disk. */
bool LoadMempool();

/** Dump the BMM caches to disk. */
void DumpBMMCache();
/** The producer's bid blocks across a clean stop (bmmbids.dat) */
void DumpBMMBids();
void LoadBMMBids();

/** Load the BMM caches from disk. */
void LoadBMMCache();

/** Dump the cache of mainchain block hashes to disk */
//! Minimum client version able to read the BMM/main-block/withdrawal cache
//! files. Bump ONLY when their format changes - not on every release, or every
//! upgrade silently discards its own caches.
//!
//! The loader bails when the file's required version exceeds its own
//! CLIENT_VERSION, so this must not exceed the CLIENT_VERSION of any binary
//! meant to read the files (Core's 160000 would exceed every FreeBank
//! version, and no cache would ever be read back).
static const int FREEBANK_CACHE_MIN_VERSION = 20500;
//! A main-block cache filled from the pin holds null placeholders below it,
//! which a v0.2.24 or older binary would misread (it drops the second of two
//! equal leading hashes, shifting every height by one). Such a file requires
//! v0.2.25, so an older binary skips it and refills from genesis.
static const int MAIN_BLOCK_CACHE_PIN_MIN_VERSION = 22500;
//! bmm.dat's verified-BMM hashes mean "this block's bid was found on its L1
//! block", where the bid is BMMCommitment(header). A hash verified when the
//! bid was the merkle root proves nothing under this rule, and a -reindex that
//! trusted one would skip the bid check. bmm.dat is written requiring this
//! version; a file that requires less (v1.2.3 and older, and builds whose bid
//! was the merkle root) keeps its withdrawal-bundle and deposit entries but
//! loses its verified-BMM ones, so those blocks are checked again.
static const int BMM_CACHE_S5X2_MIN_VERSION = 1021100;

void DumpMainBlockCache();

/** Load the cache of mainchain block hashes from disk */
void LoadMainBlockCache();

/** Dump the cache of users withdrawal IDs */
void DumpWithdrawalIDCache();

/** Read the cache of users withdrawal IDs */
void LoadWithdrawalIDCache();

/** Create joined Withdrawal Bundle to be sent to the mainchain */
/** nL1TracksBundle: the template's answer to "does the L1 SCDB already track a bundle?", asked before its lock (MP1-6);
 *  -1 asks the L1 here. Replication (fReplicationCheck) never asks. */
bool CreateWithdrawalBundleTx(int nHeight, CTransactionRef& withdrawalBundleTx, CTransactionRef& withdrawalBundleDataTx, bool fReplicationCheck = false, bool fCheckUnique = false, int nL1TracksBundle = -1);

/**
 * If there are any Withdrawal Bundle (s) (note the limit per block is 1) verify
 * it, and optionally replicate it. This function will return by reference a
 * vector of withdrawals spent by the Withdrawal Bundle if it has been validated
 * so that ConnectBlock can update their status.
 */
bool VerifyWithdrawalBundles(std::string& strFail, int nHeight, const std::vector<CTransactionRef>& vtx, std::vector<SidechainWithdrawal>& vWithdrawal, uint256& hashWithdrawalBundle, uint256& hashWithdrawalBundleID, bool fReplicate = false);

/** Sort deposits by CTIP spend order */
bool SortDeposits(const std::vector<SidechainDeposit>& vDeposit, std::vector<SidechainDeposit>& vDepositSorted);

/** Check for RPC connection to mainchain node */
bool CheckMainchainConnection();
/** True while network activity is off because a mainchain connection check failed; cleared
 *  when the network is re-enabled. Read by the periodic restore below. */
extern std::atomic<bool> g_fNetworkDisabledByMainchain;
/** Scheduler job: if the network was disabled by a failed mainchain check and the mainchain
 *  answers again, re-enable it. */
void MaybeRestoreMainchainConnection();

/** Enable or disable networking and print log message */
void SetNetworkActive(bool fActive, const std::string& strReason = "");
/** Switch P2P off because the mainchain is unreachable; MaybeRestoreMainchainConnection,
 *  refreshbmm and connect_block may switch it back on (only if it was on before). */
void DisableNetworkForMainchain(const std::string& strReason);

/** Get the mainchain block hash from the BMM block's critical h* proof hex */
uint256 GetMainBlockHash(const CBlockHeader& block);

/**
 * Progress of an UpdateMainBlockHashCache walk, kept by a caller that retries
 * (FillMainBlockCacheForReplay). The hashes an attempt fetched before it failed
 * survive, so the next attempt continues from there instead of starting again
 * at the L1 tip. Only for a caller that is the cache's sole writer meanwhile.
 */
struct MainBlockCacheWalk {
    uint256 hashTip;               //!< L1 tip the saved walk started from
    std::deque<uint256> deqHash;   //!< hashes fetched so far, oldest (the cursor) first; hashTip not included
    uint256 hashCursor;            //!< deqHash.front()
    int nCursor = 0;               //!< L1 height of hashCursor
    int64_t nLastProgress = 0;     //!< GetTime() when the last ancestor batch arrived
};

/**
 * Update the BMM cache of mainchain blocks. Detect mainchain reorg & return
 * list of disconnected mainchain blocks if a reorg was detected.
 * pWalk (optional): keep and resume the walk's progress across failed attempts.
 */
bool UpdateMainBlockHashCache(bool& fReorg, std::vector<uint256>& vDisconnected, MainBlockCacheWalk* pWalk = nullptr);

/** CR1-33: bumped by every successful refresh of our list of L1 main-chain blocks (any caller). A peer whose header was
 *  answered "can't tell" is asked again only after a refresh that came after the answer (net_processing). */
extern std::atomic<uint64_t> g_nL1ListRefreshes;

//! -replaycachewait default: seconds without progress before startup gives up
//! filling the main block cache for a block replay (0 = wait until shutdown)
static const int64_t DEFAULT_REPLAY_CACHE_WAIT = 600;

/**
 * Fill the main block cache before a block replay (-reindex,
 * -reindex-chainstate, -loadblock, bootstrap.dat) starts. Retries until the
 * cache reaches the L1 tip, shutdown is requested, or nothing has progressed
 * for nNoProgressSeconds (0 = no limit). Mainchain orphans it finds are queued
 * for after the import. False with strError set when it gave up.
 */
bool FillMainBlockCacheForReplay(int64_t nNoProgressSeconds, std::string& strError);

//! How many of the newest cached mainchain heights VerifyMainBlockCache checks
static const uint32_t MAIN_BLOCK_CACHE_VERIFY_TAIL = 1000;

struct MainBlockCacheCheck {
    bool fL1Failed = false;   //!< the L1 did not answer; nothing was learned
    bool fBoundaryOK = false; //!< the tail's oldest height matched the L1
    int nFrom = -1;           //!< checked heights nFrom..nTo
    int nTo = -1;
};

/* Verify the newest MAIN_BLOCK_CACHE_VERIFY_TAIL entries of the mainchain
 * block cache with the mainchain, in one batch */
bool VerifyMainBlockCache(std::string& strError, MainBlockCacheCheck* pCheck = nullptr);

/**
 * UpdateMainBlockHashCache for a caller that must answer quickly (the BMM
 * RPCs): waits at most nWaitSeconds for the cache mutex. fBusy: it timed out.
 */
bool TryUpdateMainBlockHashCache(bool& fReorg, std::vector<uint256>& vDisconnected, int nWaitSeconds, bool& fBusy);
/** Our L1 list was brought to the L1's tip less than nMs ago (the chain-work sync test's freshness) */
bool MainBlockCacheAtTipWithinMs(int64_t nMs);

/** Disconnect blocks with a BMM commit from an orphan mainchain block. While
 *  blocks are being imported or replayed (fImporting, fReindex) the orphans
 *  are queued instead, for HandleQueuedMainchainReorgs. */
void HandleMainchainReorg(const std::vector<uint256>& vOrphan);

/** Clear the marks HandleMainchainReorg (and an import, CR2-3) set on side blocks whose L1 block is on the L1's main
 *  chain again. A pass runs only when the L1 list's tip or the marks changed since the last one (NX-46). True when it
 *  cleared a block. */
bool ReconsiderSideBlocksOfReturnedL1Blocks();
/** NX-46: after a refresh of the L1 list, handle its reorg (HandleMainchainReorg) and clear the marks whose L1 block came
 *  back, then activate the best chain if any cleared. Every refresh site outside an import uses it. Not with cs_main. */
void HandleL1ListRefresh(bool fReorg, const std::vector<uint256>& vOrphan);
/** CR1-11: was pindex (or the failed ancestor its FAILED_CHILD mark comes from) failed only because its L1 anchor was
 *  orphaned (BLOCK_FAILED_ORPHAN_L1)? Then a header on it, or a copy of it, comes from a peer that hasn't seen the L1
 *  reorg yet: refuse it, but score nothing and don't disconnect. Requires cs_main. */
bool FailedOnlyForOrphanedL1(const CBlockIndex* pindex);

/** Handle the mainchain orphans queued during the block import (ThreadImport
 *  calls it once the import is done). */
void HandleQueuedMainchainReorgs();

CScript EncodeWithdrawalFees(const CAmount& amount);

bool DecodeWithdrawalFees(const CScript& script, CAmount& amount);

/** True if this network uses the CUSF enforcer BlindedM6 withdrawal-bundle
 * layout (fee at vout[0] as an 8-byte big-endian push, payouts after, no
 * return-dest marker). Params-driven; -cusfbundleformat may force it on
 * regtest only (bench testing). */
bool UseCUSFBundleFormat();

/** CUSF BlindedM6 fee output: OP_RETURN PUSH8(fee as big-endian uint64). */
CScript EncodeWithdrawalFeesCUSF(const CAmount& amount);

bool DecodeWithdrawalFeesCUSF(const CScript& script, CAmount& amount);

uint256 GetWithdrawalRefundMessageHash(const uint256& id);

#endif // BITCOIN_VALIDATION_H
