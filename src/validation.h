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
struct CBill;
struct OpRule;
struct BillIssue;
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
/** Remember a pooled token CLAIM's Ys for the stale sweep (ATMP, at admission). Under cs_main. */
void RememberPooledClaimYs(const uint256& txid, const std::vector<CPubKey>& vY);
/** Tests only: start a new generation of the pooled CLAIMs' Y cache, as reaching its cap does. Under cs_main. */
void RotatePooledClaimYsForTest();
/** Remember the keyset records a pooled token POST or CLAIM passed its keyset checks against (TokenKeysetMemo's
 *  hash; ATMP, at admission, and the sweep). Under cs_main. */
void RememberPooledKeysets(const uint256& txid, const uint256& hashKeysets);
/** Tests only (keyset memo): that memo's entry count (both generations), whether txid has one, a new generation as its
 *  cap starts, all under cs_main; and how many pooled ops the stale sweep ran keyset checks for since start. */
size_t PooledKeysetEntriesForTest();
bool HasPooledKeysetsForTest(const uint256& txid);
void RotatePooledKeysetsForTest();
uint64_t StaleSweepKeysetChecksForTest();
/** Tests only: start a new generation of the DLEQ cache, as reaching its cap does; and how many DLEQs were verified
 *  for real inside an FbSigCacheScope (cache misses) since start. */
void RotateFbDleqCacheForTest();
uint64_t FbDleqVerifiedForTest();
/** Tests only: how many pooled ops the stale rate sweep (EvictStaleRatePosts) has looked at since start. */
uint64_t RateSweepVisitsForTest();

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

/** From the family rules' switch, a block's walk units (block cost: house ledger records its transactions walk, charged
 *  from the records as the block found them) are at most this many (ConnectBlock, "bad-blk-walk-units"); the block
 *  assembler leaves out what would pass it. Each also counts UNITS_WALK in the block's signature-check count. */
static const uint64_t MAX_BLOCK_WALK_UNITS = 400000;
/** The walk units of one transaction, from the house records as the block found them (fnHouseAtStart: the house DB
 *  in ConnectBlock, the tip's in the assembler), never from what the walks iterate. 0 for every op that walks nothing
 *  that grows with a house. */
uint64_t TxWalkUnits(const CTransaction& tx, int nHeight, const std::function<bool(uint32_t, CHouse&)>& fnHouseAtStart);
/** A house's shortfall-ledger entries count in the walk units by this many a unit (rounded up): the house's read counts
 *  SHORTFALL_LEDGER_READ_UNITS a unit, and each rewrite of it SHORTFALL_LEDGER_WRITE_UNITS (BlockWalkMeter). */
static const uint64_t SHORTFALL_LEDGER_ENTRIES_A_UNIT = 64;
static const uint64_t SHORTFALL_LEDGER_READ_UNITS = 10;
static const uint64_t SHORTFALL_LEDGER_WRITE_UNITS = 10;
/** A block's store of a house's shortfall ledger: the record and its before-image (the block's undo record) go into the
 *  block's side DB batch once a house a block, whatever the rewrites before it, and their commit to disk sets the cost.
 *  This many walk units a 64 entries of E + 1 (E the ledger's entries at the block's start: a block adds one entry at
 *  most, see BlockWalkMeter), charged once a house a block to the first SWAP_PAY or SWAP_CLAIM at the house
 *  (BlockWalkMeter), beside each rewrite's SHORTFALL_LEDGER_WRITE_UNITS. It holds a block of rewrites, one at each of
 *  many houses, to at most 14 MB of batch at every ledger size the rules allow (13.8 MB at the most, at 12,287 entries;
 *  33 SWAP_PAYs at the largest ledgers, 13.7 MB). */
static const uint64_t SHORTFALL_LEDGER_STORE_UNITS = 37;
/** The largest shortfall ledger the rules allow, in entries: a rewrite keeps only the entries inside the lapse
 *  (Consensus::GramParams::nShortfallLapseSecs, 90 days on every network: 12,960 clock values back from the block's),
 *  and from the family switch the adds of one block join its one entry at the block's clock, so a ledger holds at most
 *  one entry for each of 12,961 clock values. */
static const uint64_t SHORTFALL_LEDGER_MAX_ENTRIES = 7776000 / 600 + 1;
/** One read of the LevelDB block that holds the largest ledger, in walk units. The side DB stores a value in the data
 *  block of the keys just before it (a block closes once it passes 4 KB), so reading any record in that block reads
 *  and checksums the whole block: up to the ledger's 12,961 x 16 = 207,376 bytes, 203 KiB. It counts one unit a KiB of
 *  that maximum: a block read copies and checksums its bytes, about 0.3 us a KiB on a 3.2 GHz desktop core, where the
 *  block of 24 CLOSEs at the largest records runs at 0.6 to 0.7 us a unit, so the charge holds the read over twice.
 *  Charged for each house a transaction names whose block-start ledger exists (a house without one is answered by the
 *  side DB's bloom filter, no block read), and again for each rewrite of an existing ledger (BlockWalkMeter). */
static const uint64_t SHORTFALL_LEDGER_BLOCK_READ_UNITS = (SHORTFALL_LEDGER_MAX_ENTRIES * 16 + 1023) / 1024;
/** A pledge MERGE's walk units: its pass over the house's tranches counts by this many a unit (rounded up), and each
 *  coin read of its partner's pledge outpoints counts PLEDGE_COIN_READ_UNITS. */
static const uint64_t TRANCHES_A_UNIT = 64;
static const uint64_t PLEDGE_COIN_READ_UNITS = 4;
/** A house's partner record ('P', SerializeHousePartners) in bytes as the walk units count it: from its entries, each
 *  kind at its largest serialized size, never from its stored length. The version byte and the record's three counts,
 *  each at most 9 bytes; each partner's own fields with its par amount and its merged coin (a 33-byte key, its count
 *  byte, the pledge outpoints' count byte and the parts' count byte included); each pledge outpoint; each tranche; and
 *  each part of a merged coin. */
static const uint64_t HOUSE_PARTNERS_HEAD_BYTES = 1 + 3 * 9;
static const uint64_t HOUSE_PARTNERS_PARTNER_BYTES = 109;
static const uint64_t HOUSE_PARTNERS_PLEDGE_BYTES = 36;
static const uint64_t HOUSE_PARTNERS_TRANCHE_BYTES = 16;
static const uint64_t HOUSE_PARTNERS_PART_BYTES = 12;
/** A block's rewrite of a house's partner record counts this many walk units a KiB of the record's bytes as the block
 *  found it (HousePartnersBytes, in whole KiB rounded up, at least one). A rewrite stores the record and its
 *  before-image in the block's undo record. Measured: the base sweep's house case, 20 runs, the rewrite's units a KiB
 *  between a solo house and 64 partners of 64 pledge coins (TOPUP, ADMIT and the pledge ESCROW_MERGE, the largest with
 *  a merged coin of 127 parts: 46), ceil(1.15 x the second-highest), less the read's 10: 36. It is 49, so that a block
 *  of rewrites puts at most 14 MB in the block's side DB batch with the before-images at every record size the rules
 *  allow, by its walk units alone (an op of base 0 at each house, the worst: 13.9 MB at the most; 31 TOPUPs at
 *  213,305-byte records, 13.3 MB). */
static const uint64_t HOUSE_PARTNERS_WRITE_UNITS = 49;
/** A block's write of a house's header group: its header record ('D', CHouseHeader, at most 734 bytes) and its two
 *  index keys ('E' and 'G'; HouseDB::WriteHouseHeaderRecords), with their before-images in the block's undo record,
 *  1,640 bytes at the most, written once a house a block whatever the ops before it. Charged once a house a block, to
 *  the first transaction whose commit may write the group (HeaderWritesByTx, BlockWalkMeter), and to each REGISTER
 *  for its new house: the group's bytes at 35 a walk unit (a walk budget's 14 MB), rounded up. */
static const uint64_t HOUSE_HEADER_WRITE_UNITS = 47;
/** The byte terms' rate: a block's side DB writes at this many bytes a walk unit, so a walk budget's writes come to
 *  14 MB at the most (HOUSE_HEADER_WRITE_UNITS, ISSUED_TOKEN_WRITE_UNITS, NewHousePartnersUnits). */
static const uint64_t WALK_WRITE_BYTES_A_UNIT = 35;
/** A REGISTER's new partner record ('P'): its bytes as the walk units count them (HousePartnersBytes: one pledge coin
 *  and one tranche a founding partner, as the REGISTER writes it), at WALK_WRITE_BYTES_A_UNIT, rounded up. A new
 *  record has no before-image. Payload bytes only; 0 for any other op. */
uint64_t NewHousePartnersUnits(const CTransaction& tx);
/** A block's write of an issued token's record ('T', CIssuedToken, at most 281 bytes; its key 33) with its
 *  before-image in the block's undo record, written once a token a block whatever the ops before it: charged once a
 *  token a block, to the first transaction whose commit may rewrite it (TokensRewrittenByTx, BlockWalkMeter), at
 *  WALK_WRITE_BYTES_A_UNIT, rounded up. A token's creation (CREATE, CREATE_V2, a pool's LP share at POOL_CREATE) is
 *  paid by its weight. */
static const uint64_t ISSUED_TOKEN_WRITE_UNITS = 19;
/** House's partner record in bytes as the walk units count it (HOUSE_PARTNERS_HEAD_BYTES and the rest above): at least
 *  its serialized size. */
uint64_t HousePartnersBytes(const CHouse& house);
/** The walk units of a block's rewrite of a partner record: HOUSE_PARTNERS_WRITE_UNITS a KiB of the record as the block
 *  found it, at least one KiB (null: none at the block's start, one KiB). */
uint64_t HousePartnersWriteUnits(const CHouse* pHouseAtStart);
/** A block's first read of a house's partner record counts this many walk units a KiB of the record's bytes as the
 *  block found it (HousePartnersBytes, in whole KiB rounded up, at least one): the shortfall ledger's read rate. */
static const uint64_t HOUSE_PARTNERS_READ_UNITS = SHORTFALL_LEDGER_READ_UNITS;
/** The walk units of a block's first read of a partner record: HOUSE_PARTNERS_READ_UNITS a KiB of the record as the
 *  block found it, at least one KiB; none for a house with no record at the block's start (null). */
uint64_t HousePartnersReadUnits(const CHouse* pHouseAtStart);
/** The house whose partner record tx may rewrite (its leading house id), 0 for none: TOPUP, ADMIT, EXIT, WINDDOWN, CLOSE
 *  and RECLAIM; a pledge ESCROW_MERGE; and the ops whose first at a house takes its snapshot (MaterializeInsolvency,
 *  which writes each partner's live money: a note CLAIM, SWAP_CLAIM, TOKEN_COLLECT or CLAIM_COLLECT, a deposit CLAIM),
 *  with fSnapshot set for these. Payload bytes only. */
uint32_t PartnersRewrittenByTx(const CTransaction& tx, bool& fSnapshot);
/** The houses a transaction names: its house slots and the house whose status it reads (GetHouseStateKeys), and a house
 *  op's leading house id (the slot-free ones too: RATE, ESCROW_MERGE, the member ops), REGISTER and REGISTER_MO aside.
 *  Payload bytes only, never a record. Sorted, each once, 0 left out. */
std::vector<uint32_t> HousesNamedByTx(const CTransaction& tx);
/** The house whose whole record (its partner record with it) tx's check reads though tx doesn't name it (its leading
 *  house id), 0 for none: a CLAIM_REGISTER, the note form and the deposit form, and a TOKEN_KEYSET. Payload bytes
 *  only. */
uint32_t PartnersReadByTx(const CTransaction& tx);
/** The houses whose header group ('D' with its 'E' and 'G' keys) the block's commit may write for tx: a house-slot
 *  op's houses (GetHouseSlotSet), and the leading house of an op whose row writes its house without a slot
 *  (APPLY_HOUSE_SET: ESCROW_MERGE; TOKEN_CLAIM and both CLAIM_REGISTER rows, whose totals the block adds to the
 *  header at its end). A REGISTER's new house aside (BlockWalkMeter charges the op). Payload bytes only. Sorted, each
 *  once, 0 left out. */
std::vector<uint32_t> HeaderWritesByTx(const CTransaction& tx);
/** The existing tokens whose record ('T') the block's commit may rewrite for tx: MINT, BURN, BURN_V2, FREEZE,
 *  UNFREEZE, ROTATE_ISSUER and ROTATE_FREEZE their token; POOL_ADD and POOL_REMOVE their pool's LP share. Payload bytes
 *  only (each form's token id leads its payload). */
std::vector<uint256> TokensRewrittenByTx(const CTransaction& tx);
/** A block's op on an existing bill reads the bill's record ('B') and rewrites it: BILL_READ_UNITS and BILL_WRITE_UNITS
 *  walk units a KiB of the record as the block found it (its stored bytes, in whole KiB rounded up, at least one). The
 *  read is the partner record's read rate. The base sweep's bill case (20 runs: the 10 KiB between nine bill ops at 0
 *  links and at 46 links with a 4,096-byte body) gave the write 12; it is 43, so that a block of such ops puts at most
 *  14 MB in the block's side DB batch with the before-images at every record size the rules allow (CLAIMs, the
 *  smallest base: 13.9 MB at the most, at 10 KiB records; 619 CLAIMs of the largest bills, 13.7 MB). A bill ISSUE pays
 *  it on its new record. */
static const uint64_t BILL_READ_UNITS = HOUSE_PARTNERS_READ_UNITS;
static const uint64_t BILL_WRITE_UNITS = 43;
/** A bill's record in bytes as stored (its serialized size). */
uint64_t BillRecordBytes(const CBill& bill);
/** The walk units of a block's op on a bill: the read and the rewrite of its record as the block found it; none for no
 *  bill at the block's start (null). */
uint64_t BillRecordUnits(const CBill* pBillAtStart);
/** The bytes of the record a bill ISSUE with this payload writes: BillRecordBytes of the bill it makes, from its body,
 *  its three keys and its reference house (which picks the layout); every other field is fixed width. */
uint64_t BillIssueRecordBytes(const BillIssue& issue);
/** The walk units of a new bill's record, which a bill ISSUE writes: BILL_WRITE_UNITS a KiB of BillIssueRecordBytes,
 *  rounded up, at least one KiB; 0 for any other transaction or a payload that doesn't decode. Payload bytes only. */
uint64_t BillIssueWriteUnits(const CTransaction& tx);
/** The bill whose record tx's check reads and whose effects rewrite it: the leading bill id of every bill op but ISSUE
 *  (the op table's BILL_ID keys, the same bytes as the bill slot's), 0 for none. Payload bytes only. */
uint32_t BillReadByTx(const CTransaction& tx);
/** Each house a settlement names costs this many walk units beyond its row's base and what the meter charges for the
 *  house's records (its ledger and partner record reads): the per-house work of a settlement's checks and effects, its
 *  till (the 30-day ECX and USD windows, each attested token's record and charter entry, the pending swaps) and status
 *  reads, and its record's rewrite, measured at houses at their largest such state (the base sweep's settle case:
 *  MAX_CHARTER_TOKENS attested tokens, 31 day records in both series, a pending swap; NET of 3 houses against NET of
 *  100, 20 runs, ceil(1.15 x the second-highest)). */
static const uint64_t SETTLE_HOUSE_UNITS = 249;
/** A settlement's per-house walk units: SETTLE_HOUSE_UNITS for each house its payload names (SettleSlotHouses: an
 *  EXCHANGE's two, a NET's vHouseID); 0 for any other transaction or a payload whose houses don't read. Payload bytes
 *  only. */
uint64_t SettleHouseUnits(const CTransaction& tx);
/** A swap PROTEST's search for its lapse height (HouseSwapLapseHeight) reads at most CLOCK_SEARCH_MAX_READS clock
 *  records (it halves a range of heights below 2^32), each priced as a point read (PLEDGE_COIN_READ_UNITS). */
static const uint64_t CLOCK_SEARCH_MAX_READS = 32;
static const uint64_t CLOCK_SEARCH_READ_UNITS = PLEDGE_COIN_READ_UNITS;
/** The walk units of a swap PROTEST's search from the family rules' switch at nHeight, where it runs:
 *  CLOCK_SEARCH_MAX_READS x CLOCK_SEARCH_READ_UNITS, whatever it reads; 0 for every other transaction and below the
 *  switch. */
uint64_t ClockSearchUnits(const CTransaction& tx, int nHeight);
/** An op's walk units for what it carries: its row's nKiBWalkUnits for each KiB of the tx's weight / 4 (inputs,
 *  outputs and payload alike), rounded up once; 0 for a row without them. */
uint64_t TxKiBWalkUnits(const OpRule& rule, const CTransaction& tx);
/** Each issued input whose frozen-units record ('F', IssuedFrozenKey) is there when it's spent costs this many walk
 *  units: ConnectIssuedTx reads the record and erases it, and the block's commit reads its before-image into the undo
 *  record (the base sweep's token case: TRANSFERs of 800 such inputs, against one; 20 runs, ceil(1.15 x the
 *  second-highest)). */
static const uint64_t FROZEN_ERASE_UNITS = 119;
/** The walk units of tx's spends of frozen-units records: FROZEN_ERASE_UNITS for each input fnFrozen says has one at the
 *  block's start (the meter's point read). The block start's records are all there is to charge: a FREEZE or UNFREEZE
 *  writes records only under coins no transaction in its block spends (CheckBlockCreditSlots' bad-blk-freeze-spend).
 *  Only the transactions that may spend issued coins are asked about (IssuedAnnexAllowed: a record exists only under
 *  an unspent issued coin); 0 for every other transaction. */
uint64_t IssuedFrozenUnits(const CTransaction& tx, const std::function<bool(const COutPoint&)>& fnFrozen);
/** The walk units of a house's escrow coins beyond what TxWalkUnits and weight price, from the base sweep's house case
 *  (one run each, at the ledger reference's lowest rate, times 1.15; the 20-run sweep's ceil(1.15 x the second-highest)
 *  is at or below each: 21, 31 and 8):
 *  - ESCROW_LIST_COIN_UNITS: a spent coin that isn't a pledge (a CHANGE or RESERVE coin): its list entry looked up and
 *    dropped, and the entry's before-image read at commit (ESCROW_MERGE of 500 coins of a list of 4,096).
 *  - ESCROW_LIST_WALK_UNITS: a listed coin where the checks walk both lists, reading each coin again and looking it up
 *    on each list (WINDDOWN of two lists of 4,096, net of the coins' own units).
 *  - ESCROW_PLEDGE_COIN_UNITS: a stored pledge whose coin those checks read (CLOSE of 64 partners' 64 coins each). */
static const uint64_t ESCROW_LIST_COIN_UNITS = 33;
static const uint64_t ESCROW_LIST_WALK_UNITS = 46;
static const uint64_t ESCROW_PLEDGE_COIN_UNITS = 9;
/** The escrow units of tx, for an op whose row may spend its house's escrow coins at nHeight (OpMaySpendHouseEscrow:
 *  WINDDOWN from the switch, RECLAIM, RELEASE, CLOSE, ESCROW_MERGE, the waterfall's claims and collects; each names its
 *  house first in its payload), from the house's block-start record (fnHouseAtStart, which the meter reads for the op
 *  already): ESCROW_LIST_COIN_UNITS for each input that isn't one of the house's pledge coins (a partner's pledge
 *  outpoint or merged coin; a funding input is charged too); and where the checks walk every pledge and both lists
 *  (CLOSE, WINDDOWN, and RECLAIM at an insolvent house: TxWalkUnits' walks), ESCROW_PLEDGE_COIN_UNITS for each stored
 *  pledge outpoint and ESCROW_LIST_WALK_UNITS for each listed coin. 0 for every other transaction, and for one whose
 *  house has no block-start record (its check refuses it). */
uint64_t EscrowCoinSpendUnits(const CTransaction& tx, int nHeight,
                              const std::function<bool(uint32_t, CHouse&)>& fnHouseAtStart);
/** A block's walk units, transaction by transaction: ConnectBlock's, from the block's start, and the block assembler's,
 *  from the tip (its template's start), by this one function:
 *  - each transaction's TxWalkUnits;
 *  - for each house a transaction names (HousesNamedByTx) that no earlier one in the block named: 10 x ceil(E / 64),
 *    E its shortfall ledger's entries at the start (fnEntries: ShortfallLedgerEntries, the record's length, no decode),
 *    plus SHORTFALL_LEDGER_BLOCK_READ_UNITS if E > 0;
 *  - for each house a transaction names or reads the whole record of (PartnersReadByTx) whose partner record no
 *    earlier one in the block read: HousePartnersReadUnits of its block-start partner record;
 *  - for each SWAP_PAY and SWAP_CLAIM (either may rewrite its house's ledger): 10 x ceil((E + 1) / 64), plus
 *    SHORTFALL_LEDGER_BLOCK_READ_UNITS if E > 0;
 *  - for each house whose ledger a SWAP_PAY or SWAP_CLAIM may rewrite that no earlier one in the block may:
 *    SHORTFALL_LEDGER_STORE_UNITS x ceil((E + 1) / 64), the ledger's store in the block's batch. A block writes each
 *    house's ledger once at most (its final bytes, with one before-image), so it is charged once, at the block-start E;
 *  - for each house whose partner record a transaction may rewrite (PartnersRewrittenByTx; a snapshot op only where the
 *    block-start record is insolvent and not yet materialized) that no earlier one in the block may:
 *    HousePartnersWriteUnits of the block-start record. A block writes each house's partner record once at most
 *    (its final bytes, if they changed), so it is charged once, at the record's block-start size;
 *  - for each house whose header group a transaction's commit may write (HeaderWritesByTx) that no earlier one in the
 *    block may: HOUSE_HEADER_WRITE_UNITS. A block writes each house's header group once at most (its final bytes, with
 *    one before-image), so it is charged once; and for each REGISTER, HOUSE_HEADER_WRITE_UNITS for its new house and
 *    NewHousePartnersUnits for its new partner record;
 *  - for each token whose record a transaction's commit may rewrite (TokensRewrittenByTx) that no earlier one in the
 *    block may: ISSUED_TOKEN_WRITE_UNITS, once a token a block;
 *  - for each bill a transaction reads (BillReadByTx) that no earlier one in the block read: BillRecordUnits of the
 *    block-start bill (fnBillAtStart). The bill slot keeps a block to one op a bill (CheckBlockCreditSlots), so a bill
 *    grows in a block by one endorsement at most;
 *  - for each bill ISSUE, the new record's write (BillIssueWriteUnits);
 *  - for each family op, its row's base walk units (OpRule::nBaseWalkUnits): the op's fixed part, measured;
 *  - for each op whose row has walk units a tranche (OpRule::nTrancheWalkUnits: the ops that read their house's
 *    counted capital), that many for each escrow tranche of its slot's house at the block's start;
 *  - for each op that may spend its house's escrow coins, EscrowCoinSpendUnits from the block-start house record;
 *  - for each swap PROTEST from the family rules' switch, its search's reads (ClockSearchUnits);
 *  - for each op whose row has walk units a KiB (OpRule::nKiBWalkUnits), that many for each KiB of the tx's weight / 4
 *    (TxKiBWalkUnits);
 *  - for each settlement, SettleHouseUnits for each house its payload names;
 *  - for each transaction that may spend issued coins, IssuedFrozenUnits for each input with a frozen-units record at
 *    the block's start (fnFrozenAtStart).
 *  Every rewrite in the block is charged at the block-start E: a rewrite adds one entry at most (SwapSettle; SwapClaim
 *  only takes away) and its prune only shrinks the ledger, and from the switch the block's adds are at the block's
 *  clock value and join its one entry there (an entry takes any sum in the money range), so no rewrite in the block
 *  reads or writes more than E + 1 entries. The checks' reads take the block-start ledger, decoded once a house a block
 *  (ShortfallLedgerBlockScope).
 *  What the block names decides it, never which records the checks read. fUnits false: no units (and no reads), only
 *  the houses named, for the ledger read guard (ShortfallLedgerChargedScope). */
class BlockWalkMeter
{
public:
    /** fnFrozenAtStart: is there a frozen-units record under this coin at the block's start (IssuedFrozenUnits' point
     *  read)? ConnectBlock and the block assembler pass the units DB as the block found it; a test that builds no
     *  issued coins may leave it out (no frozen units). */
    BlockWalkMeter(int nHeight, std::function<bool(uint32_t, CHouse&)> fnHouseAtStart,
                   std::function<uint64_t(uint32_t)> fnEntries, std::function<bool(uint32_t, CBill&)> fnBillAtStart,
                   bool fUnits, std::function<bool(const COutPoint&)> fnFrozenAtStart = nullptr);
    /** The houses transactions not yet in the block (the rest of a package) name, those whose partner records they read
     *  and those whose partner records they rewrite, and those whose shortfall ledgers they rewrite, and those whose
     *  header groups they may write; and the bills they read. */
    struct Pending {
        std::set<uint32_t> setNamed;
        std::set<uint32_t> setPartnersRead;
        std::set<uint32_t> setPartners;
        std::set<uint32_t> setLedgers;
        std::set<uint32_t> setHeaders;
        std::set<uint256> setTokens;
        std::set<uint32_t> setBills;
    };
    /** The units tx adds after the block's transactions so far and those in pending; its houses join pending. Nothing
     *  is charged. */
    uint64_t Units(const CTransaction& tx, Pending& pending) const;
    /** Charge tx: its units join the block's and its houses are named from here on. Returns its units. */
    uint64_t Add(const CTransaction& tx);
    uint64_t Total() const { return nTotal; }
    const std::set<uint32_t>& Named() const { return setNamed; }
    /** The houses whose partner record read the block has charged: those named and PartnersReadByTx's. */
    const std::set<uint32_t>& PartnersRead() const { return setPartnersRead; }
    /** The houses whose partner record rewrite the block has charged (fUnits false: every house a transaction may
     *  rewrite it for, snapshot ops' included, no record read). */
    const std::set<uint32_t>& PartnersCharged() const { return setPartners; }
    /** The houses whose shortfall ledger store (SHORTFALL_LEDGER_STORE_UNITS) the block has charged (fUnits false:
     *  every house a SWAP_PAY or SWAP_CLAIM leads with, no record read). */
    const std::set<uint32_t>& LedgersStored() const { return setLedgers; }
    /** The houses whose header group write (HOUSE_HEADER_WRITE_UNITS) the block has charged (fUnits false: every house
     *  HeaderWritesByTx gives, no record read). */
    const std::set<uint32_t>& HeadersCharged() const { return setHeaders; }
    /** The tokens whose record write (ISSUED_TOKEN_WRITE_UNITS) the block has charged (fUnits false: every token
     *  TokensRewrittenByTx gives). */
    const std::set<uint256>& TokensCharged() const { return setTokens; }
    /** The bills whose record read and rewrite the block has charged (fUnits false: every bill a transaction reads, no
     *  record read). */
    const std::set<uint32_t>& BillsCharged() const { return setBills; }
private:
    uint64_t Entries(uint32_t nHouseID) const;
    int nHeight;
    std::function<bool(uint32_t, CHouse&)> fnHouseAtStart;
    std::function<uint64_t(uint32_t)> fnEntries;
    std::function<bool(uint32_t, CBill&)> fnBillAtStart;
    bool fUnits;
    std::function<bool(const COutPoint&)> fnFrozenAtStart;
    uint64_t nTotal = 0;
    std::set<uint32_t> setNamed;
    std::set<uint32_t> setPartnersRead;
    std::set<uint32_t> setPartners;
    std::set<uint32_t> setLedgers;
    std::set<uint32_t> setHeaders;
    std::set<uint256> setTokens;
    std::set<uint32_t> setBills;
    mutable std::map<uint32_t, uint64_t> mapEntries;   //!< fnEntries' answers, read once a house
};

struct SidechainDeposit;
struct SidechainWithdrawal;
/** A deposit FreeBank does not credit becomes a withdrawal row paid to an L1 script (D-2026-11-19-1). */
static const std::string DEPOSIT_REFUND_TAG = "refund:";            // strRefundDestination sentinel prefix
static const size_t DEPOSIT_REFUND_ORDER_BYTES = 17;               // the sentinel's text after the tag: "%010d:%06u"
/** D-2026-12-30-1: a refund's fee, set when it is queued, is DEPOSIT_REFUND_MAINCHAIN_FEE doubled for every
 *  DEPOSIT_REFUND_FEE_STEP refunds waiting (Q), at most DEPOSIT_REFUND_FEE_MAX_DOUBLINGS times (2,560,000 from Q = 40).
 *  It goes to the eCash miners, as the row's mainchainFee. */
static const CAmount DEPOSIT_REFUND_MAINCHAIN_FEE = 10000;
static const unsigned int DEPOSIT_REFUND_FEE_STEP = 5;
static const unsigned int DEPOSIT_REFUND_FEE_MAX_DOUBLINGS = 8;
static const uint64_t DEPOSIT_REFUND_WAITING_COUNTED = DEPOSIT_REFUND_FEE_STEP * DEPOSIT_REFUND_FEE_MAX_DOUBLINGS;
static const unsigned int DEPOSIT_REFUND_MAX_INDEX = 1000000;       // the sentinel's index field is 6 digits
/** D-2026-12-30-1: a bundle's first places go to waiting refunds, first in, first out, up to this many; then user
 *  withdrawals by fee; then more refunds in what weight is left. */
static const unsigned int RESERVED_REFUND_PLACES = 20;
CAmount DepositRefundFee(uint64_t nWaiting);
CScript WithdrawalPayoutScript(const SidechainWithdrawal& w);
bool WithdrawalPayoutRefused(const SidechainWithdrawal& w);
bool IsDepositRefund(const SidechainWithdrawal& w);
bool MakeDepositRefund(const SidechainDeposit& d, int nHeight, unsigned int nIndex, uint64_t nWaiting,
                       SidechainWithdrawal& refund);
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
/** FbVerifyStrict's calls so far, cached or not (block cost: the signature-check count's unit tests). */
uint64_t FbVerifyStrictCalls();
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

enum class OpPath : uint8_t;   // consensus/validation.h
/** The score a refusal gives the peer that sent it, from its reason's class (refusal_ban.h) and its path. Called
 *  where a refusal leaves validation for a peer: AcceptToMemoryPool's exit (OpPath::ATMP), and ConnectTip's,
 *  ProcessNewBlock's and ProcessNewBlockHeaders' (OpPath::BLOCK). On the mempool's paths it only lowers: a listed
 *  reason that isn't BYTES or HELD scores 0. On the block path every refusal scores 100, but L1 and CORE10 (10) and
 *  ZERO (0); a NODE reason never gets here (state.Error, or a damaged read's abort), but a noclock reason issued
 *  at height <= 1, where no node has a clock yet (100). Same code, reason, corruption flag and debug message; a valid
 *  state and state.Error are left alone. Marks read the reason, never the score. */
void ScoreRefusal(CValidationState& state, OpPath path);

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
/** Do the gold and USD rules (D-2026-12-23-3, -4) apply at nHeight? The one reader of nNativeTokenHeight (through
 *  Consensus::Params::NativeTokensOn): never on a public network until the build is complete. */
bool NativeTokensOn(int nHeight);
/** Do the family refactor's rule changes apply at nHeight? The one reader of nFamilyRuleHeight (through
 *  Consensus::Params::FamilyRulesOn): never on a public network until the refactor is complete. Each caller keeps the
 *  rule it replaces for blocks below the switch. */
bool FamilyRulesOn(int nHeight);

struct TokenEffects;
/** A failed-house claim registration's contextual check (validation_claim.cpp; D-2026-12-24-4), the note form
 *  (NOTE_OP_CLAIM_REGISTER) and the deposit form (DEPOSIT_OP_CLAIM_REGISTER) alike. fnGetHouseConfirmed reads the
 *  CONFIRMED house; fnGetInputCoin resolves the tx's inputs. On success the claim record and the house's count go to
 *  eff (no house record is written). fSkipStateFree: the stale sweep, which skips the holder's signature. */
bool CheckFailedClaimRegister(const CTransaction& tx, CValidationState& state, int nHeight,
                              const std::function<bool(uint32_t, CHouse&)>& fnGetHouseConfirmed,
                              const std::function<bool(const COutPoint&, Coin&)>& fnGetInputCoin,
                              TokenEffects& eff, OpPath path, bool fSkipStateFree);
/** Tests only: how many registration signature hashes CheckFailedClaimRegister has computed (the sweep computes none). */
uint64_t FailedClaimRegisterSigHashesForTest();
struct CFailedClaim;
/** A failed-house claim record as confirmed (HouseDB). The only record reader a COLLECT is given, in a block and in the
 *  mempool alike, so a registration in the same block reads as unknown wherever it sits. */
bool ConfirmedFailedClaim(uint32_t nHouseID, const COutPoint& out, CFailedClaim& rec);
/** A failed-house COLLECT's contextual check (validation_claim.cpp; NOTE_OP_CLAIM_COLLECT, D-2026-12-24-4): a slot op.
 *  fnGetHouse reads the block's house; fnGetCoin the escrow inputs; fnGetClaimConfirmed the confirmed records
 *  (ConfirmedFailedClaim). On success the paid records go to eff, the house to houseOut (fHouseChanged), and
 *  *pnPinnedPayouts, when given, is how many leading outputs consensus pinned (the escrow change, the payouts and the
 *  relayers' fees), which policy's dust rule skips. */
bool CheckFailedClaimCollect(const CTransaction& tx, CValidationState& state, int nHeight,
                             const std::function<bool(uint32_t, CHouse&)>& fnGetHouse,
                             const std::function<bool(const COutPoint&, Coin&)>& fnGetCoin,
                             const std::function<bool(uint32_t, const COutPoint&, CFailedClaim&)>& fnGetClaimConfirmed,
                             TokenEffects& eff, CHouse& houseOut, bool& fHouseChanged, OpPath path,
                             size_t* pnPinnedPayouts = nullptr);
/** Tests only: the coins the mempool's stale sweep has read through its unit-accounting view (a pooled registration adds
 *  none). */
uint64_t StaleSweepCoinReadsForTest();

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
class L1BlockEventsMemo;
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
                            std::string& strWhy, L1BlockEventsMemo* pMemo = nullptr);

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

/** The last connected block's side DB commit, its regtest write kinds log line (FBWRITES, which reads the block's
 *  undo record back; 0 elsewhere) and its regtest cap log lines (FB6CAPS, all of them; 0 elsewhere), in microseconds;
 *  -debug=bench logs the first two. */
extern std::atomic<int64_t> g_nLastSideDBCommitMicros;
extern std::atomic<int64_t> g_nLastSideDBKindsLogMicros;
extern std::atomic<int64_t> g_nLastCapsLogMicros;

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
 *  redeem scripts), as Core 30's policy. From the family rules' switch, a block's
 *  transactions too (ConnectBlock). */
static const unsigned int MAX_TX_LEGACY_SIGOPS = 2500;
/** From the family rules' switch, the most legacy signature operations a block's transactions may run together, each
 *  counted as GetSpentLegacySigOps counts it (the per-block budget). */
static const unsigned int MAX_BLOCK_LEGACY_SIGOPS = 20000;
/** Block cost, part 3: from the family rules' switch, the most signature checks a block's transactions may make
 *  together, and one transaction alone (a fifth; the pool's bound too), each counted as GetTxCheckUnits counts it,
 *  before any of them runs. The block's count also holds UNITS_WALK for each of its walk units. */
static const uint64_t MAX_BLOCK_SIG_CHECKS = 30000;
static const uint64_t MAX_TX_SIG_CHECKS = 6000;
/** The count is kept in units, CHECK_UNITS a check, so that it can weigh work smaller than a check: the caps above in
 *  units. */
static const uint64_t CHECK_UNITS = 1000;
static const uint64_t MAX_BLOCK_CHECK_UNITS = MAX_BLOCK_SIG_CHECKS * CHECK_UNITS;
static const uint64_t MAX_TX_CHECK_UNITS = MAX_TX_SIG_CHECKS * CHECK_UNITS;
/** What a script's hash op counts (OP_RIPEMD160, OP_SHA1, OP_SHA256, OP_HASH160, OP_HASH256, on up to 520 bytes, every
 *  hash it makes included), in units. */
static const uint64_t UNITS_HASH_OP = 34;
/** The bytes a signature digest hashes count one unit for each SIGNED_BYTES_PER_UNIT, rounded up once per tx. A script
 *  code counts only its bytes past SCRIPT_CODE_FREE_BYTES: a legacy one LEGACY_SCRIPT_CODE_PASSES times, a witness v0
 *  one WITNESS_SCRIPT_CODE_PASSES times. */
static const uint64_t SIGNED_BYTES_PER_UNIT = 9;
static const uint64_t SCRIPT_CODE_FREE_BYTES = 520;
static const uint64_t LEGACY_SCRIPT_CODE_PASSES = 6;
static const uint64_t WITNESS_SCRIPT_CODE_PASSES = 2;
/** Each script an input runs counts UNITS_SCRIPT_BYTE for each of its bytes past its own allowance: a scriptSig
 *  SCRIPTSIG_FREE_BYTES, the spent script SPENT_SCRIPT_FREE_BYTES, a witness v0 script WITNESS_SCRIPT_FREE_BYTES (a
 *  P2SH redeem script, at most MAX_SCRIPT_ELEMENT_SIZE, counts none). */
static const uint64_t UNITS_SCRIPT_BYTE = 4;
static const uint64_t SCRIPTSIG_FREE_BYTES = 1650;
static const uint64_t SPENT_SCRIPT_FREE_BYTES = 57;
static const uint64_t WITNESS_SCRIPT_FREE_BYTES = 3600;
/** What each OP_ROLL, OP_3DUP, OP_2OVER, OP_2DUP and OP_PICK in a script that runs counts, in units (each at its most:
 *  OP_ROLL at the deepest item, the copies of 520-byte items). */
static const uint64_t UNITS_OP_ROLL = 26;
static const uint64_t UNITS_OP_3DUP = 7;
static const uint64_t UNITS_OP_2OVER = 6;
static const uint64_t UNITS_OP_2DUP = 5;
static const uint64_t UNITS_OP_PICK = 5;
/** From the family rules' switch, each of a block's walk units (BlockWalkMeter's, which MAX_BLOCK_WALK_UNITS caps) counts
 *  this many units in the block's signature-check count (MAX_BLOCK_CHECK_UNITS), so that the block's checks and its
 *  walks share one budget of time: at block level, the side DB's commit to disk included, a walk unit (a pledge or list
 *  entry walked, 64 ledger entries) takes at most about as long as 38.7 units of checks (a block of CLAIMs rewriting
 *  46-link bills), and this is 1.15 times that, rounded up. A transaction's own count (GetTxCheckUnits,
 *  MAX_TX_CHECK_UNITS) holds none: walk units are charged from the house records at the block's start, so only
 *  ConnectBlock and the block assembler count them, both through BlockWalkMeter. */
static const uint64_t UNITS_WALK = 45;
/** The legacy signature operations tx runs, counted accurately (inputs in view). */
unsigned int GetSpentLegacySigOps(const CTransaction& tx, const CCoinsViewCache& view);
/** GetTxCheckUnits' parts, for its tests and logs. */
struct CheckUnitParts {
    uint64_t nLegacySigOps = 0;    // as GetSpentLegacySigOps counts them
    uint64_t nWitnessSigOps = 0;   // as CountWitnessSigOps counts them under the flags
    uint64_t nHashOps = 0;
    uint64_t nSignedBytes = 0;
    uint64_t nScriptBytes = 0;     // the scripts' bytes past their allowances
    uint64_t nOpUnits = 0;         // the weighed stack ops' units
    uint64_t nColumn = 0;          // OpChecks
    uint64_t nRefunds = 0;         // withdrawal refund requests
};
/** Block cost, part 3: the signature checks tx can make, in units (CHECK_UNITS a check; the checks' weights in
 *  consensus_ops.h), from its bytes and the coins it spends (in view), before any check runs:
 *  - each legacy signature operation (GetSpentLegacySigOps' scripts: the scriptSig, the spent script, a P2SH redeem
 *    script) and each witness one (CountWitnessSigOps under flags), a check; none for a coinbase;
 *  - each hash op in those scripts and in a witness v0 script (GetWitnessV0Script, under flags), UNITS_HASH_OP;
 *  - its op's column (OpChecks) and CHECKS_REFUND_REQUEST for each withdrawal refund request it carries;
 *  - the bytes its signature digests can hash: for each legacy signature operation in a script X, the legacy digest
 *    with an empty script code (LegacySignatureDigestSize) and LEGACY_SCRIPT_CODE_PASSES times X's bytes past
 *    SCRIPT_CODE_FREE_BYTES; for each witness one in a witness v0 script W, WITNESS_SCRIPT_CODE_PASSES times W's bytes
 *    past SCRIPT_CODE_FREE_BYTES; a unit for each SIGNED_BYTES_PER_UNIT, rounded up;
 *  - UNITS_SCRIPT_BYTE for each byte of the scriptSig, the spent script and a witness v0 script (under flags) past
 *    SCRIPTSIG_FREE_BYTES, SPENT_SCRIPT_FREE_BYTES and WITNESS_SCRIPT_FREE_BYTES;
 *  - each OP_ROLL, OP_3DUP, OP_2OVER, OP_2DUP and OP_PICK in the scriptSig, the spent script, a P2SH redeem script and
 *    a witness v0 script (under flags), its UNITS_OP_ weight.
 *  Without pParts, a count past MAX_TX_CHECK_UNITS may stop early (any such count refuses the tx); with it, every part
 *  is counted. */
uint64_t GetTxCheckUnits(const CTransaction& tx, const CCoinsViewCache& view, int flags, CheckUnitParts* pParts = nullptr);
/** A count in units as checks, to three decimals. */
std::string FormatCheckUnits(uint64_t nUnits);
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
/** VerifyWithdrawalRefundRequest's key recoveries so far (block cost: the signature-check count's unit tests). */
uint64_t WithdrawalRefundRecoverCalls();

/** RAII wrapper for VerifyDB: Verify consistency of the block and coin databases */
class CVerifyDB {
public:
    CVerifyDB();
    ~CVerifyDB();
    bool VerifyDB(const CChainParams& chainparams, CCoinsView *coinsview, int nCheckLevel, int nCheckDepth);
};

/** Replay blocks that aren't fully applied to the database. pfDamaged: set when the replay read a damaged record (the
 *  start is refused; -reindex). */
bool ReplayBlocks(const CChainParams& params, CCoinsView* view, bool* pfDamaged = nullptr);

/** A path that read a damaged record (damage.h) stops the node: AbortNode with the open scope's first damaged record and
 *  the -reindex advice, as state.Error, so the block is never marked invalid and no peer is scored. */
bool DamageAbort(CValidationState& state);
/** Is state DamageAbort's error? (state.Error keeps an earlier reason, so a path resets the state before aborting.) */
bool IsDamageAbort(const CValidationState& state);
/** DamageAbort's text, for a path with no CValidationState (start-up, replay). */
std::string DamageAdvice();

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
static const int BMM_CACHE_S5X2_MIN_VERSION = 1021300;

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
/** How pindex (or the failed ancestor its FAILED_CHILD mark comes from, the nearest FAILED_VALID one) failed: NONE (no
 *  failure mark), PLAIN, ORPHAN_L1 (only because its L1 anchor was orphaned, BLOCK_FAILED_ORPHAN_L1, CR1-11) or SELF
 *  (only by one of our own self-checks, BLOCK_FAILED_SELF). A header on an ORPHAN_L1 or SELF block, or a copy of it,
 *  is refused at 0 without a disconnect. Requires cs_main. */
enum class BlockFailKind { NONE, PLAIN, ORPHAN_L1, SELF };
BlockFailKind FailedKind(const CBlockIndex* pindex);
/** CR1-11: FailedKind(pindex) == ORPHAN_L1. Requires cs_main. */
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
