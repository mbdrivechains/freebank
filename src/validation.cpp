// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2017 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <crypto/common.h>   // ReadLE32
#include <validation.h>

#include <l1sync.h>
#include <miner.h>   // the inclusion log

#include <arith_uint256.h>
#include <asset.h>
#include <base58.h>
#include <bmmcache.h>
#include <chain.h>
#include <chainparams.h>
#include <checkpoints.h>
#include <checkqueue.h>
#include <creditbind.h>
#include <consensus/consensus.h>
#include <consensus/family_outputs.h>
#include <consensus_ops.h>
#include <consensus/merkle.h>
#include <consensus/params.h>
#include <consensus/tx_verify.h>
#include <consensus/validation.h>
#include <core_io.h>
#include <cuckoocache.h>
#include <hash.h>
#include <init.h>
#include <net.h>
#include <policy/fees.h>
#include <policy/policy.h>
#include <policy/rbf.h>
#include <policy/withdrawalbundle.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <random.h>
#include <refusal_ban.h>
#include <reverse_iterator.h>
#include <script/script.h>
#include <script/sigcache.h>
#include <mainchainaddress.h>
#include <script/standard.h>
#include <bill.h>
#include <houserate.h>
#include <crypto/sha256.h>
#include <house.h>
#include <note.h>
#include <token.h>
#include <cashu.h>
#include <deposit.h>
#include <pool.h>
#include <settle.h>
#include <sidechainclient.h>
#include <l1client.h>

#include <functional>
#include <timedata.h>
#include <tinyformat.h>
#include <txdb.h>
#include <units.h>
#include <issued.h>
#include <damage.h>
#include <txmempool.h>
#include <ui_interface.h>
#include <undo.h>
#include <util.h>
#include <utilmoneystr.h>
#include <utilstrencodings.h>
#include <validationinterface.h>
#include <warnings.h>

#include <future>
#include <unistd.h>   // _exit (-testcrashpoint)
#include <sstream>

#include <boost/algorithm/string/replace.hpp>
#include <boost/algorithm/string/join.hpp>
#include <boost/thread.hpp>
#include <boost/bind/placeholders.hpp>
#include <validation_credit.h>
#include <consensus/arith.h>

using namespace boost::placeholders;

#if defined(NDEBUG)
# error "Bitcoin cannot be compiled without assertions."
#endif

#define MICRO 0.000001
#define MILLI 0.001

/**
 * Global state
 */
namespace {
    struct CBlockIndexWorkComparator
    {
        bool operator()(const CBlockIndex *pa, const CBlockIndex *pb) const {
            // First by height
            if (pa->nHeight < pb->nHeight) return true;
            if (pa->nHeight > pb->nHeight) return false;

            // ... then by earliest time received, ...
            if (pa->nSequenceId < pb->nSequenceId) return false;
            if (pa->nSequenceId > pb->nSequenceId) return true;

            // Use pointer address as tie breaker (should only happen with blocks
            // loaded from disk, as those all have id 0).
            if (pa < pb) return false;
            if (pa > pb) return true;

            // Identical blocks.
            return false;
        }
    };
} // anon namespace

enum DisconnectResult
{
    DISCONNECT_OK,      // All good.
    DISCONNECT_UNCLEAN, // Rolled back, but UTXO set was inconsistent with block.
    DISCONNECT_FAILED   // Something else went wrong.
};

struct PerBlockConnectTrace {
    std::map<uint256, BitAssetTransactionData> mapAssetData;
    CBlockIndex* pindex = nullptr;
    std::shared_ptr<const CBlock> pblock;
    std::shared_ptr<std::vector<CTransactionRef>> conflictedTxs;
    PerBlockConnectTrace() : conflictedTxs(std::make_shared<std::vector<CTransactionRef>>()) {}
};
/**
 * Used to track blocks whose transactions were applied to the UTXO state as a
 * part of a single ActivateBestChainStep call.
 *
 * This class also tracks transactions that are removed from the mempool as
 * conflicts (per block) and can be used to pass all those transactions
 * through SyncTransaction.
 *
 * This class assumes (and asserts) that the conflicted transactions for a given
 * block are added via mempool callbacks prior to the BlockConnected() associated
 * with those transactions. If any transactions are marked conflicted, it is
 * assumed that an associated block will always be added.
 *
 * This class is single-use, once you call GetBlocksConnected() you have to throw
 * it away and make a new one.
 */
class ConnectTrace {
private:
    std::vector<PerBlockConnectTrace> blocksConnected;
    CTxMemPool &pool;

public:
    explicit ConnectTrace(CTxMemPool &_pool) : blocksConnected(1), pool(_pool) {
        pool.NotifyEntryRemoved.connect(boost::bind(&ConnectTrace::NotifyEntryRemoved, this, _1, _2));
    }

    ~ConnectTrace() {
        pool.NotifyEntryRemoved.disconnect(boost::bind(&ConnectTrace::NotifyEntryRemoved, this, _1, _2));
    }

    void BlockConnected(CBlockIndex* pindex, std::shared_ptr<const CBlock> pblock) {
        assert(!blocksConnected.back().pindex);
        assert(pindex);
        assert(pblock);
        blocksConnected.back().pindex = pindex;
        blocksConnected.back().pblock = std::move(pblock);
        blocksConnected.emplace_back();
    }

    std::vector<PerBlockConnectTrace>& GetBlocksConnected() {
        // We always keep one extra block at the end of our list because
        // blocks are added after all the conflicted transactions have
        // been filled in. Thus, the last entry should always be an empty
        // one waiting for the transactions from the next block. We pop
        // the last entry here to make sure the list we return is sane.
        assert(!blocksConnected.back().pindex);
        assert(blocksConnected.back().conflictedTxs->empty());
        blocksConnected.pop_back();
        return blocksConnected;
    }

    void NotifyEntryRemoved(CTransactionRef txRemoved, MemPoolRemovalReason reason) {
        assert(!blocksConnected.back().pindex);
        if (reason == MemPoolRemovalReason::CONFLICT) {
            blocksConnected.back().conflictedTxs->emplace_back(std::move(txRemoved));
        }
    }

    void SetBitAssetData(const uint256& txid, const BitAssetTransactionData& data) {
        blocksConnected.back().mapAssetData[txid] = data;
    }
};

/**
 * CChainState stores and provides an API to update our local knowledge of the
 * current best chain and header tree.
 *
 * It generally provides access to the current block tree, as well as functions
 * to provide new data, which it will appropriately validate and incorporate in
 * its state as necessary.
 *
 * Eventually, the API here is targeted at being exposed externally as a
 * consumable libconsensus library, so any functions added must only call
 * other class member functions, pure functions in other parts of the consensus
 * library, callbacks via the validation interface, or read/write-to-disk
 * functions (eventually this will also be via callbacks).
 */
class CChainState {
private:
    /**
     * The set of all CBlockIndex entries with BLOCK_VALID_TRANSACTIONS (for itself and all ancestors) and
     * as good as our current tip or better. Entries may be failed, though, and pruning nodes may be
     * missing the data for the block.
     */
    std::set<CBlockIndex*, CBlockIndexWorkComparator> setBlockIndexCandidates;

    /**
     * Every received block is assigned a unique and increasing identifier, so we
     * know which one to give priority in case of a fork.
     */
    CCriticalSection cs_nBlockSequenceId;
    /** Blocks loaded from disk are assigned id 0, so start the counter at 1. */
    int32_t nBlockSequenceId = 1;
    /** Decreasing counter (used by subsequent preciousblock calls). */
    int32_t nBlockReverseSequenceId = -1;

    /** In order to efficiently track invalidity of headers, we keep the set of
      * blocks which we tried to connect and found to be invalid here (ie which
      * were set to BLOCK_FAILED_VALID since the last restart). We can then
      * walk this set and check if a new header is a descendant of something in
      * this set, preventing us from having to walk mapBlockIndex when we try
      * to connect a bad block and fail.
      *
      * While this is more complicated than marking everything which descends
      * from an invalid block as invalid at the time we discover it to be
      * invalid, doing so would require walking all of mapBlockIndex to find all
      * descendants. Since this case should be very rare, keeping track of all
      * BLOCK_FAILED_VALID blocks in a set should be just fine and work just as
      * well.
      *
      * Because we already walk mapBlockIndex in height-order at startup, we go
      * ahead and mark descendants of invalid blocks as FAILED_CHILD at that time,
      * instead of putting things in this set.
      */
    std::set<CBlockIndex*> g_failed_blocks;

public:
    CChain chainActive;
    BlockMap mapBlockIndex;
    std::multimap<CBlockIndex*, CBlockIndex*> mapBlocksUnlinked;
    CBlockIndex *pindexBestInvalid = nullptr;

    bool LoadBlockIndex(const Consensus::Params& consensus_params, CBlockTreeDB& blocktree);

    bool ActivateBestChain(CValidationState &state, const CChainParams& chainparams, std::shared_ptr<const CBlock> pblock);

    bool AcceptBlockHeader(const CBlockHeader& block, CValidationState& state, const CChainParams& chainparams, CBlockIndex** ppindex);
    bool AcceptBlock(const std::shared_ptr<const CBlock>& pblock, CValidationState& state, const CChainParams& chainparams, CBlockIndex** ppindex, bool fRequested, const CDiskBlockPos* dbp, bool* fNewBlock);

    // Block (dis)connection on a given view:
    DisconnectResult DisconnectBlock(const CBlock& block, const CBlockIndex* pindex, CCoinsViewCache& view, bool fSideDB = true);
    /** fSideDB=false (VerifyDB level 4 only): reconnect on a throwaway
     *  coins view without reading or writing the sidechain DB's block
     *  effects (the refund status, the fSidechainIndex block). */
    bool ConnectBlock(const CBlock& block, CValidationState& state, CBlockIndex* pindex,
                    CCoinsViewCache& view, const CChainParams& chainparams, bool fJustCheck = false, bool fCheckBMM = true, ConnectTrace* connectTrace = nullptr,
                    bool fSideDB = true);

    // Block disconnection on our pcoinsTip:
    bool DisconnectTip(CValidationState& state, const CChainParams& chainparams, DisconnectedBlockTransactions *disconnectpool);

    // Manual block validity manipulation:
    bool PreciousBlock(CValidationState& state, const CChainParams& params, CBlockIndex *pindex);
    bool InvalidateBlock(CValidationState& state, const CChainParams& chainparams, CBlockIndex *pindex,
                         bool fForOrphanedL1 = false);
    bool ResetBlockFailureFlags(CBlockIndex *pindex);
    /** O(1) fail / un-fail of a side block that is NOT on the active chain, anchored in an L1 block that was orphaned
     *  (HandleMainchainReorg). */
    void MarkSideBlockFailed(CBlockIndex *pindex);
    /** ResetBlockFailureFlags for a set of blocks in one index pass. */
    void ResetBlockFailureFlagsBatch(const std::set<CBlockIndex*>& setReset);

    /** pfDamaged: set when the replay read a damaged record (the start is refused, -reindex). */
    bool ReplayBlocks(const CChainParams& params, CCoinsView* view, bool* pfDamaged = nullptr);
    bool RewindBlockIndex(const CChainParams& params);
    bool FinishInterruptedSideDBDisconnect(const CChainParams& params);
    bool LoadGenesisBlock(const CChainParams& chainparams);

    void PruneBlockIndexCandidates();

    void UnloadBlockIndex();

private:
    // The bodies of ConnectBlock, DisconnectTip and ReplayBlocks: each public one is a wrapper that owns the path's
    // DamageScope and consults it on every exit (damage.h).
    bool ConnectBlockBody(const CBlock& block, CValidationState& state, CBlockIndex* pindex, CCoinsViewCache& view,
                          const CChainParams& chainparams, bool fJustCheck, bool fCheckBMM, ConnectTrace* connectTrace,
                          bool fSideDB);
    bool DisconnectTipBody(CValidationState& state, const CChainParams& chainparams,
                           DisconnectedBlockTransactions* disconnectpool);
    bool ReplayBlocksBody(const CChainParams& params, CCoinsView* view);
    bool ActivateBestChainStep(CValidationState& state, const CChainParams& chainparams, CBlockIndex* pindexMostWork, const std::shared_ptr<const CBlock>& pblock, bool& fInvalidFound, bool& fStopped, ConnectTrace& connectTrace);
    bool ConnectTip(CValidationState& state, const CChainParams& chainparams, CBlockIndex* pindexNew, const std::shared_ptr<const CBlock>& pblock, ConnectTrace& connectTrace, DisconnectedBlockTransactions &disconnectpool, bool fInReorg = false);

    CBlockIndex* AddToBlockIndex(const CBlockHeader& block);
    /** Create a new block index entry for a given block hash */
    CBlockIndex * InsertBlockIndex(const uint256& hash, const uint256& hashMainBlock);
    void CheckBlockIndex(const Consensus::Params& consensusParams);

    void InvalidBlockFound(CBlockIndex *pindex, const CValidationState &state);
    CBlockIndex* FindMostWorkChain();
    bool ReceivedBlockTransactions(const CBlock &block, CValidationState& state, CBlockIndex *pindexNew, const CDiskBlockPos& pos, const Consensus::Params& consensusParams);


    bool RollforwardBlock(const CBlockIndex* pindex, CCoinsViewCache& inputs, const CChainParams& params);
} g_chainstate;

CCriticalSection cs_main;

BMMCache bmmCache;

BlockMap& mapBlockIndex = g_chainstate.mapBlockIndex;
CChain& chainActive = g_chainstate.chainActive;

/** fbrules only (declared in fbrules/hooks.h): ConnectBlock as the node runs it for a block it connects, into view. */
bool ConnectBlockForRules(const CBlock& block, CValidationState& state, CBlockIndex* pindex, CCoinsViewCache& view,
                          const CChainParams& chainparams)
{
    assert(g_pProofsHeaders && g_pProofsL1);   // it writes outside ActivateBestChain: the node never calls it
    assert(!ClockIndexAttached());   // every clock record it reads comes from the evidence
    return g_chainstate.ConnectBlock(block, state, pindex, view, chainparams, false, true, nullptr, true);
}
CBlockIndex *pindexBestHeader = nullptr;
CWaitableCriticalSection csBestBlock;
CConditionVariable cvBlockChange;
int nScriptCheckThreads = 0;
std::atomic_bool fImporting(false);
std::atomic_bool fReindex(false);
bool fTxIndex = false;
bool fHavePruned = false;
bool fPruneMode = false;
bool fIsBareMultisigStd = DEFAULT_PERMIT_BAREMULTISIG;
bool fRequireStandard = true;

unsigned int GetSpentLegacySigOps(const CTransaction& tx, const CCoinsViewCache& view)
{
    unsigned int n = 0;
    for (const CTxIn& in : tx.vin) {
        const CScript& spk = view.AccessCoin(in.prevout).out.scriptPubKey;
        n += in.scriptSig.GetSigOpCount(true);
        n += spk.GetSigOpCount(true);
        if (spk.IsPayToScriptHash())
            n += spk.GetSigOpCount(in.scriptSig);   // the redeem script's, counted accurately
    }
    return n;
}

namespace {

// A script code's bytes past SCRIPT_CODE_FREE_BYTES
uint64_t ScriptCodeExcess(size_t nSize)
{
    return nSize > SCRIPT_CODE_FREE_BYTES ? nSize - SCRIPT_CODE_FREE_BYTES : 0;
}

// The redeem script a P2SH spend's scriptSig gives, as CScript::GetSigOpCount(scriptSig) reads it: the last push of a
// push-only scriptSig; false if it gives none (an op past OP_16, or one that doesn't decode)
bool P2SHRedeemScript(const CScript& scriptSig, CScript& redeem)
{
    CScript::const_iterator pc = scriptSig.begin();
    std::vector<unsigned char> vData;
    while (pc < scriptSig.end()) {
        opcodetype opcode;
        if (!scriptSig.GetOp(pc, opcode, vData) || opcode > OP_16)
            return false;
    }
    redeem = CScript(vData.begin(), vData.end());
    return true;
}

uint64_t SignedBytesUnits(uint64_t nBytes)
{
    return (nBytes + SIGNED_BYTES_PER_UNIT - 1) / SIGNED_BYTES_PER_UNIT;
}

// A script's bytes past its allowance
uint64_t ScriptBytesPast(size_t nSize, uint64_t nFree)
{
    return nSize > nFree ? nSize - nFree : 0;
}

// The weighed stack ops' units in a script's op counts
uint64_t StackOpUnits(const ScriptOpCounts& c)
{
    return c.nRoll * UNITS_OP_ROLL + c.n3Dup * UNITS_OP_3DUP + c.n2Over * UNITS_OP_2OVER + c.n2Dup * UNITS_OP_2DUP +
           c.nPick * UNITS_OP_PICK;
}

} // namespace

uint64_t GetTxCheckUnits(const CTransaction& tx, const CCoinsViewCache& view, int flags, CheckUnitParts* pParts)
{
    CheckUnitParts parts;
    if (!tx.IsCoinBase()) {   // a coinbase's scriptSig never runs
        uint64_t nDigest = 0;   // LegacySignatureDigestSize, at the first legacy signature operation
        const auto fnLegacy = [&](const CScript& script) {
            const ScriptOpCounts c = script.GetOpCounts();
            const uint64_t nSigOps = c.nSigOps;
            parts.nLegacySigOps += nSigOps;
            parts.nHashOps += c.nHashOps;
            parts.nOpUnits += StackOpUnits(c);
            if (nSigOps > 0) {
                if (nDigest == 0)
                    nDigest = LegacySignatureDigestSize(tx);
                parts.nSignedBytes += nSigOps * (nDigest + LEGACY_SCRIPT_CODE_PASSES * ScriptCodeExcess(script.size()));
            }
        };
        for (const CTxIn& in : tx.vin) {
            const CScript& spk = view.AccessCoin(in.prevout).out.scriptPubKey;
            fnLegacy(in.scriptSig);
            fnLegacy(spk);
            parts.nScriptBytes += ScriptBytesPast(in.scriptSig.size(), SCRIPTSIG_FREE_BYTES) +
                                  ScriptBytesPast(spk.size(), SPENT_SCRIPT_FREE_BYTES);
            CScript redeem;
            if (spk.IsPayToScriptHash() && P2SHRedeemScript(in.scriptSig, redeem))
                fnLegacy(redeem);
            const uint64_t nWitnessSigOps = CountWitnessSigOps(in.scriptSig, spk, &in.scriptWitness, flags);
            parts.nWitnessSigOps += nWitnessSigOps;
            CScript witnessScript;
            if (GetWitnessV0Script(in.scriptSig, spk, &in.scriptWitness, flags, witnessScript)) {
                const ScriptOpCounts c = witnessScript.GetOpCounts();
                parts.nHashOps += c.nHashOps;
                parts.nOpUnits += StackOpUnits(c);
                parts.nScriptBytes += ScriptBytesPast(witnessScript.size(), WITNESS_SCRIPT_FREE_BYTES);
                parts.nSignedBytes += nWitnessSigOps * WITNESS_SCRIPT_CODE_PASSES * ScriptCodeExcess(witnessScript.size());
            }
            // Past the per-tx cap already: no need to read the rest unless the parts are wanted (each input's terms
            // are bounded by its size, so the sum can't wrap)
            const uint64_t nSoFar = (parts.nLegacySigOps + parts.nWitnessSigOps) * CHECK_UNITS +
                                    parts.nHashOps * UNITS_HASH_OP + SignedBytesUnits(parts.nSignedBytes) +
                                    parts.nScriptBytes * UNITS_SCRIPT_BYTE + parts.nOpUnits;
            if (nSoFar > MAX_TX_CHECK_UNITS && !pParts)
                return nSoFar;
        }
    }
    parts.nColumn = OpChecks(tx);
    for (const CTxOut& o : tx.vout) {
        uint256 id;
        std::vector<unsigned char> vchSig;
        if (o.scriptPubKey.IsWithdrawalRefundRequest(id, vchSig))
            parts.nRefunds++;
    }
    if (pParts)
        *pParts = parts;
    return (parts.nLegacySigOps + parts.nWitnessSigOps + parts.nColumn + parts.nRefunds * CHECKS_REFUND_REQUEST) *
               CHECK_UNITS +
           parts.nHashOps * UNITS_HASH_OP + SignedBytesUnits(parts.nSignedBytes) +
           parts.nScriptBytes * UNITS_SCRIPT_BYTE + parts.nOpUnits;
}

std::string FormatCheckUnits(uint64_t nUnits)
{
    return strprintf("%u.%03u", nUnits / CHECK_UNITS, nUnits % CHECK_UNITS);
}
bool fCheckBlockIndex = false;
bool fCheckpointsEnabled = DEFAULT_CHECKPOINTS_ENABLED;
size_t nCoinCacheUsage = 5000 * 300;
uint64_t nPruneTarget = 0;
int64_t nMaxTipAge = DEFAULT_MAX_TIP_AGE;
int64_t g_nMaxMempoolBytesOverride = 0;
std::string g_strTestCrashPoint;
int g_nTestCrashHeight = -1;
bool g_fReplayLog = false;

int64_t MaxMempoolBytes()
{
    if (g_nMaxMempoolBytesOverride > 0)
        return g_nMaxMempoolBytesOverride;
    return gArgs.GetArg("-maxmempool", DEFAULT_MAX_MEMPOOL_SIZE) * 1000000;
}

// Refactor 2: one batch writes every side DB at connect, and one restores them at disconnect, so there are three points:
// before the connect's commit, after it, and after the disconnect's. The per-DB names of before are kept as aliases of
// the point after the one commit (or restore), so recordings and gates that name them still crash there.
static const char* const TEST_CRASH_POINTS_CONNECT_ALIASES[] = {
    "connect-after-sidechain", "connect-after-bill", "connect-after-redo", "connect-after-house", "connect-after-units",
    "connect-after-pool",
};
static const char* const TEST_CRASH_POINTS_DISCONNECT_ALIASES[] = {
    "disconnect-after-sidechain", "disconnect-after-units", "disconnect-after-pool", "disconnect-after-house",
    "disconnect-after-bill",
};
static const char* const TEST_CRASH_POINTS[] = {
    "connect-before-sidedb", "connect-after-sidedb", "disconnect-after-sidedb",
    "disconnect-after-sidechain", "disconnect-after-units", "disconnect-after-pool", "disconnect-after-house",
    "disconnect-after-bill",
    "connect-after-sidechain", "connect-after-bill", "connect-after-house", "connect-after-units", "connect-after-pool",
    "connect-after-redo",
    "connect-sidedb-throw", "disconnect-sidedb-throw",   // CR1-7: throw points (TestThrowPoint), not exits
};

bool IsKnownTestCrashPoint(const std::string& strName)
{
    for (const char* p : TEST_CRASH_POINTS)
        if (strName == p)
            return true;
    return false;
}

void TestCrashPoint(const char* pszName, int nHeight)
{
    if (g_strTestCrashPoint.empty() || g_strTestCrashPoint != pszName)
        return;
    if (g_nTestCrashHeight >= 0 && nHeight != g_nTestCrashHeight)
        return;
    LogPrintf("TEST CRASH POINT %s: exiting at once, no flush (regtest -testcrashpoint)\n", pszName);
    _exit(1);
}

/** CR1-7 (regtest -testcrashpoint=connect-sidedb-throw or disconnect-sidedb-throw, [@<height>]): the block's one side DB
 *  commit (connect) or restore (disconnect) throws dbwrapper_error in place of writing, as CDBWrapper::WriteBatch does
 *  on a disk error (HandleError: it throws, it never returns false). Nothing is written. Called right before the commit
 *  or restore. */
static void TestThrowPoint(const char* pszName, int nHeight)
{
    if (g_strTestCrashPoint.empty() || g_strTestCrashPoint != pszName)
        return;
    if (g_nTestCrashHeight >= 0 && nHeight != g_nTestCrashHeight)
        return;
    LogPrintf("TEST THROW POINT %s: the side DB write throws at height %d (regtest -testcrashpoint)\n", pszName, nHeight);
    throw dbwrapper_error("Database I/O error (regtest -testcrashpoint " + std::string(pszName) + ")");
}

/** CR1-8: set while this thread reads blocks from our own blk files (LoadExternalBlockFile: -reindex, -loadblock,
 *  bootstrap.dat), so AcceptBlockHeader leaves an anchor off our L1 list to the block check. Per thread: headers peers
 *  send during an import (the network is up) keep the header path's rule. */
static thread_local bool g_fImportReaderThread = false;

/** -replaylog (validation.h): <datadir>/replay.log, one line per event, no timestamps (two runs diff line by line),
 *  flushed per line so a -testcrashpoint _exit keeps every line before it. Kept out of debug.log, where gates grep and
 *  count reject strings. */
static std::mutex g_replayLogMutex;
static FILE* g_replayLogFile = nullptr;

bool ReplayLogOpen()
{
    std::lock_guard<std::mutex> lock(g_replayLogMutex);
    if (!g_replayLogFile)
        g_replayLogFile = fsbridge::fopen(GetDataDir() / "replay.log", "a");
    return g_replayLogFile != nullptr;
}

void ReplayLogLine(const std::string& strLine)
{
    std::lock_guard<std::mutex> lock(g_replayLogMutex);
    if (!g_replayLogFile)
        return;
    fwrite(strLine.data(), 1, strLine.size(), g_replayLogFile);
    fputc('\n', g_replayLogFile);
    fflush(g_replayLogFile);
}

/** -replaylog: the op byte of a credit-family tx, 0 for any other version. */
static unsigned int ReplayLogOp(const CTransaction& tx)
{
    switch (tx.nVersion) {
    case TRANSACTION_BILL_VERSION:    return tx.nBillOp;
    case TRANSACTION_HOUSE_VERSION:   return tx.nHouseOp;
    case TRANSACTION_NOTE_VERSION:    return tx.nNoteOp;
    case TRANSACTION_DEPOSIT_VERSION: return tx.nDepositOp;
    case TRANSACTION_POOL_VERSION:    return tx.nPoolOp;
    case TRANSACTION_SETTLE_VERSION:  return tx.nSettleOp;
    case TRANSACTION_TOKEN_VERSION:   return tx.nIssuedOp;
    default:                          return 0;
    }
}

/** -replaylog: one FBREJ line. An empty reject string (an accept, or missing inputs with no reason set) logs as "-". */
static void ReplayLogVerdict(const CTransaction& tx, const char* pszOrigin, bool fAccept, const CValidationState& state,
                             bool fMissingInputs = false)
{
    int nDoS = 0;
    state.IsInvalid(nDoS);
    std::string strReason = fAccept ? std::string() : state.GetRejectReason();
    if (strReason.empty() && !fAccept && fMissingInputs)
        strReason = "missing-inputs";
    if (strReason.empty())
        strReason = "-";
    ReplayLogLine(strprintf("FBREJ txid=%s fam=%d op=%u origin=%s verdict=%s str=%s dos=%d", tx.GetHash().ToString(),
                            tx.nVersion, ReplayLogOp(tx), pszOrigin, fAccept ? "accept" : "reject", strReason,
                            fAccept ? 0 : nDoS));
}

/** -replaylog: one FBDBH line, the side DBs' record hashes as getsidedbhashes computes them. The side DBs commit per
 *  block, so no flush is needed; the UTXO set is left out because hashing it would need one, which would change what a
 *  crash point leaves on disk. */
static void ReplayLogSideDBHashes(const char* pszTag, const CBlockIndex* pindex)
{
    std::string str = strprintf("FBDBH %s h=%d hash=%s", pszTag, pindex->nHeight, pindex->GetBlockHash().ToString());
    for (const SideDBHash& d : HashSideDBs(g_nReplayLogByMeaning))
        str += strprintf(" %s=%s:%u", d.pszName, d.hash.GetHex(), d.nRecords);
    ReplayLogLine(str);
}

int g_nReplayLogByMeaning = 0;

std::atomic<int64_t> g_nLastSideDBCommitMicros{0};
std::atomic<int64_t> g_nLastSideDBKindsLogMicros{0};
std::atomic<int64_t> g_nLastCapsLogMicros{0};

std::vector<SideDBHash> HashSideDBs(int nByMeaning)
{
    const std::pair<std::string, std::string> houseZero = HouseDB::LastIdZeroRecord(), billZero = BillDB::LastIdZeroRecord();
    // 3 (regtest getsidedbhashes only): every byte, every undo record and J/K included, only BillDB's redo record ('r')
    // left out (refactor 2 writes none; a DB from before it may hold one); one binary against itself. Refactor 2 adds a
    // "sidedb" line: the shared root's own records (its marker and the per-block undo records).
    // 4: as 2, and the house DB by meaning: each house record ('D') hashed as the v15 CHouse bytes rebuilt from the
    // whole house (HouseDB::HashRecordsByMeaning), the per-outpoint 'O' and partner 'P' records left out too, so a
    // build that stores a house apart compares with one that stores it whole.
    const bool fLastId = nByMeaning == 1 || nByMeaning == 2 || nByMeaning == 4, fBookkeeping = nByMeaning >= 2;
    std::vector<SideDBHash> v;
    const auto add = [&v, fBookkeeping, nByMeaning](const char* pszName, CDBWrapper* db,
                                                    const std::pair<std::string, std::string>* pSkipRecord,
                                                    const char* pszLeftOut) {
        if (nByMeaning == 3)
            pszLeftOut = std::string(pszName) == "bill" ? "r" : "";
        SideDBHash d{pszName, db != nullptr, uint256(), 0, fBookkeeping ? pszLeftOut : "", 0};
        if (db && nByMeaning == 4 && db == phousetree.get())
            d.hash = phousetree->HashRecordsByMeaning(d.nRecords, pSkipRecord, d.pszLeftOut, &d.nLeftOut);
        else if (db)
            d.hash = db->HashAllRecords(d.nRecords, pSkipRecord, d.pszLeftOut, &d.nLeftOut);
        v.push_back(d);
    };
    add("house", phousetree.get(), fLastId ? &houseZero : nullptr, nByMeaning == 4 ? "NuOP" : "Nu");
    add("pool", ppooltree.get(), nullptr, "u");
    add("bill", pbilltree.get(), fLastId ? &billZero : nullptr, "ur");
    // The units undo ('u' + block hash) is pruned at -sidedbundodepth like the other three DBs' undo, so it is
    // bookkeeping too: two nodes at one state but different depths hold different 'u' records.
    add("units", punitsdb.get(), nullptr, "u");
    add("asset", passettree.get(), nullptr, "");
    // The sidechain DB's undo records ('u', refactor 1) are bookkeeping too, as in the other DBs.
    add("sidechain", psidechaintree.get(), nullptr, "u");
    // Refactor 2: the shared side DB's own records (the one marker, the one undo record per block), outside every
    // view's namespace. Bookkeeping: shown in form 3 only (every byte), as its own line.
    if (nByMeaning == 3 && psidedbroot) {
        static const std::string strViews = std::string() + SIDEDB_NS_SIDECHAIN + SIDEDB_NS_ASSET + SIDEDB_NS_BILL +
                                            SIDEDB_NS_HOUSE + SIDEDB_NS_POOL + SIDEDB_NS_UNITS;
        SideDBHash d{"sidedb", true, uint256(), 0, "", 0};
        size_t nViews = 0;
        d.hash = HashSharedSideDBRecords(*psidedbroot, d.nRecords, strViews, &nViews);
        v.push_back(d);
    }
    return v;
}

/** -replaylog: the index in block.vtx of the tx ConnectBlock's main loop is checking, -1 outside that loop, so a
 *  refused block's FBREJ line names the tx it failed on. */
static int g_nReplayLogTx = -1;

bool fEnableReplacement = DEFAULT_ENABLE_REPLACEMENT;
bool fSidechainIndex = true;

uint256 hashAssumeValid;

CFeeRate minRelayTxFee = CFeeRate(DEFAULT_MIN_RELAY_TX_FEE);
CAmount maxTxFee = DEFAULT_TRANSACTION_MAXFEE;

CBlockPolicyEstimator feeEstimator;
CTxMemPool mempool(&feeEstimator);

/** Constant stuff for coinbase transactions we create: the -coinbasetag push
 *  (set once at startup in AppInitParameterInteraction), or empty. */
CScript COINBASE_FLAGS;

const std::string strMessageMagic = "Bitcoin Signed Message:\n";
const std::string strRefundMessageMagic = "REFUND DhjM9iNapSA 3e243e21\n";

std::timed_mutex mainBlockCacheMutex;
std::mutex mainBlockCacheReorgMutex;

// Internal stuff
namespace {
    CBlockIndex *&pindexBestInvalid = g_chainstate.pindexBestInvalid;

    /** All pairs A->B, where A (or one of its ancestors) misses transactions, but B has transactions.
     * Pruned nodes may have entries where B is missing data.
     */
    std::multimap<CBlockIndex*, CBlockIndex*>& mapBlocksUnlinked = g_chainstate.mapBlocksUnlinked;

    CCriticalSection cs_LastBlockFile;
    std::vector<CBlockFileInfo> vinfoBlockFile;
    int nLastBlockFile = 0;
    /** Global flag to indicate we should check to see if there are
     *  block/undo files that should be deleted.  Set on startup
     *  or if we allocate more file space when we're in prune mode
     */
    bool fCheckForPruning = false;

    /** Dirty block index entries. */
    std::set<CBlockIndex*> setDirtyBlockIndex;

    /** Dirty block file entries. */
    std::set<int> setDirtyFileInfo;
} // anon namespace

CBlockIndex* FindForkInGlobalIndex(const CChain& chain, const CBlockLocator& locator)
{
    // Find the first block the caller has in the main chain
    for (const uint256& hash : locator.vHave) {
        BlockMap::iterator mi = mapBlockIndex.find(hash);
        if (mi != mapBlockIndex.end())
        {
            CBlockIndex* pindex = (*mi).second;
            if (chain.Contains(pindex))
                return pindex;
            if (pindex->GetAncestor(chain.Height()) == chain.Tip()) {
                return chain.Tip();
            }
        }
    }
    return chain.Genesis();
}

std::unique_ptr<CCoinsViewDB> pcoinsdbview;
std::unique_ptr<CCoinsViewCache> pcoinsTip;
std::unique_ptr<CBlockTreeDB> pblocktree;
std::unique_ptr<CDBWrapper> psidedbroot;
std::unique_ptr<CSidechainTreeDB> psidechaintree;
std::unique_ptr<BitAssetDB> passettree;
std::unique_ptr<BillDB> pbilltree;
std::unique_ptr<HouseDB> phousetree;
std::unique_ptr<PoolDB> ppooltree;
std::unique_ptr<CUnitsDB> punitsdb;

static bool BillOverdueAt(const CBill& bill, int nHeight, const Consensus::GramParams& gp)
{
    // Clock time from issue (GOLD_B §6): unpaid more than max(overdue, grace) past maturity.
    return nHeight >= 0 && (uint32_t)nHeight >= TermDeadlineHeight(bill.nIssuedHeight, bill.nMaturityHeight,
            (uint64_t)std::max(gp.nBillOverdueBlocks, bill.nGraceBlocks) + 1, nHeight).ValueOr(DEADLINE_IF_UNKNOWN);
}

std::vector<uint32_t> HouseOverdueBills(const CHouse& house, int nHeight)
{
    std::vector<uint32_t> v;
    if (!pbilltree)
        return v;
    const Consensus::GramParams& gp = Params().GetConsensus().GramAt(nHeight);
    for (const CBill& bill : pbilltree->GetBills()) {
        if (bill.nOwnerHouseID == house.nHouseID && bill.status != BILL_STATUS_RETIRED && bill.amount > 0 &&
                BillOverdueAt(bill, nHeight, gp) && v.size() < MAX_OVERDUE_BILLS_LISTED)
            v.push_back(bill.nBillID);
    }
    std::sort(v.begin(), v.end());
    return v;
}

enum FlushStateMode {
    FLUSH_STATE_NONE,
    FLUSH_STATE_IF_NEEDED,
    FLUSH_STATE_PERIODIC,
    FLUSH_STATE_ALWAYS
};

// See definition for documentation
static bool FlushStateToDisk(const CChainParams& chainParams, CValidationState &state, FlushStateMode mode, int nManualPruneHeight=0);
static void FindFilesToPruneManual(std::set<int>& setFilesToPrune, int nManualPruneHeight);
static void FindFilesToPrune(std::set<int>& setFilesToPrune, uint64_t nPruneAfterHeight);
bool CheckInputs(const CTransaction& tx, CValidationState &state, const CCoinsViewCache &inputs, bool fScriptChecks, unsigned int flags, bool cacheSigStore, bool cacheFullScriptStore, PrecomputedTransactionData& txdata, std::vector<CScriptCheck> *pvChecks = nullptr);
static FILE* OpenUndoFile(const CDiskBlockPos &pos, bool fReadOnly = false);

bool CheckFinalTx(const CTransaction &tx, int flags)
{
    AssertLockHeld(cs_main);

    // By convention a negative value for flags indicates that the
    // current network-enforced consensus rules should be used. In
    // a future soft-fork scenario that would mean checking which
    // rules would be enforced for the next block and setting the
    // appropriate flags. At the present time no soft-forks are
    // scheduled, so no flags are set.
    flags = std::max(flags, 0);

    // CheckFinalTx() uses chainActive.Height()+1 to evaluate
    // nLockTime because when IsFinalTx() is called within
    // CBlock::AcceptBlock(), the height of the block *being*
    // evaluated is what is used. Thus if we want to know if a
    // transaction can be part of the *next* block, we need to call
    // IsFinalTx() with one more than chainActive.Height().
    const int nBlockHeight = chainActive.Height() + 1;

    // BIP113 requires that time-locked transactions have nLockTime set to
    // less than the median time of the previous block they're contained in.
    // When the next block is created its previous block will be the current
    // chain tip, so we use that to calculate the median time passed to
    // IsFinalTx() if LOCKTIME_MEDIAN_TIME_PAST is set.
    const int64_t nBlockTime = (flags & LOCKTIME_MEDIAN_TIME_PAST)
                             ? chainActive.Tip()->GetMedianTimePast()
                             : GetAdjustedTime();

    return IsFinalTx(tx, nBlockHeight, nBlockTime);
}

bool TestLockPointValidity(const LockPoints* lp)
{
    AssertLockHeld(cs_main);
    assert(lp);
    // If there are relative lock times then the maxInputBlock will be set
    // If there are no relative lock times, the LockPoints don't depend on the chain
    if (lp->maxInputBlock) {
        // Check whether chainActive is an extension of the block at which the LockPoints
        // calculation was valid.  If not LockPoints are no longer valid
        if (!chainActive.Contains(lp->maxInputBlock)) {
            return false;
        }
    }

    // LockPoints still valid
    return true;
}

bool CheckSequenceLocks(const CTransaction &tx, int flags, LockPoints* lp, bool useExistingLockPoints)
{
    AssertLockHeld(cs_main);
    AssertLockHeld(mempool.cs);

    CBlockIndex* tip = chainActive.Tip();
    assert(tip != nullptr);

    CBlockIndex index;
    index.pprev = tip;
    // CheckSequenceLocks() uses chainActive.Height()+1 to evaluate
    // height based locks because when SequenceLocks() is called within
    // ConnectBlock(), the height of the block *being*
    // evaluated is what is used.
    // Thus if we want to know if a transaction can be part of the
    // *next* block, we need to use one more than chainActive.Height()
    index.nHeight = tip->nHeight + 1;

    std::pair<int, int64_t> lockPair;
    if (useExistingLockPoints) {
        assert(lp);
        lockPair.first = lp->height;
        lockPair.second = lp->time;
    }
    else {
        // pcoinsTip contains the UTXO set for chainActive.Tip()
        CCoinsViewMemPool viewMemPool(pcoinsTip.get(), mempool);
        std::vector<int> prevheights;
        prevheights.resize(tx.vin.size());
        for (size_t txinIndex = 0; txinIndex < tx.vin.size(); txinIndex++) {
            const CTxIn& txin = tx.vin[txinIndex];
            Coin coin;
            if (!viewMemPool.GetCoin(txin.prevout, coin)) {
                return error("%s: Missing input", __func__);
            }
            if (coin.nHeight == MEMPOOL_HEIGHT) {
                // Assume all mempool transaction confirm in the next block
                prevheights[txinIndex] = tip->nHeight + 1;
            } else {
                prevheights[txinIndex] = coin.nHeight;
            }
        }
        lockPair = CalculateSequenceLocks(tx, flags, &prevheights, index);
        if (lp) {
            lp->height = lockPair.first;
            lp->time = lockPair.second;
            // Also store the hash of the block with the highest height of
            // all the blocks which have sequence locked prevouts.
            // This hash needs to still be on the chain
            // for these LockPoint calculations to be valid
            // Note: It is impossible to correctly calculate a maxInputBlock
            // if any of the sequence locked inputs depend on unconfirmed txs,
            // except in the special case where the relative lock time/height
            // is 0, which is equivalent to no sequence lock. Since we assume
            // input height of tip+1 for mempool txs and test the resulting
            // lockPair from CalculateSequenceLocks against tip+1.  We know
            // EvaluateSequenceLocks will fail if there was a non-zero sequence
            // lock on a mempool input, so we can use the return value of
            // CheckSequenceLocks to indicate the LockPoints validity
            int maxInputHeight = 0;
            for (int height : prevheights) {
                // Can ignore mempool inputs since we'll fail if they had non-zero locks
                if (height != tip->nHeight+1) {
                    maxInputHeight = std::max(maxInputHeight, height);
                }
            }
            lp->maxInputBlock = tip->GetAncestor(maxInputHeight);
        }
    }
    return EvaluateSequenceLocks(index, lockPair);
}

// Returns the script flags which should be checked for a given block
static unsigned int GetBlockScriptFlags(const CBlockIndex* pindex, const Consensus::Params& chainparams);

static void LimitMempoolSize(CTxMemPool& pool, size_t limit, unsigned long age) {
    int expired = pool.Expire(GetTime() - age);
    if (expired != 0) {
        LogPrint(BCLog::MEMPOOL, "Expired %i transactions from the memory pool\n", expired);
    }

    std::vector<COutPoint> vNoSpendsRemaining;
    pool.TrimToSize(limit, &vNoSpendsRemaining);
    for (const COutPoint& removed : vNoSpendsRemaining)
        pcoinsTip->Uncache(removed);
}

/** Convert CValidationState to a human-readable message for logging */
std::string FormatStateMessage(const CValidationState &state)
{
    return strprintf("%s%s (code %i)",
        state.GetRejectReason(),
        state.GetDebugMessage().empty() ? "" : ", "+state.GetDebugMessage(),
        state.GetRejectCode());
}

static bool IsCurrentForFeeEstimation()
{
    AssertLockHeld(cs_main);
    if (IsInitialBlockDownload())
        return false;
    if (chainActive.Tip()->GetBlockTime() < (GetTime() - MAX_FEE_ESTIMATION_TIP_AGE))
        return false;
    if (chainActive.Height() < pindexBestHeader->nHeight - 1)
        return false;
    return true;
}

/* Make mempool consistent after a reorg, by re-adding or recursively erasing
 * disconnected block transactions from the mempool, and also removing any
 * other transactions from the mempool that are no longer valid given the new
 * tip/height.
 *
 * Note: we assume that disconnectpool only contains transactions that are NOT
 * confirmed in the current chain nor already in the mempool (otherwise,
 * in-mempool descendants of such transactions would be removed).
 *
 * Passing fAddToMempool=false will skip trying to add the transactions back,
 * and instead just erase from the mempool as needed.
 */

/** Evict pooled FreeBank ops (every family the op table sweeps, v11 to v18) that chain events have made
 * consensus-invalid (EvictStaleHouseNoteOps).
 *
 * These ops' validity does NOT reduce to their inputs: the house status
 * machine is DERIVED (HouseEffectiveStatus), so a pending MINT
 * dies the moment the chain crosses its house's attestation deadline - no coin
 * is spent, and the mempool's conflict tracking is blind to it. The same holds
 * for an ATTEST whose approver is tailed by a confirmed EXIT, an op whose
 * house was wound down, an attestation whose proof coin got spent or whose
 * as-of block was reorged away, a REGISTER whose class-id was taken, and so
 * on. A template holding one fails TestBlockValidity, so CreateNewBlock drops
 * it and builds again, and MAX_TEMPLATE_EVICTIONS of them leave the block with
 * no mempool transactions.
 *
 * Do NOT enumerate staleness causes (an enumeration misses the lazy-transition
 * class and approver-set changes). Re-run the REAL contextual checks against
 * the current tip and evict on any failure. Node policy only - consensus is
 * untouched. Plain transactions are skipped: only the swept families' ops are
 * checked again. */
/** SLOT-KEYED house-slot extraction (GetHouseSlotIDs): returns true iff mtx takes a single house's
 * one-op-per-house-per-block slot, with the house id in nA; nB is always 0 (a settle's two or more slots are
 * GetHouseSlotSet's). Guards MUST key on this property, never on per-op enumerated lists in callers - a
 * failing template (two same-house ops) re-opens through any single omitted op type
 * (one omission - WINDDOWN - recreates it).
 * Status-dependent but state-NEUTRAL ops (pool CREATE, note DEMAND) take no
 * slot and cannot interact with a settle either way: a settle changes no
 * status and they change no house record. */
/** The house and the token Ys a CLAIM names (hash_to_curve of each secret). False if it does not decode. */
/** The house id a note payload leads with (every note payload's leading field), without decoding it. */
/** House nID's header in the block so far: its staged record, else the block's new house, else the house DB's header (the
 *  block's start), the order every full read in ConnectBlock takes. */
static bool HouseHeaderSoFar(const HouseBlockStage& stage, const BlockNewHouses& houseNew, uint32_t nID,
                             CHouseHeader& header)
{
    CHouse house;
    if (stage.Get(nID, house)) {
        header = house;
        return true;
    }
    if (const CHouse* pNew = houseNew.Find(nID)) {
        header = *pNew;
        return true;
    }
    return phousetree->GetHouseHeader(nID, header);
}

static bool NotePayloadHouse(const CTransaction& tx, uint32_t& nHouseID)
{
    if (tx.vchNotePayload.size() < 4)
        return false;
    nHouseID = ReadLE32(tx.vchNotePayload.data());
    return true;
}

bool TokenClaimYs(const CTransaction& tx, uint32_t& nHouseID, std::set<uint256>& setY)
{
    NoteTokenClaim claim;
    if (!DecodeNotePayload(tx.vchNotePayload, claim))
        return false;
    nHouseID = claim.nHouseID;
    for (const TokenClaimEntry& e : claim.vEntry) {
        CPubKey Y;
        if (!CashuHashToCurve(e.vchSecret, Y))
            return false;
        setY.insert(TokenYID(Y));
    }
    return true;
}

/** The Ys of each pooled token CLAIM, from its admission (ATMP hashes each secret to the curve once, within its try
 *  budget), so the stale sweep never repeats that work (MP2-5). Under cs_main; the sweep drops what left the pool.
 *  Two generations: at the cap the current one becomes the old one and a new one starts, and a lookup reads both, so
 *  reaching the cap never empties the cache (a whole clear made the next sweep hash every pooled claim again). */
static std::map<uint256, std::vector<CPubKey>> g_mapPooledClaimY, g_mapPooledClaimYOld;
static const size_t MAX_POOLED_CLAIM_Y_ENTRIES = 100000;   // a generation's

static void RotatePooledClaimYs()
{
    g_mapPooledClaimYOld.swap(g_mapPooledClaimY);
    g_mapPooledClaimY.clear();
}

void RememberPooledClaimYs(const uint256& txid, const std::vector<CPubKey>& vY)
{
    AssertLockHeld(cs_main);
    if (g_mapPooledClaimY.size() >= MAX_POOLED_CLAIM_Y_ENTRIES)
        RotatePooledClaimYs();   // a bound: what leaves both generations is hashed again on a miss
    g_mapPooledClaimYOld.erase(txid);
    g_mapPooledClaimY[txid] = vY;
}

/** Tests only (MP5-2): the stale sweep's cache - how many entries (both generations), and whether a txid has one.
 *  Under cs_main. */
size_t PooledClaimYEntriesForTest()
{
    AssertLockHeld(cs_main);
    return g_mapPooledClaimY.size() + g_mapPooledClaimYOld.size();
}
bool HasPooledClaimYForTest(const uint256& txid)
{
    AssertLockHeld(cs_main);
    return g_mapPooledClaimY.count(txid) > 0 || g_mapPooledClaimYOld.count(txid) > 0;
}
void RotatePooledClaimYsForTest()
{
    AssertLockHeld(cs_main);
    RotatePooledClaimYs();
}

/** Keyset memo: the keyset records each pooled token POST and CLAIM last passed its keyset-dependent checks against
 *  (TokenKeysetMemo's hash), from admission or the last sweep, so the sweep runs those checks again only when a record
 *  changed. Its own map, so a flood of POSTs can't rotate the claims' Ys out; two generations as the Ys (a miss runs
 *  the checks, from the signature and DLEQ caches as before). Under cs_main; the sweep drops what left the pool. */
static std::map<uint256, uint256> g_mapPooledKeysets, g_mapPooledKeysetsOld;
static const size_t MAX_POOLED_KEYSET_ENTRIES = 100000;   // a generation's
static std::atomic<uint64_t> g_nStaleSweepKeysetChecks{0};   // tests: pooled ops whose keyset checks the sweep ran

static void RotatePooledKeysets()
{
    g_mapPooledKeysetsOld.swap(g_mapPooledKeysets);
    g_mapPooledKeysets.clear();
}

void RememberPooledKeysets(const uint256& txid, const uint256& hashKeysets)
{
    AssertLockHeld(cs_main);
    if (g_mapPooledKeysets.size() >= MAX_POOLED_KEYSET_ENTRIES)
        RotatePooledKeysets();   // a bound: what leaves both generations has its checks run again
    g_mapPooledKeysetsOld.erase(txid);
    g_mapPooledKeysets[txid] = hashKeysets;
}

/** The memo the sweep passes a pooled token op's check: hashPassed from the map (null: none) */
static TokenKeysetMemo PooledKeysets(const uint256& txid)
{
    TokenKeysetMemo memo;
    for (const auto* pmap : {&g_mapPooledKeysets, &g_mapPooledKeysetsOld}) {
        auto it = pmap->find(txid);
        if (it != pmap->end()) {
            memo.hashPassed = it->second;
            break;
        }
    }
    return memo;
}

/** After a pooled op passed the sweep's check: the records its keyset checks ran against, if they ran */
static void PooledKeysetsPassed(const uint256& txid, const TokenKeysetMemo& memo)
{
    if (memo.hashRead.IsNull() || memo.Seen())
        return;   // an op that reads no keyset, or the checks skipped
    g_nStaleSweepKeysetChecks++;
    RememberPooledKeysets(txid, memo.hashRead);
}

size_t PooledKeysetEntriesForTest()
{
    AssertLockHeld(cs_main);
    return g_mapPooledKeysets.size() + g_mapPooledKeysetsOld.size();
}
bool HasPooledKeysetsForTest(const uint256& txid)
{
    AssertLockHeld(cs_main);
    return g_mapPooledKeysets.count(txid) > 0 || g_mapPooledKeysetsOld.count(txid) > 0;
}
void RotatePooledKeysetsForTest()
{
    AssertLockHeld(cs_main);
    RotatePooledKeysets();
}
uint64_t StaleSweepKeysetChecksForTest() { return g_nStaleSweepKeysetChecks.load(); }

/** A pooled CLAIM's Ys: from admission, or hashed again (after a restart, mempool.dat's reload goes through ATMP and
 *  fills the map, so a miss is rare) */
static bool PooledClaimYs(const CTransaction& tx, std::vector<CPubKey>& vY)
{
    for (const auto* pmap : {&g_mapPooledClaimY, &g_mapPooledClaimYOld}) {
        auto it = pmap->find(tx.GetHash());
        if (it != pmap->end()) {
            vY = it->second;
            return true;
        }
    }
    NoteTokenClaim claim;
    if (!DecodeNotePayload(tx.vchNotePayload, claim))
        return false;
    vY.resize(claim.vEntry.size());
    for (size_t i = 0; i < claim.vEntry.size(); i++) {
        if (!CashuHashToCurve(claim.vEntry[i].vchSecret, vY[i]))
            return false;
    }
    RememberPooledClaimYs(tx.GetHash(), vY);
    return true;
}

/** Does a pooled token CLAIM share a token (Y, at the same house) with tx? The one test ATMP and the wallet use: one
 * lookup per token in the pool's identity index, whose keys were computed once at add, never a scan running
 * TokenClaimYs (a decode and up to 64 hash-to-curve) on every pooled claim of the house for each arrival. */
static bool TokenClaimYsPooled(const CTxMemPool& pool, uint32_t nHouseID, const std::set<uint256>& setMine)
{
    std::vector<uint256> vKeys;
    vKeys.reserve(setMine.size());
    for (const uint256& y : setMine)
        vKeys.push_back(TokenClaimIdentityKey(nHouseID, y));
    return pool.HaveIdentityKey(vKeys);
}

bool TokenClaimConflictsMempool(const CTransaction& tx)
{
    std::set<uint256> setMine;
    uint32_t nMineHouse = 0;
    if (!TokenClaimYs(tx, nMineHouse, setMine))
        return true;
    return TokenClaimYsPooled(mempool, nMineHouse, setMine);
}

/** The token claim records as confirmed (HouseDB). The mempool reads this; ConnectBlock stages the block's
 * POST and CLAIM records in front of it. */
TokenView ConfirmedTokenView()
{
    TokenView v;
    v.fnGetKeyset = [](uint32_t h, uint64_t id, CTokenKeyset& r) { OpRead(OpReadKind::KEY, "fnGetKeyset"); return phousetree->GetTokenKeyset(h, id, r); };
    v.fnGetIssued = [](uint32_t h, const std::vector<unsigned char>& b, CTokenMark& r) { OpRead(OpReadKind::INDEX, "fnGetIssued"); return phousetree->GetTokenIssued(h, b, r); };
    v.fnGetSpent = [](uint32_t h, const uint256& y, CTokenMark& r) { OpRead(OpReadKind::INDEX, "fnGetSpent"); return phousetree->GetTokenSpent(h, y, r); };
    v.fnGetClaim = [](uint32_t h, const uint256& y, CTokenClaim& r) { OpRead(OpReadKind::INDEX, "fnGetClaim"); return phousetree->GetTokenClaim(h, y, r); };
    return v;
}

static bool GetHouseSlotIDs(const CTransaction& mtx, uint32_t& nA, uint32_t& nB)
{
    // The op table (consensus_ops.cpp) says which ops take a house slot and where the id sits: a pure memcpy from the
    // payload, never a decode (the reasons are at each family's rows). Settles take two or more slots:
    // GetHouseSlotSet reads them (SettleSlotHouses).
    nA = 0;
    nB = 0;
    const OpSlot slot = GetOpRule(mtx).slot;
    const std::vector<unsigned char>& vchPayload = OpPayload(mtx);
    if (slot == OpSlot::BYTE0 && vchPayload.size() >= 4)
        nA = ReadLE32(vchPayload.data());
    else if (slot == OpSlot::BYTE4 && vchPayload.size() >= 8)
        nA = ReadLE32(vchPayload.data() + 4);
    return nA != 0;
}

/** Every house slot mtx takes: one for the single-house families, both houses of a settle EXCHANGE, every house of
 * a settle NET. A plain read of payload bytes, never a decode. Every pooled-side slot scan uses this,
 * so a NET round is never invisible to a guard. External linkage: the wallet's slot fail-fasts read it too, so
 * there is no wallet copy of the list to drift. */
bool GetHouseSlotSet(const CTransaction& mtx, std::vector<uint32_t>& vHouse)
{
    vHouse.clear();
    if (GetOpRule(mtx).slot == OpSlot::SETTLE_SET)
        return SettleSlotHouses(mtx, vHouse);
    uint32_t nA = 0, nB = 0;
    if (!GetHouseSlotIDs(mtx, nA, nB))
        return false;
    vHouse.push_back(nA);
    return true;
}

/** The protective house-slot ops - those a holder, a counterparty or a failed house's waterfall needs, which no
 * non-protective holder of the slot may keep out by outbidding them (an auction a hostile partner wins by outpaying a
 * wallet's fee bump is a keep-out, and since the first waterfall op waits for the loan book to empty, up to the
 * backstop (nCollectWindow + nCollectBackstop), a bill op kept out would stall the waterfall until then):
 *  - note PROTEST, CLAIM and the pre-authorised DISCHARGE (a REDEEM with fPreAuthDischarge) the house authorised;
 *  - SWAP_PAY, SWAP_PROTEST and SWAP_CLAIM; the token COLLECT;
 *  - deposit PROTEST and CLAIM, and a DISCHARGE the house authorised;
 *  - bill ops 7 to 11 (they take the owner house's slot), and a RECOURSE that names a house (it pays that house's
 *    escrow, or the holder at a live house);
 *  - DEFER, CLOSE, and RECLAIM at an insolvent house (the partners' residual settle).
 * Every other house-slot op (TOPUP, ATTEST, CHARTER, VAULT, EXIT, WINDDOWN, RELEASE, a RECLAIM at a house that isn't
 * insolvent, a MINT, a DISCOUNT, a settle round, a discharge the house didn't authorise, ...) and every status reader is
 * non-protective. (ESCROW_MERGE takes no slot, D-2026-12-02-1.) Payload read for a discharge (the house's
 * authorisation) and a RECOURSE (whether it names a house); house status for a RECLAIM only. */
bool IsHouseSlotProtective(const CTransaction& mtx, int nHeight)
{
    // Which ops are protective is the op table's (consensus_ops.cpp); the three special rules read on here.
    switch (GetOpRule(mtx).protect) {
    case OpProtect::NO:
        return false;
    case OpProtect::YES:
        return true;
    case OpProtect::DISCHARGE_HOUSE_AUTH: {
        // Anyone may build a discharge from the holders' standing signatures, so a holder could stage 1 mg
        // demands of its own and discharge one a block to hold the slot. Only the house's authorisation (its rate key,
        // verified at connect, so every pooled op's is real) makes one protective; the rest meet the house's ops by fee.
        if (mtx.nVersion == TRANSACTION_DEPOSIT_VERSION) {
            DepositDischarge d;
            return DecodeDepositPayload(mtx.vchDepositPayload, d) && !d.vchHousePubKey.empty();
        }
        NoteRedeem r;   // either discharge form (the second restates token choices, draft 4 A)
        return DecodeNotePayload(mtx.vchNotePayload, r) && r.fPreAuthDischarge != 0 && !r.vchHolderPubKey.empty();
    }
    case OpProtect::RECOURSE_NAMES_HOUSE:
        // A RECOURSE naming the op-8 house pays its escrow (or the holder at a live house).
        return mtx.vchBillPayload.size() >= 8 && ReadLE32(mtx.vchBillPayload.data() + 4) != 0;
    case OpProtect::RECLAIM_INSOLVENT:
        if (mtx.vchHousePayload.size() >= 4 && phousetree) {
            CHouse house;
            return phousetree->GetHouse(ReadLE32(mtx.vchHousePayload.data()), house) &&
                   HouseEffectiveStatus(house, nHeight) == HOUSE_STATUS_INSOLVENT;
        }
        return false;
    }
    return false;
}

/** The house an op takes NO slot on but whose effective status decides it: a note DEMAND (its mode is keyed on
 * Deferred / Open-Stressed / Insolvent), a deposit DEMAND (the same) and a pool CREATE (needs effective Open). Any slot
 * op on that house can move the status (an ATTEST lifts a clause, a PROTEST with no cure left makes it Insolvent, a
 * DISCHARGE ends a deferral), so at connect a reader reads the house as of the block's start (ReadHouse): its
 * place in a block doesn't matter, and in the pool it conflicts with no pooled op (HouseStateKeysConflict). Rate and
 * member ops and the token ops other than COLLECT read the CONFIRMED record at connect, so they are not here. Every
 * HouseEffectiveStatus read in Check*Operation must be a slot op, one of these three, or a read of the confirmed
 * record. A pure payload read like GetHouseSlotIDs: the house id leads all three payloads. */
bool GetHouseStatusReaderID(const CTransaction& mtx, uint32_t& nHouse)
{
    // Which ops are status readers is the op table's (consensus_ops.cpp). The house id leads each one's payload (a
    // pool's nPoolID == nHouseID).
    nHouse = 0;
    const std::vector<unsigned char>& vchPayload = OpPayload(mtx);
    if (GetOpRule(mtx).fStatusReader && vchPayload.size() >= 4)
        nHouse = ReadLE32(vchPayload.data());
    return nHouse != 0;
}

HouseStateKeys GetHouseStateKeys(const CTransaction& mtx)
{
    HouseStateKeys k;
    if (!GetHouseSlotSet(mtx, k.vSlot))
        GetHouseStatusReaderID(mtx, k.nStatusReader);   // no op is both
    return k;
}

bool HouseStateKeysConflict(const HouseStateKeys& a, const HouseStateKeys& b)
{
    auto fnHas = [](const std::vector<uint32_t>& v, uint32_t n) { return n != 0 && std::find(v.begin(), v.end(), n) != v.end(); };
    for (const uint32_t n : a.vSlot)
        if (fnHas(b.vSlot, n))
            return true;   // both take one house's slot: one house change per block
    // A status reader (note/deposit DEMAND, pool CREATE) conflicts with nothing. Readers are order-free at consensus
    // (they read the house as of the block's start, ReadHouse), so a reader and a slot op share a block in
    // either order; a reader arm here would let an outbidding house op keep a holder's DEMAND (which starts the protest
    // clock) out, or evict it. A pooled DEMAND a confirmed status change makes invalid is dropped at the next tip
    // (EvictStaleHouseNoteOps). Readers aren't in the protective list either: they hold no slot, so there is nothing to
    // protect.
    return false;
}

uint64_t TxWalkUnits(const CTransaction& tx, int nHeight, const std::function<bool(uint32_t, CHouse&)>& fnHouseAtStart)
{
    // The ops whose checks walk a house's stored pledges or escrow lists (validation_house.cpp CLOSE and the
    // insolvent RECLAIM: HouseTxSpendsEveryLiveEscrow; WINDDOWN from the switch: both lists, the same way, and every
    // stored pledge for its partners' shares; a tail RECLAIM: the other partners' pledges; MaterializeInsolvency's
    // seven callers), and ESCROW_MERGE's add (a pledge MERGE's: its partner's pledge coins and its tranche fold).
    // Each names its house first in its payload (BYTE0 slot ops; ESCROW_MERGE's nHouseID leads).
    enum class Kind { NONE, CLOSE, WINDDOWN, RECLAIM, SNAPSHOT, MERGE } kind = Kind::NONE;
    if (tx.nVersion == TRANSACTION_HOUSE_VERSION) {
        if (tx.nHouseOp == HOUSE_OP_CLOSE)
            kind = Kind::CLOSE;
        else if (tx.nHouseOp == HOUSE_OP_WINDDOWN)
            kind = Kind::WINDDOWN;
        else if (tx.nHouseOp == HOUSE_OP_RECLAIM)
            kind = Kind::RECLAIM;
        else if (tx.nHouseOp == HOUSE_OP_ESCROW_MERGE)
            kind = Kind::MERGE;
    } else if (tx.nVersion == TRANSACTION_NOTE_VERSION) {
        if (tx.nNoteOp == NOTE_OP_CLAIM || tx.nNoteOp == NOTE_OP_SWAP_CLAIM || tx.nNoteOp == NOTE_OP_TOKEN_COLLECT ||
                tx.nNoteOp == NOTE_OP_CLAIM_COLLECT)
            kind = Kind::SNAPSHOT;
    } else if (tx.nVersion == TRANSACTION_DEPOSIT_VERSION) {
        if (tx.nDepositOp == DEPOSIT_OP_CLAIM)
            kind = Kind::SNAPSHOT;
    }
    if (kind == Kind::NONE)
        return 0;
    const std::vector<unsigned char>& vchPayload = OpPayload(tx);
    if (vchPayload.size() < 4)
        return 0;   // its check refuses it
    if (kind == Kind::MERGE) {
        // The entry it adds to a list a later walk in the block may cover. A pledge MERGE (from the family rules'
        // switch: CheckHousePledgeMerge) adds none, but reads the coin of each of its partner's block-start pledge
        // outpoints (at most MAX_HOUSE_PLEDGE_OUTPOINTS; the partner is found from its inputs, so the most is charged)
        // and folds the partner's tranches in one pass over the house's block-start tranches.
        if (vchPayload.size() < 5 || vchPayload[4] != HOUSE_ESCROW_LIST_PLEDGE)
            return 1;
        CHouse house;
        if (!fnHouseAtStart(ReadLE32(vchPayload.data()), house))
            return 1;   // its check refuses it: no block-start record
        const uint64_t nTranches = house.vEscrowTranche.size();
        return 1 + MAX_HOUSE_PLEDGE_OUTPOINTS * PLEDGE_COIN_READ_UNITS +
               (nTranches + 1 + TRANCHES_A_UNIT - 1) / TRANCHES_A_UNIT;
    }
    CHouse house;
    if (!fnHouseAtStart(ReadLE32(vchPayload.data()), house))
        return 0;   // its check refuses it
    const bool fInsolvent = HouseEffectiveStatus(house, nHeight) == HOUSE_STATUS_INSOLVENT;
    uint64_t nPledges = 0;
    for (const HousePartner& p : house.vPartner)
        nPledges += p.vOutPledge.size();
    const uint64_t nLists =
        house.EscrowListCount(HOUSE_ESCROW_LIST_CHANGE) + house.EscrowListCount(HOUSE_ESCROW_LIST_RESERVE);
    uint64_t n = 0;
    // CLOSE, WINDDOWN and the partners' residual settle (an insolvent house's RECLAIM): every stored pledge and both
    // lists, and an entry the block may add. A tail partner's RECLAIM: every partner's stored pledges (the other
    // partners' outpoints it may not spend, and its own), and one.
    if (kind == Kind::CLOSE || kind == Kind::WINDDOWN || (kind == Kind::RECLAIM && fInsolvent))
        n += nPledges + nLists + 1;
    else if (kind == Kind::RECLAIM)
        n += nPledges + 1;
    // The first waterfall op at a house with no snapshot takes it: the pledges twice, both lists, and the 90-day rate
    // window's 91 day reads, and an entry the block may add. Charged to every such op the block holds (one a house:
    // each takes its slot). WINDDOWN takes none.
    if (kind != Kind::WINDDOWN && fInsolvent && house.status != HOUSE_STATUS_INSOLVENT)
        n += 2 * nPledges + nLists + 91 + 1;
    return n;
}

static_assert(HOUSE_PARTNERS_PLEDGE_BYTES == sizeof(uint256) + sizeof(uint32_t), "a pledge outpoint: txid, index");
static_assert(HOUSE_PARTNERS_TRANCHE_BYTES == sizeof(uint32_t) + sizeof(CAmount) + sizeof(uint32_t),
              "a tranche: nPartner, amount, nStartHeight");
static_assert(HOUSE_PARTNERS_PART_BYTES == sizeof(uint32_t) + sizeof(CAmount), "a merged coin's part: nHeight, amount");
static_assert(MAX_HOUSE_PLEDGE_OUTPOINTS < 253 && MAX_HOUSE_PLEDGE_PARTS < 253, "a partner's counts take one byte each");
static_assert(HOUSE_PARTNERS_PARTNER_BYTES ==
                  1 + CPubKey::COMPRESSED_PUBLIC_KEY_SIZE   // vchPubKey (REGISTER and ADMIT take compressed keys)
                  + sizeof(CAmount) + 1                     // amountPledge, vOutPledge's count
                  + sizeof(char) + sizeof(uint32_t)         // status, nTailUnlockHeight
                  + sizeof(CAmount) + sizeof(CAmount)       // amountInsolventPledge, the par amount
                  + HOUSE_PARTNERS_PLEDGE_BYTES             // outMerged
                  + sizeof(CAmount) + 1,                    // amountMergedFounding, vMergedPart's count
              "a partner's own fields, its par amount and its merged coin");

uint64_t HousePartnersBytes(const CHouse& house)
{
    uint64_t n = HOUSE_PARTNERS_HEAD_BYTES + house.vPartner.size() * HOUSE_PARTNERS_PARTNER_BYTES +
                 house.vEscrowTranche.size() * HOUSE_PARTNERS_TRANCHE_BYTES;
    for (const HousePartner& p : house.vPartner)
        n += p.vOutPledge.size() * HOUSE_PARTNERS_PLEDGE_BYTES + p.vMergedPart.size() * HOUSE_PARTNERS_PART_BYTES;
    return n;
}

uint64_t HousePartnersWriteUnits(const CHouse* pHouseAtStart)
{
    const uint64_t nKiB = pHouseAtStart ? (HousePartnersBytes(*pHouseAtStart) + 1023) / 1024 : 0;
    return HOUSE_PARTNERS_WRITE_UNITS * std::max<uint64_t>(nKiB, 1);
}

uint64_t HousePartnersReadUnits(const CHouse* pHouseAtStart)
{
    if (!pHouseAtStart)
        return 0;
    return HOUSE_PARTNERS_READ_UNITS * std::max<uint64_t>((HousePartnersBytes(*pHouseAtStart) + 1023) / 1024, 1);
}

uint32_t PartnersRewrittenByTx(const CTransaction& tx, bool& fSnapshot)
{
    fSnapshot = false;
    bool fRewrites = false;
    if (tx.nVersion == TRANSACTION_HOUSE_VERSION) {
        switch (tx.nHouseOp) {
        case HOUSE_OP_TOPUP: case HOUSE_OP_ADMIT: case HOUSE_OP_EXIT: case HOUSE_OP_WINDDOWN: case HOUSE_OP_CLOSE:
        case HOUSE_OP_RECLAIM:
            fRewrites = true;
            break;
        case HOUSE_OP_ESCROW_MERGE:   // a pledge MERGE: its partner's pledge coins and the tranche fold
            fRewrites = tx.vchHousePayload.size() >= 5 && tx.vchHousePayload[4] == HOUSE_ESCROW_LIST_PLEDGE;
            break;
        }
    } else if (tx.nVersion == TRANSACTION_NOTE_VERSION) {
        fSnapshot = tx.nNoteOp == NOTE_OP_CLAIM || tx.nNoteOp == NOTE_OP_SWAP_CLAIM ||
                    tx.nNoteOp == NOTE_OP_TOKEN_COLLECT || tx.nNoteOp == NOTE_OP_CLAIM_COLLECT;
    } else if (tx.nVersion == TRANSACTION_DEPOSIT_VERSION) {
        fSnapshot = tx.nDepositOp == DEPOSIT_OP_CLAIM;
    }
    if (!fRewrites && !fSnapshot)
        return 0;
    const std::vector<unsigned char>& vchPayload = OpPayload(tx);
    return vchPayload.size() >= 4 ? ReadLE32(vchPayload.data()) : 0;
}

std::vector<uint32_t> HousesNamedByTx(const CTransaction& tx)
{
    const HouseStateKeys k = GetHouseStateKeys(tx);
    std::vector<uint32_t> v = k.vSlot;
    if (k.nStatusReader != 0)
        v.push_back(k.nStatusReader);
    if (tx.nVersion == TRANSACTION_HOUSE_VERSION && tx.nHouseOp != HOUSE_OP_REGISTER &&
            tx.nHouseOp != HOUSE_OP_REGISTER_MO) {
        const std::vector<unsigned char>& vchPayload = OpPayload(tx);
        if (vchPayload.size() >= 4)
            v.push_back(ReadLE32(vchPayload.data()));
    }
    std::sort(v.begin(), v.end());
    v.erase(std::unique(v.begin(), v.end()), v.end());
    if (!v.empty() && v.front() == 0)
        v.erase(v.begin());
    return v;
}

uint32_t PartnersReadByTx(const CTransaction& tx)
{
    const bool fReads = (tx.nVersion == TRANSACTION_NOTE_VERSION &&
                         (tx.nNoteOp == NOTE_OP_CLAIM_REGISTER || tx.nNoteOp == NOTE_OP_TOKEN_KEYSET)) ||
                        (tx.nVersion == TRANSACTION_DEPOSIT_VERSION && tx.nDepositOp == DEPOSIT_OP_CLAIM_REGISTER);
    if (!fReads)
        return 0;
    const std::vector<unsigned char>& vchPayload = OpPayload(tx);
    return vchPayload.size() >= 4 ? ReadLE32(vchPayload.data()) : 0;
}

std::vector<uint32_t> HeaderWritesByTx(const CTransaction& tx)
{
    std::vector<uint32_t> v;
    if (!GetHouseSlotSet(tx, v) && (GetOpRule(tx).apply & APPLY_HOUSE_SET)) {
        const std::vector<unsigned char>& vchPayload = OpPayload(tx);
        if (vchPayload.size() >= 4)
            v.push_back(ReadLE32(vchPayload.data()));
    }
    std::sort(v.begin(), v.end());
    v.erase(std::unique(v.begin(), v.end()), v.end());
    if (!v.empty() && v.front() == 0)
        v.erase(v.begin());
    return v;
}

std::vector<uint256> TokensRewrittenByTx(const CTransaction& tx)
{
    std::vector<uint256> v;
    if (tx.nVersion != TRANSACTION_TOKEN_VERSION || tx.vchIssuedPayload.size() < 32)
        return v;
    const uint256 tokenID(std::vector<unsigned char>(tx.vchIssuedPayload.begin(), tx.vchIssuedPayload.begin() + 32));
    switch (tx.nIssuedOp) {
    case ISSUED_OP_MINT: case ISSUED_OP_BURN: case ISSUED_OP_BURN_V2: case ISSUED_OP_FREEZE: case ISSUED_OP_UNFREEZE:
    case ISSUED_OP_ROTATE_ISSUER: case ISSUED_OP_ROTATE_FREEZE:
        v.push_back(tokenID);
        break;
    case ISSUED_OP_POOL_ADD: case ISSUED_OP_POOL_REMOVE:
        v.push_back(LpTokenID(tokenID));
        break;
    }
    return v;
}

uint64_t NewHousePartnersUnits(const CTransaction& tx)
{
    if (tx.nVersion != TRANSACTION_HOUSE_VERSION || !IsHouseRegisterOp(tx.nHouseOp))
        return 0;
    HouseRegister reg;
    uint8_t nFlags = 0;
    if (!DecodeHouseRegisterAny(tx, reg, nFlags))
        return 0;
    const uint64_t nBytes = HOUSE_PARTNERS_HEAD_BYTES + reg.vPartnerPubKey.size() *
        (HOUSE_PARTNERS_PARTNER_BYTES + HOUSE_PARTNERS_PLEDGE_BYTES + HOUSE_PARTNERS_TRANCHE_BYTES);
    return (nBytes + WALK_WRITE_BYTES_A_UNIT - 1) / WALK_WRITE_BYTES_A_UNIT;
}

uint64_t BillRecordBytes(const CBill& bill)
{
    return ::GetSerializeSize(bill, SER_DISK, CLIENT_VERSION);   // as BillDB stores it (CDBWrapper's stream)
}

uint64_t BillRecordUnits(const CBill* pBillAtStart)
{
    if (!pBillAtStart)
        return 0;
    return (BILL_READ_UNITS + BILL_WRITE_UNITS) * std::max<uint64_t>((BillRecordBytes(*pBillAtStart) + 1023) / 1024, 1);
}

uint64_t BillIssueRecordBytes(const BillIssue& issue)
{
    CBill bill;   // the record the ISSUE writes, as far as its size goes
    bill.vchEncryptedBody = issue.vchEncryptedBody;
    bill.vchDrawerPubKey = issue.vchDrawerPubKey;
    bill.vchAcceptorPubKey = issue.vchAcceptorPubKey;
    bill.vchHolderPubKey = issue.vchHolderPubKey;
    bill.nRefHouseID = issue.nRefHouseID;
    return BillRecordBytes(bill);
}

uint64_t BillIssueWriteUnits(const CTransaction& tx)
{
    if (tx.nVersion != TRANSACTION_BILL_VERSION || GetOpRule(tx).idKeys != OpIdKeys::BILL_ISSUE)
        return 0;
    BillIssue issue;
    if (!DecodeBillPayload(tx.vchBillPayload, issue))
        return 0;
    return BILL_WRITE_UNITS * std::max<uint64_t>((BillIssueRecordBytes(issue) + 1023) / 1024, 1);
}

uint32_t BillReadByTx(const CTransaction& tx)
{
    if (tx.nVersion != TRANSACTION_BILL_VERSION || GetOpRule(tx).idKeys != OpIdKeys::BILL_ID)
        return 0;
    const std::vector<unsigned char>& vchPayload = OpPayload(tx);
    return vchPayload.size() >= 4 ? ReadLE32(vchPayload.data()) : 0;
}

uint64_t SettleHouseUnits(const CTransaction& tx)
{
    std::vector<uint32_t> vHouse;   // bounded by the payload: 4 bytes an id
    if (tx.nVersion != TRANSACTION_SETTLE_VERSION || !SettleSlotHouses(tx, vHouse))
        return 0;
    return (uint64_t)vHouse.size() * SETTLE_HOUSE_UNITS;
}

uint64_t ClockSearchUnits(const CTransaction& tx, int nHeight)
{
    if (tx.nVersion != TRANSACTION_NOTE_VERSION || tx.nNoteOp != NOTE_OP_SWAP_PROTEST ||
            !Params().GetConsensus().FamilyRulesOn(nHeight))
        return 0;
    return CLOCK_SEARCH_MAX_READS * CLOCK_SEARCH_READ_UNITS;
}

uint64_t TxKiBWalkUnits(const OpRule& rule, const CTransaction& tx)
{
    if (rule.nKiBWalkUnits == 0)
        return 0;
    const uint64_t nWeight = (uint64_t)GetTransactionWeight(tx);   // at most the block's: no overflow
    return ((uint64_t)rule.nKiBWalkUnits * nWeight + 4 * 1024 - 1) / (4 * 1024);
}

uint64_t EscrowCoinSpendUnits(const CTransaction& tx, int nHeight,
                              const std::function<bool(uint32_t, CHouse&)>& fnHouseAtStart)
{
    if (!OpMaySpendHouseEscrow(GetOpRule(tx), nHeight))
        return 0;
    const std::vector<unsigned char>& vchPayload = OpPayload(tx);
    CHouse house;
    if (vchPayload.size() < 4 || !fnHouseAtStart(ReadLE32(vchPayload.data()), house))
        return 0;   // its check refuses it
    std::set<COutPoint> setPledge;   // at most MAX_HOUSE_PARTNERS * (MAX_HOUSE_PLEDGE_OUTPOINTS + 1)
    uint64_t nStored = 0;
    for (const HousePartner& p : house.vPartner) {
        setPledge.insert(p.vOutPledge.begin(), p.vOutPledge.end());
        nStored += p.vOutPledge.size();
        if (!p.outMerged.IsNull())
            setPledge.insert(p.outMerged);
    }
    uint64_t n = 0;   // inputs fit a block, pledges a record: no wrap
    for (const CTxIn& in : tx.vin)
        if (!setPledge.count(in.prevout))
            n += ESCROW_LIST_COIN_UNITS;
    const bool fWalks = tx.nVersion == TRANSACTION_HOUSE_VERSION &&
        (tx.nHouseOp == HOUSE_OP_CLOSE || tx.nHouseOp == HOUSE_OP_WINDDOWN ||
         (tx.nHouseOp == HOUSE_OP_RECLAIM && HouseEffectiveStatus(house, nHeight) == HOUSE_STATUS_INSOLVENT));
    if (fWalks) {
        const uint64_t nListed =
            house.EscrowListCount(HOUSE_ESCROW_LIST_CHANGE) + house.EscrowListCount(HOUSE_ESCROW_LIST_RESERVE);
        n += nStored * ESCROW_PLEDGE_COIN_UNITS + nListed * ESCROW_LIST_WALK_UNITS;
    }
    return n;
}

uint64_t IssuedFrozenUnits(const CTransaction& tx, const std::function<bool(const COutPoint&)>& fnFrozen)
{
    if (!HasIssuedAnnex(tx.nVersion) || !IssuedAnnexAllowed(tx))
        return 0;
    uint64_t n = 0;   // at most the inputs' count times the units: no wrap
    for (const CTxIn& in : tx.vin)
        if (fnFrozen(in.prevout))
            n += FROZEN_ERASE_UNITS;
    return n;
}

BlockWalkMeter::BlockWalkMeter(int nHeightIn, std::function<bool(uint32_t, CHouse&)> fnHouseAtStartIn,
                               std::function<uint64_t(uint32_t)> fnEntriesIn,
                               std::function<bool(uint32_t, CBill&)> fnBillAtStartIn, bool fUnitsIn,
                               std::function<bool(const COutPoint&)> fnFrozenAtStartIn)
    : nHeight(nHeightIn), fnHouseAtStart(std::move(fnHouseAtStartIn)), fnEntries(std::move(fnEntriesIn)),
      fnBillAtStart(std::move(fnBillAtStartIn)), fUnits(fUnitsIn), fnFrozenAtStart(std::move(fnFrozenAtStartIn))
{
}

uint64_t BlockWalkMeter::Entries(uint32_t nHouseID) const
{
    auto it = mapEntries.find(nHouseID);
    if (it == mapEntries.end())
        it = mapEntries.emplace(nHouseID, fnEntries(nHouseID)).first;
    return it->second;
}

/** The shortfall ledger's writers: a SWAP_PAY (a shortfall joins its house's ledger) and a SWAP_CLAIM (one leaves
 *  it) each rewrite the ledger of the house that leads their payload (their BYTE0 slot). */
static bool RewritesShortfallLedger(const CTransaction& tx)
{
    return tx.nVersion == TRANSACTION_NOTE_VERSION && (tx.nNoteOp == NOTE_OP_SWAP_PAY || tx.nNoteOp == NOTE_OP_SWAP_CLAIM);
}

static uint64_t SaturatingAdd(uint64_t a, uint64_t b)
{
    return a > std::numeric_limits<uint64_t>::max() - b ? std::numeric_limits<uint64_t>::max() : a + b;
}

static uint64_t LedgerUnits(uint64_t nEntries)
{
    return nEntries / SHORTFALL_LEDGER_ENTRIES_A_UNIT + (nEntries % SHORTFALL_LEDGER_ENTRIES_A_UNIT != 0 ? 1 : 0);
}
static_assert(SHORTFALL_LEDGER_BLOCK_READ_UNITS ==
                  (SHORTFALL_LEDGER_MAX_ENTRIES * SHORTFALL_LEDGER_ENTRY_BYTES + 1023) / 1024,
              "one block read of the largest ledger, one unit a KiB");
// A house's ledger as the block's first transaction naming the house reads it (E entries at the block's start), and as
// each rewrite does: none stored, nothing to read
static uint64_t LedgerReadUnits(uint64_t nEntries)
{
    return nEntries == 0 ? 0 : SHORTFALL_LEDGER_BLOCK_READ_UNITS + SHORTFALL_LEDGER_READ_UNITS * LedgerUnits(nEntries);
}
static uint64_t LedgerWriteUnits(uint64_t nEntries)
{
    return SaturatingAdd(nEntries == 0 ? 0 : SHORTFALL_LEDGER_BLOCK_READ_UNITS,
                         SHORTFALL_LEDGER_WRITE_UNITS * LedgerUnits(SaturatingAdd(nEntries, 1)));
}
// The block's store of a house's ledger (E entries at the block's start, E + 1 at most after it), once a house a block
static uint64_t LedgerStoreUnits(uint64_t nEntries)
{
    return SHORTFALL_LEDGER_STORE_UNITS * LedgerUnits(SaturatingAdd(nEntries, 1));
}

uint64_t BlockWalkMeter::Units(const CTransaction& tx, Pending& pending) const
{
    const std::vector<uint32_t> vHouse = HousesNamedByTx(tx);
    bool fSnapshot = false;
    const uint32_t nPartners = PartnersRewrittenByTx(tx, fSnapshot);
    bool fPartners = nPartners != 0 && !setPartners.count(nPartners) && !pending.setPartners.count(nPartners);
    std::vector<uint32_t> vRead = vHouse;   // the houses whose partner record tx's checks may read
    const uint32_t nRead = PartnersReadByTx(tx);
    if (nRead != 0 && !std::binary_search(vHouse.begin(), vHouse.end(), nRead))
        vRead.push_back(nRead);
    const uint32_t nBill = BillReadByTx(tx);
    const bool fBill = nBill != 0 && !setBills.count(nBill) && !pending.setBills.count(nBill);
    // The house whose ledger tx may rewrite (its leading house), and whether the block stores that ledger first here
    bool fLedger = false;
    uint32_t nLedger = 0;
    if (RewritesShortfallLedger(tx)) {
        const std::vector<unsigned char>& vchPayload = OpPayload(tx);
        if (vchPayload.size() >= 4) {
            fLedger = true;
            nLedger = ReadLE32(vchPayload.data());
        }
    }
    const bool fStore = fLedger && !setLedgers.count(nLedger) && !pending.setLedgers.count(nLedger);
    // The houses whose header group tx's commit may write that the block hasn't charged yet
    std::vector<uint32_t> vHeader;
    for (const uint32_t nHouseID : HeaderWritesByTx(tx))
        if (!setHeaders.count(nHouseID) && !pending.setHeaders.count(nHouseID))
            vHeader.push_back(nHouseID);
    // The tokens whose record tx's commit may rewrite that the block hasn't charged yet
    std::vector<uint256> vToken;
    for (const uint256& tokenID : TokensRewrittenByTx(tx))
        if (!setTokens.count(tokenID) && !pending.setTokens.count(tokenID))
            vToken.push_back(tokenID);
    uint64_t n = 0;
    if (fUnits) {
        n = TxWalkUnits(tx, nHeight, fnHouseAtStart);
        for (const uint32_t nHouseID : vHouse)
            if (!setNamed.count(nHouseID) && !pending.setNamed.count(nHouseID))
                n = SaturatingAdd(n, LedgerReadUnits(Entries(nHouseID)));
        for (const uint32_t nHouseID : vRead)
            if (!setPartnersRead.count(nHouseID) && !pending.setPartnersRead.count(nHouseID)) {
                CHouse house;
                n = SaturatingAdd(n, HousePartnersReadUnits(fnHouseAtStart(nHouseID, house) ? &house : nullptr));
            }
        if (fLedger) {
            const uint64_t nEntries = Entries(nLedger);
            n = SaturatingAdd(n, LedgerWriteUnits(nEntries));   // each rewrite
            if (fStore)
                n = SaturatingAdd(n, LedgerStoreUnits(nEntries));   // the block's store, once a house
        }
        if (fPartners) {
            // A snapshot op rewrites the record only where it takes the snapshot (TxWalkUnits' condition)
            CHouse house;
            const bool fAtStart = fnHouseAtStart(nPartners, house);
            if (fSnapshot)
                fPartners = fAtStart && HouseEffectiveStatus(house, nHeight) == HOUSE_STATUS_INSOLVENT &&
                            house.status != HOUSE_STATUS_INSOLVENT;
            if (fPartners)
                n = SaturatingAdd(n, HousePartnersWriteUnits(fAtStart ? &house : nullptr));
        }
        if (fBill) {
            CBill bill;
            n = SaturatingAdd(n, BillRecordUnits(fnBillAtStart(nBill, bill) ? &bill : nullptr));
        }
        n = SaturatingAdd(n, BillIssueWriteUnits(tx));
        const OpRule& rule = GetOpRule(tx);
        n = SaturatingAdd(n, (uint64_t)rule.nBaseWalkUnits);   // the op's fixed part (its row's base)
        if (rule.nTrancheWalkUnits != 0) {
            // Its checks walk its house's tranches; a block holds one op a house slot, and only slot ops add tranches,
            // so the walk covers the block-start tranches at most
            std::vector<uint32_t> vSlot;
            CHouse house;
            if (GetHouseSlotSet(tx, vSlot) && vSlot.size() == 1 && fnHouseAtStart(vSlot[0], house))
                n = SaturatingAdd(n, (uint64_t)rule.nTrancheWalkUnits * house.vEscrowTranche.size());
        }
        n = SaturatingAdd(n, TxKiBWalkUnits(rule, tx));                            // what the tx carries
        n = SaturatingAdd(n, EscrowCoinSpendUnits(tx, nHeight, fnHouseAtStart));   // escrow coins spent and walked
        n = SaturatingAdd(n, SettleHouseUnits(tx));                                // a settlement's houses
        n = SaturatingAdd(n, ClockSearchUnits(tx, nHeight));                       // a swap protest's search
        n = SaturatingAdd(n, HOUSE_HEADER_WRITE_UNITS * vHeader.size());           // header groups written
        if (rule.apply & APPLY_HOUSE_NEW) {
            n = SaturatingAdd(n, HOUSE_HEADER_WRITE_UNITS);                        // a REGISTER's new house
            n = SaturatingAdd(n, NewHousePartnersUnits(tx));                       // and its new partner record
        }
        n = SaturatingAdd(n, ISSUED_TOKEN_WRITE_UNITS * vToken.size());            // token records written
        if (fnFrozenAtStart)
            n = SaturatingAdd(n, IssuedFrozenUnits(tx, fnFrozenAtStart));          // frozen records the spends erase
    }
    pending.setNamed.insert(vHouse.begin(), vHouse.end());
    pending.setPartnersRead.insert(vRead.begin(), vRead.end());
    if (fPartners)
        pending.setPartners.insert(nPartners);
    if (fStore)
        pending.setLedgers.insert(nLedger);
    pending.setHeaders.insert(vHeader.begin(), vHeader.end());
    pending.setTokens.insert(vToken.begin(), vToken.end());
    if (fBill)
        pending.setBills.insert(nBill);
    return n;
}

uint64_t BlockWalkMeter::Add(const CTransaction& tx)
{
    Pending pendingTx;
    const uint64_t n = Units(tx, pendingTx);
    setNamed.insert(pendingTx.setNamed.begin(), pendingTx.setNamed.end());
    setPartnersRead.insert(pendingTx.setPartnersRead.begin(), pendingTx.setPartnersRead.end());
    setPartners.insert(pendingTx.setPartners.begin(), pendingTx.setPartners.end());
    setLedgers.insert(pendingTx.setLedgers.begin(), pendingTx.setLedgers.end());
    setHeaders.insert(pendingTx.setHeaders.begin(), pendingTx.setHeaders.end());
    setTokens.insert(pendingTx.setTokens.begin(), pendingTx.setTokens.end());
    setBills.insert(pendingTx.setBills.begin(), pendingTx.setBills.end());
    nTotal = SaturatingAdd(nTotal, n);
    return n;
}

static thread_local bool g_fFbSigCacheScope = false;

FbSigCacheScope::FbSigCacheScope() : fPrev(g_fFbSigCacheScope) { g_fFbSigCacheScope = true; }
FbSigCacheScope::~FbSigCacheScope() { g_fFbSigCacheScope = fPrev; }
bool FbSigCacheScopeOpen() { return g_fFbSigCacheScope; }

static std::atomic<uint64_t> g_nFbVerifyStrictCalls{0};
uint64_t FbVerifyStrictCalls() { return g_nFbVerifyStrictCalls.load(std::memory_order_relaxed); }

bool FbVerifyStrict(const CPubKey& pubkey, const uint256& hash, const std::vector<unsigned char>& vchSig)
{
    g_nFbVerifyStrictCalls.fetch_add(1, std::memory_order_relaxed);
    if (!g_fFbSigCacheScope)
        return pubkey.VerifyStrict(hash, vchSig);   // block validation: the plain check, untouched
    // VerifyStrict = strict DER && low S && Verify. The two encoding checks are cheap and always run; only the
    // Verify is looked up, and an entry means Verify returned true for this exact (hash, pubkey, sig).
    if (!CPubKey::CheckStrictDER(vchSig) || !CPubKey::CheckLowS(vchSig))
        return false;
    if (SignatureCacheHas(hash, vchSig, pubkey))
        return true;
    if (!pubkey.Verify(hash, vchSig))
        return false;
    SignatureCacheAdd(hash, vchSig, pubkey);
    return true;
}

/** A token CLAIM's NUT-12 DLEQ checks cost about 391 us a token (25 ms for a 64-token claim), and a re-send with a
 * fresh nLockTime is a new txid, so without a cache each re-send would cost every node the whole curve work again.
 * Inside an FbSigCacheScope (ATMP and the mempool sweeps only) a DLEQ that verified is remembered, keyed by a hash of
 * (A, B_, C_, e, s), as FbVerifyStrict remembers ECDSA; a re-send then costs its hash-to-curve only. Outside a scope
 * (ConnectBlock, TestBlockValidity) it is the plain check. Bounded, in two generations: at the cap the current set
 * becomes the old one and a new one starts, and a lookup reads both, so reaching the cap never empties the cache (a
 * whole clear made the next sweep verify every pooled claim's DLEQs for real, up to ~39 s under cs_main). */
static CCriticalSection cs_fbDleqCache;
static std::set<uint256> g_setFbDleqOk GUARDED_BY(cs_fbDleqCache);
static std::set<uint256> g_setFbDleqOkOld GUARDED_BY(cs_fbDleqCache);
static const size_t FB_DLEQ_CACHE_MAX = 200000;   // a generation's: ~13 MB of uint256 tree nodes, ~26 MB for both
static std::atomic<uint64_t> g_nFbDleqVerified{0};   // DLEQs verified for real inside a scope (tests)

static void RotateFbDleqCache() EXCLUSIVE_LOCKS_REQUIRED(cs_fbDleqCache)
{
    g_setFbDleqOkOld.swap(g_setFbDleqOk);
    g_setFbDleqOk.clear();
}

void RotateFbDleqCacheForTest()
{
    LOCK(cs_fbDleqCache);
    RotateFbDleqCache();
}
uint64_t FbDleqVerifiedForTest() { return g_nFbDleqVerified.load(); }

bool FbVerifyDLEQ(const CPubKey& A, const CPubKey& B_, const CPubKey& C_, const CashuScalar& e, const CashuScalar& s)
{
    if (!g_fFbSigCacheScope)
        return CashuVerifyDLEQ(A, B_, C_, e, s);   // block validation: the plain check, untouched
    CHashWriter hw(SER_GETHASH, 0);
    hw << std::string("fb-dleq-ok") << A << B_ << C_;
    hw.write((const char*)e.data(), e.size());
    hw.write((const char*)s.data(), s.size());
    const uint256 key = hw.GetHash();
    {
        LOCK(cs_fbDleqCache);
        if (g_setFbDleqOk.count(key) || g_setFbDleqOkOld.count(key))
            return true;
    }
    g_nFbDleqVerified++;
    if (!CashuVerifyDLEQ(A, B_, C_, e, s))
        return false;
    LOCK(cs_fbDleqCache);
    if (g_setFbDleqOk.size() >= FB_DLEQ_CACHE_MAX)
        RotateFbDleqCache();
    g_setFbDleqOk.insert(key);
    return true;
}

/** A house rate POST (HOUSE_OP_RATE, kind POST). The kind byte follows the leading house
 * id (HouseRate's serialization), so this stays a pure byte read like GetHouseSlotIDs. External linkage for the unit
 * suite. */
bool IsHouseRatePostTx(const CTransaction& mtx)
{
    return mtx.nVersion == TRANSACTION_HOUSE_VERSION && mtx.nHouseOp == HOUSE_OP_RATE &&
           mtx.vchHousePayload.size() >= 5 && IsHouseRatePostKind(mtx.vchHousePayload[4]);
}

bool HouseRateOpOf(const CTransaction& mtx, uint32_t& nHouseID, bool& fSetKey)
{
    if (mtx.nVersion != TRANSACTION_HOUSE_VERSION || !IsHouseRateOp(mtx.nHouseOp) || mtx.vchHousePayload.size() < 5)
        return false;
    nHouseID = ReadLE32(mtx.vchHousePayload.data());
    fSetKey = mtx.vchHousePayload[4] == HOUSE_RATE_SETKEY;
    return nHouseID != 0;
}

/** DISPLACEMENT SAFETY: would evicting the pooled entry `mi` also remove a
 * transaction that the incomer spends?
 *
 * Every displacement site MUST consult this before calling removeRecursive.
 * Evicting the incomer's unconfirmed parent while the incomer is not yet in
 * the pool to be removed with it leaves CheckInputs passing off a cached coin
 * whose parent is gone; CheckInputsFromMempoolAndCache then ABORTS the node on
 * assert(!coinFromDisk.IsSpent()). Every peer holding the parent runs the same
 * path, so one submitter's routine op would abort the network.
 *
 * The test is over the whole DESCENDANT set, not the direct parents, because
 * that is exactly what removeRecursive takes. A grandchild spend - the pooled
 * op's change consumed by an ordinary send, whose change then funds the
 * incomer - is the same abort, and a parent-only test misses it.
 *
 * Cost: the walk runs ONLY on a matched slot/id collision, which the guards
 * themselves keep at zero or one in the steady state. Callers must keep it
 * inside the match and must hoist the incomer's prevout set out of the scan -
 * moving it per pooled entry makes it O(pool^2) on every arrival, which is a
 * relay-reachable DoS. */
static bool SpendsPooledOrDescendant(const std::set<uint256>& setInPrevouts, CTxMemPool& pool,
                                     CTxMemPool::txiter mi)
{
    AssertLockHeld(pool.cs);
    if (setInPrevouts.empty())
        return false;
    CTxMemPool::setEntries setDescendants;
    pool.CalculateDescendants(mi, setDescendants);   // includes mi itself
    for (CTxMemPool::txiter it : setDescendants) {
        if (setInPrevouts.count(it->GetTx().GetHash()))
            return true;
    }
    return false;
}

/** The holders of one id guard (a bill id, a swap lock, a token slot) a protective incomer displaces, free: tx's row is
 *  protective (protect != NO: at an id guard every conditional value counts, since the op protects its own bill, lock or
 *  token), and every holder is pooled, of tx's version, a row that yields (fIdGuardYields), and not spent by tx or its
 *  descendants (SpendsPooledOrDescendant). Adds them to setGuardYield and returns true; false = first-seen, and the
 *  caller refuses with its own reason. They leave only after the incomer survives the trim (fnEvictDisplaced). */
static bool IdGuardYield(const CTransaction& tx, const std::vector<uint256>& vHolders, CTxMemPool& pool,
                         std::set<uint256>& setGuardYield)
{
    AssertLockHeld(pool.cs);
    if (GetOpRule(tx).protect == OpProtect::NO || vHolders.empty())
        return false;
    std::set<uint256> setInPrevouts;
    for (const CTxIn& in : tx.vin)
        setInPrevouts.insert(in.prevout.hash);
    for (const uint256& h : vHolders) {
        const CTransactionRef ph = pool.get(h);
        const CTxMemPool::txiter itH = pool.mapTx.find(h);
        if (!ph || itH == pool.mapTx.end() || ph->nVersion != tx.nVersion || !GetOpRule(*ph).fIdGuardYields ||
                SpendsPooledOrDescendant(setInPrevouts, pool, itH))
            return false;
    }
    setGuardYield.insert(vHolders.begin(), vHolders.end());
    return true;
}

/** The confirmed-chain resolvers the mempool-side checks pass (ATMP's family sections, the stale
 * sweep, CheckTokenOperationAtTip), written once: a coin unspent at the tip (parent-state semantics, so a pooled spend of a
 * reserve or escrow coin does not invalidate an op that can ride the same block), and the active chain's block hash at
 * a height up to the tip (the reserve-proof recency challenge). ConnectBlock keeps its own block-relative resolvers. */
bool TipCoin(const COutPoint& out, Coin& coin)
{
    OpReadCoin(out, "TipCoin");
    return pcoinsTip->GetCoin(out, coin) && !coin.IsSpent();
}

static bool TipBlockHash(uint32_t nH, uint256& hash)
{
    OpRead(OpReadKind::INDEX, "TipBlockHash");
    if ((int64_t)nH > (int64_t)chainActive.Height())
        return false;
    const CBlockIndex* p = chainActive[(int)nH];
    if (!p)
        return false;
    hash = p->GetBlockHash();
    return true;
}

typedef std::vector<std::pair<CTransactionRef, std::string>> TxEvictions;

/** The mempool sweeps walk mapTx's first index, which is hashed with a per-process salt (SaltedTxidHasher), so the
 *  walk's order differs from run to run. Each sweep logs and removes its evictions in txid order, so one tip's sweep
 *  reads the same on every node and every run (replay logs compare byte for byte). The removed set doesn't depend on
 *  the order. */
static void SortEvictionsByTxid(TxEvictions& vEvict)
{
    std::sort(vEvict.begin(), vEvict.end(),
              [](const std::pair<CTransactionRef, std::string>& a, const std::pair<CTransactionRef, std::string>& b) {
                  return a.first->GetHash() < b.first->GetHash();
              });
}

/** Drop pooled rate POSTs that no longer apply at the tip - a restore whose SETKEY a reorg disconnected, a key the
 *  partners replaced, a rise the clock or a block has made invalid - and SETKEY, charter or vault ops a newer one made
 *  stale.
 *  A stale POST still holds its house's rate slot by fee, so left in the pool it could refuse a re-added rate op (and
 *  with it that tx's in-pool children) during the very reorg that made it stale. The check reads the units DB only,
 *  never coins, so it is safe before a reorg's re-adds. */
/** A sweep's re-check of a pooled tx read a damaged record: the verdict is void, so the tx stays (logged once). */
static void NoteSweepKeptOnDamage(const char* pszSweep, const CTransaction& tx)
{
    static std::atomic<bool> fLogged{false};
    if (!fLogged.exchange(true))
        LogPrintf("%s: a damaged record was read re-checking pooled tx %s; kept it\n", pszSweep, tx.GetHash().ToString());
}

static std::atomic<uint64_t> g_nRateSweepVisits{0};   // pooled ops EvictStaleRatePosts looked at (tests)
uint64_t RateSweepVisitsForTest() { return g_nRateSweepVisits.load(); }

static void EvictStaleRatePosts()
{
    AssertLockHeld(cs_main);
    FbSigCacheScope fbSigCacheScope;   // the POST's rate-key signature comes from the cache (FbVerifyStrict)
    OpMemoScope memoScope;             // one sweep: the clock reads' memo
    std::vector<std::pair<CTransactionRef, std::string>> vEvict;
    {
        LOCK(mempool.cs);
        const int nNextHeight = chainActive.Height() + 1;
        // Only the pooled rate ops and CHARTER, VAULT and SWAP_DONE ops, by index: the two tests below pass no other op
        for (const CTxMemPool::txiter mi : mempool.RateAndStampedOps()) {
            g_nRateSweepVisits++;
            DamageScope scope(DamagePath::Sweep);   // one pooled tx's re-check
            std::string strReject;
            // A SETKEY, charter or vault op a newer one made stale, too.
            const bool fEvict = HouseRateOpCountStale(mi->GetTx(), strReject) ||
                                (IsHouseRatePostTx(mi->GetTx()) &&
                                 !HouseRatePostStillValid(mi->GetTx(), nNextHeight, strReject));
            TestDamagePoint("sweep", nNextHeight);
            if (scope.Damaged()) {
                NoteSweepKeptOnDamage(__func__, mi->GetTx());
                continue;
            }
            if (fEvict)
                vEvict.emplace_back(mi->GetSharedTx(), strReject);
        }
    }
    SortEvictionsByTxid(vEvict);
    for (const auto& e : vEvict) {
        LogPrintf("%s: evicting stale rate op %s (%s)\n", __func__, e.first->GetHash().ToString(), e.second);
        if (g_fReplayLog)
            ReplayLogLine(strprintf("FBEVICT sweep=%s txid=%s reason=%s", __func__, e.first->GetHash().ToString(), e.second));
        mempool.removeRecursive(*e.first, MemPoolRemovalReason::EXPIRY);   // EXPIRY: the wallet must see it
    }
}

namespace {
std::atomic<uint64_t> g_nStaleSweepCoinReads{0};   // the coins EvictStaleHouseNoteOps reads (unit tests)
} // namespace
uint64_t StaleSweepCoinReadsForTest() { return g_nStaleSweepCoinReads.load(); }

static void EvictStaleHouseNoteOps()
{
    AssertLockHeld(cs_main);
    // The full contextual check below runs for every pooled FreeBank op at each tip change. Its
    // signatures were checked at admission, so inside this scope they come from the signature cache (FbVerifyStrict);
    // only the cheap encoding checks and anything the chain can change (records, priors, status, approver sets: a
    // different key is a different cache entry) are evaluated again.
    FbSigCacheScope fbSigCacheScope;
    OpMemoScope memoScope;   // one sweep: the clock reads' memo

    std::vector<std::pair<CTransactionRef, std::string>> vEvict;
    {
        LOCK(mempool.cs);
        for (auto* pmap : {&g_mapPooledClaimY, &g_mapPooledClaimYOld}) {   // what left the pool
            for (auto it = pmap->begin(); it != pmap->end(); )
                it = mempool.exists(it->first) ? std::next(it) : pmap->erase(it);
        }
        for (auto* pmap : {&g_mapPooledKeysets, &g_mapPooledKeysetsOld}) {
            for (auto it = pmap->begin(); it != pmap->end(); )
                it = mempool.exists(it->first) ? std::next(it) : pmap->erase(it);
        }
        const int nNextHeight = chainActive.Height() + 1;
        CCoinsViewMemPool viewMempool(pcoinsTip.get(), mempool);

        auto fnGetHouse = [](uint32_t nID, CHouse& house) { OpRead(OpReadKind::KEY, "fnGetHouse"); return phousetree->GetHouse(nID, house); };
        auto fnHaveHouseHash = [](const uint256& hash) { OpRead(OpReadKind::INDEX, "fnHaveHouseHash"); return phousetree->HaveHouseHash(hash); };
        auto fnHaveClassID = [](const std::string& strClassID) { OpRead(OpReadKind::INDEX, "fnHaveClassID"); return phousetree->HaveClassID(strClassID); };
        // Bill resolvers, CONFIRMED-state exactly as at ATMP (validation.cpp's
        // v11 admission block). A bill op binds the record as it stands in
        // BillDB; bill ops cannot chain in the mempool at all - unconfirmed
        // bill coins carry dense id 0 and a spend dies bad-bill-input-id-mismatch
        // (CheckTxInputs) - so there is no unconfirmed layer to model.
        auto fnGetBill = [](uint32_t nID, CBill& bill) { OpRead(OpReadKind::KEY, "fnGetBill"); return pbilltree->GetBill(nID, bill); };
        auto fnHaveBillHash = [](const uint256& hash) { OpRead(OpReadKind::INDEX, "fnHaveBillHash"); return pbilltree->HaveBillHash(hash); };
        // Attestation proofs and escrow read CONFIRMED state (parent-state
        // semantics: a mempool spend of a reserve coin does not invalidate an
        // attestation - both can ride the same block).
        auto fnGetProofCoin = TipCoin;
        auto fnGetBlockHash = TipBlockHash;
        // Note units may come from an unconfirmed parent (transfers chain in
        // the mempool), so unit accounting uses the mempool view.
        auto fnGetCoin = [&](const COutPoint& out, Coin& coin) {
            OpReadCoin(out, "fnGetCoin");
            g_nStaleSweepCoinReads++;
            return viewMempool.GetCoin(out, coin) && !coin.IsSpent();
        };

        auto fnGetPool = [](uint32_t nID, CPool& pool) { OpRead(OpReadKind::INDEX, "fnGetPool"); return ppooltree->GetPool(nID, pool); };

        // The coins ConnectIssuedTx reads, and the live pooled MINTs per token for the room check after the scan
        CCoinsViewCache viewIssuedStale(&viewMempool);
        std::map<uint256, std::vector<std::tuple<int64_t, uint256, uint64_t, CTransactionRef>>> mapMints;

        for (CTxMemPool::txiter mi = mempool.mapTx.begin(); mi != mempool.mapTx.end(); mi++) {
            const CTransaction& mtx = mi->GetTx();
            const bool fHouseTx = (mtx.nVersion == TRANSACTION_HOUSE_VERSION);
            const bool fNoteTx = (mtx.nVersion == TRANSACTION_NOTE_VERSION);
            const bool fDepositTx = (mtx.nVersion == TRANSACTION_DEPOSIT_VERSION);
            const bool fPoolTx = (mtx.nVersion == TRANSACTION_POOL_VERSION);
            const bool fSettleTx = (mtx.nVersion == TRANSACTION_SETTLE_VERSION);
            // v11 is in the sweep keyed UNCONDITIONALLY on the version,
            // never on a per-op list. EVERY bill op can be staled by a chain
            // event that spends no coin it holds: ops 5/7/8 read house state
            // (status, ratio, attestation recency, the capital cap), ops 2/3/4
            // read nOwnerHouseID, and op 6 reads the holder and the status. Do
            // NOT enumerate staleness causes; re-run the real contextual check
            // at tip+1.
            const bool fBillTx = (mtx.nVersion == TRANSACTION_BILL_VERSION);
            const bool fTokenTx = (mtx.nVersion == TRANSACTION_TOKEN_VERSION);
            if (!OpFamilySwept(mtx.nVersion))   // the families are the op table's
                continue;

            DamageScope scope(DamagePath::Sweep);   // this tx's re-check, consulted below before its verdict is used
            CValidationState stateStale;
            bool fStale = false;

            if (fBillTx) {
                // THE FEE IS LOAD-BEARING AND THIS IS THE ONLY SWEEP ARM THAT
                // TAKES ONE. CheckBillOperation's 4th parameter is the absolute
                // per-tx fee, and ENDORSE and DISCOUNT both reject on
                // nTxFee < BillEndorseFeeFloor(chain + 1). Every other family's
                // contextual validator takes no fee at all, so there is no
                // precedent here to copy - and the obvious stub, passing 0,
                // would evict every pooled ENDORSE and DISCOUNT on any bill
                // past BILL_ENDORSE_SOFT_CAP endorsements on EVERY tip change:
                // silent, policy-level, and invisible to every consensus test.
                // mi->GetFee() is the entry's own absolute fee - the same
                // quantity ATMP passes as nFees at the v11 admission site, not
                // the modified or descendant-inclusive figure.
                CBill billResult;
                CHouse houseResult;
                bool fHouseChanged = false;
                if (!CheckBillOperation(mtx, stateStale, nNextHeight, mi->GetFee(), fnGetBill,
                        fnHaveBillHash, fnGetHouse, fnGetProofCoin, fnGetBlockHash,
                        billResult, houseResult, fHouseChanged, OpPath::SWEEP))
                    fStale = true;
            } else if (fHouseTx && IsHouseMemberOp(mtx.nHouseOp)) {
                // A member op's priors are against the confirmed records, which the block just changed
                auto fnGetMember = [](uint32_t nID, const uint160& key, CHouseMember& rec) { OpRead(OpReadKind::INDEX, "fnGetMember"); return phousetree->GetHouseMember(nID, key, rec); };
                auto fnGetCount = [](uint32_t nID) { OpRead(OpReadKind::INDEX, "fnGetCount"); return phousetree->GetHouseMemberCount(nID); };
                HouseMemberEffects eff;
                if (!CheckHouseMemberOperation(mtx, stateStale, nNextHeight, fnGetHouse, fnGetMember, fnGetCount, eff, OpPath::SWEEP))
                    fStale = true;
            } else if (fHouseTx) {
                CHouse houseResult;
                if (!CheckHouseOperation(mtx, stateStale, nNextHeight, fnGetHouse, fnHaveHouseHash,
                        fnHaveClassID, fnGetProofCoin, fnGetBlockHash, houseResult, OpPath::SWEEP))
                    fStale = true;
            } else if (fNoteTx) {
                CHouse houseResult;
                bool fHouseChanged = false;
                if (mtx.nNoteOp == NOTE_OP_TOKEN_CLAIM) {
                    // Every record check again (window, keyset, issued, spent, claimed, the confirmed total: a reorg
                    // can change any of them, MP1-9), with the Ys from admission. The state-free checks (the points,
                    // the holder's signature) are skipped (MP2-5); the DLEQs run again, as their keys come from the
                    // keyset records, but only if a record changed since they last passed (keyset memo)
                    std::vector<CPubKey> vY;
                    TokenEffects eff;
                    TokenKeysetMemo keysets = PooledKeysets(mtx.GetHash());
                    if (!PooledClaimYs(mtx, vY) ||
                            !CheckTokenOperation(mtx, stateStale, nNextHeight, fnGetHouse, fnGetCoin, ConfirmedTokenView(),
                                                 eff, houseResult, fHouseChanged, OpPath::SWEEP, &vY, &keysets))
                        fStale = true;
                    else
                        PooledKeysetsPassed(mtx.GetHash(), keysets);
                } else if (IsTokenClaimOp(mtx.nNoteOp)) {
                    // A KEYSET's and a POST's curve points were checked at admission and can't change with the chain
                    // (MP2-5). The house, its status and the keyset records are read again, and a POST's posting
                    // signature and amounts' keys are checked again: they come from the keyset record, and a reorg can
                    // put another record under the same id; only if the record changed since they last passed
                    // (keyset memo)
                    TokenEffects eff;
                    TokenKeysetMemo keysets = PooledKeysets(mtx.GetHash());
                    if (!CheckTokenOperation(mtx, stateStale, nNextHeight, fnGetHouse, fnGetCoin, ConfirmedTokenView(),
                            eff, houseResult, fHouseChanged, OpPath::SWEEP, nullptr, &keysets))
                        fStale = true;
                    else
                        PooledKeysetsPassed(mtx.GetHash(), keysets);
                } else if (mtx.nNoteOp == NOTE_OP_CLAIM_REGISTER) {
                    // A failed-house claim registration: the switch, the house's status and claim window and the
                    // confirmed count again; its signature, over its own bytes, was checked at admission and isn't
                    // hashed again.
                    TokenEffects eff;
                    if (!CheckFailedClaimRegister(mtx, stateStale, nNextHeight, fnGetHouse, fnGetCoin, eff, OpPath::SWEEP,
                                                  /*fSkipStateFree=*/true))
                        fStale = true;
                } else if (mtx.nNoteOp == NOTE_OP_CLAIM_COLLECT) {
                    // A failed-house COLLECT: every check again (the block may have moved the house, a reorg the
                    // records). On the mempool path, so a snapshot it takes comes from the admission cache, not
                    // re-materialized uncached at each tip.
                    TokenEffects eff;
                    if (!CheckFailedClaimCollect(mtx, stateStale, nNextHeight, fnGetHouse, fnGetCoin, ConfirmedFailedClaim,
                                                 eff, houseResult, fHouseChanged, OpPath::SWEEP))
                        fStale = true;
                } else {
                    // The note units in, which only CheckNoteOperation takes: the claim arms above don't read them.
                    uint64_t nNoteUnitsIn = 0;
                    for (const CTxIn& in : mtx.vin) {
                        Coin coin;
                        if (fnGetCoin(in.prevout, coin) && coin.fNote)
                            nNoteUnitsIn += coin.nNoteUnits;
                    }
                    if (!CheckNoteOperation(mtx, stateStale, nNextHeight, nNoteUnitsIn, fnGetHouse,
                            fnGetCoin, fnGetProofCoin, fnGetBlockHash, houseResult, fHouseChanged, OpPath::SWEEP))
                        fStale = true;
                }
            } else if (fDepositTx) {
                CHouse houseResult;
                bool fHouseChanged = false;
                if (mtx.nDepositOp == DEPOSIT_OP_CLAIM_REGISTER) {
                    // A failed-house claim registration, as the note form above (its signature isn't hashed again).
                    TokenEffects eff;
                    if (!CheckFailedClaimRegister(mtx, stateStale, nNextHeight, fnGetHouse, fnGetCoin, eff, OpPath::SWEEP,
                                                  /*fSkipStateFree=*/true))
                        fStale = true;
                } else if (!CheckDepositOperation(mtx, stateStale, nNextHeight, fnGetHouse, fnGetCoin, houseResult, fHouseChanged, OpPath::SWEEP))
                    fStale = true;
            } else if (fSettleTx) {
                // A settle's validity hangs on TWO non-input house records:
                // any landed house op, another settle, a lazy eligibility flip
                // (status / ratio / attest-recency) or plain expiry stales it.
                // Never enumerate staleness causes - re-run the REAL
                // contextual check at height+1.
                // (A NET round hangs on every participant's record.)
                std::vector<CHouse> vSettleHouses;
                if (!CheckSettleTx(mtx, stateStale, nNextHeight, fnGetHouse, vSettleHouses, OpPath::SWEEP))
                    fStale = true;
            } else if (fPoolTx) { // a connected pool op moved the priors every
                     // pooled loser bound; a governance op can close the house
                     // a pending CREATE needs Open. Re-run the real check.
                CPool poolResult;
                CHouse houseResult;
                bool fHouseChanged = false, fPoolRetired = false;
                if (!CheckPoolOperation(mtx, stateStale, nNextHeight, fnGetPool, fnGetHouse,
                        poolResult, houseResult, fHouseChanged, fPoolRetired, OpPath::SWEEP))
                    fStale = true;
            }

            // A token op's (v18) units-state checks, and a CHARTER's, live in ConnectIssuedTx, which none of the family
            // checks above runs. A block from another producer or a reorg can leave pooled ones that no longer connect,
            // with no input conflict (a MINT whose room a confirmed MINT took, a second POOL_CREATE, a frozen flow a
            // FREEZE changed), and each would cost a template eviction. Re-run it at tip+1 on a fresh units view, as
            // ATMP does at admission. A VAULT's too (D-2026-12-23-3).
            const bool fHouseUnitsOp = fHouseTx && (mtx.nHouseOp == HOUSE_OP_CHARTER || mtx.nHouseOp == HOUSE_OP_VAULT);
            if (!fStale && (fTokenTx || fHouseUnitsOp)) {
                CUnitsView unitsStale(punitsdb.get());
                if (!ConnectIssuedTx(mtx, viewIssuedStale, unitsStale, nNextHeight, stateStale, OpPath::SWEEP))
                    fStale = true;
            }
            TestDamagePoint("sweep", nNextHeight);
            if (scope.Damaged()) {
                NoteSweepKeptOnDamage(__func__, mtx);
                continue;
            }
            if (!fStale && fTokenTx && mtx.nIssuedOp == ISSUED_OP_MINT) {
                IssuedMint mint;
                if (DecodeIssuedPayload(mtx.vchIssuedPayload, mint))
                    mapMints[mint.tokenID].emplace_back(mi->GetTime(), mtx.GetHash(), mint.nUnits, mi->GetSharedTx());
            }

            if (fStale)
                vEvict.push_back(std::make_pair(mi->GetSharedTx(), stateStale.GetRejectReason()));
        }

        // Each MINT that still connects fits alone, but a block from another producer can leave the
        // token's pooled MINTs over its room together (ATMP's guard saw only the MINTs this node held). Keep them
        // first-seen until the room is used up and evict the rest, so the pool holds only MINTs that fit together.
        for (auto& p : mapMints) {
            CIssuedToken token;
            CUnitsView unitsRoom(punitsdb.get());
            DamageScope scope(DamagePath::Sweep);   // a damaged token record keeps every MINT of the token
            const bool fHaveToken = unitsRoom.Get(IssuedTokenKey(p.first), token);
            if (scope.Damaged() || !fHaveToken)
                continue;
            uint64_t nRoom = (uint64_t)MAX_MONEY - std::min<uint64_t>(token.nSupply, MAX_MONEY);
            std::sort(p.second.begin(), p.second.end());   // entry time, then txid
            for (const auto& m : p.second) {
                if (std::get<2>(m) <= nRoom)
                    nRoom -= std::get<2>(m);
                else
                    vEvict.push_back(std::make_pair(std::get<3>(m), std::string("issued-mint-supply-pending")));
            }
        }
    }
    SortEvictionsByTxid(vEvict);
    for (const std::pair<CTransactionRef, std::string>& e : vEvict) {
        // Log the REASON: an eviction here means the pool held a tx that would
        // have failed the next template, and "why" is the only thing that
        // distinguishes an expected staleness from a consensus bug.
        LogPrintf("%s: evicting now-invalid FreeBank op %s from mempool (%s)\n",
                  __func__, e.first->GetHash().ToString(), e.second);
        if (g_fReplayLog)
            ReplayLogLine(strprintf("FBEVICT sweep=%s txid=%s reason=%s", __func__, e.first->GetHash().ToString(), e.second));
        // EXPIRY, not CONFLICT, as for ATMP's displaced slot ops: a
        // CONFLICT-reason removal outside a block never reaches
        // TransactionRemovedFromMempool, which would leave the owning wallet's
        // fInMempool stale.
        mempool.removeRecursive(*e.first, MemPoolRemovalReason::EXPIRY);
    }
}

/** The family refactor's rules decided from a tx's bytes and the height alone: the headline table (v10 geneses,
 *  IsAssetHeadlineClearOfTable), the withdrawal objects' address strings (TxWithdrawalAddressesCanonical, a tx of any
 *  version, the coinbase too) and the stray-output rule (CheckFamilyOutputs, v11 to v18). Always true below the
 *  switch (FamilyRulesOn). The callers score a refusal: 0 in the mempool, where a peer a block behind or ahead relays a
 *  tx valid in its own view, and 100 in a block.
 *  pvFamilyOut (ConnectBlock only): the stray-output rule's tag half is left to the caller, who runs
 *  CheckFamilyOutputCoins on these outputs as soon as UpdateCoins has written the tx's coins, so the block path reads
 *  AddCoins' own tags instead of tagging each tx a second time. Empty below the switch. */
static bool CheckSwitchByteRules(const CTransaction& tx, int nHeight, std::string& strReject,
                                 std::vector<uint32_t>* pvFamilyOut = nullptr)
{
    if (pvFamilyOut)
        pvFamilyOut->clear();
    if (!FamilyRulesOn(nHeight))
        return true;
    if (tx.nVersion == TRANSACTION_BITASSET_CREATE_VERSION && !IsAssetHeadlineClearOfTable(tx.headline)) {
        strReject = "bad-asset-genesis-headline-table";
        return false;
    }
    if (!TxWithdrawalAddressesCanonical(tx, strReject))
        return false;
    if (pvFamilyOut)
        return CheckFamilyOutputBytes(tx, *pvFamilyOut, strReject);
    return CheckFamilyOutputs(tx, strReject);
}

/** Whether the pool may hold a tx admitted under the rules below the switch. Guarded by cs_main. */
static bool g_fPoolMayHoldPreSwitch = true;

/** The crossing of the byte-only switch rules, beside EvictStaleHouseNoteOps (which carries the contextual ones across,
 *  by re-running each swept family's check at tip+1). Below the switch it only notes that the pool now holds txs
 *  admitted under the old rules. At the first tip with FamilyRulesOn(tip+1) after that (a reorg back below the switch
 *  and up again included, and a reorg that jumps from below to well above in one step) it evicts every pooled tx, of
 *  any version, that fails CheckSwitchByteRules or the OP_TRUE scriptSig rule (FamilyOpTrueScriptSigsEmpty), with its
 *  descendants. It reads each entry's verdict at the switch,
 *  which ATMP recorded at admission (CTxMemPoolEntry::FailsAtFamilySwitch): one bit per entry, where re-running the
 *  rules would cost a tag pass per family tx over a full pool. A tx admitted at or above the switch passed them there.
 *  Txs re-added from disconnected blocks, and mempool.dat at startup, go through ATMP at the new tip, so they meet the
 *  rules there. Not static: the cost test calls it. */
void EvictAtFamilySwitch()
{
    AssertLockHeld(cs_main);
    if (!FamilyRulesOn(chainActive.Height() + 1)) {
        g_fPoolMayHoldPreSwitch = true;
        return;
    }
    if (!g_fPoolMayHoldPreSwitch)
        return;
    std::vector<std::pair<CTransactionRef, std::string>> vEvict;
    {
        LOCK(mempool.cs);
        for (CTxMemPool::txiter mi = mempool.mapTx.begin(); mi != mempool.mapTx.end(); mi++) {
            if (mi->FailsAtFamilySwitch())
                vEvict.emplace_back(mi->GetSharedTx(), "fails-family-rules-at-switch");
        }
    }
    g_fPoolMayHoldPreSwitch = false;
    SortEvictionsByTxid(vEvict);
    for (const auto& e : vEvict) {
        LogPrintf("%s: evicting %s at the family rules' switch (%s)\n", __func__, e.first->GetHash().ToString(), e.second);
        if (g_fReplayLog)
            ReplayLogLine(strprintf("FBEVICT sweep=%s txid=%s reason=%s", __func__, e.first->GetHash().ToString(), e.second));
        mempool.removeRecursive(*e.first, MemPoolRemovalReason::EXPIRY);   // EXPIRY: the wallet must see it
    }
}

/** Withdrawal poison-row guard: evict pooled withdrawals the guard
 * makes invalid for the next block.
 *
 * ATMP applies CheckWithdrawalPayable only when the NEXT block is at or past
 * nWithdrawalGuardHeight, so an unpayable withdrawal admitted while it was
 * below can still be pooled when the tip reaches H-1 (or when a reorg carries
 * the chain back across H). A block holding it would be rejected at connect
 * (bad-withdrawal-unpayable) - TestBlockValidity does not catch it, since
 * ConnectBlock returns under fJustCheck before its sidechain-object checks -
 * so every template would yield an invalid BMM block. The block assembler
 * skips it (BlockAssembler::TestPackageTransactions), so templates stay
 * valid; this sweep keeps the pool itself consistent with the rule, so the tx
 * does not sit there until -mempoolexpiry and its owner's wallet sees it leave.
 *
 * Runs on every tip change while the guard is active for the next block, not
 * only at the crossing: a reorg or a pre-H admission between ActivateBestChain
 * steps can put such a tx back in the pool, and the scan is one script-prefix
 * test per output. Node policy only - consensus is untouched. External
 * linkage so the unit suite can drive it: no unit fixture can connect a
 * block, so none can reach it through ConnectTip. */
void EvictUnpayableWithdrawals()
{
    AssertLockHeld(cs_main);
    if (!chainActive.Tip())
        return;
    const bool fGuard = WithdrawalGuardActive(chainActive.Height() + 1, Params().GetConsensus().nWithdrawalGuardHeight);

    std::vector<std::pair<CTransactionRef, std::string>> vEvict;
    {
        LOCK(mempool.cs);
        for (CTxMemPool::txiter mi = mempool.mapTx.begin(); mi != mempool.mapTx.end(); mi++) {
            std::string strReason;
            if (fGuard && TxHasUnpayableWithdrawal(mi->GetTx(), strReason)) {
                vEvict.push_back(std::make_pair(mi->GetSharedTx(), strReason));
                continue;
            }
            // A withdrawal whose id a block has since stored can never
            // be mined (bad-withdrawal-not-new); the template skips it, and this
            // takes it out of the pool and the owner's pending list.
            std::vector<uint256> vWID;
            GetTxWithdrawalIDs(mi->GetTx(), vWID);
            bool fStored = false;
            for (const uint256& wid : vWID) {
                SidechainWithdrawal held;
                if (psidechaintree->GetWithdrawal(wid, held)) {
                    vEvict.push_back(std::make_pair(mi->GetSharedTx(), "withdrawal id " + wid.ToString() + " already stored"));
                    fStored = true;
                    break;
                }
            }
            if (fStored)
                continue;
            // A refund request is verified at ATMP and again at each tip: once its withdrawal has moved on the
            // template skips it, and one that fails leaves the pool with its descendants.
            if (mi->IsWithdrawalRefund()) {
                for (const CTxOut& o : mi->GetTx().vout) {
                    uint256 id;
                    std::vector<unsigned char> vchSig;
                    if (!o.scriptPubKey.IsWithdrawalRefundRequest(id, vchSig))
                        continue;
                    SidechainWithdrawal withdrawal;
                    if (id.IsNull() || !VerifyWithdrawalRefundRequest(id, vchSig, withdrawal))
                        vEvict.push_back(std::make_pair(mi->GetSharedTx(), "refund request for " + id.ToString() + " no longer valid"));
                    break;
                }
            }
        }
    }
    SortEvictionsByTxid(vEvict);
    for (const std::pair<CTransactionRef, std::string>& e : vEvict) {
        LogPrintf("%s: evicting unpayable withdrawal %s from mempool (%s)\n",
                  __func__, e.first->GetHash().ToString(), e.second);
        if (g_fReplayLog)
            ReplayLogLine(strprintf("FBEVICT sweep=%s txid=%s reason=%s", __func__, e.first->GetHash().ToString(), e.second));
        // EXPIRY for the same wallet-notification reason as EvictStaleHouseNoteOps.
        // removeRecursive takes the descendants too: they cannot be mined without it.
        mempool.removeRecursive(*e.first, MemPoolRemovalReason::EXPIRY);
    }
}

/** Does tx spend a note output of a POOLED fresh DEMAND, a receipt of a pooled
 * term-deposit ORIGINATE, or the receipt a pooled deposit DEMAND re-issues (MP1-14; deposit.cpp's tag gives the mempool
 * only the pre-auth bit, a block the demand's height)? Their tags carry the height of the block that confirms them (the demand stamp, the receipt's
 * origination), which the mempool view cannot know: it sees 0, ConnectBlock the real height, so such a spend fails in
 * every template. ATMP refuses it (unconfirmed-stamp-parent); UpdateMempoolForReorg drops one already pooled when a reorg
 * puts its parent back. Their plain change is not affected. */
uint32_t PooledStampedOutputCount(const CTransaction& parent)
{
    // Decoded once, when the parent enters the pool (CTxMemPool's slot index), so a child with many inputs off pooled
    // DEMANDs or ORIGINATEs never decodes a parent payload per input.
    if (parent.nVersion == TRANSACTION_NOTE_VERSION && parent.nNoteOp == NOTE_OP_DEMAND) {
        NoteDemand d;
        if (DecodeNotePayload(parent.vchNotePayload, d) && d.nPriorDemandHeight == 0)
            return (uint32_t)std::min<size_t>(d.vUnits.size(), parent.vout.size());
    } else if (parent.nVersion == TRANSACTION_DEPOSIT_VERSION && parent.nDepositOp == DEPOSIT_OP_ORIGINATE) {
        DepositOriginate o;
        if (DecodeDepositPayload(parent.vchDepositPayload, o))
            return (uint32_t)std::min<size_t>(o.vPrincipal.size(), parent.vout.size());
    } else if (parent.nVersion == TRANSACTION_DEPOSIT_VERSION && parent.nDepositOp == DEPOSIT_OP_DEMAND) {
        return parent.vout.empty() ? 0 : 1;   // the custody receipt at vout[0]
    }
    return 0;
}

static bool SpendsPooledStampedOutput(const CTransaction& tx, const CTxMemPool& pool)
{
    for (const CTxIn& txin : tx.vin) {
        if (pool.IsPooledStampedOutput(txin.prevout))   // the count kept at the parent's admission
            return true;
    }
    return false;
}

/** The credit checks on the mempool path read their input coins at the tip (TipCoin), so a coin made by a pooled tx
 * is invisible to them while a block sees it with its real tags. Were such a coin skipped rather than refused, the pool
 * would accept what every block refuses: a RECLAIM / CLOSE / RELEASE / claim mixing a pooled pledge (tagged house 0
 * here) with its own escrow would pass the mixed-house and own-pledge checks, and a REDEEM of notes from a pooled
 * TRANSFER would skip the demanded-note interest floor - each squats a slot and, ten at a time, empties the template
 * (MAX_TEMPLATE_EVICTIONS). So:
 *   (a) no tx may spend a pooled tx's output that the mempool view tags as house escrow,
 *   (b) a note REDEEM or PROTEST (the note ops that read their note inputs at the tip) may not spend a pooled tx's
 *       note output, and
 *   (c) MP6-2: no bill op may spend a pooled tx's bill title or bill escrow output. The mempool view tags those with
 *       bill id 0 (the id is assigned when the issuing tx connects), so CheckTxInputs would refuse the op at DoS 100
 *       (bad-bill-input-id-mismatch, bad-bill-inputs-mixed) and ban the honest peer that relayed it one block early.
 * ATMP refuses such a tx (unconfirmed-credit-parent, DoS 0); UpdateMempoolForReorg drops one already pooled when a
 * reorg puts its parent back (as for stamped outputs). Blocks are unchanged. What waits one confirmation:
 * a REDEEM or PROTEST of notes a pooled TRANSFER / MINT / DISCOUNT / UNLOCK made, and a chain off escrow change - at
 * one house the slot already stops most of those; an ESCROW_MERGE takes no slot, and (a) holds it. Every other note op
 * reads its inputs on the mempool view (tx_verify, payload-pure tags) and chains in the pool. A NEW check that reads an
 * input coin through TipCoin must refuse a coin it can't see, or be listed here. */
bool SpendsPooledCreditOutput(const CTransaction& tx, const CTxMemPool& pool, const CCoinsViewCache* pView)
{
    const bool fReadsNotesAtTip = tx.nVersion == TRANSACTION_NOTE_VERSION &&
            (tx.nNoteOp == NOTE_OP_REDEEM || tx.nNoteOp == NOTE_OP_PROTEST);
    const bool fBillOp = tx.nVersion == TRANSACTION_BILL_VERSION;   // (c)
    if (pView) {
        // ATMP's view, filled from the mempool view, already holds every input's coin with its pooled
        // tags; a pooled parent's coin carries MEMPOOL_HEIGHT. No lock and no second lookup per input.
        for (const CTxIn& txin : tx.vin) {
            const Coin& coin = pView->AccessCoin(txin.prevout);
            if (coin.IsSpent() || coin.nHeight != MEMPOOL_HEIGHT)
                continue;
            if (coin.fHouseEscrow || (fReadsNotesAtTip && coin.fNote) || (fBillOp && (coin.fBill || coin.fBillEscrow)))
                return true;
        }
        return false;
    }
    CCoinsViewMemPool viewPool(pcoinsTip.get(), pool);   // its pooled-output tags: the payload-pure taggers AddCoins uses
    for (const CTxIn& txin : tx.vin) {
        Coin coin;
        // The pooled parent's coin as tagged at its admission (one lookup; false for a confirmed coin)
        if (!pool.GetPooledOutCoin(txin.prevout, coin)) {
            if (!pool.exists(txin.prevout.hash) || !viewPool.GetCoin(txin.prevout, coin))
                continue;
        }
        if (coin.fHouseEscrow)
            return true;
        if (fReadsNotesAtTip && coin.fNote)
            return true;
        if (fBillOp && (coin.fBill || coin.fBillEscrow))
            return true;
    }
    return false;
}

void UpdateMempoolForReorg(DisconnectedBlockTransactions &disconnectpool, bool fAddToMempool)
{
    AssertLockHeld(cs_main);
    std::vector<uint256> vHashUpdate;
    std::vector<CTransactionRef> vReAdded;
    // A re-add refused now may be refused only because of a pooled op the stale sweep below then evicts - e.g. a
    // house's ATTEST, whose as-of height was the removed block, holding the slot by fee against a re-added slot op.
    // Those get one more try after the sweep.
    std::vector<CTransactionRef> vRetry;
    // A rate POST the reorg made stale must not hold its slot against the txs coming back (coin-free check).
    EvictStaleRatePosts();
    // disconnectpool's insertion_order index sorts the entries from
    // oldest to newest, but the oldest entry will be the last tx from the
    // latest mined block that was disconnected.
    // Iterate disconnectpool in reverse, so that we add transactions
    // back to the mempool starting with the earliest transaction that had
    // been previously seen in a block.
    auto it = disconnectpool.queuedTx.get<insertion_order>().rbegin();
    while (it != disconnectpool.queuedTx.get<insertion_order>().rend()) {
        // ignore validation errors in resurrected transactions
        CValidationState stateDummy;
        if (!fAddToMempool || (*it)->IsCoinBase() ||
            !AcceptToMemoryPool(mempool, stateDummy, *it, nullptr /* pfMissingInputs */,
                                nullptr /* plTxnReplaced */, true /* bypass_limits */, 0 /* nAbsurdFee */)) {
            // If the transaction doesn't make it in to the mempool, remove any
            // transactions that depend on it (which would now be orphans).
            if (fAddToMempool && !(*it)->IsCoinBase() && stateDummy.IsInvalid())
                vRetry.push_back(*it);
            mempool.removeRecursive(**it, MemPoolRemovalReason::REORG);
        } else if (mempool.exists((*it)->GetHash())) {
            vHashUpdate.push_back((*it)->GetHash());
            vReAdded.push_back(*it);
        }
        ++it;
    }
    disconnectpool.queuedTx.clear();
    // MP1-5: a re-added tx a later re-add displaced (a slot or guard yield) left the pool before its pooled children
    // were linked to it (UpdateTransactionsFromBlock, next), so its removal missed them. removeRecursive on a tx no
    // longer pooled takes the pooled spends of its outputs and their descendants, as for a refused re-add above.
    for (const CTransactionRef& ptx : vReAdded) {
        if (!mempool.exists(ptx->GetHash()))
            mempool.removeRecursive(*ptx, MemPoolRemovalReason::REORG);
    }
    // AcceptToMemoryPool/addUnchecked all assume that new mempool entries have
    // no in-mempool children, which is generally not true when adding
    // previously-confirmed transactions back to the mempool.
    // UpdateTransactionsFromBlock finds descendants of any transactions in
    // the disconnectpool that were added back and cleans up the mempool state.
    mempool.UpdateTransactionsFromBlock(vHashUpdate);

    // BitAssets: a tx that stayed in the
    // pool may now spend an output of a re-added asset tx (accepted while that
    // parent was confirmed). Its outputs' colour is not knowable in the pool,
    // so drop it and its descendants - the rule ATMP applies to new txs.
    // Likewise a tx spending a stamped output of a re-added
    // fresh DEMAND or ORIGINATE (SpendsPooledStampedOutput, ATMP's
    // unconfirmed-stamp-parent rule): left pooled it stays templatable and fails in
    // every template until the template's drop loop finds it. And likewise a tx spending a pooled escrow
    // output, or a REDEEM / PROTEST of a pooled note output (SpendsPooledCreditOutput, unconfirmed-credit-parent).
    {
        std::vector<CTransactionRef> vDrop;
        {
            LOCK(mempool.cs);
            for (const CTxMemPoolEntry& e : mempool.mapTx) {
                bool fDrop = false;
                for (const CTxIn& txin : e.GetTx().vin) {
                    if (mempool.IsAssetTx(txin.prevout.hash)) {
                        fDrop = true;
                        break;
                    }
                }
                if (fDrop || SpendsPooledStampedOutput(e.GetTx(), mempool) ||
                        SpendsPooledCreditOutput(e.GetTx(), mempool))
                    vDrop.push_back(e.GetSharedTx());
            }
        }
        for (const CTransactionRef& ptx : vDrop)
            mempool.removeRecursive(*ptx, MemPoolRemovalReason::REORG);
    }

    // We also need to remove any now-immature transactions
    mempool.removeForReorg(pcoinsTip.get(), chainActive.Tip()->nHeight + 1, STANDARD_LOCKTIME_VERIFY_FLAGS);
    // House/note ops depend on chain state they do not spend (derived status,
    // approver sets, attestation priors) - re-validate against the post-reorg
    // branch and drop whatever no longer connects.
    EvictStaleHouseNoteOps();
    EvictAtFamilySwitch();   // the reorg may have carried the chain across the family rules' switch, either way
    EvictStaleRatePosts();
    // The reorg may have carried the chain back across nWithdrawalGuardHeight.
    EvictUnpayableWithdrawals();
    // The refused re-adds' second try (see vRetry above), against the swept pool. Their pooled descendants were
    // removed with them, so an accepted one has no in-pool children to reconnect.
    for (const CTransactionRef& ptx : vRetry) {
        CValidationState stateRetry;
        if (AcceptToMemoryPool(mempool, stateRetry, ptx, nullptr /* pfMissingInputs */, nullptr /* plTxnReplaced */,
                               true /* bypass_limits */, 0 /* nAbsurdFee */))
            LogPrintf("%s: re-added %s after the stale sweep\n", __func__, ptx->GetHash().ToString());
    }
    // Re-limit mempool size, in case we added any transactions
    LimitMempoolSize(mempool, MaxMempoolBytes(), gArgs.GetArg("-mempoolexpiry", DEFAULT_MEMPOOL_EXPIRY) * 60 * 60);
}

// Used to avoid mempool polluting consensus critical paths if CCoinsViewMempool
// were somehow broken and returning the wrong scriptPubKeys
static bool CheckInputsFromMempoolAndCache(const CTransaction& tx, CValidationState &state, const CCoinsViewCache &view, CTxMemPool& pool,
                 unsigned int flags, bool cacheSigStore, PrecomputedTransactionData& txdata) {
    AssertLockHeld(cs_main);

    // pool.cs should be locked already, but go ahead and re-take the lock here
    // to enforce that mempool doesn't change between when we check the view
    // and when we actually call through to CheckInputs
    LOCK(pool.cs);

    assert(!tx.IsCoinBase());
    for (const CTxIn& txin : tx.vin) {
        const Coin& coin = view.AccessCoin(txin.prevout);

        // At this point we haven't actually checked if the coins are all
        // available (or shouldn't assume we have, since CheckInputs does).
        // So we just return failure if the inputs are not available here,
        // and then only have to check equivalence for available inputs.
        if (coin.IsSpent()) return false;

        const CTransactionRef& txFrom = pool.get(txin.prevout.hash);
        if (txFrom) {
            assert(txFrom->GetHash() == txin.prevout.hash);
            assert(txFrom->vout.size() > txin.prevout.n);
            assert(txFrom->vout[txin.prevout.n] == coin.out);
        } else {
            const Coin& coinFromDisk = pcoinsTip->AccessCoin(txin.prevout);
            assert(!coinFromDisk.IsSpent());
            assert(coinFromDisk.out == coin.out);
        }
    }

    return CheckInputs(tx, state, view, true, flags, cacheSigStore, true, txdata);
}

/** Does tx, sent without a witness, spend a witness program (bare, or P2SH-wrapped)? Then a failure may be only its
 *  witness stripped on the way, so the tx itself may be fine (corruption possible, no ban). Core #33105's test, in place
 *  of re-running every script without the witness flags (SEC-12-09-1). */
static bool SpendsWitnessProgram(const CTransaction& tx, const CCoinsViewCache& view)
{
    for (const CTxIn& in : tx.vin) {
        const Coin& coin = view.AccessCoin(in.prevout);
        if (coin.IsSpent())
            continue;
        const CScript& spk = coin.out.scriptPubKey;
        int nWitVer = 0;
        std::vector<unsigned char> vWitProg;
        if (spk.IsWitnessProgram(nWitVer, vWitProg))
            return true;
        if (spk.IsPayToScriptHash()) {
            std::vector<std::vector<unsigned char>> stack;
            if (!in.scriptSig.IsPushOnly() ||
                    !EvalScript(stack, in.scriptSig, SCRIPT_VERIFY_NONE, BaseSignatureChecker(), SIGVERSION_BASE) ||
                    stack.empty())
                continue;
            const CScript redeem(stack.back().begin(), stack.back().end());
            if (redeem.IsWitnessProgram(nWitVer, vWitProg))
                return true;
        }
    }
    return false;
}

/** An ATMP refusal's log line, written only under -debug=mempoolrej, so a peer can't grow debug.log for free with
 *  refused transactions (SEC-12-08-1; Core later moved these lines to BCLog::MEMPOOLREJ). Returns false, as error() does. */
template<typename... Args>
static bool MempoolRejectLog(const char* fmt, const Args&... args)
{
    if (LogAcceptCategory(BCLog::MEMPOOLREJ))
        LogPrintStr("mempool refused: " + tfm::format(fmt, args...) + "\n");
    return false;
}

/** A signature checker that counts the signature checks that pass (RULE-A's SCRIPT stage, gateway
 *  docs/freebank/fr1/rulea_ban.md 3.1.4). CheckSig sits above the signature cache's VerifySignature, so a cache hit
 *  counts as a pass; a witness program's implied CHECKSIG, or its witness script's, reaches it too. */
class CountingSignatureChecker : public CachingTransactionSignatureChecker
{
public:
    mutable unsigned int nPassed = 0;
    CountingSignatureChecker(const CTransaction* ptx, unsigned int nIn, const CAmount& amount, bool fStore,
                             PrecomputedTransactionData& txdata, bool fCreditBinding)
        : CachingTransactionSignatureChecker(ptx, nIn, amount, fStore, txdata, fCreditBinding) {}
    bool CheckSig(const std::vector<unsigned char>& vchSig, const std::vector<unsigned char>& vchPubKey,
                  const CScript& scriptCode, SigVersion sigversion) const override
    {
        const bool fOk = CachingTransactionSignatureChecker::CheckSig(vchSig, vchPubKey, scriptCode, sigversion);
        if (fOk)
            nPassed++;
        return fOk;
    }
};

/** The fee floor proves nothing (CheckTxInputs reads input values; the full script checks are CheckInputs', after
 *  every FreeBank check), so a probe could name anyone's coin. After the floor and before any FreeBank contextual
 *  check, verify the script of input nIn now, counting the signature checks that pass (nSigsPassed). A failure is
 *  scored as CheckInputs scores it (mandatory flags: DoS 100; standard-only: non-standard, no ban), and, as ATMP's late
 *  path does, a tx sent without a witness that spends a witness program is marked corruption possible (only its
 *  witness may be missing). The signature cache keeps the result for the full check later. */
static bool CheckInputScriptEarly(const CTransaction& tx, unsigned int nIn, const CCoinsViewCache& view, unsigned int flags,
                                  PrecomputedTransactionData& txdata, CValidationState& state, unsigned int& nSigsPassed)
{
    nSigsPassed = 0;
    const Coin& coin = view.AccessCoin(tx.vin[nIn].prevout);
    if (coin.IsSpent())
        return true;   // CheckTxInputs refused it already; nothing to verify here
    const CTxIn& in = tx.vin[nIn];
    const CountingSignatureChecker checker(&tx, nIn, coin.out.nValue, true, txdata, (flags & SCRIPT_VERIFY_CREDIT_BINDING) != 0);
    ScriptError serror = SCRIPT_ERR_UNKNOWN_ERROR;
    if (VerifyScript(in.scriptSig, coin.out.scriptPubKey, &in.scriptWitness, flags, checker, &serror)) {
        nSigsPassed = checker.nPassed;
        return true;
    }
    bool fPolicyOnly = false;
    if (flags & STANDARD_NOT_MANDATORY_VERIFY_FLAGS) {   // the CheckInputs re-run, the credit binding kept
        const unsigned int flagsMandatory = flags & ~STANDARD_NOT_MANDATORY_VERIFY_FLAGS;
        CScriptCheck check2(coin.out, tx, nIn, flagsMandatory | (flags & SCRIPT_VERIFY_CREDIT_BINDING), true, &txdata);
        fPolicyOnly = check2();
        if (!fPolicyOnly && (flags & SCRIPT_VERIFY_CREDIT_BINDING) && IsCreditBindingVersion(tx.nVersion)) {
            CScriptCheck check3(coin.out, tx, nIn, flagsMandatory, true, &txdata);
            fPolicyOnly = check3();
        }
    }
    if (fPolicyOnly)
        state.Invalid(false, REJECT_NONSTANDARD, strprintf("non-mandatory-script-verify-flag (%s)", ScriptErrorString(serror)));
    else
        state.DoS(100, false, REJECT_INVALID, strprintf("mandatory-script-verify-flag-failed (%s)", ScriptErrorString(serror)));
    if (!tx.HasWitness() && SpendsWitnessProgram(tx, view))   // only the witness may be missing: the tx may be fine
        state.SetCorruptionPossible();
    return false;
}

/** Input nIn's sigop count, read from the scripts that will run, not by running them (rulea_ban.md 3.1.4): the legacy
 *  part (a P2SH coin's redeem script, the scriptSig's last push, or else the scriptPubKey, counted accurately) plus the
 *  witness part (CountWitnessSigOps at the standard flags, which sees through a P2SH wrapper). Above 0, the input is a
 *  candidate for the one early script run. The family OP_TRUE custody scripts, P2SH(OP_TRUE) and hash loops count 0. */
static unsigned int EarlyInputSigOps(const CTransaction& tx, unsigned int nIn, const CCoinsViewCache& view)
{
    const Coin& coin = view.AccessCoin(tx.vin[nIn].prevout);
    if (coin.IsSpent())
        return 0;
    const CScript& spk = coin.out.scriptPubKey;
    const CTxIn& in = tx.vin[nIn];
    const unsigned int nLegacy = spk.IsPayToScriptHash() ? spk.GetSigOpCount(in.scriptSig) : spk.GetSigOpCount(true);
    return nLegacy + (unsigned int)CountWitnessSigOps(in.scriptSig, spk, &in.scriptWitness, STANDARD_SCRIPT_VERIFY_FLAGS);
}

/** A house REGISTER's identity, checked in ATMP before the fee floors and any script (rulea_ban.md 3.1.4), so a
 *  REGISTER naming a taken identity runs no script: the declared house id and class id in the tip's house tree (the
 *  checker's own function, CheckHouseRegisterIdentity), then the pool's identity index (one lookup, never a scan that
 *  decodes every pooled REGISTER: a pooled REGISTER has no dense id yet, so two collide on the declared house id or
 *  class id). Each refuses with its reason at 0. Bytes and three index reads. A declaration that doesn't decode is
 *  left to the checker. The checker repeats the first two for the block path. */
static bool CheckHouseRegisterIdentityEarly(const CTransaction& tx, const CTxMemPool& pool, CValidationState& state)
{
    HouseRegister reg;
    uint8_t nFlags = 0;
    if (!DecodeHouseRegisterAny(tx, reg, nFlags))
        return true;
    {
        const MempoolRefusalScoresZero scoreZero(state, OpPath::ATMP);   // the tip's identities: no ban
        auto fnHaveHouseHash = [](const uint256& hash) { OpRead(OpReadKind::INDEX, "fnHaveHouseHash"); return phousetree->HaveHouseHash(hash); };
        auto fnHaveClassID = [](const std::string& strClassID) { OpRead(OpReadKind::INDEX, "fnHaveClassID"); return phousetree->HaveClassID(strClassID); };
        if (!CheckHouseRegisterIdentity(reg, nFlags, state, fnHaveHouseHash, fnHaveClassID))
            return false;
    }
    std::vector<uint256> vIdKeys;
    PooledIdentityKeys(tx, vIdKeys);
    if (pool.HaveIdentityKey(vIdKeys))
        return state.DoS(0, false, REJECT_DUPLICATE, "house-op-in-mempool");
    return true;
}

static bool AcceptToMemoryPoolWorker(const CChainParams& chainparams, CTxMemPool& pool, CValidationState& state, const CTransactionRef& ptx,
                              bool* pfMissingInputs, int64_t nAcceptTime, std::list<CTransactionRef>* plTxnReplaced,
                              bool bypass_limits, const CAmount& nAbsurdFee, std::vector<COutPoint>& coins_to_uncache)
{
    bool fMovesAsset = false;   // set with the inputs in view, used at addUnchecked
    const CTransaction& tx = *ptx;
    const uint256 hash = tx.GetHash();
    AssertLockHeld(cs_main);
    // A token CLAIM's Ys, hashed once in its checks below. They go to the stale sweep's cache (MP2-5) only once the
    // pool keeps the claim: a claim refused after its checks (fee, chain limits, RBF, scripts, the trim) leaves nothing
    // (MP5-2).
    std::vector<CPubKey> vClaimYPooled;
    uint256 hashKeysetsPooled;   // a token POST's or CLAIM's keyset records, the same way (keyset memo)
    LOCK(pool.cs); // mempool "read lock" (held through GetMainSignals().TransactionAddedToMempool())
    // FreeBank payload signatures checked here go into the signature cache, so the sweep after each block
    // finds them there instead of verifying every pooled op's signatures again (FbVerifyStrict).
    FbSigCacheScope fbSigCacheScope;
    if (pfMissingInputs) {
        *pfMissingInputs = false;
    }

    if (!CheckTransaction(tx, state))
        return false; // state filled in by CheckTransaction

    // Coinbase is only valid in a block, not as a loose transaction
    if (tx.IsCoinBase())
        return state.DoS(100, false, REJECT_INVALID, "coinbase");

    // Reject transactions with witness before segregated witness activates (override with -prematurewitness)
    bool witnessEnabled = IsWitnessEnabled(chainActive.Tip(), chainparams.GetConsensus());
    if (!gArgs.GetBoolArg("-prematurewitness", false) && tx.HasWitness() && !witnessEnabled) {
        return state.DoS(0, false, REJECT_NONSTANDARD, "no-witness-yet", true);
    }

    // Rather not work on nonstandard transactions (unless -testnet/-regtest)
    std::string reason;
    if (fRequireStandard && !IsStandardTx(tx, reason, witnessEnabled))
        return state.DoS(0, false, REJECT_NONSTANDARD, reason);

    // Only accept nLockTime-using transactions that can be mined in the next
    // block; we don't want our mempool filled up with transactions that can't
    // be mined yet.
    if (!CheckFinalTx(tx, STANDARD_LOCKTIME_VERIFY_FLAGS))
        return state.DoS(0, false, REJECT_NONSTANDARD, "non-final");

    // Credit binding: signers always sign the bound digest, which a block below the binding height rejects, and an
    // unbound signature is not standard. So below it no credit transaction can be mined: say so instead of failing its
    // scripts. (Every network binds from genesis.)
    if (IsCreditBindingVersion(tx.nVersion) && !chainparams.GetConsensus().CreditBindingActive(chainActive.Height() + 1))
        return state.DoS(0, false, REJECT_NONSTANDARD, "credit-binding-not-active", false,
                         strprintf("credit transactions are accepted from block %d", chainparams.GetConsensus().nCreditBindingHeight));

    // is it already in the memory pool?
    if (pool.exists(hash)) {
        return state.Invalid(false, REJECT_DUPLICATE, "txn-already-in-mempool");
    }


    // Check for conflicts with in-memory transactions
    std::set<uint256> setConflicts;
    // A pooled ESCROW_MERGE spends listed escrow coins, so a claim, CLOSE, settle RECLAIM or RELEASE needing one of
    // them meets it as an INPUT conflict, which the opt-out test below would refuse. A non-MERGE incomer whose conflict
    // is a pooled MERGE replaces it for free, whatever it signals or pays (it never counts in the BIP125 fee sums); the
    // MERGEs and their descendants leave before addUnchecked.
    const bool fIncomingMergeTx = IsHouseEscrowMergeTx(tx);
    std::set<uint256> setMergeInputYield;
    // Guard yields (D-2026-11-26-1): the non-protective holders of a guard a protective incomer needs
    // (a swap's EXPIRE against its PROTEST, PAY or CLAIM; a bill's ENDORSE or DISCOUNT against its RETIRE or CLAIM).
    // They leave only once the incomer is in the pool and survived the trim (fnEvictDisplaced below).
    std::set<uint256> setGuardYield;
    for (const CTxIn &txin : tx.vin)
    {
        auto itConflicting = pool.mapNextTx.find(txin.prevout);
        if (itConflicting != pool.mapNextTx.end())
        {
            const CTransaction *ptxConflicting = itConflicting->second;
            // HR2-5: only at the MERGE's escrow inputs (the listed escrow coins it gathers, confirmed and tagged). Its
            // plain fee input is an ordinary conflict (the opt-out test and BIP125 below): the free yield there let the
            // MERGE's author, who holds that input, relay a MERGE to every node and evict it for nothing, cycle after
            // cycle. A MERGE met at both kinds of input is freed at the escrow one and paid for at the fee one.
            if (!fIncomingMergeTx && IsHouseEscrowMergeTx(*ptxConflicting)) {
                const Coin& coinIn = pcoinsTip->AccessCoin(txin.prevout);
                if (!coinIn.IsSpent() && coinIn.fHouseEscrow) {
                    setMergeInputYield.insert(ptxConflicting->GetHash());
                    continue;
                }
            }
            // With no house slot, an incoming MERGE meets a pooled claim, CLOSE, settle or RELEASE only as an input
            // conflict, where BIP125 would let it evict a replaceable protective op by paying more (and the op's
            // rebuild waits a block: unconfirmed-credit-parent). A MERGE gives way instead: it may replace only other
            // MERGEs.
            if (fIncomingMergeTx && !IsHouseEscrowMergeTx(*ptxConflicting))
                return state.Invalid(false, REJECT_DUPLICATE, "txn-mempool-conflict-merge-yields",
                                     "an escrow merge never replaces another op on the house's coins; retry next block");
            if (!setConflicts.count(ptxConflicting->GetHash()))
            {
                // Allow opt-out of transaction replacement by setting
                // nSequence > MAX_BIP125_RBF_SEQUENCE (SEQUENCE_FINAL-2) on all inputs.
                //
                // SEQUENCE_FINAL-1 is picked to still allow use of nLockTime by
                // non-replaceable transactions. All inputs rather than just one
                // is for the sake of multi-party protocols, where we don't
                // want a single party to be able to disable replacement.
                //
                // The opt-out ignores descendants as anyone relying on
                // first-seen mempool behavior should be checking all
                // unconfirmed ancestors anyway; doing otherwise is hopelessly
                // insecure.
                bool fReplacementOptOut = true;
                if (fEnableReplacement)
                {
                    for (const CTxIn &_txin : ptxConflicting->vin)
                    {
                        if (_txin.nSequence <= MAX_BIP125_RBF_SEQUENCE)
                        {
                            fReplacementOptOut = false;
                            break;
                        }
                    }
                }
                if (fReplacementOptOut) {
                    return state.Invalid(false, REJECT_DUPLICATE, "txn-mempool-conflict");
                }

                setConflicts.insert(ptxConflicting->GetHash());
            }
        }
    }

    {
        CCoinsView dummy;
        CCoinsViewCache view(&dummy);

        LockPoints lp;
        CCoinsViewMemPool viewMemPool(pcoinsTip.get(), pool);
        view.SetBackend(viewMemPool);

        // do all inputs exist?
        for (const CTxIn txin : tx.vin) {
            if (!pcoinsTip->HaveCoinInCache(txin.prevout)) {
                coins_to_uncache.push_back(txin.prevout);
            }
            if (!view.HaveCoin(txin.prevout)) {
                // Are inputs missing because we already have the tx?
                for (size_t out = 0; out < tx.vout.size(); out++) {
                    // Optimistically just do efficient check of cache for outputs
                    if (pcoinsTip->HaveCoinInCache(COutPoint(hash, out))) {
                        return state.Invalid(false, REJECT_DUPLICATE, "txn-already-known");
                    }
                }
                // Otherwise assume this might be an orphan tx for which we just haven't seen parents yet
                if (pfMissingInputs) {
                    *pfMissingInputs = true;
                }
                return false; // fMissingInputs and !state.IsInvalid() is used to detect this condition, don't set state.Invalid()
            }
        }

        // BitAssets: no spending an output of an
        // UNCONFIRMED asset tx. Its outputs' colour depends on its inputs'
        // colour, which the mempool view does not carry - so mempool acceptance
        // would see them as plain while ConnectBlock does not, and a template
        // would fail. Asset transfers chain one confirmation per hop.
        // The parent's flag was decided at ITS acceptance (from the coins it
        // spent), so a reorg that drops its inputs back into the pool cannot
        // make it look plain.
        for (const CTxIn& txin : tx.vin) {
            if (pool.IsAssetTx(txin.prevout.hash))
                return state.DoS(0, false, REJECT_NONSTANDARD, "asset-unconfirmed-parent", false,
                                 "spends an output of an unconfirmed asset transaction; wait for it to confirm");
        }
        // No spending a note output
        // of an UNCONFIRMED fresh DEMAND, or a receipt of an unconfirmed term-
        // deposit ORIGINATE. Their tags carry the height of the block that
        // confirms them (the demand stamp, the receipt's origination), which
        // the mempool view cannot know: it sees 0, ConnectBlock sees the real
        // height, so a spend accepted here could fail in every template. They
        // are spendable one confirmation later. (Their plain change is not
        // affected.)
        if (SpendsPooledStampedOutput(tx, pool))
            return state.DoS(0, false, REJECT_NONSTANDARD, "unconfirmed-stamp-parent", false,
                             "spends a note of an unconfirmed demand or a receipt of an unconfirmed deposit; wait for it to confirm");
        // A pooled escrow output, or a pooled note output under a REDEEM or PROTEST, is invisible to the
        // credit checks below (they read the tip), so the pool would accept what every block refuses. A pooled bill
        // title or escrow output under a bill op carries bill id 0, which CheckTxInputs would refuse at DoS 100 (MP6-2).
        if (SpendsPooledCreditOutput(tx, pool, &view))   // the coins ATMP's view already holds
            return state.DoS(0, false, REJECT_NONSTANDARD, "unconfirmed-credit-parent", false,
                             "spends house or bill escrow or a bill title of an unconfirmed transaction, or redeems or protests notes of one; wait for it to confirm");
        // This tx moves an asset if it is a genesis or spends a coloured coin.
        // Its inputs are confirmed coins or outputs of plain pooled txs (the
        // rule above), so the view's colours are exact.
        fMovesAsset = tx.nVersion == TRANSACTION_BITASSET_CREATE_VERSION;
        for (const CTxIn& txin : tx.vin) {
            if (fMovesAsset) break;
            const Coin& coin = view.AccessCoin(txin.prevout);
            if (!coin.IsSpent() && coin.IsV10Asset())   // issued-token coins aren't assets (their annex says it all)
                fMovesAsset = true;
        }

        // A FREEZE / UNFREEZE reads coins it doesn't spend; cache them before the backend goes.
        if (tx.nVersion == TRANSACTION_TOKEN_VERSION &&
                (tx.nIssuedOp == ISSUED_OP_FREEZE || tx.nIssuedOp == ISSUED_OP_UNFREEZE)) {
            IssuedFreeze fz;
            if (DecodeIssuedPayload(tx.vchIssuedPayload, fz))
                for (const COutPoint& o : fz.vOutpoint) {
                    // Uncache them too if the tx fails, as for its inputs above, so a
                    // refused FREEZE can't bloat the coins cache with up to 64 coins a time.
                    if (!pcoinsTip->HaveCoinInCache(o))
                        coins_to_uncache.push_back(o);
                    view.AccessCoin(o);
                }
        }

        // Bring the best block into scope
        view.GetBestBlock();

        // we have all inputs cached now, so switch back to dummy, so we don't need to keep lock on mempool
        view.SetBackend(dummy);

        // The sidechain-object and refund checks run HERE, once the inputs are known to exist: they parse outputs, look
        // ids up and verify a refund signature, and run any earlier a free tx with made-up inputs would reach all of it
        // with no penalty (main and easynet don't require standard txs).
        // Sidechain objects in a loose transaction. A template can pass
        // TestBlockValidity (ConnectBlock returns under fJustCheck before its
        // sidechain-object checks) and still be a block ConnectBlock rejects, so
        // the pool must hold nothing those checks refuse. Several of them fail
        // with state.Error, which never marks the block invalid: every template
        // and every retry would carry the tx again and block production would
        // stall. The coinbase-only and burn-claim rules below depend on the tx
        // alone, so a tx that passes them here passes them in any later block, and
        // every path into the pool (relay, RPC, wallet, reorg, mempool.dat) comes
        // through here. The height-dependent poison-row guard has its own sweep
        // and template skip. Node policy only; consensus is unchanged.
        std::set<size_t> setClaimedBurns; // burns already claimed in this tx
        std::set<uint256> setTxWithdrawalIDs; // withdrawal ids created by this tx
        int nWithdrawalObjs = 0;              // the policy cap below
        for (const CTxOut& txout : tx.vout) {
            const CScript& scriptPubKey = txout.scriptPubKey;
            std::vector<unsigned char> vch;
            if (!scriptPubKey.IsSidechainObj(vch))
                continue;

            SidechainObj *obj = ParseSidechainObj(vch);
            if (!obj)
                return state.Invalid(false, REJECT_INVALID, "invalid-sidechain-obj-script");
            // Own the heap object for the rest of this scope: every path below
            // (the DoS return, the loop continuation) otherwise leaks it.
            std::unique_ptr<SidechainObj> objOwner(obj);

            // Only a withdrawal belongs in a loose tx. Deposit and withdrawal-bundle
            // objects are written by a block producer into its own coinbase
            // (CreateNewBlock), never into a mempool tx, and ConnectBlock refuses
            // them in any other tx (bad-sidechain-obj-not-coinbase), so the pool
            // must not hold one. DoS 0: an older peer may still relay one.
            if (obj->sidechainop != DB_SIDECHAIN_WITHDRAWAL_OP)
                return state.DoS(0, false, REJECT_NONSTANDARD, "sidechain-obj-coinbase-only", false,
                                 "deposit and withdrawal-bundle objects belong only in a block producer's coinbase");

            // At most ONE withdrawal object per tx, as for refund requests below. Each object scans every output for
            // its burn, so a tx with thousands of them would cost O(vout^2) under cs_main. DoS 0: consensus allows
            // several in a block.
            if (++nWithdrawalObjs > 1)
                return state.DoS(0, false, REJECT_NONSTANDARD, "withdrawal-multiple", false,
                                 "at most one withdrawal per transaction");
            SidechainWithdrawal *withdrawal = dynamic_cast<SidechainWithdrawal*>(obj);
            // Verify that burn output actually exists
            bool fBurnFound = false;
            for (const CTxOut& o : tx.vout) {
                if (o.scriptPubKey.size()
                        && o.scriptPubKey[0] == OP_RETURN
                        && o.nValue == withdrawal->amount)
                {
                    // Make sure that the burn amount & fee are valid
                    if (withdrawal->amount > 0 && withdrawal->mainchainFee > 0 && withdrawal->amount > withdrawal->mainchainFee)
                        fBurnFound = true;
                }
            }
            if (!fBurnFound) {
                return state.DoS(100, false, REJECT_INVALID, "invalid-withdrawal-missing-or-invalid-burn");
            }
            // Parity with ConnectBlock, which claims a DISTINCT burn per withdrawal
            // object (ClaimWithdrawalBurn), so one burn cannot back two same-amount
            // withdrawals. The check above only asks that SOME matching burn exist;
            // without this a tx with two such objects on one burn would be pooled,
            // and its block would fail ConnectBlock on every template. With a
            // matching burn found above, the claim can fail only because an earlier
            // object in this tx already took every matching burn (the one-object
            // cap above refuses a second object first). DoS 0: an older peer may
            // relay such a tx.
            if (!ClaimWithdrawalBurn(*withdrawal, tx.vout, setClaimedBurns)) {
                return state.DoS(0, false, REJECT_INVALID, "invalid-withdrawal-burn-already-claimed", false,
                                 "every matching burn is already claimed by an earlier withdrawal in this tx");
            }
            // The block rule refuses a withdrawal
            // whose id exists (bad-withdrawal-not-new) - and TestBlockValidity does
            // not reach that check, so a pooled copy would stall production. Not
            // stored, not twice in this tx, not in another pooled tx.
            {
                const uint256 wid = withdrawal->GetID();
                SidechainWithdrawal held;
                if (setTxWithdrawalIDs.count(wid) || psidechaintree->GetWithdrawal(wid, held))
                    return state.DoS(0, false, REJECT_INVALID, "withdrawal-not-new", false, "a withdrawal with this id already exists");
                // The pool's withdrawal-id index, not a scan of every pooled tx per output.
                for (const uint256& txidPooled : pool.GetWithdrawalTxs(wid)) {
                    // A tx this one replaces (it spends one of the same coins) is
                    // not a rival: RBF removes it on acceptance.
                    bool fConflict = false;
                    for (const CTxIn& txin : tx.vin) {
                        auto itNext = pool.mapNextTx.find(txin.prevout);
                        if (itNext != pool.mapNextTx.end() && itNext->second->GetHash() == txidPooled) { fConflict = true; break; }
                    }
                    if (!fConflict)
                        return state.DoS(0, false, REJECT_INVALID, "withdrawal-not-new", false, "a pooled tx already creates this withdrawal");
                }
                setTxWithdrawalIDs.insert(wid);
            }
            // The deposit-refund sentinel is the node's own (the block rule refuses it too)
            if (IsDepositRefund(*withdrawal))
                return state.DoS(100, false, REJECT_INVALID, "bad-withdrawal-refund-sentinel");
            // Poison-row guard: no withdrawal the mainchain
            // could never pay. Checked for the next block's height, like the
            // block rule in ConnectBlock. DoS 0: a not-yet-upgraded node may
            // still relay one around the flag day.
            std::string strPayable;
            if (WithdrawalGuardActive(chainActive.Height() + 1, chainparams.GetConsensus().nWithdrawalGuardHeight)
                    && !CheckWithdrawalPayable(*withdrawal, strPayable)) {
                return state.DoS(0, false, REJECT_INVALID, "invalid-withdrawal-unpayable", false, strPayable);
            }
        }

        // Only accept BIP68 sequence locked transactions that can be mined in the next
        // block; we don't want our mempool filled up with transactions that can't
        // be mined yet.
        // Must keep pool.cs for this unless we change CheckSequenceLocks to take a
        // CoinsViewCache instead of create its own
        if (!CheckSequenceLocks(tx, STANDARD_LOCKTIME_VERIFY_FLAGS, &lp))
            return state.DoS(0, false, REJECT_NONSTANDARD, "non-BIP68-final");

        CAmount nFees = 0;
        CUnitsView unitsMempool(punitsdb.get());
        ReadViewScope readViewScope(&unitsMempool);   // issuing checks count gold against the tip (readview.h)
        if (!Consensus::CheckTxInputs(tx, state, view, GetSpendHeight(view), nFees)) {
            return MempoolRejectLog("%s: Consensus::CheckTxInputs: %s, %s", __func__, tx.GetHash().ToString(), FormatStateMessage(state));
        }
        // From the family rules' switch, a family OP_TRUE input's scriptSig is empty. Score 0, as every switch rule's
        // in the mempool: a peer one block behind the switch is honest. Below a set switch the verdict goes into the
        // entry's bit for the crossing arm (FailsAtFamilySwitch, with the byte rules', below).
        if (FamilyRulesOn(GetSpendHeight(view)) && !FamilyOpTrueScriptSigsEmpty(tx, view))
            return state.DoS(0, false, REJECT_INVALID, "bad-txns-optrue-scriptsig");

        // The bounds that read only the view, before any script runs, for every version (MP2-12): an input's script
        // runs early, and one legacy CHECKSIG re-serialises the whole tx, so the size and sigop bounds must come
        // first. CVE-2025-46598: bounds on the legacy-sighash work one unconfirmed transaction can cost us,
        // whatever its version. Upstream relies on standardness, which this chain leaves off (FreeBank's operations
        // use their own versions and scripts). Legacy sighash re-serialises the transaction for every signature
        // check, so the cost is sigops x size: at most MAX_TX_LEGACY_SIGOPS signature operations in the scripts it
        // runs (Core 30's policy) and MAX_STANDARD_TX_WEIGHT. Unconditional, so they bound beta and regtest too.
        if (GetTransactionWeight(tx) > MAX_STANDARD_TX_WEIGHT)
            return state.DoS(0, false, REJECT_NONSTANDARD, "tx-size");
        const unsigned int nLegacySigOps = GetSpentLegacySigOps(tx, view);
        if (nLegacySigOps > MAX_TX_LEGACY_SIGOPS)
            return state.DoS(0, false, REJECT_NONSTANDARD, "bad-txns-nonstandard-too-many-sigops", false,
                strprintf("%u legacy sigops", nLegacySigOps));
        // Block cost, part 3: no block takes a tx of more than MAX_TX_CHECK_UNITS (GetTxCheckUnits, counted before any
        // check runs), so neither does the pool; the template charges each entry's count, beside UNITS_WALK for each
        // walk unit the block's meter charges it, against MAX_BLOCK_CHECK_UNITS.
        const uint64_t nCheckUnits = GetTxCheckUnits(tx, view, STANDARD_SCRIPT_VERIFY_FLAGS);
        if (nCheckUnits > MAX_TX_CHECK_UNITS)
            return state.DoS(0, false, REJECT_NONSTANDARD, "bad-txns-too-many-sigchecks", false,
                strprintf("%s signature checks", FormatCheckUnits(nCheckUnits)));
        // Check for non-standard pay-to-script-hash in inputs
        if (fRequireStandard && !AreInputsStandard(tx, view))
            return state.Invalid(false, REJECT_NONSTANDARD, "bad-txns-nonstandard-inputs");
        // Check for non-standard witness in P2WSH
        if (tx.HasWitness() && fRequireStandard && !IsWitnessStandard(tx, view))
            return state.DoS(0, false, REJECT_NONSTANDARD, "bad-witness-nonstandard", true);
        const int64_t nSigOpsCost = GetTransactionSigOpCost(tx, view, STANDARD_SCRIPT_VERIFY_FLAGS);
        // Check that the transaction doesn't have an excessive number of
        // sigops, making it impossible to mine. Since the coinbase transaction
        // itself can contain sigops MAX_STANDARD_TX_SIGOPS is less than
        // MAX_BLOCK_SIGOPS; we still consider this an invalid rather than
        // merely non-standard transaction.
        if (nSigOpsCost > MAX_STANDARD_TX_SIGOPS_COST)
            return state.DoS(0, false, REJECT_NONSTANDARD, "bad-txns-too-many-sigops", false,
                strprintf("%d", nSigOpsCost));

        // A REGISTER's identity, right after the bounds: before the fee floors and any script. Outside the floors'
        // !bypass_limits branch, so a reorg's re-add still meets the pool's identity index.
        if (tx.nVersion == TRANSACTION_HOUSE_VERSION && IsHouseRegisterOp(tx.nHouseOp) &&
                !CheckHouseRegisterIdentityEarly(tx, pool, state))
            return MempoolRejectLog("%s: CheckHouseRegisterIdentityEarly: %s, %s", __func__, tx.GetHash().ToString(), FormatStateMessage(state));

        size_t nPinnedPayouts = 0;   // a CLOSE's, residual settle's, WINDDOWN's, claim COLLECT's or TOKEN_COLLECT's outputs consensus pins (the dust rule)
        bool fCarriesRefundRequest = false;   // a plain tx's refund request: fee floors and one signed input first (MP2-1)
        for (const CTxOut& o : tx.vout) {
            uint256 idRefund;
            std::vector<unsigned char> vchSigRefund;
            if (o.scriptPubKey.IsWithdrawalRefundRequest(idRefund, vchSigRefund)) {
                fCarriesRefundRequest = true;
                break;
            }
        }
        // Every FreeBank op version meets both fee floors here, before its contextual check. Each family's check below
        // reads records, walks rate days or verifies signatures in proportion to its payload (a token CLAIM's is curve
        // work per token: hash-to-curve, the entry signatures, the DLEQs; a settle round's reads every named house's
        // record, rates and par eligibility), and an op re-sent with a new nLockTime is a new txid, so a zero-fee probe
        // pays only CheckTxInputs before it is refused. The same two floors as the checks below, on the same fee (nFees
        // plus the prioritisation delta, i.e. nModifiedFees), against the size without the sigop adjustment, which is
        // never more than the entry's: so this can only refuse what the later checks refuse too. Those run unchanged.
        // Plain txs keep Bitcoin's order, except one carrying a refund request (its verify is FreeBank work, MP2-1).
        if (!bypass_limits && (tx.nVersion >= TRANSACTION_BITASSET_CREATE_VERSION || fCarriesRefundRequest)) {
            CAmount nModFeesEarly = nFees;
            pool.ApplyDelta(tx.GetHash(), nModFeesEarly);
            const unsigned int nSizeEarly = GetVirtualTransactionSize(tx);
            const CAmount nPoolFloorEarly = pool.GetMinFee(MaxMempoolBytes()).GetFee(nSizeEarly);
            if (nPoolFloorEarly > 0 && nModFeesEarly < nPoolFloorEarly)
                return state.DoS(0, false, REJECT_INSUFFICIENTFEE, "mempool min fee not met", false,
                                 strprintf("%d < %d", nModFeesEarly, nPoolFloorEarly));
            if (nModFeesEarly < ::minRelayTxFee.GetFee(nSizeEarly))
                return state.DoS(0, false, REJECT_INSUFFICIENTFEE, "min relay fee not met");

            // RULE-A's SCRIPT stage (rulea_ban.md 3.1.4): one input's script, the candidate's, before any FreeBank
            // work. The candidate is the first input whose scripts carry a sigop, counted from the scripts, not run.
            // A probe on a coin its sender doesn't own is refused here (DoS 100 on a mandatory-flag failure), and
            // every probe needs a fresh signature (the credit binding covers the payload). One input, not all: valid
            // scripts plus a bad payload would waste every input's verify at DoS 0; the rest run at CheckInputs,
            // after the late policy exits, as every tx's inputs do (Core's order). An op its spent coins authorize
            // (a SCRIPT row: a house REGISTER among them, whose partner keys name themselves) needs its candidate's
            // run to pass a signature check, so it can't be sent from coins no key guards (OP_TRUE, P2SH(OP_TRUE), a
            // hash loop) or from a script that passes with no signature; with no candidate it runs no script. The
            // other ops' cost is bounded by their checker's stages, so the run alone satisfies them.
            unsigned int nEarlyFlags = STANDARD_SCRIPT_VERIFY_FLAGS;
            if (!chainparams.RequireStandard())
                nEarlyFlags = gArgs.GetArg("-promiscuousmempoolflags", nEarlyFlags);
            PrecomputedTransactionData txdataEarly(tx);
            unsigned int nSigsPassed = 0;
            for (unsigned int i = 0; i < tx.vin.size(); i++) {
                if (EarlyInputSigOps(tx, i, view) == 0)
                    continue;
                if (!CheckInputScriptEarly(tx, i, view, nEarlyFlags, txdataEarly, state, nSigsPassed))
                    return false;
                break;
            }
            if (nSigsPassed == 0 && GetOpRule(tx).auth == OpAuth::SCRIPT) {
                state.DoS(0, false, REJECT_NONSTANDARD, "early-input-no-signature");
                // A P2WSH or P2SH-P2WSH input's sigops are counted from its witness script, so a stripped witness
                // leaves no candidate: the honest witnessed copy must not be remembered as rejected.
                if (!tx.HasWitness() && SpendsWitnessProgram(tx, view))
                    state.SetCorruptionPossible();
                return false;
            }
        }

        // If this transaction is a withdrawal refund request, verify it: after the view-only bounds, the fee floors and
        // one signed input's script (MP2-1, rule A's order), since the verify recovers a key and reads the sidechain DB.
        // Policy: at most ONE refund request
        // per tx. The pool entry, the block assembler and the coinbase builder
        // all handle one refund per tx, while ConnectBlock demands a payout for
        // every refund output - so a tx with two would make every template fail
        // TestBlockValidity while it sat in the pool.
        // DoS 0: such a tx is still consensus-valid in a block that pays both.
        int nRefundRequests = 0;
        for (const CTxOut& o : tx.vout) {
            const CScript& scriptPubKey = o.scriptPubKey;
            uint256 id;
            std::vector<unsigned char> vchSig;
            if (!scriptPubKey.IsWithdrawalRefundRequest(id, vchSig))
                continue;

            if (++nRefundRequests > 1) {
                return state.DoS(0, false, REJECT_NONSTANDARD, "withdrawal-refund-multiple", false,
                                 "at most one withdrawal refund request per transaction");
            }
            // Policy: a refund request rides a plain tx only (the wallet's refunds are plain:
            // CreateWithdrawalRefundRequest builds them).
            if (tx.nVersion >= TRANSACTION_BITASSET_CREATE_VERSION) {
                return state.DoS(0, false, REJECT_NONSTANDARD, "withdrawal-refund-not-plain", false,
                                 "a withdrawal refund request must be on a plain transaction");
            }

            if (id.IsNull()) {
                return state.DoS(100, MempoolRejectLog("%s: Invalid withdrawal refund!", __func__),
                            REJECT_INVALID, "verify-withdrawal-refund-no-script");
            }

            // Check if a refund for this withdrawal is already in our memory pool. Score 0: a second refund for the
            // same withdrawal with a new txid (a fee bump, or refundallwithdrawals run twice) is an honest relay, not
            // misbehaviour, so the peer must not be banned for it.
            if (pool.WithdrawalRefundExists(id)) {
                return state.DoS(0, false, REJECT_DUPLICATE, "refund-already-in-mempool");
            }

            // The verify reads this node's withdrawal record and its status (bundle and L1 events), which an
            // honest peer one block apart sees differently: refuse without a ban.
            SidechainWithdrawal withdrawal;
            if (!VerifyWithdrawalRefundRequest(id, vchSig, withdrawal)) {
                return state.DoS(0, MempoolRejectLog("%s: Invalid withdrawal refund!", __func__),
                            REJECT_INVALID, "verify-withdrawal-refund-invalid");
            }
        }

        // Issued tokens against the units state at the tip, on a view that is dropped. A FREEZE
        // or MINT already in the pool isn't seen; the block template checks the pool's transactions in order.
        {
            CUnitsView unitsCheck(punitsdb.get());
            if (!ConnectIssuedTx(tx, view, unitsCheck, GetSpendHeight(view), state, OpPath::ATMP))
                return MempoolRejectLog("%s: ConnectIssuedTx: %s, %s", __func__, tx.GetHash().ToString(), FormatStateMessage(state));
            // ConnectIssuedTx counts this MINT against the confirmed supply only, so MINTs of one token that each fit
            // but not together would all be pooled, and every template would fail (eleven of them empty a block, and
            // the dropped ones could be resent for nothing). So a MINT must fit with every pooled MINT of its token too
            // (unitsCheck's supply already includes this one). First-seen, DoS 0:
            // two nodes can pool different MINTs, and the template skips whichever no longer fits after a block.
            // -mintpendingguard=0 (regtest only) turns this off, so a gate can show the template skip alone.
            if (tx.nVersion == TRANSACTION_TOKEN_VERSION && tx.nIssuedOp == ISSUED_OP_MINT &&
                    gArgs.GetBoolArg("-mintpendingguard", true)) {
                IssuedMint mint;
                CIssuedToken token;
                if (DecodeIssuedPayload(tx.vchIssuedPayload, mint) && unitsCheck.Get(IssuedTokenKey(mint.tokenID), token) &&
                        pool.PendingMintUnits(mint.tokenID) > (uint64_t)MAX_MONEY - std::min<uint64_t>(token.nSupply, MAX_MONEY))
                    return state.DoS(0, false, REJECT_INVALID, "issued-mint-supply-pending", false,
                                     "pooled mints of this token leave no room for these units; try again after the next block");
            }
        }
        // A pooled FREEZE and a pooled spend of one of its targets can't share a template: whichever comes second
        // fails, the template drops one bad tx per retry, and an issuer with one FREEZE plus a dozen transfers of its
        // targets would get empty blocks for good (MAX_TEMPLATE_EVICTIONS). So they
        // never co-reside: a FREEZE/UNFREEZE whose target a pooled tx spends, or that another pooled one targets,
        // waits a block; so does any tx spending a coin a pooled FREEZE/UNFREEZE targets. First-seen, DoS 0.
        if (tx.nVersion == TRANSACTION_TOKEN_VERSION &&
                (tx.nIssuedOp == ISSUED_OP_FREEZE || tx.nIssuedOp == ISSUED_OP_UNFREEZE)) {
            IssuedFreeze fz;
            if (DecodeIssuedPayload(tx.vchIssuedPayload, fz)) {
                for (const COutPoint& o : fz.vOutpoint) {
                    if (pool.mapNextTx.find(o) != pool.mapNextTx.end())
                        return state.DoS(0, false, REJECT_DUPLICATE, "freeze-target-spent-in-mempool", false,
                                         "a pooled transaction spends a coin this would freeze; try again after the next block");
                    if (pool.HaveFreezeTarget(o))
                        return state.DoS(0, false, REJECT_DUPLICATE, "freeze-target-pending", false,
                                         "a pooled freeze or unfreeze already targets this coin");
                }
            }
        }
        for (const CTxIn& txin : tx.vin) {
            if (pool.HaveFreezeTarget(txin.prevout))
                return state.DoS(0, false, REJECT_DUPLICATE, "spends-coin-pending-freeze", false,
                                 "a pooled freeze or unfreeze targets a coin this spends; try again after the next block");
        }

        // A token pool's CREATE, ADD and REMOVE are checked against its LP supply as confirmed, so the pool holds one
        // of them per pool at a time (two binding the same prior would put an invalid one in a template). Swaps chain
        // on the custody coins and need no such rule.
        if (tx.nVersion == TRANSACTION_TOKEN_VERSION && IsIssuedPoolOp(tx.nIssuedOp) && tx.nIssuedOp != ISSUED_OP_POOL_SWAP) {
            // One lookup in the identity index (the LP op keyed by its token), not a decode of
            // every pooled LP op.
            std::vector<uint256> vIdKeys;
            PooledIdentityKeys(tx, vIdKeys);
            if (pool.HaveIdentityKey(vIdKeys))
                return state.DoS(0, false, REJECT_INVALID, "issued-pool-lp-op-pending", false,
                                 "this pool already has a liquidity change waiting; try again after the next block");
        }

        // A block holds one op per token slot (the issuer's MINT / FREEZE / UNFREEZE of a token; a POST per (house, B)
        // and (house, Y); a KEYSET per (house, keyset id)), so the pool holds one too: an index lookup. A POST's keys
        // (one hash per issued B and spent Y, up to 2,000) are payload work, so they are checked after the posting
        // signature, the cheaper check (below, after CheckTokenOperation); every other op here has one key.
        if (!(tx.nVersion == TRANSACTION_NOTE_VERSION && tx.nNoteOp == NOTE_OP_TOKEN_POST)) {
            std::vector<uint256> vSlotKeys;
            TokenSlotKeys(tx, vSlotKeys);
            // -tokenslotguard=0 (regtest only) lets a second one in, so a gate can show the template skip it. A
            // protective op (ROTATE_FREEZE) is never refused because an op that yields the slot (the issuer's MINT,
            // FREEZE, UNFREEZE) holds it: the holder yields, after the trim (IdGuardYield). Any other holder keeps
            // first-seen.
            if (!vSlotKeys.empty() && gArgs.GetBoolArg("-tokenslotguard", true) && pool.HaveIdentityKey(vSlotKeys) &&
                    !IdGuardYield(tx, pool.IdentityKeyHolders(vSlotKeys), pool, setGuardYield))
                return state.DoS(0, false, REJECT_DUPLICATE, "token-slot-pending", false,
                                 "a pooled transaction already takes this token's slot (the issuer's mint or freeze, an "
                                 "issued or spent mark, or a keyset); try again after the next block");
        }

        // The incomer's parent txids, hoisted ONCE for every displacement site
        // below (the rate-POST yield and the house-slot mirror guard). Both
        // consult it through SpendsPooledOrDescendant, which walks the pooled
        // entry's descendant set - so this set must be built out here, never
        // rebuilt per pooled entry, or the walk becomes O(pool^2) per arrival.
        std::set<uint256> setInPrevouts;
        for (const CTxIn& in : tx.vin)
            setInPrevouts.insert(in.prevout.hash);
        // Never spend what a freely replaced MERGE (or a descendant of it) created.
        for (const uint256& hashMerge : setMergeInputYield) {
            CTxMemPool::txiter itMerge = pool.mapTx.find(hashMerge);
            if (itMerge != pool.mapTx.end() && SpendsPooledOrDescendant(setInPrevouts, pool, itMerge))
                return state.Invalid(false, REJECT_DUPLICATE, "txn-mempool-conflict");
        }

        // D-2026-11-11-3: rate ops (POST, SETKEY) take their own slot, one per house per
        // block, so they never conflict with the house's other ops. Between rate ops on one house, SETKEY always beats
        // POST: an incoming SETKEY evicts a pooled POST for free, whatever either pays or signals, so a
        // stolen rate key re-posting every block can't hold off the partners' revocation; an incoming POST never
        // displaces a pooled SETKEY. The POSTs recorded here leave only once the incomer is in the pool and survived the
        // trim (fnEvictDisplaced, after addUnchecked and LimitMempoolSize) - so a refused or trimmed incomer evicts
        // nothing - and never a POST the incomer spends. POST vs POST and
        // SETKEY vs SETKEY go by fee priority (fnSlotYields).
        uint32_t nRateHouseIn = 0;
        bool fRateSetKeyIn = false;
        const bool fRateOpIn = HouseRateOpOf(tx, nRateHouseIn, fRateSetKeyIn);
        const bool fIncomerMayDisplacePost = fRateOpIn && fRateSetKeyIn;
        std::set<uint256> setRatePostYield;
        // D-2026-12-02-1: ESCROW_MERGE takes no house slot, so it is in no slot conflict: a pooled MERGE needs no free
        // yield to a slot op, and an incoming one has no slot to take. (Its input conflicts follow the input loop's
        // merge rule: an escrow spender replaces the pooled MERGEs it conflicts with for free.)
        auto fnRatePostYields = [&](CTxMemPool::txiter mi) {
            if (!fIncomerMayDisplacePost || !IsHouseRatePostTx(mi->GetTx()) || SpendsPooledOrDescendant(setInPrevouts, pool, mi))
                return false;
            setRatePostYield.insert(mi->GetTx().GetHash());
            return true;
        };

        // FEE PRIORITY FOR HOUSE-SLOT CONFLICTS. Some house ops repeat for the fee alone (ATTEST every block, TOPUP for
        // 1 sat, CHARTER, SETKEY, RETIRE for one unit), so if a pooled op refused a same-slot incomer whatever its fee,
        // a house could keep its own slot full and a holder's PROTEST out of the mempool for good - the PROTEST is
        // the only closure path (D-2026-11-07-3) - and one note's pooled op could refuse the house's own cure. So
        // wherever EITHER side of a conflict takes a house slot, the pooled op is recorded here instead of refusing the
        // incomer, and the BIP125 checks below settle it exactly as for an input conflict: the incomer must pay
        // more than everything it displaces (descendants included) plus its own relay, at a higher feerate than each
        // op it displaces directly, with at most 100 displaced and no new unconfirmed inputs. Whoever holds a slot
        // every block pays every block. The fees go to miners. (Between a protective and a non-protective op the mirror
        // guard below decides without fees.)
        //  - Signalling is irrelevant on both sides: these are policy conflicts, not shared
        //    inputs, so a house can't opt out with final sequences.
        //  - Never an op the incomer spends (or a descendant of one): refused.
        //  - A free POST eviction by an incoming SETKEY (D-2026-11-11-3) is tried first and stays free.
        //  - First-seen stays where neither side takes a house slot: REGISTER vs REGISTER, bills, member ops, and
        //    pool ADD/REMOVE/SWAP among themselves.
        //  - The displaced ops leave only once the incomer is in the pool and survived the trim, so a
        //    refused incomer evicts nothing. strSlotReason keeps the guard's own reason for the refusal message.
        std::set<uint256> setSlotConflicts;
        std::string strSlotReason;
        auto fnSlotYields = [&](CTxMemPool::txiter mi, const char* pszReason) {
            if (fnRatePostYields(mi))
                return true;
            if (SpendsPooledOrDescendant(setInPrevouts, pool, mi))
                return false;
            setSlotConflicts.insert(mi->GetTx().GetHash());
            if (strSlotReason.empty())
                strSlotReason = pszReason;
            return true;
        };

        // The checkers' confirmed-coin resolver (reserve proofs, escrow and pot coins: outpoints a payload names):
        // TipCoin, recording each outpoint pcoinsTip hadn't cached, so a refused tx's reads leave the cache as Core
        // uncaches a refused tx's inputs (AcceptToMemoryPoolWithTime).
        auto fnTipCoinUncached = [&coins_to_uncache](const COutPoint& out, Coin& coin) {
            if (!pcoinsTip->HaveCoinInCache(out))
                coins_to_uncache.push_back(out);
            return TipCoin(out, coin);
        };

        // Contextual bill checks - keeps invalid bill operations out of the
        // mempool so the BMM block assembler never templates them
        if (tx.nVersion == TRANSACTION_BILL_VERSION) {
            auto fnGetBill = [](uint32_t nID, CBill& bill) { OpRead(OpReadKind::KEY, "fnGetBill"); return pbilltree->GetBill(nID, bill); };
            auto fnHaveBillHash = [](const uint256& hash) { OpRead(OpReadKind::INDEX, "fnHaveBillHash"); return pbilltree->HaveBillHash(hash); };
            auto fnGetHouse = [](uint32_t nID, CHouse& house) { OpRead(OpReadKind::KEY, "fnGetHouse"); return phousetree->GetHouse(nID, house); };
            // A DISCOUNT mints, so it carries the reserve proof. As at the
            // note MINT, the confirmed-state resolver IS the parent state the
            // proof needs: a mempool spend of a proven reserve coin must not
            // evict the discount, since the discount does not spend that coin
            // and both can still ride the next block.
            auto fnGetProofCoin = fnTipCoinUncached;
            auto fnGetBlockHash = TipBlockHash;
            CBill billResult;
            CHouse houseResult;
            bool fHouseChanged = false;
            if (!CheckBillOperation(tx, state, GetSpendHeight(view), nFees, fnGetBill, fnHaveBillHash,
                    fnGetHouse, fnGetProofCoin, fnGetBlockHash, billResult, houseResult, fHouseChanged, OpPath::ATMP))
                return MempoolRejectLog("%s: CheckBillOperation: %s, %s", __func__, tx.GetHash().ToString(), FormatStateMessage(state));

            // PER-BILL EXCLUSIVITY: at most ONE pooled v11 op per bill. Runs
            // AFTER CheckBillOperation so the incomer is already "otherwise
            // valid" - the same discipline the settle guard below and the
            // mirror guard state, and the reason a doomed transaction can
            // never consume a live bill's slot.
            //
            // Bill ops on one bill have DISJOINT inputs by construction -
            // ENDORSE and DISCOUNT spend the title, RETIRE / CLAIM / HRETIRE /
            // HCLAIM spend the escrow, RECOURSE spends neither - so the
            // double-spend rule never separates them, and yet no two of them
            // can ride one block in EITHER order: each mutates the CBill the
            // next one reads back through ConnectBlock's staged overlay, so
            // the second fails inside TestBlockValidity: the template drops one
            // and builds again, and MAX_TEMPLATE_EVICTIONS such drops leave the
            // block with no mempool transactions. ENDORSE(X)+RETIRE(X),
            // ENDORSE(X)+CLAIM(X), RECOURSE(X)+ENDORSE(X) and
            // RECOURSE(X)+RETIRE(X) all have this shape.
            //
            // This is BROADER than the house-slot rule and is deliberately NOT
            // expressed through GetHouseSlotIDs. RECOURSE takes no house slot
            // at all - it mutates no CHouse and the extractor excludes it by
            // design - yet two RECOURSEs by two different liable payers, each
            // funded from its own coins and both valid at the tip, fail the
            // template on bad-bill-recourse-priors. Bill state is its own
            // exclusion domain; the slot guard and this guard partition the
            // space and neither subsumes the other.
            //
            // Chaining is not a legitimate pattern being broken here: the
            // dense nBillID is assigned only at connect, so unconfirmed bill
            // coins carry id 0 and a bill op spending one dies
            // bad-bill-input-id-mismatch (CheckTxInputs). Consensus,
            // not wallet convention, already forbids the only shape this could
            // have refused.
            //
            // ISSUE IS KEYED SEPARATELY AND MUST NEVER BE MEMCPY'd. It is the
            // one v11 payload that does not lead with nBillID: BillIssue leads
            // with the length-prefixed encrypted body, and no dense id exists
            // until the op connects. Reading bytes 0..4 of an ISSUE yields
            // attacker-chosen body bytes - it would miss the real collision AND
            // let a crafted body impersonate any live bill id, censoring every
            // op on that bill for one transaction fee.
            //
            // Two ISSUEs of the SAME body are their own failing pair, and a
            // remote one: BillIssueSigHash binds the body-derived id, the
            // amounts, the heights and the three pubkeys - but NOT the inputs -
            // so anyone who sees an ISSUE on the wire can re-wrap that identical
            // signed payload in a differently-funded transaction. ATMP resolves
            // fnHaveBillHash against CONFIRMED state only while ConnectBlock's
            // twin also scans the bills staged earlier in the block, so both are
            // admitted and the second dies bad-bill-duplicate. The attacker's
            // transaction never confirms, so the escrow is never actually
            // spent - the cost is holding the balance, not paying it. The fix
            // belongs HERE and not in fnHaveBillHash: that resolver's semantics
            // must keep mirroring ConnectBlock's, which reads the block's staged
            // bills and must never read the mempool.
            //
            // Both sides of the id compare are RAW payload reads. Comparing a
            // deserialized billResult.nBillID against a native memcpy of the
            // same little-endian field agrees only by accident of host
            // endianness, and a guard that silently stops matching restores the
            // failure with no test able to see it. The house arm below keys the
            // same way.
            // One lookup in the pool's identity index (PooledIdentityKeys: an ISSUE by its body, any other op by the
            // raw id bytes, the same function for both sides), never a scan that decodes every pooled ISSUE.
            std::vector<uint256> vIdKeys;
            PooledIdentityKeys(tx, vIdKeys);
            if (pool.HaveIdentityKey(vIdKeys)) {
                // A protective bill op (the op table's protect: the drawee's RETIRE, the holder's CLAIM, a RECOURSE,
                // and the house-held forms) is never refused because an op that yields the bill id (ENDORSE,
                // DISCOUNT) holds the guard: the holder yields, after the trim (IdGuardYield). Any other holder keeps
                // first-seen.
                if (!IdGuardYield(tx, pool.IdentityKeyHolders(vIdKeys), pool, setGuardYield))
                    return state.DoS(0, false, REJECT_DUPLICATE, "bill-op-in-mempool");
            }
        }

        // Settle ops (v16): contextual admission + the dual-slot guard.
        // The exchange takes BOTH houses' one-op-per-block slots, so it cannot
        // co-reside with ANY pooled house-slot-taking op touching either house
        // (ordered first in a template, either one fails the other inside
        // TestBlockValidity). Slot-KEYED (HouseStateConflictTxs over the
        // settle's houses), never enumerated. The mirror direction (incoming
        // slot-taker vs pooled settle) is guarded after the family blocks below;
        // cross-block staleness heals via the eviction sweep. A NET round takes
        // every participant's slot: the same guard over the whole set. A status
        // reader (a DEMAND, a pool CREATE) is no conflict.
        if (tx.nVersion == TRANSACTION_SETTLE_VERSION) {
            // Policy: at most MAX_SETTLE_NET_HOUSES_POLICY houses in a NET round, before any house is read.
            if (tx.nSettleOp == SETTLE_OP_NET) {
                SettleNet net;
                if (DecodeSettlePayload(tx.vchSettlePayload, net) && net.vHouseID.size() > MAX_SETTLE_NET_HOUSES_POLICY)
                    return state.DoS(0, false, REJECT_NONSTANDARD, "settle-net-too-many-houses", false,
                                     strprintf("%u houses, at most %u relayed", (unsigned)net.vHouseID.size(),
                                               (unsigned)MAX_SETTLE_NET_HOUSES_POLICY));
            }
            auto fnGetHouse = [](uint32_t nID, CHouse& house) { OpRead(OpReadKind::KEY, "fnGetHouse"); return phousetree->GetHouse(nID, house); };
            std::vector<CHouse> vSettleHouses;
            if (!CheckSettleTx(tx, state, GetSpendHeight(view), fnGetHouse, vSettleHouses, OpPath::ATMP))
                return MempoolRejectLog("%s: CheckSettleOperation: %s, %s", __func__, tx.GetHash().ToString(), FormatStateMessage(state));
            HouseStateKeys keysOurs;
            for (const CHouse& h : vSettleHouses)
                keysOurs.vSlot.push_back(h.nHouseID);
            // By index (HouseStateConflictTxs), not a walk of the pool.
            for (const uint256& hashConflict : pool.HouseStateConflictTxs(keysOurs.vSlot, keysOurs.nStatusReader)) {
                CTxMemPool::txiter mi = pool.mapTx.find(hashConflict);
                if (mi == pool.mapTx.end())
                    continue;
                // A settle round is non-protective, so it never displaces a pooled protective op, whatever it pays.
                if (IsHouseSlotProtective(mi->GetTx(), GetSpendHeight(view)) || !fnSlotYields(mi, "settle-house-op-in-mempool"))
                    return state.DoS(0, false, REJECT_DUPLICATE, "settle-house-op-in-mempool");
            }
        }

        // Member-list ops: contextual check against the confirmed records, and their own slot - one
        // pooled member op per house (consensus: one per house per block, which keeps the priors exact). They never
        // conflict with house, note or deposit ops (a member op must not keep a holder's exit out).
        if (tx.nVersion == TRANSACTION_HOUSE_VERSION && IsHouseMemberOp(tx.nHouseOp)) {
            auto fnGetHouse = [](uint32_t nID, CHouse& house) { OpRead(OpReadKind::KEY, "fnGetHouse"); return phousetree->GetHouse(nID, house); };
            auto fnGetMember = [](uint32_t nID, const uint160& key, CHouseMember& rec) { OpRead(OpReadKind::INDEX, "fnGetMember"); return phousetree->GetHouseMember(nID, key, rec); };
            auto fnGetCount = [](uint32_t nID) { OpRead(OpReadKind::INDEX, "fnGetCount"); return phousetree->GetHouseMemberCount(nID); };
            HouseMemberEffects eff;
            if (!CheckHouseMemberOperation(tx, state, GetSpendHeight(view), fnGetHouse, fnGetMember, fnGetCount, eff, OpPath::ATMP))
                return MempoolRejectLog("%s: CheckHouseMemberOperation: %s, %s", __func__, tx.GetHash().ToString(), FormatStateMessage(state));
            uint32_t nHouseIDNewLE = 0;
            nHouseIDNewLE = ReadLE32(tx.vchHousePayload.data());   // shape: the payload decoded, so >= 4 bytes
            // -memberopguard=0 (regtest only) lets a second one in, so a gate can show the block rule refuse it
            const bool fGuard = gArgs.GetBoolArg("-memberopguard", true);
            if (fGuard && !pool.MemberOpTxs(nHouseIDNewLE).empty())   // by index
                return state.DoS(0, false, REJECT_DUPLICATE, "house-member-op-in-mempool");
        }

        // D-2026-11-11-3: a rate op (POST, SETKEY) - checked against the CONFIRMED house record, as its
        // consensus check reads the parent block's (so its place in a block doesn't matter) - takes its own slot: one
        // pooled rate op per house, and never a conflict with the house's other ops. SETKEY beats POST: an
        // incoming SETKEY evicts a pooled POST free (fnRatePostYields, via fnSlotYields), an incoming POST is refused
        // while a SETKEY is pooled; the same kind goes by fee priority.
        else if (tx.nVersion == TRANSACTION_HOUSE_VERSION && IsHouseRateOp(tx.nHouseOp)) {
            auto fnGetHouse = [](uint32_t nID, CHouse& house) { OpRead(OpReadKind::KEY, "fnGetHouse"); return phousetree->GetHouse(nID, house); };
            auto fnHaveHouseHash = [](const uint256& hash) { OpRead(OpReadKind::INDEX, "fnHaveHouseHash"); return phousetree->HaveHouseHash(hash); };
            auto fnHaveClassID = [](const std::string& strClassID) { OpRead(OpReadKind::INDEX, "fnHaveClassID"); return phousetree->HaveClassID(strClassID); };
            auto fnGetProofCoin = fnTipCoinUncached;
            auto fnGetBlockHash = [](uint32_t, uint256&) { OpRead(OpReadKind::INDEX, "fnGetBlockHash"); return false; };   // a rate op reads no past block
            CHouse houseResult;
            if (!CheckHouseOperation(tx, state, GetSpendHeight(view), fnGetHouse, fnHaveHouseHash, fnHaveClassID, fnGetProofCoin, fnGetBlockHash, houseResult, OpPath::ATMP))
                return MempoolRejectLog("%s: CheckHouseOperation: %s, %s", __func__, tx.GetHash().ToString(), FormatStateMessage(state));
            // -rateopguard=0 (regtest only) lets a second one in, so a gate can show the block rule refuse it
            const bool fGuard = gArgs.GetBoolArg("-rateopguard", true);
            for (const uint256& hashRate : fGuard ? pool.RateOpTxs(nRateHouseIn) : std::vector<uint256>()) {
                CTxMemPool::txiter mi = pool.mapTx.find(hashRate);
                uint32_t nTheirs = 0;
                bool fTheirsSetKey = false;
                if (mi == pool.mapTx.end() || !HouseRateOpOf(mi->GetTx(), nTheirs, fTheirsSetKey) || nTheirs != nRateHouseIn)
                    continue;
                if (!fRateSetKeyIn && fTheirsSetKey)
                    return state.DoS(0, false, REJECT_DUPLICATE, "house-rate-setkey-in-mempool");
                if (!fnSlotYields(mi, "house-rate-op-in-mempool"))
                    return state.DoS(0, false, REJECT_DUPLICATE, "house-rate-op-in-mempool");
            }
        }

        // Contextual house checks. Consensus allows ONE house op per house per
        // block (so no op's verdict depends on another op of its house in the
        // block), and house ops other than RECLAIM spend no house-tagged coins,
        // so two ops for the same house could otherwise sit in the mempool
        // together and invalidate our own BMM template. The universal guard
        // below keeps one per house slot.
        else if (tx.nVersion == TRANSACTION_HOUSE_VERSION) {
            auto fnGetHouse = [](uint32_t nID, CHouse& house) { OpRead(OpReadKind::KEY, "fnGetHouse"); return phousetree->GetHouse(nID, house); };
            auto fnHaveHouseHash = [](const uint256& hash) { OpRead(OpReadKind::INDEX, "fnHaveHouseHash"); return phousetree->HaveHouseHash(hash); };
            auto fnHaveClassID = [](const std::string& strClassID) { OpRead(OpReadKind::INDEX, "fnHaveClassID"); return phousetree->HaveClassID(strClassID); };
            // ATTEST reserve proofs are checked against the CONFIRMED chain
            // state (pcoinsTip, parent-state semantics) - NOT the ATMP view,
            // whose backend is a dummy once inputs are cached, and NOT the
            // mempool, so a pending spend of a reserve coin cannot make the
            // attestation and the spend mutually exclusive in a template.
            auto fnGetProofCoin = fnTipCoinUncached;
            auto fnGetBlockHash = TipBlockHash;
            CHouse houseResult;
            if (!CheckHouseOperation(tx, state, GetSpendHeight(view), fnGetHouse, fnHaveHouseHash, fnHaveClassID, fnGetProofCoin, fnGetBlockHash, houseResult, OpPath::ATMP,
                                     &nPinnedPayouts))
                return MempoolRejectLog("%s: CheckHouseOperation: %s, %s", __func__, tx.GetHash().ToString(), FormatStateMessage(state));

            // An incoming house op's slot conflicts - every pooled op that takes its house's slot (house, note,
            // deposit, pool RETIRE, bill and settle ops) - are the universal guard's, below (HouseStateKeysConflict:
            // one list, so no family copy can drift); a status reader is no conflict. REGISTER x REGISTER was decided
            // before the fee floors (CheckHouseRegisterIdentityEarly).
        }

        // Contextual note checks. A note MINT/REDEEM changes house state, so -
        // like a house op - two of them for the same house cannot co-reside in
        // the mempool (they would fail our own BMM template at the one-op rule)
        // and one cannot co-reside with a governance op for that house. TRANSFER
        // changes no house state and is unrestricted.
        if (tx.nVersion == TRANSACTION_NOTE_VERSION) {
            uint64_t nNoteUnitsIn = 0;
            for (const CTxIn& in : tx.vin) {
                const Coin& coin = view.AccessCoin(in.prevout);
                if (coin.fNote)
                    nNoteUnitsIn += coin.nNoteUnits;
            }
            auto fnGetHouse = [](uint32_t nID, CHouse& house) { OpRead(OpReadKind::KEY, "fnGetHouse"); return phousetree->GetHouse(nID, house); };
            // CLAIM escrow/pot lookups resolve against the CONFIRMED chain
            // (escrow coins cannot chain unconfirmed - the one-op-per-house
            // guard blocks a second same-house claim while one is pending).
            auto fnGetCoin = fnTipCoinUncached;
            // Reserve-proof recency challenge resolves against the active chain
            // (the MINT liveness gate reuses the ATTEST proof primitive).
            auto fnGetBlockHash = TipBlockHash;
            CHouse houseResult;
            bool fHouseChanged = false;
            // At ATMP the note-input resolver is already CONFIRMED-state (pcoinsTip),
            // which is exactly the parent-state the reserve proof needs, so it doubles
            // as fnGetProofCoin here (a mempool spend of a reserve coin does not evict
            // the mint - it can still ride the next block).
            // At most one pooled swap op per hash lock. SWAP_DONE and SWAP_EXPIRE take no house slot, and a SWAP's
            // lock is unique chain-wide across houses, so without this any number of copies, each on its own coin,
            // would pass the pool while a block can hold only one: the template would drop them one per try and, past
            // MAX_TEMPLATE_EVICTIONS, build blocks from no pool txs, an inclusion halt at no cost (re-sending the
            // dropped copies would keep every block empty). Checked before any contextual work: one lookup in the
            // pool's hash-lock index (CTxMemPool::HaveSwapLock), not a scan.
            if (IsNoteSwapOp(tx.nNoteOp)) {
                uint256 hashMine;
                if (!NoteSwapOpHashLock(tx, hashMine))
                    return state.DoS(100, false, REJECT_INVALID, "bad-note-swap-payload");
                if (pool.HaveSwapLock(hashMine)) {
                    // A protective swap op (the op table's protect: the holder's PROTEST, the house's PAY, a failed
                    // house's CLAIM) is never refused because the lock is held by an EXPIRE, which only fixes the bid:
                    // the EXPIRE yields, after the trim (IdGuardYield). Any other holder keeps first-seen.
                    if (!IdGuardYield(tx, pool.SwapLockHolders(hashMine), pool, setGuardYield))
                        return state.DoS(0, false, REJECT_DUPLICATE, "swap-op-pending");
                }
            }
            if (tx.nNoteOp == NOTE_OP_CLAIM_REGISTER) {
                // A failed-house claim registration (D-2026-12-24-4) takes no house slot; two pooled ones can't share
                // a burned coin (the inputs conflict). Its notes may come from a pooled parent, so they resolve on the
                // mempool view; the house is the confirmed one, as in a block.
                auto fnInputCoin = [&](const COutPoint& out, Coin& coin) {
                    OpReadCoin(out, "fnInputCoin");
                    const Coin& c = view.AccessCoin(out);
                    if (c.IsSpent())
                        return false;
                    coin = c;
                    return true;
                };
                TokenEffects eff;   // the mempool records nothing
                if (!CheckFailedClaimRegister(tx, state, GetSpendHeight(view), fnGetHouse, fnInputCoin, eff, OpPath::ATMP, false))
                    return MempoolRejectLog("%s: CheckFailedClaimRegister: %s, %s", __func__, tx.GetHash().ToString(), FormatStateMessage(state));
            } else if (tx.nNoteOp == NOTE_OP_CLAIM_COLLECT) {
                // A failed-house COLLECT (D-2026-12-24-4): a slot op on the confirmed house and escrow, reading the
                // confirmed claim records, as in a block. It reports the outputs it pins for the dust rule below.
                TokenEffects eff;   // the mempool records nothing
                if (!CheckFailedClaimCollect(tx, state, GetSpendHeight(view), fnGetHouse, fnGetCoin, ConfirmedFailedClaim,
                        eff, houseResult, fHouseChanged, OpPath::ATMP, &nPinnedPayouts))
                    return MempoolRejectLog("%s: CheckFailedClaimCollect: %s, %s", __func__, tx.GetHash().ToString(), FormatStateMessage(state));
            } else if (IsTokenClaimOp(tx.nNoteOp)) {
                // A token CLAIM takes no house slot, so two pooled claims must not share a token (Y): the
                // second would make a block that holds both invalid. Checked before the claim's contextual checks;
                // the incomer's own TokenClaimYs is curve work (one hash-to-curve per entry, bounded by its size), and
                // the pooled claims' tokens are one lookup each in the identity index, never re-hashed.
                std::vector<CPubKey> vClaimY;
                if (tx.nNoteOp == NOTE_OP_TOKEN_CLAIM) {
                    // The cheap checks first (the house, its claim window, duplicate secrets by bytes), then each
                    // secret hashed to the curve ONCE, within a budget of 2 x entries + 32 tries for the whole tx, at
                    // most 32 entries (a secret can be ground to need many tries, and each try is a point parse).
                    // Over budget is DoS 0: an honest claim from another wallet may need more, and its holder splits
                    // it.
                    // The Ys go to CheckTokenOperation, which doesn't hash again.
                    NoteTokenClaim claimIn;
                    if (!DecodeNotePayload(tx.vchNotePayload, claimIn))
                        return state.DoS(100, false, REJECT_INVALID, "bad-token-claim-payload");
                    CHouse houseClaim;
                    const int nClaimHeight = GetSpendHeight(view);
                    if (!fnGetHouse(claimIn.nHouseID, houseClaim))
                        return state.DoS(0, false, REJECT_INVALID, "bad-note-unknown-house");
                    const HouseClock clockClaim = DeriveHouseClock(houseClaim, nClaimHeight);
                    if (clockClaim.E().ValueOr(DEADLINE_IF_UNKNOWN) == 0)
                        return state.DoS(0, false, REJECT_INVALID, "bad-token-claim-not-insolvent");
                    if (!HouseTokenClaimOpen(clockClaim).ValueOr(true))
                        return state.DoS(0, false, REJECT_INVALID, "bad-token-claim-window-closed");
                    if (claimIn.vEntry.size() > MAX_TOKEN_CLAIM_ENTRIES_RELAY)   // 32 entries relayed
                        return state.DoS(0, false, REJECT_NONSTANDARD, "token-claim-too-many-entries", false,
                                         strprintf("%u entries, at most %u relayed: split the claim", (unsigned)claimIn.vEntry.size(),
                                                   (unsigned)MAX_TOKEN_CLAIM_ENTRIES_RELAY));
                    std::set<std::vector<unsigned char>> setSecret;
                    for (const TokenClaimEntry& e : claimIn.vEntry) {
                        if (!setSecret.insert(e.vchSecret).second)
                            return state.DoS(0, false, REJECT_INVALID, "bad-token-claim-duplicate");
                    }
                    const uint32_t nBudget = TokenClaimRelayTryBudget(claimIn.vEntry.size());
                    uint32_t nTriesLeft = nBudget;
                    std::set<uint256> setMine;
                    vClaimY.resize(claimIn.vEntry.size());
                    for (size_t i = 0; i < claimIn.vEntry.size(); i++) {
                        if (!CashuHashToCurveBudget(claimIn.vEntry[i].vchSecret, vClaimY[i], nTriesLeft))
                            return state.DoS(0, false, REJECT_NONSTANDARD, "token-claim-try-budget", false,
                                             strprintf("the secrets need more than %u hash-to-curve tries; claim fewer tokens per transaction", nBudget));
                        setMine.insert(TokenYID(vClaimY[i]));
                    }
                    if (TokenClaimYsPooled(pool, claimIn.nHouseID, setMine))   // the wallet's test too
                        return state.DoS(0, false, REJECT_DUPLICATE, "token-claim-pending");
                }
                TokenEffects eff;   // the mempool records nothing
                TokenKeysetMemo keysets;
                if (!CheckTokenOperation(tx, state, GetSpendHeight(view), fnGetHouse, fnGetCoin, ConfirmedTokenView(),
                        eff, houseResult, fHouseChanged, OpPath::ATMP, vClaimY.empty() ? nullptr : &vClaimY, &keysets,
                        &nPinnedPayouts))
                    return MempoolRejectLog("%s: CheckTokenOperation: %s, %s", __func__, tx.GetHash().ToString(), FormatStateMessage(state));
                vClaimYPooled = std::move(vClaimY);   // remembered once the pool keeps the claim (MP5-2)
                hashKeysetsPooled = keysets.hashRead;
                // The token slots for a POST, after its posting signature (the keys are payload work).
                if (tx.nNoteOp == NOTE_OP_TOKEN_POST) {
                    std::vector<uint256> vSlotKeys;
                    TokenSlotKeys(tx, vSlotKeys);
                    // A POST isn't protective, so it stays first-seen; it goes through the guards' one path.
                    if (!vSlotKeys.empty() && gArgs.GetBoolArg("-tokenslotguard", true) && pool.HaveIdentityKey(vSlotKeys) &&
                            !IdGuardYield(tx, pool.IdentityKeyHolders(vSlotKeys), pool, setGuardYield))
                        return state.DoS(0, false, REJECT_DUPLICATE, "token-slot-pending", false,
                                         "a pooled transaction already takes this token's slot (an issued or spent "
                                         "mark); try again after the next block");
                }
            } else if (!CheckNoteOperation(tx, state, GetSpendHeight(view), nNoteUnitsIn, fnGetHouse, fnGetCoin, fnGetCoin, fnGetBlockHash, houseResult, fHouseChanged, OpPath::ATMP))
                return MempoolRejectLog("%s: CheckNoteOperation: %s, %s", __func__, tx.GetHash().ToString(), FormatStateMessage(state));

            // A note op that changes its house (fHouseChanged: the GetHouseSlotIDs note list, the consensus one-op
            // set) meets every pooled op taking that house's slot in the universal guard below. A DEMAND
            // (status-dependent, GetHouseStatusReaderID) conflicts with nothing: it reads the house as of the block's
            // start.
        }

        // Contextual deposit checks. An ORIGINATE/WITHDRAW/CLAIM
        // changes house state (the D accounting), so - like a note MINT - two for
        // the same house cannot co-reside in the mempool (they would fail our own
        // BMM template at the one-op rule), and one cannot co-reside with a
        // governance or note-mint op for that house. TRANSFER changes nothing.
        if (tx.nVersion == TRANSACTION_DEPOSIT_VERSION) {
            auto fnGetHouse = [](uint32_t nID, CHouse& house) { OpRead(OpReadKind::KEY, "fnGetHouse"); return phousetree->GetHouse(nID, house); };
            auto fnGetCoin = fnTipCoinUncached;
            CHouse houseResult;
            bool fHouseChanged = false;
            if (tx.nDepositOp == DEPOSIT_OP_CLAIM_REGISTER) {
                // A failed-house claim registration (D-2026-12-24-4): no house slot, the confirmed house, the receipt
                // on the mempool view (as the note form).
                auto fnInputCoin = [&](const COutPoint& out, Coin& coin) {
                    OpReadCoin(out, "fnInputCoin");
                    const Coin& c = view.AccessCoin(out);
                    if (c.IsSpent())
                        return false;
                    coin = c;
                    return true;
                };
                TokenEffects eff;   // the mempool records nothing
                if (!CheckFailedClaimRegister(tx, state, GetSpendHeight(view), fnGetHouse, fnInputCoin, eff, OpPath::ATMP, false))
                    return MempoolRejectLog("%s: CheckFailedClaimRegister: %s, %s", __func__, tx.GetHash().ToString(), FormatStateMessage(state));
            } else if (!CheckDepositOperation(tx, state, GetSpendHeight(view), fnGetHouse, fnGetCoin, houseResult, fHouseChanged, OpPath::ATMP))
                return MempoolRejectLog("%s: CheckDepositOperation: %s, %s", __func__, tx.GetHash().ToString(), FormatStateMessage(state));

            // An ORIGINATE / WITHDRAW / CLAIM / PROTEST / DISCHARGE (house-changing) meets every pooled op taking its
            // house's slot in the universal guard below; a deposit DEMAND (status-dependent) conflicts with nothing.
        }

        // Contextual pool checks. EVERY pool op moves pool state
        // and binds the pool's priors, so two ops for the same pool cannot
        // co-reside (the loser fails priors INSIDE the template, which then
        // drops it; the eviction sweep heals post-connect staleness, this guard
        // prevents same-template collisions). A RETIRE (house-changing) also
        // meets every pooled op taking its house's slot in the universal guard
        // below (HouseStateKeysConflict); a CREATE (status-dependent, as a
        // DEMAND) conflicts with no house op.
        if (tx.nVersion == TRANSACTION_POOL_VERSION) {
            auto fnGetPool = [](uint32_t nID, CPool& pool) { OpRead(OpReadKind::INDEX, "fnGetPool"); return ppooltree->GetPool(nID, pool); };
            auto fnGetHouse = [](uint32_t nID, CHouse& house) { OpRead(OpReadKind::KEY, "fnGetHouse"); return phousetree->GetHouse(nID, house); };
            CPool poolResult;
            CHouse houseResult;
            bool fHouseChanged = false, fPoolRetired = false;
            if (!CheckPoolOperation(tx, state, GetSpendHeight(view), fnGetPool, fnGetHouse,
                    poolResult, houseResult, fHouseChanged, fPoolRetired, OpPath::ATMP))
                return MempoolRejectLog("%s: CheckPoolOperation: %s, %s", __func__, tx.GetHash().ToString(), FormatStateMessage(state));

            const uint32_t nPoolTouched = poolResult.nPoolID;
            for (const uint256& hashPoolOp : pool.PoolOpTxs(nPoolTouched)) {   // by index
                CTxMemPool::txiter mi = pool.mapTx.find(hashPoolOp);
                if (mi == pool.mapTx.end())
                    continue;
                const CTransaction& mtx = mi->GetTx();
                if (mtx.nVersion == TRANSACTION_POOL_VERSION && mtx.vchPoolPayload.size() >= 4) {
                    uint32_t nTheirs = 0;
                    nTheirs = ReadLE32(mtx.vchPoolPayload.data()); // nPoolID leads every pool payload
                    // A RETIRE takes its house's slot, so RETIRE vs any op on its pool goes by fee (the
                    // house can't re-RETIRE every block to keep LPs' REMOVE out); ADD/REMOVE/SWAP among themselves
                    // stay first-seen (no one pays to jump someone's trade).
                    const bool fEitherRetire = tx.nPoolOp == POOL_OP_RETIRE || mtx.nPoolOp == POOL_OP_RETIRE;
                    if (nTheirs == nPoolTouched && !(fEitherRetire && fnSlotYields(mi, "pool-op-in-mempool")))
                        return state.DoS(0, false, REJECT_DUPLICATE, "pool-op-in-mempool");
                }
            }
        }

        // (setInPrevouts is hoisted above the bill checks, with the rate-POST yield.)

        // THE UNIVERSAL HOUSE-SLOT MIRROR GUARD, slot-keyed on BOTH sides
        // (GetHouseSlotSet): the INCOMING tx takes a house slot and the mempool
        // holds ANY op taking that same house's slot - the two cannot ride one
        // block, so one gives way: a protective incomer displaces a
        // non-protective holder for free, a non-protective incomer never
        // displaces a pooled protective op, and like against like goes by fee
        // (the BIP125 checks below). Every block between the v11 section and
        // here is version-gated, so a v11 incomer reaches this point untouched.
        //
        // (What stays outside this guard is not about house state: REGISTER x
        // REGISTER and the member-op slot (house section), one op per pool (pool
        // section), the per-bill guard and the rate slot.)
        //
        // An ATTEST displaces nothing for free. A counterparty parking an op to block the house's ATTEST is met by fee
        // priority (the ATTEST outbids the parked op, and holding the slot costs its holder every block), except a
        // pooled PROTECTIVE op (a holder's or the waterfall's), which no fee displaces (below). That is the accepted
        // design: a protective op holds the slot for one block, protective ops are bounded by real obligations (each
        // needs a claim to protect: a protest a lapse, a claim a failed house; a discharge counts only when the house
        // authorised it, since a holder can make its own 1 mg demands), and a house has weeks of slack (a missed
        // attestation doesn't stress an open house; a suspended one's silence clock starts two cadences after its last
        // attestation and runs nDeferSilenceWindow, ~4 weeks). A free displacement would be the same hole in reverse (a
        // house ATTESTing every block would evict holders' v11 bond claims, HCLAIM_ESCROW and HRETIRE_ESCROW, for
        // nothing). A house's ATTEST that displaces must fund its fee from a CONFIRMED coin (BIP125 rule 2), and its
        // reserve-proof coins can't pay it.
        //
        // This is the ONLY house-slot scan for a single-house incomer, so no family keeps its own copy of the slot
        // list to drift; one helper decides (HouseStateKeysConflict over GetHouseSlotSet): an incomer that takes a
        // house's slot meets every pooled op taking that slot. A status reader (a note or deposit DEMAND, a pool
        // CREATE) conflicts with nothing: it reads the house as of the block's start.
        {
            const HouseStateKeys keysIn = GetHouseStateKeys(tx);
            if (tx.nVersion != TRANSACTION_SETTLE_VERSION && keysIn.Any()) {
                // A protective incomer takes priority over a non-protective holder whatever the fees (a free yield,
                // evicted after the add and the trim like the other guard yields, so a refused incomer evicts nothing;
                // the fee floor still applies), and a non-protective incomer never displaces a pooled protective op.
                // Like against like: fee priority.
                const int nSlotHeight = GetSpendHeight(view);
                const bool fInProtective = !keysIn.vSlot.empty() && IsHouseSlotProtective(tx, nSlotHeight);
                // No pool walk: the conflicting pooled txs by index; the check below is the same.
                for (const uint256& hashConflict : pool.HouseStateConflictTxs(keysIn.vSlot, keysIn.nStatusReader)) {
                    CTxMemPool::txiter mi = pool.mapTx.find(hashConflict);
                    if (mi == pool.mapTx.end())
                        continue;
                    const CTransaction& mtx = mi->GetTx();
                    if (HouseStateKeysConflict(keysIn, GetHouseStateKeys(mtx))) {
                        const bool fTheirsProtective = IsHouseSlotProtective(mtx, nSlotHeight);
                        if (fInProtective && !fTheirsProtective) {
                            // Never an op the incomer spends (evicting its unconfirmed parent aborts the node).
                            if (SpendsPooledOrDescendant(setInPrevouts, pool, mi))
                                return state.DoS(0, false, REJECT_DUPLICATE, "house-slot-op-in-mempool");
                            setGuardYield.insert(mtx.GetHash());
                            continue;
                        }
                        if (!fInProtective && fTheirsProtective)
                            return state.DoS(0, false, REJECT_DUPLICATE, "house-slot-op-in-mempool", false,
                                             "a pooled protective op (a holder's or the waterfall's) holds this house's "
                                             "slot; no fee displaces it: retry after the next block");
                        // Never an op the incomer spends (fnSlotYields checks SpendsPooledOrDescendant: evicting the
                        // incomer's unconfirmed parent aborts the node in CheckInputsFromMempoolAndCache).
                        if (fnSlotYields(mi, mtx.nVersion == TRANSACTION_SETTLE_VERSION ?
                                                  "house-op-settle-in-mempool" : "house-slot-op-in-mempool"))
                            ;   // the free POST yield, or fee priority (settled by the BIP125 checks below)
                        else if (mtx.nVersion == TRANSACTION_SETTLE_VERSION)
                            return state.DoS(0, false, REJECT_DUPLICATE, "house-op-settle-in-mempool");
                        else
                            return state.DoS(0, false, REJECT_DUPLICATE, "house-slot-op-in-mempool");
                    }
                }
            }
        }

        // (AreInputsStandard, IsWitnessStandard and the sigop and weight bounds run before the early script check)

        // A check above read a damaged record (a past clock record missing...): refuse, without a ban, before inserting.
        TestDamagePoint("mempool", chainActive.Height() + 1);
        if (DamageScope::PeekDamaged())
            return state.DoS(0, false, REJECT_INVALID, "bad-clock-record-missing");

        // nModifiedFees includes any fee deltas from PrioritiseTransaction
        CAmount nModifiedFees = nFees;
        pool.ApplyDelta(hash, nModifiedFees);

        // Keep track of transactions that spend a coinbase, which we re-scan
        // during reorgs to ensure COINBASE_MATURITY is still met.
        bool fSpendsCoinbase = false;
        for (const CTxIn &txin : tx.vin) {
            const Coin &coin = view.AccessCoin(txin.prevout);
            if (coin.IsCoinBase()) {
                fSpendsCoinbase = true;
                break;
            }
        }

        // Keep track of transactions that have a withdrawal refund request script
        bool fRefund = false;
        uint256 id;
        for (const CTxOut& o : tx.vout) {
            std::vector<unsigned char> vchSig;
            if (o.scriptPubKey.IsWithdrawalRefundRequest(id, vchSig))
                fRefund = true;
        }

        CTxMemPoolEntry entry(ptx, nFees, nAcceptTime, chainActive.Height(),
                              fSpendsCoinbase, fRefund, id, nSigOpsCost, lp);
        entry.SetLegacySigOps(nLegacySigOps);
        entry.SetCheckUnits(nCheckUnits);
        unsigned int nSize = entry.GetTxSize();

        CAmount mempoolRejectFee = pool.GetMinFee(MaxMempoolBytes()).GetFee(nSize);
        if (!bypass_limits && mempoolRejectFee > 0 && nModifiedFees < mempoolRejectFee) {
            return state.DoS(0, false, REJECT_INSUFFICIENTFEE, "mempool min fee not met", false, strprintf("%d < %d", nModifiedFees, mempoolRejectFee));
        }

        // No transactions are allowed below minRelayTxFee except from disconnected blocks
        if (!bypass_limits && nModifiedFees < ::minRelayTxFee.GetFee(nSize)) {
            return state.DoS(0, false, REJECT_INSUFFICIENTFEE, "min relay fee not met");
        }

        // FreeBank family outputs and dust, once the inputs exist, and after the fee checks, so a tx that pays nothing
        // can't buy the tag step's cost (~6 ms at MAX_STANDARD_FREEBANK_OUTPUTS) per try.
        {
            std::string strReason;
            if (fRequireStandard && !AreFreeBankOutputsStandard(tx, strReason, nPinnedPayouts))
                return state.DoS(0, false, REJECT_NONSTANDARD, strReason);
        }
        // The family rules decided from the bytes (the stray-output rule), from the switch. Consensus, so not under
        // fRequireStandard, and reached with bypass_limits too (a reorg's re-adds meet it). After every checker and the
        // fee floors, as the tag step above: a probe pays its own op's checks before it can reach the tag pass. Score 0,
        // as every switch rule's in the mempool.
        {
            std::string strReason;
            const int nSpendHeight = GetSpendHeight(view);
            if (!CheckSwitchByteRules(tx, nSpendHeight, strReason))
                return state.DoS(0, false, REJECT_INVALID, strReason);
            // Below a set switch, the verdict at it, for the crossing arm: one bit per entry, so the crossing reads
            // the pool's bits instead of re-running the rules over a full pool (a tag pass per family tx). The OP_TRUE
            // scriptSig rule's verdict too, for a tx of any version: it reads only the tx and the scripts its outpoints
            // fix, so its answer below the switch is its answer at it.
            const int nSwitch = chainparams.GetConsensus().nFamilyRuleHeight;
            if (!FamilyRulesOn(nSpendHeight) && nSwitch != Consensus::FAMILY_RULE_HEIGHT_NEVER) {
                std::string strAtSwitch;
                entry.SetFailsAtFamilySwitch(!CheckSwitchByteRules(tx, nSwitch, strAtSwitch) ||
                                             !FamilyOpTrueScriptSigsEmpty(tx, view));
            }
        }

        if (nAbsurdFee && nFees > nAbsurdFee)
            return state.Invalid(false,
                REJECT_HIGHFEE, "absurdly-high-fee",
                strprintf("%d > %d", nFees, nAbsurdFee));

        // Calculate in-mempool ancestors, up to a limit.
        CTxMemPool::setEntries setAncestors;
        size_t nLimitAncestors = gArgs.GetArg("-limitancestorcount", DEFAULT_ANCESTOR_LIMIT);
        size_t nLimitAncestorSize = gArgs.GetArg("-limitancestorsize", DEFAULT_ANCESTOR_SIZE_LIMIT)*1000;
        size_t nLimitDescendants = gArgs.GetArg("-limitdescendantcount", DEFAULT_DESCENDANT_LIMIT);
        size_t nLimitDescendantSize = gArgs.GetArg("-limitdescendantsize", DEFAULT_DESCENDANT_SIZE_LIMIT)*1000;
        std::string errString;
        if (!pool.CalculateMemPoolAncestors(entry, setAncestors, nLimitAncestors, nLimitAncestorSize, nLimitDescendants, nLimitDescendantSize, errString)) {
            return state.DoS(0, false, REJECT_NONSTANDARD, "too-long-mempool-chain", false, errString);
        }

        // An incomer that would displace a rate POST must not hang off a
        // replaceable parent either - replacing
        // that parent later evicts the incomer too, so the POST would be gone
        // for replacement fees. Refused, not admitted beside the POST: two
        // pooled ops on one house slot is the state the guards exist to stop.
        // Before any removal, so a refused incomer evicts nothing.
        // MP1-4: the same for every free yield (a guard's holder to a protective op, a MERGE at its escrow inputs) and
        // for a replaceable incomer itself: its author could evict the house's op for nothing, BIP125-replace the
        // incomer away, and repeat.
        // SEC-12-10-4: and no in-pool parent at all, replaceable or not: a parent that can itself be evicted for free
        // (another yield: a non-protective slot op of the author's own house, guard-evicted by the author's protective
        // op) takes the incomer with it, and the displaced op is gone for nothing. As BIP125 rule 2 asks of a paid
        // displacement; honest wallets fund these ops from confirmed coins (DropUnconfirmedIfSlotHeld,
        // DropUnconfirmedIfFreeYield).
        if (!setRatePostYield.empty() || !setGuardYield.empty() || !setMergeInputYield.empty()) {
            const char* pszFreeYield = !setRatePostYield.empty() ? "house-slot-op-in-mempool" : "free-yield-incomer-replaceable";
            if (SignalsOptInRBF(tx))
                return state.DoS(0, false, REJECT_DUPLICATE, pszFreeYield, false,
                                 "an op that takes a free yield must not signal replaceability");
            if (!setAncestors.empty())
                return state.DoS(0, false, REJECT_DUPLICATE, pszFreeYield, false,
                                 "an op that takes a free yield must not spend unconfirmed coins");
        }
        // MP6-1: and a PAID slot displacement has no in-pool parent either. BIP125 rule 2 below admits an unconfirmed
        // input whose tx is a conflict's parent, and that parent can be one its author evicts for free (their own
        // house's rate POST, guard-evicted by a SETKEY): it takes the incomer with it, so the displaced op is gone and
        // the incomer's fee is never paid. Honest wallets fund a displacing op from confirmed coins
        // (DropUnconfirmedIfSlotHeld).
        if (!setSlotConflicts.empty() && !setAncestors.empty())
            return state.DoS(0, false, REJECT_DUPLICATE, strSlotReason, false,
                             "an op that displaces a house-slot op must not spend unconfirmed coins");

        // The slot conflicts join the BIP125 checks below as if they were input conflicts (fee, feerate, count, no new
        // unconfirmed inputs), skipping the opt-out test on purpose (it runs only in the input loop above).
        // setInputConflicts keeps the real double-spends: only they leave before addUnchecked, since two spends of one
        // coin can't share the pool; the slot conflicts leave after the trim. A rate POST an incoming SETKEY displaces
        // for free stays out of the fee sum. fSlotOnly: refusals then carry the guard's own reason.
        const std::set<uint256> setInputConflicts = setConflicts;
        for (const uint256& hashSlot : setSlotConflicts) {
            if (!setRatePostYield.count(hashSlot))
                setConflicts.insert(hashSlot);
        }
        const bool fSlotOnly = setInputConflicts.empty() && !setConflicts.empty();
        auto fnReplReason = [&](const std::string& strCore) { return fSlotOnly ? strSlotReason : strCore; };

        // A transaction that spends outputs that would be replaced by it is invalid. Now
        // that we have the set of all ancestors we can detect this
        // pathological case by making sure setConflicts and setAncestors don't
        // intersect.
        for (CTxMemPool::txiter ancestorIt : setAncestors)
        {
            const uint256 &hashAncestor = ancestorIt->GetTx().GetHash();
            if (setConflicts.count(hashAncestor))
            {
                return state.DoS(10, false,
                                 REJECT_INVALID, "bad-txns-spends-conflicting-tx", false,
                                 strprintf("%s spends conflicting transaction %s",
                                           hash.ToString(),
                                           hashAncestor.ToString()));
            }
        }

        // Check if it's economically rational to mine this transaction rather
        // than the ones it replaces.
        CAmount nConflictingFees = 0;
        size_t nConflictingSize = 0;
        uint64_t nConflictingCount = 0;
        CTxMemPool::setEntries allConflicting;

        // If we don't hold the lock allConflicting might be incomplete; the
        // subsequent RemoveStaged() and addUnchecked() calls don't guarantee
        // mempool consistency for us.
        const bool fReplacementTransaction = setConflicts.size();
        if (fReplacementTransaction)
        {
            CFeeRate newFeeRate(nModifiedFees, nSize);
            std::set<uint256> setConflictsParents;
            const int maxDescendantsToVisit = 100;
            CTxMemPool::setEntries setIterConflicting;
            for (const uint256 &hashConflicting : setConflicts)
            {
                CTxMemPool::txiter mi = pool.mapTx.find(hashConflicting);
                if (mi == pool.mapTx.end())
                    continue;

                // Save these to avoid repeated lookups
                setIterConflicting.insert(mi);

                // Don't allow the replacement to reduce the feerate of the
                // mempool.
                //
                // We usually don't want to accept replacements with lower
                // feerates than what they replaced as that would lower the
                // feerate of the next block. Requiring that the feerate always
                // be increased is also an easy-to-reason about way to prevent
                // DoS attacks via replacements.
                //
                // The mining code doesn't (currently) take children into
                // account (CPFP) so we only consider the feerates of
                // transactions being directly replaced, not their indirect
                // descendants. While that does mean high feerate children are
                // ignored when deciding whether or not to replace, we do
                // require the replacement to pay more overall fees too,
                // mitigating most cases.
                CFeeRate oldFeeRate(mi->GetModifiedFee(), mi->GetTxSize());
                if (newFeeRate <= oldFeeRate)
                {
                    return state.DoS(0, false,
                            REJECT_INSUFFICIENTFEE, fnReplReason("insufficient fee"), false,
                            strprintf("rejecting replacement %s; new feerate %s <= old feerate %s",
                                  hash.ToString(),
                                  newFeeRate.ToString(),
                                  oldFeeRate.ToString()));
                }

                for (const CTxIn &txin : mi->GetTx().vin)
                {
                    setConflictsParents.insert(txin.prevout.hash);
                }

                nConflictingCount += mi->GetCountWithDescendants();
            }
            // This potentially overestimates the number of actual descendants
            // but we just want to be conservative to avoid doing too much
            // work.
            if (nConflictingCount <= maxDescendantsToVisit) {
                // If not too many to replace, then calculate the set of
                // transactions that would have to be evicted
                for (CTxMemPool::txiter it : setIterConflicting) {
                    pool.CalculateDescendants(it, allConflicting);
                }
                for (CTxMemPool::txiter it : allConflicting) {
                    nConflictingFees += it->GetModifiedFee();
                    nConflictingSize += it->GetTxSize();
                }
            } else {
                return state.DoS(0, false,
                        REJECT_NONSTANDARD, fnReplReason("too many potential replacements"), false,
                        strprintf("rejecting replacement %s; too many potential replacements (%d > %d)\n",
                            hash.ToString(),
                            nConflictingCount,
                            maxDescendantsToVisit));
            }

            for (unsigned int j = 0; j < tx.vin.size(); j++)
            {
                // We don't want to accept replacements that require low
                // feerate junk to be mined first. Ideally we'd keep track of
                // the ancestor feerates and make the decision based on that,
                // but for now requiring all new inputs to be confirmed works.
                if (!setConflictsParents.count(tx.vin[j].prevout.hash))
                {
                    // Rather than check the UTXO set - potentially expensive -
                    // it's cheaper to just check if the new input refers to a
                    // tx that's in the mempool.
                    if (pool.mapTx.find(tx.vin[j].prevout.hash) != pool.mapTx.end())
                        return state.DoS(0, false,
                                         REJECT_NONSTANDARD, fnReplReason("replacement-adds-unconfirmed"), false,
                                         strprintf("replacement %s adds unconfirmed input, idx %d",
                                                  hash.ToString(), j));
                }
            }

            // The replacement must pay greater fees than the transactions it
            // replaces - if we did the bandwidth used by those conflicting
            // transactions would not be paid for.
            if (nModifiedFees < nConflictingFees)
            {
                return state.DoS(0, false,
                                 REJECT_INSUFFICIENTFEE, fnReplReason("insufficient fee"), false,
                                 strprintf("rejecting replacement %s, less fees than conflicting txs; %s < %s",
                                          hash.ToString(), FormatMoney(nModifiedFees), FormatMoney(nConflictingFees)));
            }

            // Finally in addition to paying more fees than the conflicts the
            // new transaction must pay for its own bandwidth.
            CAmount nDeltaFees = nModifiedFees - nConflictingFees;
            if (nDeltaFees < ::incrementalRelayFee.GetFee(nSize))
            {
                return state.DoS(0, false,
                        REJECT_INSUFFICIENTFEE, fnReplReason("insufficient fee"), false,
                        strprintf("rejecting replacement %s, not enough additional fees to relay; %s < %s",
                              hash.ToString(),
                              FormatMoney(nDeltaFees),
                              FormatMoney(::incrementalRelayFee.GetFee(nSize))));
            }
        }

        unsigned int scriptVerifyFlags = STANDARD_SCRIPT_VERIFY_FLAGS;
        if (!chainparams.RequireStandard()) {
            scriptVerifyFlags = gArgs.GetArg("-promiscuousmempoolflags", scriptVerifyFlags);
        }

        // Check against previous transactions
        // This is done last to help prevent CPU exhaustion denial-of-service attacks.
        PrecomputedTransactionData txdata(tx);
        if (!CheckInputs(tx, state, view, true, scriptVerifyFlags, true, false, txdata)) {
            // SEC-12-09-1 (Core #33105): decided from the spent outputs, without running the scripts twice more
            if (!tx.HasWitness() && SpendsWitnessProgram(tx, view)) {
                // Only the witness may be missing, so the transaction itself may be fine.
                state.SetCorruptionPossible();
            }
            return false; // state filled in by CheckInputs
        }

        // Check again against the current block tip's script verification
        // flags to cache our script execution flags. This is, of course,
        // useless if the next block has different script flags from the
        // previous one, but because the cache tracks script flags for us it
        // will auto-invalidate and we'll just have a few blocks of extra
        // misses on soft-fork activation.
        //
        // This is also useful in case of bugs in the standard flags that cause
        // transactions to pass as valid when they're actually invalid. For
        // instance the STRICTENC flag was incorrectly allowing certain
        // CHECKSIG NOT scripts to pass, even though they were invalid.
        //
        // There is a similar check in CreateNewBlock() to prevent creating
        // invalid blocks (using TestBlockValidity), however allowing such
        // transactions into the mempool can be exploited as a DoS attack.
        unsigned int currentBlockScriptVerifyFlags = GetBlockScriptFlags(chainActive.Tip(), Params().GetConsensus());
        // The credit binding is a flag day, not a soft fork: a bound signature fails without it. The gate above
        // admits credit transactions only once the NEXT block binds, so check against that.
        if (Params().GetConsensus().CreditBindingActive(chainActive.Height() + 1))
            currentBlockScriptVerifyFlags |= SCRIPT_VERIFY_CREDIT_BINDING;
        if (!CheckInputsFromMempoolAndCache(tx, state, view, pool, currentBlockScriptVerifyFlags, true, txdata))
        {
            // If we're using promiscuousmempoolflags, we may hit this normally
            // Check if current block has some flags that scriptVerifyFlags
            // does not before printing an ominous warning
            if (!(~scriptVerifyFlags & currentBlockScriptVerifyFlags)) {
                return error("%s: BUG! PLEASE REPORT THIS! ConnectInputs failed against latest-block but not STANDARD flags %s, %s",
                    __func__, hash.ToString(), FormatStateMessage(state));
            } else {
                if (!CheckInputs(tx, state, view, true, MANDATORY_SCRIPT_VERIFY_FLAGS, true, false, txdata)) {
                    return error("%s: ConnectInputs failed against MANDATORY but not STANDARD flags due to promiscuous mempool %s, %s",
                        __func__, hash.ToString(), FormatStateMessage(state));
                } else {
                    LogPrintf("Warning: -promiscuousmempool flags set to not include currently enforced soft forks, this may break mining or otherwise cause instability!\n");
                }
            }
        }

        // Remove conflicting transactions from the mempool: only the input conflicts and their descendants here; the
        // slot conflicts (allConflicting's other entries) leave after the trim below.
        CTxMemPool::setEntries allInputConflicting;
        for (const uint256& hashInput : setInputConflicts) {
            CTxMemPool::txiter itInput = pool.mapTx.find(hashInput);
            if (itInput != pool.mapTx.end())
                pool.CalculateDescendants(itInput, allInputConflicting);
        }
        // The freely replaced MERGEs (and descendants) leave here too (two spends of one coin can't share the pool),
        // and come back if the trim then refuses the incomer (S1X-60, S1X-47): a refused incomer evicts nothing.
        CTxMemPool::setEntries allMergeYield;
        for (const uint256& hashMerge : setMergeInputYield) {
            CTxMemPool::txiter itMerge = pool.mapTx.find(hashMerge);
            if (itMerge != pool.mapTx.end())
                pool.CalculateDescendants(itMerge, allMergeYield);
        }
        std::vector<std::pair<uint64_t, CTransactionRef>> vMergeYielded;   // (ancestor count, tx): parents first
        for (const CTxMemPool::txiter it : allMergeYield) {
            if (!allInputConflicting.count(it))
                vMergeYielded.push_back(std::make_pair(it->GetCountWithAncestors(), it->GetSharedTx()));
        }
        std::stable_sort(vMergeYielded.begin(), vMergeYielded.end(),
                         [](const std::pair<uint64_t, CTransactionRef>& a, const std::pair<uint64_t, CTransactionRef>& b) {
                             return a.first < b.first;
                         });
        allInputConflicting.insert(allMergeYield.begin(), allMergeYield.end());
        for (const CTxMemPool::txiter it : allInputConflicting)
        {
            LogPrint(BCLog::MEMPOOL, "replacing tx %s with %s for %s BTC additional fees, %d delta bytes\n",
                    it->GetTx().GetHash().ToString(),
                    hash.ToString(),
                    FormatMoney(nModifiedFees - nConflictingFees),
                    (int)nSize - (int)nConflictingSize);
            if (plTxnReplaced)
                plTxnReplaced->push_back(it->GetSharedTx());
        }
        pool.RemoveStaged(allInputConflicting, false, MemPoolRemovalReason::REPLACED);

        // This transaction should only count for fee estimation if:
        // - it isn't a BIP 125 replacement transaction (may not be widely supported)
        // - it's not being readded during a reorg which bypasses typical mempool fee limits
        // - the node is not behind
        // - the transaction is not dependent on any other transactions in the mempool
        bool validForFeeEstimation = !fReplacementTransaction && !bypass_limits && IsCurrentForFeeEstimation() && pool.HasNoInputsOf(tx);

        // The trim leaves room for the ops this incomer displaces: they leave after it (fnEvictDisplaced below), so a
        // trim to the plain limit would take unrelated txs to make room for bytes that are about to go. Their memory as
        // the pool counts it (CTxMemPool::EntriesUsage), each with its descendants, counted once; the input conflicts
        // have already left. Nothing is removed and put back. If the trim takes the incomer anyway, nothing is
        // evicted; if it takes part of a displaced set first, the pool stays over its limit by at most those bytes
        // until the next admission's trim.
        std::set<uint256> setSlotPaid;   // the fee-priority slot conflicts (paid for by the BIP125 checks)
        for (const uint256& hashSlot : setConflicts) {
            if (!setInputConflicts.count(hashSlot))
                setSlotPaid.insert(hashSlot);
        }
        size_t nDisplacedUsage = 0;
        {
            CTxMemPool::setEntries setDisplaced;
            for (const std::set<uint256>* pSet : {&setRatePostYield, &setGuardYield, &setSlotPaid}) {
                for (const uint256& hashOut : *pSet) {
                    const CTxMemPool::txiter itOut = pool.mapTx.find(hashOut);
                    if (itOut != pool.mapTx.end())
                        pool.CalculateDescendants(itOut, setDisplaced);
                }
            }
            nDisplacedUsage = pool.EntriesUsage(setDisplaced);
        }

        // Store transaction in memory
        pool.addUnchecked(hash, entry, setAncestors, validForFeeEstimation);
        if (fMovesAsset)
            pool.SetAssetTx(hash);

        // trim mempool and check if tx was trimmed
        if (!bypass_limits) {
            LimitMempoolSize(pool, (size_t)MaxMempoolBytes() + nDisplacedUsage,
                             gArgs.GetArg("-mempoolexpiry", DEFAULT_MEMPOOL_EXPIRY) * 60 * 60);
            if (!pool.exists(hash)) {
                // S1X-60: the MERGEs it freed come back, parents first, as they stood (no fee floor or trim: they
                // were pooled a moment ago, and the pool is back under its limit)
                for (const auto& back : vMergeYielded) {
                    CValidationState stateBack;
                    if (!AcceptToMemoryPool(pool, stateBack, back.second, nullptr, nullptr, true /* bypass_limits */, 0))
                        LogPrint(BCLog::MEMPOOL, "%s: freed MERGE %s not restored: %s\n", __func__,
                                 back.second->GetHash().ToString(), FormatStateMessage(stateBack));
                }
                return state.DoS(0, false, REJECT_INSUFFICIENTFEE, "mempool full");
            }
        }

        // The claim is in the pool and survived the trim: only now do its Ys go to the stale sweep's cache (MP5-2)
        if (!vClaimYPooled.empty())
            RememberPooledClaimYs(hash, vClaimYPooled);
        if (!hashKeysetsPooled.IsNull())
            RememberPooledKeysets(hash, hashKeysetsPooled);

        // THE DISPLACED OPS LEAVE NOW, and only now - the incomer is in the pool and survived the trim, so a refused
        // incomer (by any check above, the min fee, or the trim itself) evicts nothing. Three kinds: the
        // rate POSTs an incoming SETKEY displaces and the guard yields to a protective incomer (both free), and the
        // fee-priority slot conflicts (paid for by the BIP125 checks). Each is looked up again by
        // txid, so one already gone (an input conflict's descendant, or trimmed) is skipped. The incomer is never a
        // descendant of one: every site that records an op first checks SpendsPooledOrDescendant against its inputs.
        //  - EXPIRY for the free ones, not CONFLICT: CMainSignals::MempoolEntryRemoved drops BLOCK/CONFLICT removals
        //    (those reach wallets via block connects), and with CONFLICT the owning wallet's fInMempool would stay
        //    stale, wedging AbandonTransaction. REPLACED for the paid ones,
        //    as for any BIP125 replacement; wallets see it too.
        auto fnEvictDisplaced = [&](const std::set<uint256>& setHash, MemPoolRemovalReason reason, const char* pszWhy) {
            for (const uint256& hashOut : setHash) {
                CTxMemPool::txiter itOut = pool.mapTx.find(hashOut);
                if (itOut == pool.mapTx.end())
                    continue;
                const CTransactionRef refOut = itOut->GetSharedTx();
                LogPrintf("AcceptToMemoryPool: %s displaces pooled v%d %s (%s)\n", hash.ToString(), refOut->nVersion,
                          hashOut.ToString(), pszWhy);
                if (reason == MemPoolRemovalReason::REPLACED && plTxnReplaced)
                    plTxnReplaced->push_back(refOut);
                pool.removeRecursive(*refOut, reason);
            }
        };
        fnEvictDisplaced(setRatePostYield, MemPoolRemovalReason::EXPIRY, "H1 rate POST yield");
        fnEvictDisplaced(setGuardYield, MemPoolRemovalReason::EXPIRY, "Stage 0 G guard yield");
        fnEvictDisplaced(setSlotPaid, MemPoolRemovalReason::REPLACED, "house-slot fee priority");
        if (!pool.exists(hash)) {
            // Can't happen (see above); refuse rather than announce a tx the pool no longer holds.
            LogPrintf("ERROR: %s: %s left the pool while evicting the ops it displaces\n", __func__, hash.ToString());
            return state.DoS(0, false, REJECT_INSUFFICIENTFEE, "mempool full");
        }
    }

    GetMainSignals().TransactionAddedToMempool(ptx);

    return true;
}

/** state, rescored to nScore: the same code, reason, corruption flag and debug message. A fresh state, since DoS only
 *  adds to the score. */
static CValidationState Rescored(const CValidationState& state, int nScore)
{
    CValidationState rescored;
    rescored.DoS(nScore, false, state.GetRejectCode(), state.GetRejectReason(), state.CorruptionPossible(),
                 state.GetDebugMessage());
    return rescored;
}

void ScoreRefusal(CValidationState& state, OpPath path)
{
    int nDoS = 0;
    if (!state.IsInvalid(nDoS))
        return;   // valid, or state.Error: can't tell, never a ban
    bool fKnown = false;
    const BanClass c = RefusalBanClass(state.GetRejectReason(), fKnown);
    int nScore = nDoS;
    if (path == OpPath::BLOCK) {
        // The block rule: every refusal of a block scores 100, the block's own chain decides, but for the lists
        switch (fKnown ? c : BanClass::BYTES) {   // an unlisted reason: 100 (R1 keeps them to the tests)
        case BanClass::L1:     nScore = 10; break;   // a definite L1 answer; hedges a wrong answer from our enforcer
        case BanClass::CORE10: nScore = 10; break;   // Core's score for a parent we don't have
        case BanClass::ZERO:   nScore = 0;  break;   // the closed list: an L1 reorg reverses it, a relay, our own check
        case BanClass::NODE:                         // can't tell goes out as state.Error or a damaged read's abort
            if (IsNoClockReason(state.GetRejectReason())) {
                nScore = 100;                        // height <= 1: no node has a clock yet (3.2.4)
                break;
            }
            assert(!g_fCheckStages);                 // (R4), never reaching here; a release never bans on its damage
            nScore = 0;
            break;
        default:               nScore = 100;         // BYTES, STATE, HELD
        }
    } else if (fKnown && c != BanClass::BYTES && c != BanClass::HELD) {
        nScore = 0;   // the mempool and the sweep only lower. STATE includes every switch-gated reason, and the class
                      // wins over a stray StateIndependent flag (the check forbids one; this is the release backstop)
    }
    if (nScore != nDoS)
        state = Rescored(state, nScore);
}

/** (try to) add transaction to memory pool with a specified acceptance time **/
static bool AcceptToMemoryPoolWithTime(const CChainParams& chainparams, CTxMemPool& pool, CValidationState &state, const CTransactionRef &tx,
                        bool* pfMissingInputs, int64_t nAcceptTime, std::list<CTransactionRef>* plTxnReplaced,
                        bool bypass_limits, const CAmount nAbsurdFee)
{
    std::vector<COutPoint> coins_to_uncache;
    bool fMissingInputsLocal = false;   // -replaylog: tells missing inputs apart when the caller passed no flag (an output only)
    if (g_fReplayLog && !pfMissingInputs)
        pfMissingInputs = &fMissingInputsLocal;
    bool res;
    {
        // The mempool's owner of damaged reads: whatever a check concluded from a damaged record is void; refuse
        // without a ban (the worker's own check refuses before inserting).
        DamageScope scope(DamagePath::Mempool);
        res = AcceptToMemoryPoolWorker(chainparams, pool, state, tx, pfMissingInputs, nAcceptTime, plTxnReplaced, bypass_limits, nAbsurdFee, coins_to_uncache);
        if (scope.Damaged() && !res) {
            state = CValidationState();
            state.DoS(0, false, REJECT_INVALID, "bad-clock-record-missing");
        }
    }
    // The score a peer gets for this refusal, from its reason's class (every caller: P2P, RPC, the wallet's resend,
    // orphans).
    ScoreRefusal(state, OpPath::ATMP);
    if (g_fReplayLog)
        ReplayLogVerdict(*tx, "mempool", res, state, pfMissingInputs && *pfMissingInputs);
    if (!res) {
        for (const COutPoint& hashTx : coins_to_uncache)
            pcoinsTip->Uncache(hashTx);
    }
    // After we've (potentially) uncached entries, ensure our coins cache is still within its size limits
    CValidationState stateDummy;
    FlushStateToDisk(chainparams, stateDummy, FLUSH_STATE_PERIODIC);
    return res;
}

bool AcceptToMemoryPool(CTxMemPool& pool, CValidationState &state, const CTransactionRef &tx,
                        bool* pfMissingInputs, std::list<CTransactionRef>* plTxnReplaced,
                        bool bypass_limits, const CAmount nAbsurdFee)
{
    const CChainParams& chainparams = Params();
    return AcceptToMemoryPoolWithTime(chainparams, pool, state, tx, pfMissingInputs, GetTime(), plTxnReplaced, bypass_limits, nAbsurdFee);
}

/**
 * Return transaction in txOut, and if it was found inside a block, its hash is placed in hashBlock.
 * If blockIndex is provided, the transaction is fetched from the corresponding block.
 */
bool GetTransaction(const uint256& hash, CTransactionRef& txOut, const Consensus::Params& consensusParams, uint256& hashBlock, bool fAllowSlow, CBlockIndex* blockIndex)
{
    CBlockIndex* pindexSlow = blockIndex;

    LOCK(cs_main);

    if (!blockIndex) {
        CTransactionRef ptx = mempool.get(hash);
        if (ptx) {
            txOut = ptx;
            return true;
        }

        if (fTxIndex) {
            CDiskTxPos postx;
            if (pblocktree->ReadTxIndex(hash, postx)) {
                CAutoFile file(OpenBlockFile(postx, true), SER_DISK, CLIENT_VERSION);
                if (file.IsNull())
                    return error("%s: OpenBlockFile failed", __func__);
                CBlockHeader header;
                try {
                    file >> header;
                    fseek(file.Get(), postx.nTxOffset, SEEK_CUR);
                    file >> txOut;
                } catch (const std::exception& e) {
                    return error("%s: Deserialize or I/O error - %s", __func__, e.what());
                }
                hashBlock = header.GetHash();
                if (txOut->GetHash() != hash)
                    return error("%s: txid mismatch", __func__);
                return true;
            }

            // transaction not found in index, nothing more can be done
            return false;
        }

        if (fAllowSlow) { // use coin database to locate block that contains transaction, and scan it
            const Coin& coin = AccessByTxid(*pcoinsTip, hash);
            if (!coin.IsSpent()) pindexSlow = chainActive[coin.nHeight];
        }
    }

    if (pindexSlow) {
        CBlock block;
        if (ReadBlockFromDisk(block, pindexSlow, consensusParams)) {
            for (const auto& tx : block.vtx) {
                if (tx->GetHash() == hash) {
                    txOut = tx;
                    hashBlock = pindexSlow->GetBlockHash();
                    return true;
                }
            }
        }
    }

    return false;
}






//////////////////////////////////////////////////////////////////////////////
//
// CBlock and CBlockIndex
//

static bool WriteBlockToDisk(const CBlock& block, CDiskBlockPos& pos, const CMessageHeader::MessageStartChars& messageStart)
{
    // Open history file to append
    CAutoFile fileout(OpenBlockFile(pos), SER_DISK, CLIENT_VERSION);
    if (fileout.IsNull())
        return error("WriteBlockToDisk: OpenBlockFile failed");

    // Write index header
    unsigned int nSize = GetSerializeSize(fileout, block);
    fileout << FLATDATA(messageStart) << nSize;

    // Write block
    long fileOutPos = ftell(fileout.Get());
    if (fileOutPos < 0)
        return error("WriteBlockToDisk: ftell failed");
    pos.nPos = (unsigned int)fileOutPos;
    fileout << block;

    return true;
}

bool ReadBlockFromDisk(CBlock& block, const CDiskBlockPos& pos, const Consensus::Params& consensusParams)
{
    block.SetNull();

    // Open history file to read
    CAutoFile filein(OpenBlockFile(pos, true), SER_DISK, CLIENT_VERSION);
    if (filein.IsNull())
        return error("ReadBlockFromDisk: OpenBlockFile failed for %s", pos.ToString());

    // Read block
    try {
        filein >> block;
    }
    catch (const std::exception& e) {
        return error("%s: Deserialize or I/O error - %s at %s", __func__, e.what(), pos.ToString());
    }

    return true;
}

bool ReadBlockFromDisk(CBlock& block, const CBlockIndex* pindex, const Consensus::Params& consensusParams)
{
    CDiskBlockPos blockPos;
    {
        LOCK(cs_main);
        blockPos = pindex->GetBlockPos();
    }

    if (!ReadBlockFromDisk(block, blockPos, consensusParams))
        return false;
    if (block.GetHash() != pindex->GetBlockHash())
        return error("ReadBlockFromDisk(CBlock&, CBlockIndex*): GetHash() doesn't match index for %s at %s",
                pindex->ToString(), pindex->GetBlockPos().ToString());
    return true;
}

CAmount GetBlockSubsidy(int nHeight, const Consensus::Params& consensusParams)
{
    return 0;
}

int64_t GetDefaultMaxTipAge(const std::string& strNetworkID)
{
    return strNetworkID == CBaseChainParams::REGTEST ? DEFAULT_MAX_TIP_AGE : DEFAULT_MAX_TIP_AGE_FREEBANK;
}

bool IsInitialBlockDownload()
{
    // Once this function has returned false, it must remain false.
    static std::atomic<bool> latchToFalse{false};
    // Optimization: pre-test latch before taking the lock.
    if (latchToFalse.load(std::memory_order_relaxed))
        return false;

    LOCK(cs_main);
    if (latchToFalse.load(std::memory_order_relaxed))
        return false;
    if (fImporting || fReindex)
        return true;
    if (chainActive.Tip() == nullptr)
        return true;
    // CR1-14: the exit is the chain-work sync test (l1sync.cpp), not the tip's time: one paid bid with a fresh time
    // ended it early, and a chain quiet for two hours kept every fresh node in it. It ends only on "synced", computed
    // for this very tip (a stale result never flips the latch). The tip-age rule is left only for a process that never
    // started the tracker (the unit-test harness).
    if (L1SyncTracking()) {
        if (!L1SyncAllowsIBDExit(chainActive.Tip()))
            return true;
    } else if (chainActive.Tip()->GetBlockTime() < (GetTime() - nMaxTipAge)) {
        return true;
    }
    LogPrintf("Leaving InitialBlockDownload (latching to false)\n");
    latchToFalse.store(true, std::memory_order_relaxed);
    return false;
}

CBlockIndex *pindexBestForkTip = nullptr, *pindexBestForkBase = nullptr;

static void AlertNotify(const std::string& strMessage)
{
    uiInterface.NotifyAlertChanged();
    std::string strCmd = gArgs.GetArg("-alertnotify", "");
    if (strCmd.empty()) return;

    // Alert text should be plain ascii coming from a trusted source, but to
    // be safe we first strip anything not in safeChars, then add single quotes around
    // the whole string before passing it to the shell:
    std::string singleQuote("'");
    std::string safeStatus = SanitizeString(strMessage);
    safeStatus = singleQuote+safeStatus+singleQuote;
    boost::replace_all(strCmd, "%s", safeStatus);

    std::thread t(runCommand, strCmd);
    t.detach(); // thread runs free
}

static void CheckForkWarningConditions()
{
    AssertLockHeld(cs_main);
    // Before we get past initial download, we cannot reliably alert about forks
    // (we assume we don't get stuck on a fork before finishing our initial sync)
    if (IsInitialBlockDownload())
        return;

    // If our best fork is no longer within 72 blocks (+/- 12 hours if no one mines it)
    // of our head, drop it
    if (pindexBestForkTip && chainActive.Height() - pindexBestForkTip->nHeight >= 72)
        pindexBestForkTip = nullptr;

    if (pindexBestForkTip)
    {
        if (pindexBestForkTip && pindexBestForkBase)
        {
            LogPrintf("%s: Warning: Large valid fork found\n  forking the chain at height %d (%s)\n  lasting to height %d (%s).\nChain state database corruption likely.\n", __func__,
                   pindexBestForkBase->nHeight, pindexBestForkBase->phashBlock->ToString(),
                   pindexBestForkTip->nHeight, pindexBestForkTip->phashBlock->ToString());
            SetfLargeWorkForkFound(true);
        }
        else
        {
            LogPrintf("%s: Warning: Found invalid chain at least ~6 blocks longer than our best chain.\nChain state database corruption likely.\n", __func__);
            SetfLargeWorkInvalidChainFound(true);
        }
    }
    else
    {
        SetfLargeWorkForkFound(false);
        SetfLargeWorkInvalidChainFound(false);
    }
}

static void CheckForkWarningConditionsOnNewFork(CBlockIndex* pindexNewForkTip)
{
    AssertLockHeld(cs_main);
    // If we are on a fork that is sufficiently large, set a warning flag
    CBlockIndex* pfork = pindexNewForkTip;
    CBlockIndex* plonger = chainActive.Tip();
    while (pfork && pfork != plonger)
    {
        while (plonger && plonger->nHeight > pfork->nHeight)
            plonger = plonger->pprev;
        if (pfork == plonger)
            break;
        pfork = pfork->pprev;
    }

    // We define a condition where we should warn the user about as a fork of at least 7 blocks
    // with a tip within 72 blocks (+/- 12 hours if no one mines it) of ours
    // We use 7 blocks rather arbitrarily as it represents just under 10% of sustained network
    // hash rate operating on the fork.
    // or a chain that is entirely longer than ours and invalid (note that this should be detected by both)
    // We define it this way because it allows us to only store the highest fork tip (+ base) which meets
    // the 7-block condition and from this always have the most-likely-to-cause-warning fork
    // CR1-18: upstream's 7-block condition, by height (FreeBank ranks by height): a one-block BMM race is not a fork
    // to warn about. Each block is a BMM-verified header, so the length is real L1 cost.
    if (pfork && (!pindexBestForkTip || pindexNewForkTip->nHeight > pindexBestForkTip->nHeight) &&
            pindexNewForkTip->nHeight - pfork->nHeight >= 7 &&
            chainActive.Height() - pindexNewForkTip->nHeight < 72)
    {
        pindexBestForkTip = pindexNewForkTip;
        pindexBestForkBase = pfork;
    }

    CheckForkWarningConditions();
}

void static InvalidChainFound(CBlockIndex* pindexNew)
{
    if (!pindexBestInvalid)
        pindexBestInvalid = pindexNew;

    LogPrintf("%s: invalid block=%s  height=%d  date=%s\n", __func__,
      pindexNew->GetBlockHash().ToString(), pindexNew->nHeight,
      DateTimeStrFormat("%Y-%m-%d %H:%M:%S",
      pindexNew->GetBlockTime()));
    CBlockIndex *tip = chainActive.Tip();
    assert (tip);
    LogPrintf("%s:  current best=%s  height=%d  date=%s\n", __func__,
      tip->GetBlockHash().ToString(), chainActive.Height(),
      DateTimeStrFormat("%Y-%m-%d %H:%M:%S", tip->GetBlockTime()));
    CheckForkWarningConditions();
}

static void RecordOrphanedL1Mark(CBlockIndex* pindex);   // CR2-3; defined with mapFailedForOrphanedL1

void CChainState::InvalidBlockFound(CBlockIndex *pindex, const CValidationState &state) {
    if (!state.CorruptionPossible()) {
        pindex->nStatus |= BLOCK_FAILED_VALID;
        if (state.GetRejectReason() == L1_OFF_MAIN_CHAIN)
            RecordOrphanedL1Mark(pindex);   // failed only while its L1 block is off the L1's main chain (CR2-3)
        else
            pindex->nStatus &= ~BLOCK_FAILED_ORPHAN_L1;   // really invalid now (CR1-11)
        // Failed only by one of our own self-checks: a child's header scores 0, and reconsiderblock brings it back
        // once the check passes. The one place the bit is set; any other reason clears it.
        if (IsSelfCheckReason(state.GetRejectReason()))
            pindex->nStatus |= BLOCK_FAILED_SELF;
        else
            pindex->nStatus &= ~BLOCK_FAILED_SELF;
        g_failed_blocks.insert(pindex);
        setDirtyBlockIndex.insert(pindex);
        setBlockIndexCandidates.erase(pindex);
        InvalidChainFound(pindex);
    }
}

bool UpdateCoins(const CTransaction& tx, CCoinsViewCache& inputs, CTxUndo &txundo, int nHeight, AssetTags* pAssetTagsOut, uint32_t nNewBillIDIn, uint32_t nNewHouseIDIn)
{
    uint32_t nBillIDSpent = 0; // Track a spent bill title (endorsement)
    uint32_t nHouseIDSpent = 0; // Track a spent house pledge (reclaim)
    if (!tx.IsCoinBase()) {
        txundo.vprevout.reserve(tx.vin.size());
        // mark inputs spent
        for (size_t x = 0; x < tx.vin.size(); x++) {
            txundo.vprevout.emplace_back();
            bool is_spent = inputs.SpendCoin(tx.vin[x].prevout, &txundo.vprevout.back());
            assert(is_spent);

            if (txundo.vprevout.back().fBill)
                nBillIDSpent = txundo.vprevout.back().nBillID;

            if (txundo.vprevout.back().fHouseEscrow)
                nHouseIDSpent = txundo.vprevout.back().nHouseID;
        }
    }

    // Asset colour from the spent coins, by the same rule CheckTxInputs
    // enforced: no counter, nothing threaded from the caller.
    AssetTags tags;
    {
        std::vector<const Coin*> vSpent;
        vSpent.reserve(txundo.vprevout.size());
        for (const Coin& c : txundo.vprevout)
            vSpent.push_back(&c);
        if (tx.IsCoinBase())
            vSpent.assign(tx.vin.size(), nullptr);
        std::string strReason;
        // CheckTxInputs ran the same rule on the same coins (and a coinbase spends none), so this should
        // never fail. If it does, the block is refused by the caller rather than the node aborting on connect.
        if (!ComputeAssetTags(tx, vSpent, tags, strReason)) {
            LogPrintf("ERROR: %s: %s breaks an asset rule after validation (%s)\n", __func__, tx.GetHash().ToString(), strReason);
            return false;
        }
    }
    if (pAssetTagsOut)
        *pAssetTagsOut = tags;

    // add outputs
    const uint32_t nBillID = nNewBillIDIn ? nNewBillIDIn : nBillIDSpent;
    const uint32_t nHouseID = nNewHouseIDIn ? nNewHouseIDIn : nHouseIDSpent;
    AddCoins(inputs, tx, nHeight, tags, nBillID, nHouseID);
    return true;
}

/**
 * Contextual validation of a bill operation against bill state supplied by
 * the caller (BillDB directly for the mempool; BillDB plus this block's
 * pending bills for ConnectBlock). On success billOut holds the resulting
 * bill record: the new bill for ISSUE (nBillID unassigned), or the mutated
 * bill for ENDORSE / RETIRE / CLAIM. Shape and payload-signature checks that
 * need no context live in CheckBillTransactionShape (CheckTransaction).
 *
 * The house resolvers ride along too (as for CheckNoteOperation): DISCOUNT,
 * HRETIRE / HCLAIM and their escrow and notes forms mutate a CHouse, so they
 * return houseOut + fHouseChanged and take that house's one-op-per-block slot.
 * RECOURSE does so only in its escrow form (its coin joins the op-8 house's
 * locked till); the plain form mutates no house record.
 */
/** A bill's reference house's failure height, if it has failed (its windows then end there); else 0. */
void TokenSlotKeys(const CTransaction& tx, std::vector<uint256>& vKeys)
{
    // The token slots (CheckBlockCreditSlots), shared by the block rule and the mempool identity index (so a template
    // never holds two). The issuer's ops - MINT, FREEZE, UNFREEZE - share one slot per token (MINT/MINT at the supply
    // cap; FREEZE/FREEZE of a coin; a FREEZE of a same-block MINT's new coin). A BURN takes none, so holders' BURNs
    // don't queue: it spends its own coins, a FREEZE of one of them is the block's freeze-against-spend rule, and
    // MINT's cap reads supply at the block's start (issued_connect.cpp), so a same-block BURN can't change a MINT's
    // verdict. Domain-tagged hashes. Which ops have which keys is the op table's.
    const OpTokenKeys kind = GetOpRule(tx).tokenKeys;
    if (kind == OpTokenKeys::ISSUER_MINT || kind == OpTokenKeys::ISSUER_FREEZE || kind == OpTokenKeys::ISSUER_ROTATE) {
        uint256 tokenID;
        bool fOk = false;
        if (kind == OpTokenKeys::ISSUER_MINT) {
            IssuedMint m;
            if ((fOk = DecodeIssuedPayload(tx.vchIssuedPayload, m)))
                tokenID = m.tokenID;
        } else if (kind == OpTokenKeys::ISSUER_FREEZE) {
            IssuedFreeze f;
            if ((fOk = DecodeIssuedPayload(tx.vchIssuedPayload, f)))
                tokenID = f.tokenID;
        } else {
            // A key rotation (D-2026-12-23-4): the issuer's slot, so the new key signs from the next block.
            tokenID = IssuedRotateOpToken(tx);
            fOk = !tokenID.IsNull();
        }
        if (fOk) {
            CHashWriter hw(SER_GETHASH, 0);
            hw << std::string("fb-slot-token-issuer") << tokenID;   // the issuer's ops on one token
            vKeys.push_back(hw.GetHash());
        }
    } else if (kind == OpTokenKeys::POST) {
        NoteTokenPost post;
        if (DecodeNotePayload(tx.vchNotePayload, post)) {
            for (const TokenIssued& iss : post.vIssued) {
                CHashWriter hw(SER_GETHASH, 0);
                hw << std::string("fb-slot-token-issued") << post.nHouseID << iss.vchB;   // (house, B)
                vKeys.push_back(hw.GetHash());
            }
            for (const uint256& y : post.vSpent) {
                CHashWriter hw(SER_GETHASH, 0);
                hw << std::string("fb-slot-token-spent") << post.nHouseID << y;   // (house, Y): its mark too
                vKeys.push_back(hw.GetHash());
            }
        }
    } else if (kind == OpTokenKeys::KEYSET) {
        NoteTokenKeyset ks;
        if (DecodeNotePayload(tx.vchNotePayload, ks)) {
            CHashWriter hw(SER_GETHASH, 0);
            hw << std::string("fb-slot-token-keyset") << ks.nHouseID << TokenKeysetID(ks.vKey);   // (house, keyset id)
            vKeys.push_back(hw.GetHash());
        }
    }
}

/** The write-write pairs that block-start reads can't make order-free get a consensus slot each, checked over the whole
 *  block before any tx connects, so the verdict can't depend on tx order:
 *  - one bill op per bill (e.g. CLAIM and RECOURSE of one bill), keyed as the mempool's per-bill guard;
 *  - one swap op per hash lock;
 *  - the token slots (TokenSlotKeys: the issuer's ops on a token - MINT, FREEZE, UNFREEZE; a POST per (house, B) and
 *    (house, Y); a KEYSET per (house, id)), and one LP op (CREATE / ADD / REMOVE) per token pool;
 *  - FREEZE against a spend: a block may not both FREEZE / UNFREEZE a coin and spend it, in either order.
 *  The mempool already keeps each pair apart (the per-bill, per-lock and LP guards, the FREEZE-against-spend guard, and
 *  the token slots in its identity index), so honest templates are unchanged. A bill ISSUE and the ops a slot or
 *  block-start read already cover are not here. */
bool CheckBlockCreditSlots(const CBlock& block, CValidationState& state)
{
    std::set<uint256> setKeys;
    std::map<COutPoint, size_t> mapFreezeTarget;   // target -> the FREEZE / UNFREEZE's index
    auto fnTake = [&](const uint256& key, const std::string& strReason, size_t i) {
        if (setKeys.insert(key).second)
            return true;
        return state.DoS(100, error("CheckBlockCreditSlots(): tx %u takes a slot another tx in the block holds", (unsigned)i),
                         REJECT_INVALID, strReason);
    };
    for (size_t i = 1; i < block.vtx.size(); i++) {
        const CTransaction& tx = *block.vtx[i];
        const OpRule& rule = GetOpRule(tx);   // which ops have which slots is the op table's
        if (rule.idKeys == OpIdKeys::BILL_ID && OpPayload(tx).size() >= 4) {
            CHashWriter hw(SER_GETHASH, 0);
            hw << std::string("fb-slot-bill");
            hw.write((const char*)OpPayload(tx).data(), 4);   // every non-ISSUE bill op leads with its bill id
            if (!fnTake(hw.GetHash(), "bad-blk-bill-slot", i))
                return false;
        }
        uint256 hashLock;
        if (tx.nVersion == TRANSACTION_NOTE_VERSION && IsNoteSwapOp(tx.nNoteOp) && NoteSwapOpHashLock(tx, hashLock)) {
            CHashWriter hw(SER_GETHASH, 0);
            hw << std::string("fb-slot-swap-lock") << hashLock;
            if (!fnTake(hw.GetHash(), "bad-blk-swap-lock-slot", i))
                return false;
        }
        if (rule.idKeys == OpIdKeys::TOKEN_LP) {   // the pool's CREATE, ADD and REMOVE; not SWAP
            CHashWriter hw(SER_GETHASH, 0);
            hw << std::string("fb-slot-token-lp") << IssuedPoolOpToken(tx);
            if (!fnTake(hw.GetHash(), "bad-blk-token-lp-slot", i))
                return false;
        }
        std::vector<uint256> vTokenKeys;
        TokenSlotKeys(tx, vTokenKeys);
        for (const uint256& key : vTokenKeys)
            if (!fnTake(key, "bad-blk-token-slot", i))
                return false;
        if (rule.tokenKeys == OpTokenKeys::ISSUER_FREEZE) {   // FREEZE and UNFREEZE
            IssuedFreeze f;
            if (DecodeIssuedPayload(tx.vchIssuedPayload, f))
                for (const COutPoint& o : f.vOutpoint)
                    mapFreezeTarget.emplace(o, i);
        }
    }
    if (!mapFreezeTarget.empty()) {
        for (size_t i = 1; i < block.vtx.size(); i++) {
            for (const CTxIn& in : block.vtx[i]->vin) {
                const auto it = mapFreezeTarget.find(in.prevout);
                if (it != mapFreezeTarget.end() && it->second != i)
                    return state.DoS(100, error("CheckBlockCreditSlots(): tx %u spends a coin tx %u freezes or unfreezes",
                                                (unsigned)i, (unsigned)it->second),
                                     REJECT_INVALID, "bad-blk-freeze-spend");
            }
        }
    }
    return true;
}

/** The pool record a valid CREATE makes, from its payload and txid alone (CheckPoolOperation's CREATE builds it here).
 * False only when the seed mints no LP. */
bool PoolCreateRecord(const CTransaction& tx, const PoolCreate& create, int nHeight, CPool& poolOut)
{
    uint64_t toCreator = 0, supply0 = 0;
    if (!PoolLpMintInitial(create.nInitNoteUnits, create.amountInitBtx, toCreator, supply0))
        return false;
    poolOut.SetNull();
    poolOut.nPoolID = create.nPoolID;
    poolOut.nFeeBps = create.nFeeBps;
    poolOut.nNoteReserve = create.nInitNoteUnits;
    poolOut.amountBtxReserve = create.amountInitBtx;
    poolOut.nLpSupply = supply0;
    poolOut.outNote = COutPoint(tx.GetHash(), 0);
    poolOut.outBtx = COutPoint(tx.GetHash(), 1);
    poolOut.nCreateHeight = nHeight;
    return true;
}

bool CScriptCheck::operator()() {
    const CScript &scriptSig = ptxTo->vin[nIn].scriptSig;
    const CScriptWitness *witness = &ptxTo->vin[nIn].scriptWitness;
    return VerifyScript(scriptSig, m_tx_out.scriptPubKey, witness, nFlags, CachingTransactionSignatureChecker(ptxTo, nIn, m_tx_out.nValue, cacheStore, *txdata, (nFlags & SCRIPT_VERIFY_CREDIT_BINDING) != 0), &error);
}

int GetSpendHeight(const CCoinsViewCache& inputs)
{
    LOCK(cs_main);
    CBlockIndex* pindexPrev = mapBlockIndex.find(inputs.GetBestBlock())->second;
    return pindexPrev->nHeight + 1;
}


static CuckooCache::cache<uint256, SignatureCacheHasher> scriptExecutionCache;
static uint256 scriptExecutionCacheNonce(GetRandHash());

void InitScriptExecutionCache() {
    // nMaxCacheSize is unsigned. If -maxsigcachesize is set to zero,
    // setup_bytes creates the minimum possible cache (2 elements).
    size_t nMaxCacheSize = std::min(std::max((int64_t)0, gArgs.GetArg("-maxsigcachesize", DEFAULT_MAX_SIG_CACHE_SIZE) / 2), MAX_MAX_SIG_CACHE_SIZE) * ((size_t) 1 << 20);
    size_t nElems = scriptExecutionCache.setup_bytes(nMaxCacheSize);
    LogPrintf("Using %zu MiB out of %zu/2 requested for script execution cache, able to store %zu elements\n",
            (nElems*sizeof(uint256)) >>20, (nMaxCacheSize*2)>>20, nElems);
}

/**
 * Check whether all inputs of this transaction are valid (no double spends, scripts & sigs, amounts)
 * This does not modify the UTXO set.
 *
 * If pvChecks is not nullptr, script checks are pushed onto it instead of being performed inline. Any
 * script checks which are not necessary (eg due to script execution cache hits) are, obviously,
 * not pushed onto pvChecks/run.
 *
 * Setting cacheSigStore/cacheFullScriptStore to false will remove elements from the corresponding cache
 * which are matched. This is useful for checking blocks where we will likely never need the cache
 * entry again.
 *
 * Non-static (and re-declared) in src/test/txvalidationcache_tests.cpp
 */
bool CheckInputs(const CTransaction& tx, CValidationState &state, const CCoinsViewCache &inputs, bool fScriptChecks, unsigned int flags, bool cacheSigStore, bool cacheFullScriptStore, PrecomputedTransactionData& txdata, std::vector<CScriptCheck> *pvChecks)
{
    if (!tx.IsCoinBase())
    {
        if (pvChecks)
            pvChecks->reserve(tx.vin.size());

        // The first loop above does all the inexpensive checks.
        // Only if ALL inputs pass do we perform expensive ECDSA signature checks.
        // Helps prevent CPU exhaustion attacks.

        // Skip script verification when connecting blocks under the
        // assumevalid block. Assuming the assumevalid block is valid this
        // is safe because block merkle hashes are still computed and checked,
        // Of course, if an assumed valid block is invalid due to false scriptSigs
        // this optimization would allow an invalid chain to be accepted.
        if (fScriptChecks) {
            // First check if script executions have been cached with the same
            // flags. Note that this assumes that the inputs provided are
            // correct (ie that the transaction hash which is in tx's prevouts
            // properly commits to the scriptPubKey in the inputs view of that
            // transaction).
            uint256 hashCacheEntry;
            // We only use the first 19 bytes of nonce to avoid a second SHA
            // round - giving us 19 + 32 + 4 = 55 bytes (+ 8 + 1 = 64)
            static_assert(55 - sizeof(flags) - 32 >= 128/8, "Want at least 128 bits of nonce for script execution cache");
            CSHA256().Write(scriptExecutionCacheNonce.begin(), 55 - sizeof(flags) - 32).Write(tx.GetWitnessHash().begin(), 32).Write((unsigned char*)&flags, sizeof(flags)).Finalize(hashCacheEntry.begin());
            AssertLockHeld(cs_main); //TODO: Remove this requirement by making CuckooCache not require external locks
            if (scriptExecutionCache.contains(hashCacheEntry, !cacheFullScriptStore)) {
                return true;
            }

            for (unsigned int i = 0; i < tx.vin.size(); i++) {
                const COutPoint &prevout = tx.vin[i].prevout;
                const Coin& coin = inputs.AccessCoin(prevout);
                assert(!coin.IsSpent());

                // We very carefully only pass in things to CScriptCheck which
                // are clearly committed to by tx' witness hash. This provides
                // a sanity check that our caching is not introducing consensus
                // failures through additional data in, eg, the coins being
                // spent being checked as a part of CScriptCheck.

                // Verify signature
                CScriptCheck check(coin.out, tx, i, flags, cacheSigStore, &txdata);
                if (pvChecks) {
                    pvChecks->push_back(CScriptCheck());
                    check.swap(pvChecks->back());
                } else if (!check()) {
                    if (flags & STANDARD_NOT_MANDATORY_VERIFY_FLAGS) {
                        // Check whether the failure was caused by a
                        // non-mandatory script verification check, such as
                        // non-standard DER encodings or non-null dummy
                        // arguments; if so, don't trigger DoS protection to
                        // avoid splitting the network between upgraded and
                        // non-upgraded nodes.
                        //
                        // The credit binding is not a soft fork: a bound signature fails without it. So the
                        // re-run keeps it, and a credit transaction an older node signed unbound is policy too.
                        const unsigned int flagsMandatory = flags & ~STANDARD_NOT_MANDATORY_VERIFY_FLAGS;
                        CScriptCheck check2(coin.out, tx, i,
                                flagsMandatory | (flags & SCRIPT_VERIFY_CREDIT_BINDING), cacheSigStore, &txdata);
                        bool fPolicyOnly = check2();
                        if (!fPolicyOnly && (flags & SCRIPT_VERIFY_CREDIT_BINDING) && IsCreditBindingVersion(tx.nVersion)) {
                            CScriptCheck check3(coin.out, tx, i, flagsMandatory, cacheSigStore, &txdata);
                            fPolicyOnly = check3();
                        }
                        if (fPolicyOnly)
                            return state.Invalid(false, REJECT_NONSTANDARD, strprintf("non-mandatory-script-verify-flag (%s)", ScriptErrorString(check.GetScriptError())));
                    }
                    // Failures of other flags indicate a transaction that is
                    // invalid in new blocks, e.g. an invalid P2SH. We DoS ban
                    // such nodes as they are not following the protocol. That
                    // said during an upgrade careful thought should be taken
                    // as to the correct behavior - we may want to continue
                    // peering with non-upgraded nodes even after soft-fork
                    // super-majority signaling has occurred.
                    return state.DoS(100,false, REJECT_INVALID, strprintf("mandatory-script-verify-flag-failed (%s)", ScriptErrorString(check.GetScriptError())));
                }
            }

            if (cacheFullScriptStore && !pvChecks) {
                // We executed all of the provided scripts, and were told to
                // cache the result. Do so now.
                scriptExecutionCache.insert(hashCacheEntry);
            }
        }
    }

    return true;
}

namespace {

bool UndoWriteToDisk(const CBlockUndo& blockundo, CDiskBlockPos& pos, const uint256& hashBlock, const CMessageHeader::MessageStartChars& messageStart)
{
    // Open history file to append
    CAutoFile fileout(OpenUndoFile(pos), SER_DISK, CLIENT_VERSION);
    if (fileout.IsNull())
        return error("%s: OpenUndoFile failed", __func__);

    // Write index header
    unsigned int nSize = GetSerializeSize(fileout, blockundo);
    fileout << FLATDATA(messageStart) << nSize;

    // Write undo data
    long fileOutPos = ftell(fileout.Get());
    if (fileOutPos < 0)
        return error("%s: ftell failed", __func__);
    pos.nPos = (unsigned int)fileOutPos;
    fileout << blockundo;

    // calculate & write checksum
    CHashWriter hasher(SER_GETHASH, PROTOCOL_VERSION);
    hasher << hashBlock;
    hasher << blockundo;
    fileout << hasher.GetHash();

    return true;
}

} // namespace

// Exported (linkage only) for the read-only RPCs getblockstats and getblock
// verbosity 2 (per-tx fee), as Core did in #14802. Reads, never writes.
bool UndoReadFromDisk(CBlockUndo& blockundo, const CBlockIndex *pindex)
{
    CDiskBlockPos pos = pindex->GetUndoPos();
    if (pos.IsNull()) {
        return error("%s: no undo data available", __func__);
    }

    // Open history file to read
    CAutoFile filein(OpenUndoFile(pos, true), SER_DISK, CLIENT_VERSION);
    if (filein.IsNull())
        return error("%s: OpenUndoFile failed", __func__);

    // Read block
    uint256 hashChecksum;
    CHashVerifier<CAutoFile> verifier(&filein); // We need a CHashVerifier as reserializing may lose data
    try {
        verifier << pindex->pprev->GetBlockHash();
        verifier >> blockundo;
        filein >> hashChecksum;
    }
    catch (const std::exception& e) {
        return error("%s: Deserialize or I/O error - %s", __func__, e.what());
    }

    // Verify checksum
    if (hashChecksum != verifier.GetHash())
        return error("%s: Checksum mismatch", __func__);

    return true;
}

namespace {

/** Abort with a message */
bool AbortNode(const std::string& strMessage, const std::string& userMessage="")
{
    SetMiscWarning(strMessage);
    LogPrintf("*** %s\n", strMessage);
    uiInterface.ThreadSafeMessageBox(
        userMessage.empty() ? _("Error: A fatal internal error occurred, see debug.log for details") : userMessage,
        "", CClientUIInterface::MSG_ERROR);
    StartShutdown();
    return false;
}

bool AbortNode(CValidationState& state, const std::string& strMessage, const std::string& userMessage="")
{
    AbortNode(strMessage, userMessage);
    return state.Error(strMessage);
}

} // namespace

static const std::string DAMAGE_ABORT_PREFIX = "Damaged database record: ";

std::string DamageAdvice()
{
    return DAMAGE_ABORT_PREFIX + DamageScope::CurrentWhat() + "; restart with -reindex";
}

bool DamageAbort(CValidationState& state)
{
    // The first abort stops the node; a later one (an outer path consulting after an inner one aborted) only says so.
    static std::atomic<bool> fAborted{false};
    const std::string strMessage = DamageAdvice();
    if (!fAborted.exchange(true))
        return AbortNode(state, strMessage);
    SetMiscWarning(strMessage);
    LogPrintf("%s\n", strMessage);
    return state.Error(strMessage);
}

bool IsDamageAbort(const CValidationState& state)
{
    return state.IsError() && state.GetRejectReason().compare(0, DAMAGE_ABORT_PREFIX.size(), DAMAGE_ABORT_PREFIX) == 0;
}

/**
 * Restore the UTXO in a Coin at a given COutPoint
 * @param undo The Coin to be restored.
 * @param view The coins view to which to apply the changes.
 * @param out The out point that corresponds to the tx input.
 * @return A DisconnectResult as an int
 */
int ApplyTxInUndo(Coin&& undo, CCoinsViewCache& view, const COutPoint& out)
{
    bool fClean = true;

    if (view.HaveCoin(out)) fClean = false; // overwriting transaction output

    if (undo.nHeight == 0) {
        // Missing undo metadata (height and coinbase). Older versions included this
        // information only in undo records for the last spend of a transactions'
        // outputs. This implies that it must be present for some other output of the same tx.
        const Coin& alternate = AccessByTxid(view, out.hash);
        if (!alternate.IsSpent()) {
            undo.nHeight = alternate.nHeight;
            undo.fCoinBase = alternate.fCoinBase;
        } else {
            return DISCONNECT_FAILED; // adding output for transaction without known metadata
        }
    }
    // The potential_overwrite parameter to AddCoin is only allowed to be false if we know for
    // sure that the coin did not already exist in the cache. As we have queried for that above
    // using HaveCoin, we don't need to guess. When fClean is false, a coin already existed and
    // it is an overwrite.
    view.AddCoin(out, std::move(undo), !fClean);

    return fClean ? DISCONNECT_OK : DISCONNECT_UNCLEAN;
}

/** One block's side DB restore (refactor 2): one batch puts every key the block wrote back to its before-image, erases
 *  the record, and steps the shared marker and every view's back to the parent; then the views' caches and the
 *  last-bundle pointer follow. DisconnectBlock's, and CR1-6's roll-back of side DBs a crash left ahead of the coins on a
 *  branch the chain leaves (RollBackSideDBsLeftAhead). The caller checked up front that the record exists
 *  (SideDBUndoReachable), so a failure is damage or a disk error: AbortNode, false. */
static bool RestoreSideDBsOneBlock(const CBlockIndex* pindex, const char* pszCaller)
{
    AssertLockHeld(cs_main);
    // A bundle this block created moved the last-bundle pointer; the restore moves it back. Once re-created on the
    // new branch, that bundle must be sent to the L1 again. Read before the restore and after its commit.
    uint256 hashBundleBefore, hashBundleAfter;
    const bool fHadBundle = psidechaintree->GetLastWithdrawalBundleHash(hashBundleBefore);
    const std::vector<std::string> vMarkers =
        SideDBViewMarkerKeys({fSidechainIndex ? psidechaintree.get() : nullptr, pbilltree.get(), phousetree.get(),
                              ppooltree.get()}, punitsdb.get());
    std::string strUndoError;
    // Never restore on a damaged read: stop the node (each caller consults its own scope too).
    TestDamagePoint("disconnect", pindex->nHeight);
    if (DamageScope::PeekDamaged()) {
        CValidationState stateDamage;
        return DamageAbort(stateDamage);
    }
    bool fRestored = false;
    try {
        TestThrowPoint("disconnect-sidedb-throw", pindex->nHeight);
        fRestored = RestoreSideDBBlockUndo(*psidedbroot, pindex->GetBlockHash(), pindex->pprev->GetBlockHash(),
                                           strUndoError, nullptr, &vMarkers);
    } catch (const dbwrapper_error& e) {
        // CR1-7: a read or the restore's write threw (a disk error, or a record LevelDB finds corrupt). The restore
        // is one batch, applied whole or not at all: stop, as a failed restore below does, without the throw
        // unwinding through the reorg.
        AbortNode(strprintf("%s: block %s (height %d): the side DBs' restore failed: %s. Check the disk and start "
                            "again; if this repeats, restart with -reindex.", pszCaller,
                            pindex->GetBlockHash().ToString(), pindex->nHeight, e.what()));
        return false;
    }
    if (!fRestored) {
        AbortNode(strprintf("%s: block %s (height %d): the side DBs' undo record %s. The DB is damaged: restart "
                            "with -reindex.", pszCaller, pindex->GetBlockHash().ToString(), pindex->nHeight,
                            strUndoError));
        return false;
    }
    for (CDBWrapper* db : std::vector<CDBWrapper*>{psidechaintree.get(), passettree.get(), pbilltree.get(),
                                                   phousetree.get(), ppooltree.get(), punitsdb.get()})
        if (db)
            db->OnBatchCommitted();
    TestCrashPoint("disconnect-after-sidedb", pindex->nHeight);
    for (const char* pszAlias : TEST_CRASH_POINTS_DISCONNECT_ALIASES)
        TestCrashPoint(pszAlias, pindex->nHeight);
    if (fHadBundle && (!psidechaintree->GetLastWithdrawalBundleHash(hashBundleAfter) || hashBundleAfter != hashBundleBefore))
        bmmCache.ForgetBroadcastedWithdrawalBundle(hashBundleBefore);
    return true;
}

/** Undo the effects of this block (with given index) on the UTXO set represented by coins.
 *  When FAILED is returned, view is left in an indeterminate state. */
DisconnectResult CChainState::DisconnectBlock(const CBlock& block, const CBlockIndex* pindex, CCoinsViewCache& view, bool fSideDB)
{
    bool fClean = true;

    CBlockUndo blockUndo;
    if (!UndoReadFromDisk(blockUndo, pindex)) {
        error("DisconnectBlock(): failure reading undo data");
        return DISCONNECT_FAILED;
    }

    if (blockUndo.vtxundo.size() + 1 != block.vtx.size()) {
        error("DisconnectBlock(): block and undo data inconsistent");
        return DISCONNECT_FAILED;
    }

    // Side-DB lifecycle: the side-DB undo writes go to DISK, so a caller
    // working on a throwaway coins view (VerifyDB's default startup check!)
    // must pass fSideDB=false or every restart would roll the side DBs back
    // without reconnecting them. Each DB is unwound only if its best-block
    // marker shows it actually APPLIED this block (crash-replay exactness);
    // the marker steps back with the undo.
    // Refactor 2: every side DB is undone in one batch from the block's one undo record in the shared side DB, only if
    // the shared marker is at this block (a crash left it elsewhere: it holds none of this block's effects, the undo
    // is skipped, and the next connect stops with -reindex if it doesn't fit). The record was written with the block's
    // effects at connect, so the undo is exactly the connect, whatever the block holds.
    bool fSideUndo = false;
    if (fSideDB) {
        uint256 hashSideBest;
        const ReadResult rMarker = GetSharedSideDBMarkerRecord(*psidedbroot, hashSideBest);
        if (rMarker == ReadResult::Unreadable) {   // recorded: never read as "the side DBs are elsewhere"
            error("DisconnectBlock(): the side DB marker doesn't decode");
            return DISCONNECT_FAILED;
        }
        const bool fHaveMarker = rMarker == ReadResult::Found && !hashSideBest.IsNull();
        fSideUndo = fHaveMarker && hashSideBest == pindex->GetBlockHash();
        if (!fSideUndo)
            LogPrintf("DisconnectBlock(): the side DBs are at block %s, not %s: their undo skipped\n",
                      hashSideBest.ToString(), pindex->GetBlockHash().ToString());
    }

    // undo transactions in reverse order
    for (int i = block.vtx.size() - 1; i >= 0; i--) {
        const CTransaction &tx = *(block.vtx[i]);
        uint256 hash = tx.GetHash();
        bool is_coinbase = tx.IsCoinBase();

        // Every side DB (the asset index too) is undone from the block's one undo record after the walk, not op by op
        // (refactor 2: nothing writes a side DB outside the block's batch). The walk undoes only the coins.

        // Check that all outputs are available and match the outputs in the block itself
        // exactly.
        for (size_t o = 0; o < tx.vout.size(); o++) {
            const CScript& scriptPubKey = tx.vout[o].scriptPubKey;
            if (!scriptPubKey.IsUnspendable()) {
                COutPoint out(hash, o);
                Coin coin;
                bool is_spent = view.SpendCoin(out, &coin);
                if (!is_spent || tx.vout[o] != coin.out || pindex->nHeight != coin.nHeight || is_coinbase != coin.fCoinBase) {
                    fClean = false; // transaction output mismatch
                }
            }
        }

        // restore inputs
        if (i > 0) { // not coinbases
            CTxUndo &txundo = blockUndo.vtxundo[i-1];
            if (txundo.vprevout.size() != tx.vin.size()) {
                error("DisconnectBlock(): transaction and undo data inconsistent");
                return DISCONNECT_FAILED;
            }
            for (unsigned int j = tx.vin.size(); j-- > 0;) {
                const COutPoint &out = tx.vin[j].prevout;
                int res = ApplyTxInUndo(std::move(txundo.vprevout[j]), view, out);
                if (res == DISCONNECT_FAILED) return DISCONNECT_FAILED;
                fClean = fClean && res != DISCONNECT_UNCLEAN;
            }
            // At this point, all of txundo.vprevout should have been moved out.
        }
    }

    // Refactor 2: one batch puts every key the block wrote back to its before-image, erases the record and steps the
    // shared marker and every view's back. The up-front check (SideDBUndoReachable) found the record, so a missing or
    // unreadable one now is damage: stop, with no fallback. Real disconnects only, with the DBs at this block.
    if (fSideUndo && pindex->pprev && !RestoreSideDBsOneBlock(pindex, "DisconnectBlock()"))
        return DISCONNECT_FAILED;

    // move best block pointer to prevout block
    view.SetBestBlock(pindex->pprev->GetBlockHash());

    return fClean ? DISCONNECT_OK : DISCONNECT_UNCLEAN;
}

void static FlushBlockFile(bool fFinalize = false)
{
    LOCK(cs_LastBlockFile);

    CDiskBlockPos posOld(nLastBlockFile, 0);

    FILE *fileOld = OpenBlockFile(posOld);
    if (fileOld) {
        if (fFinalize)
            TruncateFile(fileOld, vinfoBlockFile[nLastBlockFile].nSize);
        FileCommit(fileOld);
        fclose(fileOld);
    }

    fileOld = OpenUndoFile(posOld);
    if (fileOld) {
        if (fFinalize)
            TruncateFile(fileOld, vinfoBlockFile[nLastBlockFile].nUndoSize);
        FileCommit(fileOld);
        fclose(fileOld);
    }
}

/** The block-index half of FlushStateToDisk: sync the block and undo files, then write the dirty block-file info and
 *  block-index entries (synced). No coins flush. */
static bool WriteBlockIndexToDisk(CValidationState& state)
{
    LOCK(cs_LastBlockFile);
    // Depend on nMinDiskSpace to ensure we can write block index
    if (!CheckDiskSpace(0))
        return state.Error("out of disk space");
    // First make sure all block and undo data is flushed to disk.
    FlushBlockFile();
    // And the undo file of every older block file the entries below point into. A block's undo data goes into the
    // undo file of the block file holding the block, an older file than nLastBlockFile when connecting lags behind
    // downloading (a node catching up, -reindex); FlushBlockFile syncs only nLastBlockFile's, so without this the index
    // could be synced naming undo data that is not (an inherited bug; upstream fixed it in Core 0.20, #17994). An older
    // block file itself is synced when it is left (FindBlockPos).
    for (int nFile : setDirtyFileInfo) {
        if (nFile == nLastBlockFile)
            continue;
        if (FILE* file = OpenUndoFile(CDiskBlockPos(nFile, 0))) {
            FileCommit(file);
            fclose(file);
        }
    }
    // Then update all block file information (which may refer to block and undo files).
    std::vector<std::pair<int, const CBlockFileInfo*> > vFiles;
    vFiles.reserve(setDirtyFileInfo.size());
    for (int nFile : setDirtyFileInfo)
        vFiles.push_back(std::make_pair(nFile, &vinfoBlockFile[nFile]));
    std::vector<const CBlockIndex*> vBlocks;
    vBlocks.reserve(setDirtyBlockIndex.size());
    for (CBlockIndex* pindexDirty : setDirtyBlockIndex)
        vBlocks.push_back(pindexDirty);
    // The entries stay dirty until the write succeeds, and a write error (CDBWrapper throws) stops the node here.
    // This is called from ConnectBlock too, outside FlushStateToDisk's catch: entries left clean but unwritten would
    // let the side DBs' marker name a block missing on disk.
    try {
        if (!pblocktree->WriteBatchSync(vFiles, nLastBlockFile, vBlocks))
            return AbortNode(state, "Failed to write to block index database");
    } catch (const std::runtime_error& e) {
        return AbortNode(state, std::string("System error while writing the block index: ") + e.what());
    }
    setDirtyFileInfo.clear();
    setDirtyBlockIndex.clear();
    return true;
}

static bool FindUndoPos(CValidationState &state, int nFile, CDiskBlockPos &pos, unsigned int nAddSize);

static bool WriteUndoDataForBlock(const CBlockUndo& blockundo, CValidationState& state, CBlockIndex* pindex, const CChainParams& chainparams)
{
    // Write undo information to disk
    if (pindex->GetUndoPos().IsNull()) {
        CDiskBlockPos _pos;
        if (!FindUndoPos(state, pindex->nFile, _pos, ::GetSerializeSize(blockundo, SER_DISK, CLIENT_VERSION) + 40))
            return error("ConnectBlock(): FindUndoPos failed");
        if (!UndoWriteToDisk(blockundo, _pos, pindex->pprev->GetBlockHash(), chainparams.MessageStart()))
            return AbortNode(state, "Failed to write undo data");

        // update nUndoPos in block index
        pindex->nUndoPos = _pos.nPos;
        pindex->nStatus |= BLOCK_HAVE_UNDO;
        setDirtyBlockIndex.insert(pindex);
    }

    return true;
}

static bool WriteTxIndexDataForBlock(const CBlock& block, CValidationState& state, CBlockIndex* pindex)
{
    if (!fTxIndex) return true;

    CDiskTxPos pos(pindex->GetBlockPos(), GetSizeOfCompactSize(block.vtx.size()));
    std::vector<std::pair<uint256, CDiskTxPos> > vPos;
    vPos.reserve(block.vtx.size());
    for (const CTransactionRef& tx : block.vtx)
    {
        vPos.push_back(std::make_pair(tx->GetHash(), pos));
        pos.nTxOffset += ::GetSerializeSize(*tx, SER_DISK, CLIENT_VERSION);
    }

    if (!pblocktree->WriteTxIndex(vPos)) {
        return AbortNode(state, "Failed to write transaction index");
    }

    return true;
}

static CCheckQueue<CScriptCheck> scriptcheckqueue(128);

void ThreadScriptCheck() {
    RenameThread("bitcoin-scriptch");
    scriptcheckqueue.Thread();
}

// Protected by cs_main
VersionBitsCache versionbitscache;

int32_t ComputeBlockVersion(const CBlockIndex* pindexPrev, const Consensus::Params& params)
{
    LOCK(cs_main);
    int32_t nVersion = VERSIONBITS_TOP_BITS;

    for (int i = 0; i < (int)Consensus::MAX_VERSION_BITS_DEPLOYMENTS; i++) {
        ThresholdState state = VersionBitsState(pindexPrev, params, static_cast<Consensus::DeploymentPos>(i), versionbitscache);
        if (state == THRESHOLD_LOCKED_IN || state == THRESHOLD_STARTED) {
            nVersion |= VersionBitsMask(params, static_cast<Consensus::DeploymentPos>(i));
        }
    }

    return nVersion;
}

/**
 * Threshold condition checker that triggers when unknown versionbits are seen on the network.
 */
class WarningBitsConditionChecker : public AbstractThresholdConditionChecker
{
private:
    int bit;

public:
    explicit WarningBitsConditionChecker(int bitIn) : bit(bitIn) {}

    int64_t BeginTime(const Consensus::Params& params) const override { return 0; }
    int64_t EndTime(const Consensus::Params& params) const override { return std::numeric_limits<int64_t>::max(); }
    int Period(const Consensus::Params& params) const override { return params.nMinerConfirmationWindow; }
    int Threshold(const Consensus::Params& params) const override { return params.nRuleChangeActivationThreshold; }

    bool Condition(const CBlockIndex* pindex, const Consensus::Params& params) const override
    {
        return ((pindex->nVersion & VERSIONBITS_TOP_MASK) == VERSIONBITS_TOP_BITS) &&
               ((pindex->nVersion >> bit) & 1) != 0 &&
               ((ComputeBlockVersion(pindex->pprev, params) >> bit) & 1) == 0;
    }
};

// Protected by cs_main
static ThresholdConditionCache warningcache[VERSIONBITS_NUM_BITS];

static unsigned int GetBlockScriptFlags(const CBlockIndex* pindex, const Consensus::Params& consensusparams) {
    AssertLockHeld(cs_main);

    unsigned int flags = SCRIPT_VERIFY_NONE;

    // Start enforcing P2SH (BIP16)
    if (pindex->nHeight >= consensusparams.BIP16Height) {
        flags |= SCRIPT_VERIFY_P2SH;
    }

    // Start enforcing the DERSIG (BIP66) rule
    if (pindex->nHeight >= consensusparams.BIP66Height) {
        flags |= SCRIPT_VERIFY_DERSIG;
    }

    // Start enforcing CHECKLOCKTIMEVERIFY (BIP65) rule
    if (pindex->nHeight >= consensusparams.BIP65Height) {
        flags |= SCRIPT_VERIFY_CHECKLOCKTIMEVERIFY;
    }

    // Start enforcing BIP68 (sequence locks) and BIP112 (CHECKSEQUENCEVERIFY) using versionbits logic.
    if (VersionBitsState(pindex->pprev, consensusparams, Consensus::DEPLOYMENT_CSV, versionbitscache) == THRESHOLD_ACTIVE) {
        flags |= SCRIPT_VERIFY_CHECKSEQUENCEVERIFY;
    }

    // Start enforcing WITNESS rules using versionbits logic.
    if (IsWitnessEnabled(pindex->pprev, consensusparams)) {
        flags |= SCRIPT_VERIFY_WITNESS;
        flags |= SCRIPT_VERIFY_NULLDUMMY;
    }

    // The credit binding: credit transactions' input digests bind their op and payload.
    if (consensusparams.CreditBindingActive(pindex->nHeight)) {
        flags |= SCRIPT_VERIFY_CREDIT_BINDING;
    }

    return flags;
}



static int64_t nTimeCheck = 0;
static int64_t nTimeForks = 0;
static int64_t nTimeVerify = 0;
static int64_t nTimeConnect = 0;
static int64_t nTimeIndex = 0;
static int64_t nTimeCallbacks = 0;
static int64_t nTimeTotal = 0;
static int64_t nBlocksTotal = 0;

/** Apply the effects of this block (with given index) on the UTXO set represented by coins.
 *  Validity checks that depend on the UTXO set are also done; ConnectBlock()
 *  can fail if those validity checks fail (among other reasons). */
/** CheckDepositWithL1 (DEPOSITS_664_SPEC): is deposit record d what the L1
 *  recorded, and what does it credit (nCredit)? Asked of the enforcer's peg
 *  events of exactly the deposit's own L1 block (it lists only deposits it
 *  checked by the eCash drivechain rules). A deposit: an event with the same
 *  outpoint and the same address; it credits the event's amount, what the
 *  deposit added to the treasury. Since L2L #664 the treasury is a set of
 *  outputs merged at the end of each L1 block (the merge has no event), so the
 *  amount cannot be read from the record's tx alone: the enforcer's word,
 *  bounded by the record's treasury output. Records do not chain; each
 *  outpoint is credited once (ConnectBlock). A withdrawal return: the L1 paid
 *  a bundle in that block with this very tx; it credits nothing. And the L1
 *  block must be on the L1's main chain, at or below the block's own. YES /
 *  NO; UNKNOWN when the L1 cannot answer. The tx merely being in the named L1
 *  block is not enough (an unrelated tx there would be money from nothing),
 *  and the address is compared (else a deposit could be redirected). */
bool L1BlockBelowDepositStart(const uint256& hashMainBlock)
{
    const int nStart = Params().GetConsensus().nDepositStartL1Height;
    if (nStart <= 0)
        return false;
    const int nPos = bmmCache.GetMainchainBlockHeight(hashMainBlock);   // position - 1; -1 if not on the list
    return nPos >= 0 && nPos + 1 < nStart;
}

L1Answer CheckDepositWithL1(const SidechainDeposit& d, const uint256& hashBlockMain, CAmount& nCredit,
                            std::string& strWhy, L1BlockEventsMemo* pMemo)
{
    nCredit = 0;
    // Our list's positions (GetMainchainBlockHeight is off by one, the same for both), read under one lock (PB1-11):
    // read apart, a list refresh between them could pair the old list's "own block listed" with the new list's
    // "deposit's block gone", turning "can't tell yet" into NO and failing a valid block for good on this node.
    int nOwn = -1, nDeposit = -1;
    bmmCache.GetMainchainBlockHeights(hashBlockMain, d.hashMainchainBlock, nOwn, nDeposit);
    if (nOwn < 0) {
        strWhy = "this block's own L1 block is not in our list of L1 blocks";
        return L1Answer::UNKNOWN;
    }
    if (nDeposit < 0 || nDeposit > nOwn) {
        strWhy = strprintf("its L1 block %s is not on the L1's main chain at or below this block's", d.hashMainchainBlock.ToString());
        return L1Answer::NO;
    }
    // A chain started on an L1 whose treasury has a history credits only the changes
    // from its start height (the list's position is the L1 height: GetMainchainBlockHeight + 1).
    const int nStart = Params().GetConsensus().nDepositStartL1Height;
    if (nStart > 0 && nDeposit + 1 < nStart) {
        strWhy = strprintf("its L1 block %s (height %d) is below this chain's deposit start height %d",
                           d.hashMainchainBlock.ToString(), nDeposit + 1, nStart);
        return L1Answer::NO;
    }

    // One read per L1 block for the whole block's records when the caller keeps a memo, with the deposit events
    // found by outpoint
    L1PegEvents eventsOwn;
    const L1PegEvents* pEvents = &eventsOwn;
    const std::map<COutPoint, size_t>* pDepositByOutpoint = nullptr;
    L1Answer answerEvents;
    if (pMemo) {
        const L1BlockEventsMemo::Answer& a = pMemo->Get(d.hashMainchainBlock);
        answerEvents = a.answer;
        pEvents = &a.events;
        pDepositByOutpoint = &a.mapDepositByOutpoint;
    } else {
        answerEvents = GetL1Oracle().EventsInWindow(d.hashMainchainBlock, d.hashMainchainBlock, eventsOwn);
    }
    if (answerEvents != L1Answer::YES) {
        strWhy = strprintf("the L1 cannot answer for block %s yet", d.hashMainchainBlock.ToString());
        return L1Answer::UNKNOWN;
    }
    const L1PegEvents& events = *pEvents;

    if (d.nBurnIndex >= d.dtx.vout.size()) {
        strWhy = "its treasury output index is out of range";
        return L1Answer::NO;
    }
    const CAmount nTreasury = d.dtx.vout[d.nBurnIndex].nValue;

    // A deposit if the enforcer lists this outpoint as one, whatever its
    // address says (a deposit to the address "D" is a deposit, not a return)
    const COutPoint outpoint(d.dtx.GetHash(), d.nBurnIndex);
    const L1DepositEvent* pEv = nullptr;   // the first event of this outpoint
    if (pDepositByOutpoint) {
        const auto it = pDepositByOutpoint->find(outpoint);
        if (it != pDepositByOutpoint->end())
            pEv = &events.vDeposit[it->second];
    } else {
        for (const L1DepositEvent& ev : events.vDeposit) {
            if (ev.outpoint == outpoint) {
                pEv = &ev;
                break;
            }
        }
    }
    if (pEv) {
        const L1DepositEvent& ev = *pEv;
        // The address the eCash transaction itself carries, read as the
        // enforcer reads it: the enforcer's word alone would let a wrong or
        // hostile enforcer redirect a deposit on the node that trusted it. In
        // the enforcer's (BIP300) layout only, as on every public network: the
        // BitcoinX layout of regtest's default has no enforcer behind it.
        if (UseCUSFBundleFormat()) {
            std::string strTxAddress;
            if (!GetDepositAddressFromL1Tx(d.dtx, d.nBurnIndex, strTxAddress) || strTxAddress != d.strDest) {
                strWhy = "its address is not the one its eCash transaction carries";
                return L1Answer::NO;
            }
        }
        if (std::string(ev.vchAddress.begin(), ev.vchAddress.end()) != d.strDest) {
            strWhy = "its address is not the one the depositor wrote";
            return L1Answer::NO;
        }
        if (ev.nValue <= 0 || ev.nValue > nTreasury) {
            strWhy = strprintf("the L1 recorded %s deposited, outside (0, %s], its treasury output", FormatMoney(ev.nValue),
                               FormatMoney(nTreasury));
            return L1Answer::NO;
        }
        nCredit = ev.nValue;
        return L1Answer::YES;
    }

    // Else a withdrawal return: the L1 paid a bundle in that block with this
    // very tx, whose treasury change is its output 0 (into_m6). Matched by the
    // M6 the "paid" event carries: its m6id would need the value of every
    // treasury output the M6 spends, merges included, which no record holds.
    if (d.strDest == SIDECHAIN_WITHDRAWAL_BUNDLE_RETURN_DEST) {
        if (d.nBurnIndex != 0) {
            strWhy = "a withdrawal return whose treasury change is not output 0";
            return L1Answer::NO;
        }
        std::string strCantTell;
        for (const L1WithdrawalEvent& ev : events.vWithdrawal) {
            if (ev.status != 'S')
                continue;
            if (ev.vchTx.empty()) {
                strCantTell = strprintf("the L1's \"paid\" event for %s carries no transaction", ev.m6id.ToString());
                continue;
            }
            L1MutableTransaction mtxPaid;
            try {
                CDataStream ss(ev.vchTx, SER_NETWORK, PROTOCOL_VERSION);
                ss >> mtxPaid;
            } catch (const std::exception&) {
                strCantTell = strprintf("the L1's \"paid\" event for %s carries a transaction that does not decode", ev.m6id.ToString());
                continue;
            }
            if (mtxPaid.GetHash() == d.dtx.GetHash())
                return L1Answer::YES;
        }
        // A paid bundle we could not read may be this one
        if (!strCantTell.empty()) {
            strWhy = strCantTell;
            return L1Answer::UNKNOWN;
        }
        strWhy = strprintf("the L1 paid no bundle with tx %s in block %s", d.dtx.GetHash().ToString(),
                           d.hashMainchainBlock.ToString());
        return L1Answer::NO;
    }

    strWhy = strprintf("the L1 lists no deposit %s:%u in block %s", outpoint.hash.ToString(), outpoint.n,
                       d.hashMainchainBlock.ToString());
    return L1Answer::NO;
}

/** The outcome on the L1 ('S' paid, 'F' failed, 'U' or 0
 *  neither) of the pending bundle, as of L1 block hashMainBlock, for a block
 *  built on pindexPrev. The events asked for are those after the L1 block of
 *  the FreeBank block that created the bundle (nothing about the bundle can be
 *  on the L1 before it), up to and including hashMainBlock; if that L1 block
 *  is not an ancestor of hashMainBlock (a FreeBank reorg across an L1 reorg),
 *  the whole L1 history is asked instead. The outcome rule is BundleOutcome:
 *  a payment is final, else the last event. ConnectBlock's mark check and the
 *  block builder both decide here. UNKNOWN when the L1 cannot answer. */
L1Answer GetBundleOutcomeOnL1(const SidechainWithdrawalBundle& bundle, const CBlockIndex* pindexPrev,
                              const uint256& hashMainBlock, char& cOutcome, uint256* pHashPaidL1)
{
    cOutcome = 0;
    if (pHashPaidL1)
        pHashPaidL1->SetNull();
    const CBlockIndex* pindexCreate = pindexPrev ? pindexPrev->GetAncestor(bundle.nHeight) : nullptr;
    if (!pindexCreate) {
        LogPrintf("%s: bundle %s: its block (height %d) is not on this chain\n", __func__,
                  bundle.tx.GetHash().ToString(), bundle.nHeight);
        return L1Answer::UNKNOWN;
    }

    L1PegEvents events;
    L1Answer answer = GetL1Oracle().EventsInWindow(pindexCreate->hashMainBlock, hashMainBlock, events);
    if (answer == L1Answer::NO) {
        LogPrintf("%s: bundle %s: its L1 block %s is not an ancestor of %s; asking the whole L1 history\n", __func__,
                  bundle.tx.GetHash().ToString(), pindexCreate->hashMainBlock.ToString(), hashMainBlock.ToString());
        answer = GetL1Oracle().EventsInWindow(uint256(), hashMainBlock, events);
    }
    if (answer != L1Answer::YES) {
        LogPrintf("%s: bundle %s: the L1 cannot answer as of %s (waiting)\n", __func__, bundle.tx.GetHash().ToString(),
                  hashMainBlock.ToString());
        return L1Answer::UNKNOWN;
    }

    const uint256 m6id = BundleM6id(bundle.tx);
    bool fFailed = false;
    for (const L1WithdrawalEvent& ev : events.vWithdrawal) {
        if (ev.m6id == m6id) {
            if (ev.status == 'F')
                fFailed = true;
            else if (ev.status == 'S' && fFailed)
                LogPrintf("WARNING: a payout from slot 130 for withdrawal bundle %s (m6id %s), which is marked failed (L1 block %s)\n",
                          bundle.tx.GetHash().ToString(), m6id.ToString(), ev.hashMainBlock.ToString());
        } else if (ev.status == 'S') {
            // Only FreeBank's pending bundle may be paid from slot 130
            LogPrintf("WARNING: the L1 paid withdrawal bundle m6id %s, which is not the pending bundle %s (L1 block %s)\n",
                      ev.m6id.ToString(), bundle.tx.GetHash().ToString(), ev.hashMainBlock.ToString());
        }
    }
    cOutcome = BundleOutcome(events.vWithdrawal, m6id);
    if (pHashPaidL1 && cOutcome == 'S') {
        // The L1 block of the first 'S', the payment the paid mark records
        for (const L1WithdrawalEvent& ev : events.vWithdrawal) {
            if (ev.m6id == m6id && ev.status == 'S') {
                *pHashPaidL1 = ev.hashMainBlock;
                break;
            }
        }
    }
    return L1Answer::YES;
}

/** Gateway STUCK_BUNDLE_DESIGN.md, part A (scheduled every 60 s), and D-2026-11-13-3: the only place a node hands its
 *  pending bundle to the enforcer. ConnectBlock never sends one: during a sync or a reorg it would hand over bundles
 *  the L1 had already seen. FreeBank never hands the enforcer a bundle the L1 has already seen. The rules here:
 *  - never during IBD;
 *  - only the pending (CREATED) bundle, and only once its block is WithdrawalBundleSendDepth deep, so a side reorg
 *    can't leave two bundles holding the same withdrawals on the L1;
 *  - only after asking the L1, and only when the L1 has never seen it: no event at all, not Submitted, not Succeeded
 *    and not Failed. A failed bundle's withdrawals go back to their owners, so it is never handed over again;
 *  - asked at most every 6 eCash blocks, so a bundle the enforcer dropped is sent again.
 *  Changes no consensus rule. */
static void MaybeReproposeWithdrawalBundleBody();

void MaybeReproposeWithdrawalBundle()
{
    DamageScope scope(DamagePath::Display);   // a damaged read skips this round's re-send
    MaybeReproposeWithdrawalBundleBody();
    scope.LogIfDamaged(__func__);
}

static void MaybeReproposeWithdrawalBundleBody()
{
    static const int RESEND_L1_BLOCKS = 6;
    static uint256 hashTracked;
    static int nL1HeightSent = 0;
    static int nL1HeightUnanswered = -1;
    // Only the enforcer transport reports bundle events; held answers (a mismatched enforcer) are no answers
    if (!psidechaintree || IsInitialBlockDownload() || GetL1Transport() != L1Transport::ENFORCER || L1AnswersHeld())
        return;
    SidechainWithdrawalBundle bundle;
    uint256 hashBundle;
    const CBlockIndex* pindexTip = nullptr;
    {
        LOCK(cs_main);
        if (!psidechaintree->GetLastWithdrawalBundleHash(hashBundle) || hashBundle.IsNull() ||
                !psidechaintree->GetWithdrawalBundle(hashBundle, bundle) || bundle.status != WITHDRAWAL_BUNDLE_CREATED)
            return;
        if (DamageScope::PeekDamaged())
            return;
        pindexTip = chainActive.Tip();
    }
    const int nL1Height = bmmCache.GetCachedBlockCount();
    const uint256 hashL1Tip = bmmCache.GetLastMainBlockHash();
    if (!pindexTip || hashL1Tip.IsNull())
        return;
    if (bundle.nHeight + Params().WithdrawalBundleSendDepth() > pindexTip->nHeight)
        return;   // not yet buried
    if (hashBundle != hashTracked) {
        // First look at this bundle in this process. Sent before a restart (the record persists): give its M3 6
        // eCash blocks first. Never sent: ask eCash now.
        hashTracked = hashBundle;
        nL1HeightSent = bmmCache.HaveBroadcastedWithdrawalBundle(hashBundle) ? nL1Height : nL1Height - RESEND_L1_BLOCKS;
        nL1HeightUnanswered = -1;
    }
    if (nL1Height - nL1HeightSent < RESEND_L1_BLOCKS || nL1Height == nL1HeightUnanswered)
        return;
    char cOutcome = 0;
    if (GetBundleOutcomeOnL1(bundle, pindexTip, hashL1Tip, cOutcome) != L1Answer::YES) {
        nL1HeightUnanswered = nL1Height;   // can't tell: ask again once eCash has moved
        return;
    }
    nL1HeightSent = nL1Height;
    if (cOutcome != 0)
        return;   // eCash has it (Submitted, Succeeded or Failed): nothing to send
    SidechainClient client;
    const bool fSent = client.BroadcastWithdrawalBundle(EncodeHexTx(bundle.tx));
    if (fSent)
        bmmCache.StoreBroadcastedWithdrawalBundle(hashBundle);
    LogPrintf("%s: pending withdrawal bundle %s is not on eCash as of L1 height %d: %s\n", __func__,
              hashBundle.ToString(), nL1Height, fSent ? "sent to the enforcer" : "sending it failed");
}

/** A crash replay's id lookups (OpReplayTagID): the DBs already hold the block's effects. */
// A crash replay runs only with the side DBs at or past the replayed block, and a block's 'H'/'E' entry is erased only by
// undoing that block: so an entry the block registered is never absent on an intact DB. Absent is damage, as an
// unreadable one is (recorded by the read); never the coin tagged 0 (untagged escrow is anyone-can-spend).
static bool ReplayBillIDByHash(const uint256& hash, uint32_t& nID)
{
    if (pbilltree->GetBillIDByHash(hash, nID))
        return true;
    DamageScope::Record("a bill hash index entry a replayed block registered, missing");
    return false;
}
static bool ReplayHouseIDByHash(const uint256& hash, uint32_t& nID)
{
    if (phousetree->GetHouseIDByHash(hash, nID))
        return true;
    DamageScope::Record("a house hash index entry a replayed block registered, missing");
    return false;
}

/** The block whose side-DB undo records a connect of pindex erases (-sidedbundodepth blocks down), or nullptr. */
static const uint256* SideDBUndoPruneTarget(const CBlockIndex* pindex, uint256& hashPrune)
{
    if (g_nSideDBUndoDepth == 0 || pindex->nHeight <= (int)g_nSideDBUndoDepth)
        return nullptr;
    hashPrune = pindex->GetAncestor(pindex->nHeight - (int)g_nSideDBUndoDepth)->GetBlockHash();
    return &hashPrune;
}

/** HR1-12: where in the block being connected each coin was spent (tx j >= 1, input k), for the proof-coin resolvers
 *  (ATTEST, CLOSE, settle, MINT, DISCOUNT) that read a coin an earlier tx of the block spent from that tx's undo entry.
 *  Built lazily, once per block, up to the tx being checked, never past it. Each resolver used to rescan every earlier
 *  input of the block per proof coin: a CLOSE or settle reads up to 4,096 of them, so a producer's ~16.6k-input filler
 *  made one settle cost every node ~1.1 s (and a block it then failed on purpose cost them that for one won bid). The
 *  answer is the scan's: the first tx and input spending the coin (in a valid prefix there is only one). */
struct BlockSpentIndex {
    const CBlock& block;
    std::unordered_map<COutPoint, std::pair<size_t, size_t>, SaltedOutpointHasher> mapSpent;
    size_t nIndexedTo = 1;   // txs [1, nIndexedTo) are in the map

    explicit BlockSpentIndex(const CBlock& blockIn) : block(blockIn) {}

    /** The (tx, input) spending out among txs [1, nBeforeTx); false if none of them does. */
    bool Find(const COutPoint& out, size_t nBeforeTx, size_t& j, size_t& k)
    {
        for (; nIndexedTo < nBeforeTx && nIndexedTo < block.vtx.size(); nIndexedTo++) {
            const CTransaction& btx = *block.vtx[nIndexedTo];
            for (size_t kk = 0; kk < btx.vin.size(); kk++)
                mapSpent.emplace(btx.vin[kk].prevout, std::make_pair(nIndexedTo, kk));   // the first spend stays
        }
        const auto it = mapSpent.find(out);
        if (it == mapSpent.end() || it->second.first >= nBeforeTx)
            return false;
        j = it->second.first;
        k = it->second.second;
        return true;
    }
};

/** A proof coin as it stood at the parent: unspent in the view, or spent by an earlier tx of this block (its undo
 *  entry). Spent before this block: false. */
static bool ProofCoinAtParent(const CCoinsViewCache& view, BlockSpentIndex& spentInBlock, const CBlockUndo& blockundo,
                              const COutPoint& out, size_t nTx, Coin& coin)
{
    const Coin& c = view.AccessCoin(out);
    if (!c.IsSpent()) {
        coin = c;
        return true;
    }
    size_t j = 0, k = 0;
    if (!spentInBlock.Find(out, nTx, j, k))
        return false;
    if (j - 1 < blockundo.vtxundo.size() && k < blockundo.vtxundo[j - 1].vprevout.size()) {
        coin = blockundo.vtxundo[j - 1].vprevout[k];
        return true;
    }
    return false;
}

/** The block path's owner of damaged reads (TemplateCheck under fJustCheck). The body stops before any write on a damaged
 *  read (its checks before the undo write and before the side-DB commit); this catches every other exit: whatever the
 *  body concluded from a damaged record, a refusal or a plain error, becomes the one abort, so the block is never marked
 *  invalid and the node never runs on stalled. */
bool CChainState::ConnectBlock(const CBlock& block, CValidationState& state, CBlockIndex* pindex,
                  CCoinsViewCache& view, const CChainParams& chainparams, bool fJustCheck, bool fCheckBMM, ConnectTrace* connectTrace,
                  bool fSideDB)
{
    DamageScope scope(fJustCheck ? DamagePath::TemplateCheck : DamagePath::Block);
    const bool fOk = ConnectBlockBody(block, state, pindex, view, chainparams, fJustCheck, fCheckBMM, connectTrace, fSideDB);
    if (scope.Damaged() && !IsDamageAbort(state)) {
        state = CValidationState();
        return DamageAbort(state);
    }
    return fOk;
}

bool CChainState::ConnectBlockBody(const CBlock& block, CValidationState& state, CBlockIndex* pindex,
                  CCoinsViewCache& view, const CChainParams& chainparams, bool fJustCheck, bool fCheckBMM, ConnectTrace* connectTrace,
                  bool fSideDB)
{
    AssertLockHeld(cs_main);
    assert(pindex);
    g_nReplayLogTx = -1;
    // pindex->phashBlock can be null if called by CreateNewBlock/TestBlockValidity
    assert((pindex->phashBlock == nullptr) ||
           (*pindex->phashBlock == block.GetHash()));
    int64_t nTimeStart = GetTimeMicros();

    // Check it again in case a previous version let a bad block in
    // NOTE: We don't currently (re-)invoke ContextualCheckBlock() or
    // ContextualCheckBlockHeader() here. This means that if we add a new
    // consensus rule that is enforced in one of those two functions, then we
    // may have let in a block that violates the rule prior to updating the
    // software, and we would NOT be enforcing the rule here. Fully solving
    // upgrade from one software version to the next after a consensus rule
    // change is potentially tricky and issue-specific (see RewindBlockIndex()
    // for one general approach that was used for BIP 141 deployment).
    // Also, currently the rule against blocks more than 2 hours in the future
    // is enforced in ContextualCheckBlockHeader(); we wouldn't want to
    // re-enforce that rule here (at least until we make it impossible for
    // GetAdjustedTime() to go backward).
    if (!CheckBlock(block, state, chainparams.GetConsensus(), !fJustCheck /* fCheckMerkleRoot */, fCheckBMM))
        return error("%s: Consensus::CheckBlock: %s", __func__, FormatStateMessage(state));

    // verify that the view's current state corresponds to the previous block
    uint256 hashPrevBlock = pindex->pprev == nullptr ? uint256() : pindex->pprev->GetBlockHash();
    assert(hashPrevBlock == view.GetBestBlock());

    // Special case for the genesis block, skipping connection of its transactions
    // (its coinbase is unspendable)
    if (block.GetHash() == chainparams.GetConsensus().hashGenesisBlock) {
        if (!fJustCheck)
            view.SetBestBlock(pindex->GetBlockHash());
        return true;
    }

    nBlocksTotal++;

    // Assumevalid, as in Bitcoin Core 0.16. Signatures and scripts are not
    // checked for a block that is an ancestor of the -assumevalid block (each
    // release sets a recent block of its network as the default) and of the
    // best header. Everything else in the block is checked: amounts,
    // FreeBank's own rules, BMM. Core's further conditions are left out: a
    // minimum chain work and two weeks of work on top mean nothing on a chain
    // whose blocks are won by BMM bids (every block's work is the same, so
    // they would ask for 2,016 blocks above it). Unset, or 0, checks
    // everything.
    bool fScriptChecks = true;
    if (!hashAssumeValid.IsNull() && pindexBestHeader) {
        BlockMap::const_iterator it = mapBlockIndex.find(hashAssumeValid);
        if (it != mapBlockIndex.end() && it->second->GetAncestor(pindex->nHeight) == pindex &&
                pindexBestHeader->GetAncestor(pindex->nHeight) == pindex)
            fScriptChecks = false;
    }
    static bool fSkipLogged = false;
    if (!fScriptChecks && !fSkipLogged && !fJustCheck) {
        fSkipLogged = true;
        LogPrintf("assumevalid: script checks skipped for block %s (height %d) and the other ancestors of %s\n",
                  pindex->GetBlockHash().ToString(), pindex->nHeight, hashAssumeValid.ToString());
    }

    int64_t nTime1 = GetTimeMicros(); nTimeCheck += nTime1 - nTimeStart;
    LogPrint(BCLog::BENCH, "    - Sanity checks: %.2fms [%.2fs (%.2fms/blk)]\n", MILLI * (nTime1 - nTimeStart), nTimeCheck * MICRO, nTimeCheck * MILLI / nBlocksTotal);

    // Do not allow blocks that contain transactions which 'overwrite' older transactions,
    // unless those are already completely spent.
    // If such overwrites are allowed, coinbases and transactions depending upon those
    // can be duplicated to remove the ability to spend the first instance -- even after
    // being sent to another address.
    // See BIP30 and http://r6.ca/blog/20120206T005236Z.html for more information.
    // This logic is not necessary for memory pool transactions, as AcceptToMemoryPool
    // already refuses previously-known transaction ids entirely.
    // This rule was originally applied to all blocks with a timestamp after March 15, 2012, 0:00 UTC.
    // Now that the whole chain is irreversibly beyond that time it is applied to all blocks except the
    // two in the chain that violate it. This prevents exploiting the issue against nodes during their
    // initial block download.
    bool fEnforceBIP30 = (!pindex->phashBlock) || // Enforce on CreateNewBlock invocations which don't have a hash.
                          !((pindex->nHeight==91842 && pindex->GetBlockHash() == uint256S("0x00000000000a4d0a398161ffc163c503763b1f4360639393e0e4c8e300e0caec")) ||
                           (pindex->nHeight==91880 && pindex->GetBlockHash() == uint256S("0x00000000000743f190a18c5577a3c2d2a1f610ae9601ac046a38084ccb7cd721")));

    // Once BIP34 activated it was not possible to create new duplicate coinbases and thus other than starting
    // with the 2 existing duplicate coinbase pairs, not possible to create overwriting txs.  But by the
    // time BIP34 activated, in each of the existing pairs the duplicate coinbase had overwritten the first
    // before the first had been spent.  Since those coinbases are sufficiently buried its no longer possible to create further
    // duplicate transactions descending from the known pairs either.
    // If we're on the known chain at height greater than where BIP34 activated, we can save the db accesses needed for the BIP30 check.
    assert(pindex->pprev);
    CBlockIndex *pindexBIP34height = g_pProofsHeaders && chainparams.GetConsensus().BIP34Hash.IsNull() ? nullptr : pindex->pprev->GetAncestor(chainparams.GetConsensus().BIP34Height);   // fbrules: same result, no walk
    //Only continue to enforce if we're below BIP34 activation height or the block hash at that height doesn't correspond.
    fEnforceBIP30 = fEnforceBIP30 && (!pindexBIP34height || !(pindexBIP34height->GetBlockHash() == chainparams.GetConsensus().BIP34Hash));

    if (fEnforceBIP30) {
        for (const auto& tx : block.vtx) {
            for (size_t o = 0; o < tx->vout.size(); o++) {
                if (view.HaveCoin(COutPoint(tx->GetHash(), o))) {
                    return state.DoS(100, error("ConnectBlock(): tried to overwrite transaction"),
                                     REJECT_INVALID, "bad-txns-BIP30");
                }
            }
        }
    }

    // Start enforcing BIP68 (sequence locks) and BIP112 (CHECKSEQUENCEVERIFY) using versionbits logic.
    int nLockTimeFlags = 0;
    if (VersionBitsState(pindex->pprev, chainparams.GetConsensus(), Consensus::DEPLOYMENT_CSV, versionbitscache) == THRESHOLD_ACTIVE) {
        nLockTimeFlags |= LOCKTIME_VERIFY_SEQUENCE;
    }

    // Get the script flags for this block
    unsigned int flags = GetBlockScriptFlags(pindex, chainparams.GetConsensus());

    int64_t nTime2 = GetTimeMicros(); nTimeForks += nTime2 - nTime1;
    LogPrint(BCLog::BENCH, "    - Fork checks: %.2fms [%.2fs (%.2fms/blk)]\n", MILLI * (nTime2 - nTime1), nTimeForks * MICRO, nTimeForks * MILLI / nBlocksTotal);

    CBlockUndo blockundo;

    // CVE-2024-52911: txdata is declared before control so it
    // outlives it. Locals are destroyed in reverse order, and control's
    // destructor waits for the script-check threads, which read txdata: on an
    // early return they could read it after it was freed.
    std::vector<PrecomputedTransactionData> txdata;
    txdata.reserve(block.vtx.size()); // Required so that pointers to individual PrecomputedTransactionData don't get invalidated

    CCheckQueueControl<CScriptCheck> control(fScriptChecks && nScriptCheckThreads ? &scriptcheckqueue : nullptr);
    // With no script threads (-par=1) CheckInputs runs each tx's scripts inline. The first failure is kept here and
    // returned where control.Wait() returns the threads' failure, with the same reason and score, so the later txs'
    // checks run in the same order at every -par. Once one has failed, later scripts are skipped, as the queue skips them.
    CValidationState stateInlineScripts;

    std::vector<int> prevheights;
    CAmount nFees = 0;
    int nInputs = 0;
    int64_t nSigOpsCost = 0;
    const bool fFamilyRules = FamilyRulesOn(pindex->nHeight);
    unsigned int nBlockLegacySigOps = 0;   // from the switch: the block's legacy signature operations so far
    uint64_t nBlockCheckUnits = 0;         // from the switch: the block's signature checks so far (GetTxCheckUnits)
    blockundo.vtxundo.reserve(block.vtx.size() - 1);
    CAmount nDepositPayout = 0;
    // Coinbase outputs already claimed as a deposit or refund payout. vout[0]
    // is the block maker's own and never counts as one. Every payout claims
    // its output, so one output can't settle both a refund and a deposit
    // payout (the maker keeping the other), and no payout can be vout[0].
    std::set<size_t> setClaimedPayouts{0};
    CoinbasePayoutIndex payoutIndex(block.vtx[0]->vout);   // the claims below, without a coinbase scan each
    CAmount nRefundPayout = 0;
    std::multimap<std::pair<CScript, CAmount>, uint256> mapRefundOutputs;
    std::vector<SidechainWithdrawal> vRefundedWithdrawal;
    std::set<uint256> setRefundWithdrawalID;
    std::vector<BitAsset> vAsset;

    BlockNewBills billNew;                      // bills issued in this block
    std::map<uint32_t, CBill> mapBillUpdate;    // pre-existing bills mutated in this block
    uint32_t nBillIDNext = 0;                   // lazily seeded from BillDB
    BlockNewHouses houseNew;                    // houses registered in this block
    HouseMemberEffects memberEffects;           // member records this block writes (one op per house)
    TokenEffects tokenEffects;                  // token claim records this block writes, and claim totals
    std::set<uint32_t> setMemberOpHouse;
    std::set<uint32_t> setRateOpHouse;          // D-2026-11-11-3: houses with a rate op (POST or SETKEY) in this block
    HouseBlockStage stageHouse;                 // pre-existing houses changed in this block (HR1-1's class guard:
                                                // every write goes through Stage, every read through Get)
    // A house's header in the block so far (the checks that read no partner): the overlay of every full read here
    const std::function<bool(uint32_t, CHouseHeader&)> fnHouseHeaderSoFar = [&](uint32_t nID, CHouseHeader& header) {
        OpRead(OpReadKind::KEY, "fnGetHouse");
        const bool fFound = HouseHeaderSoFar(stageHouse, houseNew, nID, header);
        CheckHouseHeaderRead(nID, fFound, header, [&](CHouse& house) {
            if (stageHouse.Get(nID, house)) return true;
            if (const CHouse* pNew = houseNew.Find(nID)) { house = *pNew; return true; }
            return phousetree->GetHouse(nID, house);
        }, "the block so far");
        return fFound;
    };
    // D-2026-12-02-1: the houses whose one-op-per-block slot an op of this block took. Apart from stageHouse
    // since ESCROW_MERGE takes no slot: it stages its list change there (later ops read it) without taking the slot.
    std::set<uint32_t> setHouseSlotTaken;
    uint32_t nHouseIDNext = 0;                  // lazily seeded from HouseDB
    std::map<uint32_t, CPool> mapPoolUpdate;    // pools created or mutated in this block
    std::vector<uint32_t> vPoolRemove;          // pools RETIREd (deleted) this block
    std::set<uint32_t> setPoolTouched;          // ONE pool op per pool per block

    // Side-DB lifecycle: HouseDB, BillDB, PoolDB and the units DB carry a
    // best-block marker written ATOMICALLY with each block's effects. Normally the
    // marker sits at the parent; if it is at THIS block or a descendant, the
    // effects are already in the DB (crash replay - the coins DB lagged the
    // side DBs) and the side-DB sections must be SKIPPED, not re-applied:
    // re-application double-counts (topups, nMintedUnits) and the ATTEST
    // priors check would reject the canonical chain outright. Any other
    // marker position is unhealable divergence - abort to -reindex rather
    // than fork off silently. fJustCheck never reaches the flush, and a
    // template builds on the tip (marker == parent), so the check is real-
    // connect only.
    // One flag for HouseDB, BillDB, PoolDB and the units DB. They are at this block together or not
    // at all (refactor 2: one batch commits them all, and the start-up check refuses views whose markers differ), so a
    // mix here is damage (-reindex).
    // On a replay every credit check and side-DB write of the block is skipped (it passed them before any DB committed,
    // and the markers name this block). The lookups a replay still makes, for the coin tags (each reads a key no later
    // block changes):
    //   - BillDB 'H' (GetBillIDByHash) for an ISSUE's dense id: written by that ISSUE, erased only by undoing its block;
    //   - HouseDB 'E' (GetHouseIDByHash) for a REGISTER's dense id: written with every write of that house, always with
    //     the same id, erased only by undoing the REGISTER's block.
    //   Every other replayed id comes from the payload (TOPUP, ADMIT, DEFER, ESCROW_MERGE, ENDORSE, bill ops 5-8).
    bool fSideDBReplay = false;
    // The same for the sidechain DB (deposits, withdrawals, bundles),
    // whose marker the block's one side-DB commit writes with every other DB's. On a
    // replay its checks would read the DB this very block already changed (the
    // bundle is not new, the refund is spent, the deposit pointer has moved) and
    // reject this node's own valid block for good; so they are skipped, and the
    // block's effects are not written again.
    bool fSidechainDBReplay = false;
    // The units DB: same marker rule (fSideDBReplay). Every units read and write of this block goes through
    // unitsView; it is written with the marker at the end, or dropped (fJustCheck, a replay).
    // The FB6CAPS log line (a test gate reads it), regtest only.
    const bool fRegtestCapsLog = Params().NetworkIDString() == CBaseChainParams::REGTEST && !fJustCheck;
    int64_t nCapsLogMicros = 0;   // the block's FB6CAPS lines, all told (g_nLastCapsLogMicros)
    CUnitsView unitsView(punitsdb.get());
    // Block-start reads: W and M (the swap totals) are read as of the block's start - the units DB, which this block
    // writes only at its end - so a non-slot writer (SWAP_DONE, SWAP_PAY) can't change a slot-taking reader by its
    // place in the block. (A replay never runs the house checks: units are written after houses, so a units replay is a
    // house replay.)
    CUnitsView unitsBlockStart(punitsdb.get());
    // The block-start read rule (a check that reads state another tx in the same block could write reads it as of the
    // block's start): for the checks that read a house's status without taking its slot - a note or deposit DEMAND, a
    // pool CREATE, SWAP_PAY's insolvency check, a bill's reference house - the house DB.
    const std::function<bool(uint32_t, CHouse&)> fnHouseAtBlockStart = [](uint32_t nID, CHouse& house) {
        return phousetree->GetHouse(nID, house);   // the house DB: this block's changes are staged until its end
    };
    const std::function<bool(uint32_t, CHouseHeader&)> fnHouseHeaderAtBlockStart = [](uint32_t nID, CHouseHeader& h) {
        const bool fFound = phousetree->GetHouseHeader(nID, h);
        CheckHouseHeaderRead(nID, fFound, h, [nID](CHouse& house) { return phousetree->GetHouse(nID, house); },
                             "the block's start");
        return fFound;
    };
    // The views every check of this block reads (readview.h): issuing checks count gold against the block so far.
    ReadViewScope readViewScope(&unitsView, &unitsBlockStart, &fnHouseAtBlockStart, &fnHouseHeaderAtBlockStart);
    ShortfallLedgerBlockScope ledgerBlockScope;   // each house's block-start shortfall ledger, decoded once a block
    // The side DBs save this block as their best block with its effects (synced); the block index saves hourly. Write
    // the index first (the periodic write, early), so that after a hard stop the markers always name a block the node
    // knows. Otherwise VerifyDB's reconnect at startup (check level 4) and every block reconnected from disk would find
    // a marker on an unknown block and stop with "-reindex" (gate crash_flushed_roundtrip). Not for VerifyDB's
    // throwaway reconnect (fSideDB=false), which writes no side DB.
    if (!fJustCheck && fSideDB && setDirtyBlockIndex.count(pindex) && !WriteBlockIndexToDisk(state))
        return false;
    if (!fJustCheck) {
        const auto SideDBReplayStatus = [&](const uint256& hashSideBest, bool& fReplayOut) {
            fReplayOut = false;
            if (hashSideBest.IsNull())
                return true;                     // bootstrap: marker starts with the first flush
            if (pindex->pprev && hashSideBest == pindex->pprev->GetBlockHash())
                return true;                     // normal: DB is at the parent
            BlockMap::iterator it = mapBlockIndex.find(hashSideBest);
            if (it == mapBlockIndex.end())
                return false;                    // marker on an unknown block
            const CBlockIndex* pMarker = it->second;
            if (pMarker->nHeight >= pindex->nHeight && pMarker->GetAncestor(pindex->nHeight) == pindex) {
                fReplayOut = true;               // this block already applied
                return true;
            }
            return false;                        // diverged (other branch / behind with gaps)
        };
        bool fHouseDBReplay = false, fBillDBReplay = false, fPoolDBReplay = false, fUnitsDBReplay = false;
        uint256 hashHouseBest;
        phousetree->GetBestBlock(hashHouseBest);
        if (!SideDBReplayStatus(hashHouseBest, fHouseDBReplay))
            return AbortNode(state, "HouseDB is out of sync with the chain (crash damage?) - restart with -reindex");
        uint256 hashBillBest;
        pbilltree->GetBestBlock(hashBillBest);
        if (!SideDBReplayStatus(hashBillBest, fBillDBReplay))
            return AbortNode(state, "BillDB is out of sync with the chain (crash damage?) - restart with -reindex");
        uint256 hashPoolBest;
        ppooltree->GetBestBlock(hashPoolBest);
        if (!SideDBReplayStatus(hashPoolBest, fPoolDBReplay))
            return AbortNode(state, "PoolDB is out of sync with the chain (crash damage?) - restart with -reindex");
        uint256 hashUnitsBest;
        punitsdb->GetBestBlock(hashUnitsBest);
        if (!SideDBReplayStatus(hashUnitsBest, fUnitsDBReplay))
            return AbortNode(state, "UnitsDB is out of sync with the chain (crash damage?) - restart with -reindex");
        if (fHouseDBReplay != fBillDBReplay || fPoolDBReplay != fBillDBReplay || fUnitsDBReplay != fBillDBReplay)
            return AbortNode(state, strprintf("The side DBs stand at different blocks at block %s (bill %s, house %s, "
                                              "units %s, pool %s; refactor step 3b) - restart with -reindex",
                                              pindex->GetBlockHash().ToString(), hashBillBest.ToString(),
                                              hashHouseBest.ToString(), hashUnitsBest.ToString(), hashPoolBest.ToString()));
        fSideDBReplay = fBillDBReplay;
        if (fSideDB) {
            uint256 hashSidechainBest;
            psidechaintree->GetBestBlock(hashSidechainBest);
            if (!SideDBReplayStatus(hashSidechainBest, fSidechainDBReplay))
                return AbortNode(state, "SidechainDB is out of sync with the chain (crash damage?) - restart with -reindex");
            if (fSidechainDBReplay)
                LogPrintf("%s: block %s: its sidechain effects are already in the DB (replay after an unclean stop)\n",
                          __func__, pindex->GetBlockHash().ToString());
            // Refactor 2: one batch writes every side DB, so they hold this block all or none.
            if (fSidechainIndex && !hashSidechainBest.IsNull() && fSidechainDBReplay != fSideDBReplay)
                return AbortNode(state, strprintf("The sidechain DB and the other side DBs stand at different blocks at "
                                                  "block %s (sidechain %s, bill %s) - restart with -reindex",
                                                  pindex->GetBlockHash().ToString(), hashSidechainBest.ToString(),
                                                  hashBillBest.ToString()));
        }
    }

    // GOLD_B.md, D-2026-11-07-1: the chain clock advances AFTER this block's transactions (below), so they are judged
    // on the parent's clock - known to the mempool, the template check and connect alike (a block's own time is fixed
    // only after its contents are bid, so a window judged on it could make a mined block invalid).

    // The block's consensus slots, over the whole block before any tx connects (order-free).
    if (!CheckBlockCreditSlots(block, state))
        return false;

    BlockSpentIndex spentInBlock(block);   // HR1-12: the proof-coin resolvers' index of this block's spends
    // The clock reads' memo lives for the tx loop: no clock record changes before AdvanceChainClock, after it.
    OpMemoScope memoScope;
    // From the family rules' switch, the per-block budget of walk units (block cost), each tx charged from the house
    // records as the block found them before its checks run. A replay runs no house check (and the house DB already
    // holds this block), so it charges nothing.
    const bool fWalkBudget = FamilyRulesOn(pindex->nHeight) && !fSideDBReplay;
    // The houses the block's transactions name are a superset of every block-start ledger read (the read guard,
    // ShortfallLedgerChargedScope): from the switch, with the units; under -checkstages (regtest, the unit tests) at
    // every height too, the houses alone (payload bytes: no read, no unit).
    const bool fWalkNames = fWalkBudget || (g_fCheckStages && !fSideDBReplay);
    BlockWalkMeter walkMeter(pindex->nHeight, fnHouseAtBlockStart,
                             [&unitsBlockStart](uint32_t nID) { return ShortfallLedgerEntries(unitsBlockStart, nID); },
                             [](uint32_t nID, CBill& bill) {
                                 return pbilltree->GetBill(nID, bill);   // the bill DB: staged until the block's end
                             },
                             fWalkBudget,
                             [&unitsBlockStart](const COutPoint& out) {   // the frozen-units records at the block's start
                                 uint64_t nFrozen = 0;
                                 return unitsBlockStart.Get(IssuedFrozenKey(out.hash, out.n), nFrozen);
                             });
    ShortfallLedgerChargedScope ledgerCharged(fWalkNames ? &walkMeter.Named() : nullptr);
    // And every house record read from here (HouseDB::GetHouse, the partner record with it) is of a house the block's
    // walk units charged (HousePartnersReadUnits): the house record read guard, the meter's own reads aside.
    HousePartnersChargedScope housesCharged(fWalkNames ? &walkMeter.PartnersRead() : nullptr);
    // And every bill record read (BillDB::GetBill) is of a bill the walk units charged (BillReadByTx's).
    BillsChargedScope billsCharged(fWalkNames ? &walkMeter.BillsCharged() : nullptr);
    for (unsigned int i = 0; i < block.vtx.size(); i++)
    {
        const CTransaction &tx = *(block.vtx[i]);
        g_nReplayLogTx = (int)i;

        SetHouseReadGuardContext(GetOpRule(tx).pszName);
        if (fWalkNames && !tx.IsCoinBase()) {
            const uint64_t nBefore = walkMeter.Total();
            uint64_t nWalkUnits = 0;
            {
                HousePartnersChargedScope meterReads(nullptr);   // the meter reads the records it charges
                BillsChargedScope meterBills(nullptr);
                nWalkUnits = walkMeter.Add(tx);
            }
            if (fWalkBudget && walkMeter.Total() > MAX_BLOCK_WALK_UNITS)
                return state.DoS(100, error("ConnectBlock(): %s takes the block past %u walk units (%u, then %u)",
                                            tx.GetHash().ToString(), MAX_BLOCK_WALK_UNITS, nBefore, nWalkUnits),
                                 REJECT_INVALID, "bad-blk-walk-units");
        }

        // From the family rules' switch (block cost, part 3), the signature checks tx can make (GetTxCheckUnits, in
        // units), counted before any of them runs (its refund requests' below are its first): at most
        // MAX_TX_CHECK_UNITS, and the block's, with UNITS_WALK for each of its walk units so far (the meter's total,
        // tx's own included; none in a replay, which charges no walk units), at most MAX_BLOCK_CHECK_UNITS.
        if (fFamilyRules) {
            const uint64_t nCheckUnits = GetTxCheckUnits(tx, view, flags);
            if (nCheckUnits > MAX_TX_CHECK_UNITS)
                return state.DoS(100, error("ConnectBlock(): %s makes %s signature checks", tx.GetHash().ToString(),
                                            FormatCheckUnits(nCheckUnits)), REJECT_INVALID, "bad-txns-sigchecks");
            nBlockCheckUnits += nCheckUnits;
            const uint64_t nWalkCheckUnits = UNITS_WALK * walkMeter.Total();
            if (nBlockCheckUnits + nWalkCheckUnits > MAX_BLOCK_CHECK_UNITS)
                return state.DoS(100, error("ConnectBlock(): the block's signature checks pass %u at %s (%s, of which "
                                            "its walk units %s)", MAX_BLOCK_SIG_CHECKS, tx.GetHash().ToString(),
                                            FormatCheckUnits(nBlockCheckUnits + nWalkCheckUnits),
                                            FormatCheckUnits(nWalkCheckUnits)),
                                 REJECT_INVALID, "bad-blk-sigchecks");
        }

        nInputs += tx.vin.size();

        // Find & verify refund request txns - verify coinbase payouts later
        for (const CTxOut& o : tx.vout) {
            const CScript& scriptPubKey = o.scriptPubKey;
            uint256 id;
            std::vector<unsigned char> vchSig;
            if (!scriptPubKey.IsWithdrawalRefundRequest(id, vchSig))
                continue;

            if (id.IsNull()) {
                return state.DoS(100, error("%s: Invalid Withdrawal refund!", __func__),
                            REJECT_INVALID, "verify-withdrawal-refund-no-script");
            }

            // VerifyDB's level-4 reconnect (fSideDB=false) runs against a
            // sidechain DB that level 3 did not roll back, so the row it
            // refunds is already SPENT. It still checks that the row exists,
            // the signature and the refund destination.
            SidechainWithdrawal withdrawal;
            if (!VerifyWithdrawalRefundRequest(id, vchSig, withdrawal, fSideDB && !fSidechainDBReplay /* fRequireUnspent */)) {
                return state.DoS(100, error("%s: Invalid Withdrawal refund!", __func__),
                            REJECT_INVALID, "verify-withdrawal-refund-invalid");
            }

            if (setRefundWithdrawalID.count(id)) {
                return state.DoS(100, error("%s: Invalid Withdrawal refund!", __func__),
                            REJECT_INVALID, "verify-withdrawal-refund-duplicate");
            }
            setRefundWithdrawalID.insert(id);

            // Keep track of refund request outputs so that we can verify they
            // each have a matching coinbase payout output later.
            CScript scriptDest = GetScriptForDestination(DecodeDestination(withdrawal.strRefundDestination));
            mapRefundOutputs.insert(std::pair<std::pair<CScript, CAmount>, uint256>( std::make_pair(scriptDest, withdrawal.amount), id));

            // Update withdrawal object status and keep track of it so that we can apply
            // the update later if all verification checks work out.
            withdrawal.status = WITHDRAWAL_SPENT;
            vRefundedWithdrawal.push_back(withdrawal);

            // Keep track of the total refunded Withdrawal amount for the block
            nRefundPayout += withdrawal.amount;
        }

        // Perform non coinbase txn checks
        CAmount nTxFeeBill = 0;
        if (!tx.IsCoinBase())
        {
            CAmount txfee = 0;
            if (!Consensus::CheckTxInputs(tx, state, view, pindex->nHeight, txfee)) {
                return error("%s: Consensus::CheckTxInputs: %s, %s", __func__, tx.GetHash().ToString(), FormatStateMessage(state));
            }
            // From the family rules' switch, a family OP_TRUE input's scriptSig is empty (FamilyOpTrueScriptSigsEmpty)
            if (FamilyRulesOn(pindex->nHeight) && !FamilyOpTrueScriptSigsEmpty(tx, view))
                return state.DoS(100, error("%s: %s: bad-txns-optrue-scriptsig", __func__, tx.GetHash().ToString()),
                                 REJECT_INVALID, "bad-txns-optrue-scriptsig");
            // From the family rules' switch, the per-block budgets of legacy signature operations, before any script
            // runs: each tx's (counted as the pool counts it: its scriptSigs, the scripts it spends, their P2SH redeem
            // scripts) at most MAX_TX_LEGACY_SIGOPS, and the block's at most MAX_BLOCK_LEGACY_SIGOPS.
            if (fFamilyRules) {
                const unsigned int nLegacySigOps = GetSpentLegacySigOps(tx, view);
                if (nLegacySigOps > MAX_TX_LEGACY_SIGOPS)
                    return state.DoS(100, error("ConnectBlock(): %s runs %u legacy sigops", tx.GetHash().ToString(),
                                                nLegacySigOps), REJECT_INVALID, "bad-txns-legacy-sigops");
                nBlockLegacySigOps += nLegacySigOps;
                if (nBlockLegacySigOps > MAX_BLOCK_LEGACY_SIGOPS)
                    return state.DoS(100, error("ConnectBlock(): the block's legacy sigops pass %u at %s",
                                                MAX_BLOCK_LEGACY_SIGOPS, tx.GetHash().ToString()),
                                     REJECT_INVALID, "bad-blk-legacy-sigops");
            }
            nFees += txfee;
            nTxFeeBill = txfee;
            if (!MoneyRange(nFees)) {
                return state.DoS(100, error("%s: accumulated fee in the block out of range.", __func__),
                                 REJECT_INVALID, "bad-txns-accumulated-fee-outofrange");
            }

            // Check that transaction is BIP68 final
            // BIP68 lock checks (as opposed to nLockTime checks) must
            // be in ConnectBlock because they require the UTXO set
            prevheights.resize(tx.vin.size());
            for (size_t j = 0; j < tx.vin.size(); j++) {
                prevheights[j] = view.AccessCoin(tx.vin[j].prevout).nHeight;
            }

            if (!SequenceLocks(tx, nLockTimeFlags, &prevheights, *pindex)) {
                return state.DoS(100, error("%s: contains a non-BIP68-final transaction", __func__),
                                 REJECT_INVALID, "bad-txns-nonfinal");
            }
        }

        // Count deposit output amounts and collect deposits
        std::vector<SidechainDeposit> vDeposit;
        if (tx.IsCoinBase()) {
            for (const CTxOut& out : tx.vout) {
                const CScript& scriptPubKey = out.scriptPubKey;

                std::vector<unsigned char> vch;
                if (!scriptPubKey.IsSidechainObj(vch))
                    continue;

                SidechainObj *obj = ParseSidechainObj(vch);
                if (!obj) {
                    return state.DoS(90, error("%s: invalid sidechain obj script", __func__), REJECT_INVALID, "invalid-sidechain-obj-script");
                }
                // Owns obj on every exit, the non-deposit `continue` below
                // included.
                std::unique_ptr<SidechainObj> objOwner(obj);

                if (obj->sidechainop != DB_SIDECHAIN_DEPOSIT_OP)
                    continue;

                const SidechainDeposit *deposit = (const SidechainDeposit *) obj;

                // Only what is owed counts towards the coinbase limit. An
                // unowed record (dust at or below the fee, an address that does
                // not decode, the return marker "D") is recorded but paid to no
                // one; counting it would let the block maker take it. A negative
                // record still lowers the limit. Signed range, no std::abs: abs(INT64_MIN) is undefined.
                CTxOut outOwed;
                const bool fOwed = GetDepositPayoutOutput(*deposit, outOwed);
                const CAmount nCount = fOwed ? deposit->amtUserPayout : std::min<CAmount>(deposit->amtUserPayout, 0);
                if (!MoneyRangeSigned(nCount) || !MoneyRangeSigned(nDepositPayout + nCount))
                    return state.DoS(100, error("%s: deposit payouts out of range", __func__),
                                     REJECT_INVALID, "bad-deposit-amount-range");
                nDepositPayout += nCount;

                vDeposit.push_back(SidechainDeposit(deposit));
            }
        }

        // Verify new deposit payouts (DEPOSITS_664_SPEC). Each record stands
        // alone: no chain of treasury outputs, so no baseline.
        //
        // - Each L1 treasury outpoint is recorded once
        //
        // - The record is what the L1 recorded and credits what the enforcer
        // says it added to the treasury; a withdrawal return credits nothing
        // (CheckDepositWithL1)
        //
        // - Check for a coinbase payout output matching each deposit
        //
        if (fCheckBMM && vDeposit.size() && !fSidechainDBReplay) {
            // Coinbase outputs already spoken for by an earlier deposit in
            // THIS block go in setClaimedPayouts (above). Without it, two
            // identical deposits are both satisfied by one output and the
            // miner keeps the difference.
            std::set<COutPoint> setDepositOutpoints;

            // Check deposit payout amounts & find coinbase output
            L1BlockEventsMemo l1Events;
            for (const SidechainDeposit& d : vDeposit) {
                // Once per L1 outpoint, against the DB (the chain up to pprev)
                // and this block, so no block can repeat a deposit and a payout
                // to credit the deposit again.
                const COutPoint outpoint(d.dtx.GetHash(), d.nBurnIndex);
                if (!setDepositOutpoints.insert(outpoint).second || psidechaintree->HaveDepositOutpoint(outpoint))
                    return state.DoS(90, error("%s: sidechain deposit %s:%u is already recorded:\n%s", __func__,
                                               outpoint.hash.ToString(), outpoint.n, d.ToString()),
                                     REJECT_INVALID, "bad-deposit-duplicate");

                // The record is what the L1 recorded
                std::string strWhy;
                CAmount nCredit = 0;
                const L1Answer answer = CheckDepositWithL1(d, block.hashMainchainBlock, nCredit, strWhy, &l1Events);
                if (answer == L1Answer::UNKNOWN)
                    return state.Error(strprintf("%s: %s: deposit %s: %s", L1_UNKNOWN, __func__, d.dtx.GetHash().ToString(), strWhy));
                if (answer == L1Answer::NO)
                    return state.DoS(0, error("%s: sidechain deposit %s is not what the L1 recorded: %s", __func__,
                                              d.dtx.GetHash().ToString(), strWhy),
                                     REJECT_INVALID, "bad-deposit-l1");

                if (d.amtUserPayout != nCredit) {
                    return state.DoS(90, error("%s: invalid sidechain deposit amount:\n%s", __func__, d.ToString()), REJECT_INVALID, "invalid-deposit-amount");
                }

                // Ask the SAME question the builder asked. A deposit that is
                // owed nothing (dust at or below the fee, or an undecodable
                // depositor-supplied destination) is recorded but not paid;
                // demanding an output for it would make the node reject its own
                // blocks.
                CTxOut required;
                if (!GetDepositPayoutOutput(d, required))
                    continue;

                // Now check coinbase outputs
                if (!payoutIndex.Claim(required, setClaimedPayouts)) {
                    return state.DoS(90, error("%s: sidechain deposit missing output:\n%s", __func__, d.ToString()), REJECT_INVALID, "invalid-deposit-missing-output");
                }
            }
        }

        // GetTransactionSigOpCost counts 3 types of sigops:
        // * legacy (always)
        // * p2sh (when P2SH enabled in flags and excludes coinbase)
        // * witness (when witness enabled in flags and excludes coinbase)
        nSigOpsCost += GetTransactionSigOpCost(tx, view, flags);
        if (nSigOpsCost > MAX_BLOCK_SIGOPS_COST)
            return state.DoS(100, error("ConnectBlock(): too many sigops"),
                             REJECT_INVALID, "bad-blk-sigops");

        txdata.emplace_back(tx);
        if (!tx.IsCoinBase())
        {
            std::vector<CScriptCheck> vChecks;
            bool fCacheResults = fJustCheck; /* Don't cache results if we're actually connecting blocks (still consult the cache, though) */
            if (nScriptCheckThreads) {
                if (!CheckInputs(tx, state, view, fScriptChecks, flags, fCacheResults, fCacheResults, txdata[i], &vChecks))
                    return error("ConnectBlock(): CheckInputs on %s failed with %s",
                        tx.GetHash().ToString(), FormatStateMessage(state));
                control.Add(vChecks);
            } else if (stateInlineScripts.IsValid()) {
                CValidationState stateTx;
                if (!CheckInputs(tx, stateTx, view, fScriptChecks, flags, fCacheResults, fCacheResults, txdata[i], nullptr)) {
                    error("ConnectBlock(): CheckInputs on %s failed with %s", tx.GetHash().ToString(), FormatStateMessage(stateTx));
                    stateInlineScripts = stateTx;
                }
            }
        }

        // New asset: its identity is its txid; CheckTransaction has
        // pinned the shape and metadata, ComputeAssetTags (in CheckTxInputs)
        // the inputs. Only the RPC index record is staged here.
        if (tx.nVersion == TRANSACTION_BITASSET_CREATE_VERSION && !tx.IsCoinBase()) {
            BitAsset asset;
            asset.txid = tx.GetHash();
            asset.strTicker = tx.ticker;
            asset.strHeadline = tx.headline;
            asset.payload = tx.payload;
            asset.nDecimals = tx.nDecimals;
            asset.nSupply = tx.vout[1].nValue;
            CTxDestination dest;
            if (ExtractDestination(tx.vout[0].scriptPubKey, dest))
                asset.strController = EncodeDestination(dest);
            if (ExtractDestination(tx.vout[1].scriptPubKey, dest))
                asset.strOwner = EncodeDestination(dest);
            asset.hashBlock = block.GetHash();
            asset.nHeight = pindex->nHeight;
            vAsset.push_back(asset);
        }

        // Bill operations - validate against BillDB plus bills already
        // touched earlier in this block, and stage the resulting records
        uint32_t nNewBillID = 0;
        if (fSideDBReplay && tx.nVersion == TRANSACTION_BILL_VERSION) {
            // Crash replay: effects already in BillDB - recover the dense id for coin tagging only, from the op table's
            // tagId (the same call as RollforwardBlock's).
            nNewBillID = OpReplayTagID(tx, ReplayBillIDByHash, ReplayHouseIDByHash);

            // One batch committed every side DB (refactor 2), so a replay finds them all at the block, and the house
            // halves of bill ops (DISCOUNT, the retires and claims, RECOURSE's escrow form) are in HouseDB already.
        }
        else if (tx.nVersion == TRANSACTION_BILL_VERSION) {
            auto fnGetBill = [&](uint32_t nID, CBill& bill) {
                OpRead(OpReadKind::KEY, "fnGetBill");
                std::map<uint32_t, CBill>::const_iterator it = mapBillUpdate.find(nID);
                if (it != mapBillUpdate.end()) {
                    bill = it->second;
                    return true;
                }
                if (const CBill* pNew = billNew.Find(nID)) {
                    bill = *pNew;
                    return true;
                }
                return pbilltree->GetBill(nID, bill);
            };
            auto fnHaveBillHash = [&](const uint256& hash) {
                OpRead(OpReadKind::INDEX, "fnHaveBillHash");
                if (billNew.HaveHash(hash))
                    return true;
                return pbilltree->HaveBillHash(hash);
            };
            // DISCOUNT, the house retires and claims and RECOURSE's escrow form
            // mutate a CHouse, so the bill section reads houses through the
            // SAME staged overlay the house / note / deposit sections use - the
            // bill section runs first in this loop, so its staged update is
            // what a later same-house op collides with.
            auto fnGetHouseForBill = [&](uint32_t nID, CHouse& house) {
                OpRead(OpReadKind::KEY, "fnGetHouse");
                if (stageHouse.Get(nID, house)) return true;
                if (const CHouse* pNew = houseNew.Find(nID)) { house = *pNew; return true; }
                return phousetree->GetHouse(nID, house);
            };
            // The DISCOUNT reserve proof resolves against PARENT-CHAIN state,
            // recovering a coin spent by an earlier tx in THIS block from that
            // tx's undo entry - the HOUSE_OP_ATTEST / NOTE_OP_MINT resolver
            // verbatim. This keeps discount validity order-independent within
            // the block, so no feerate ordering can turn a valid template
            // invalid.
            auto fnGetProofCoinForBill = [&](const COutPoint& out, Coin& coin) {
                OpReadCoin(out, "fnGetProofCoin");
                return ProofCoinAtParent(view, spentInBlock, blockundo, out, i, coin);   // HR1-12
            };
            auto fnGetBlockHashForBill = [&](uint32_t nH, uint256& hash) {
                OpRead(OpReadKind::INDEX, "fnGetBlockHash");
                if ((int64_t)nH >= (int64_t)pindex->nHeight)
                    return false;
                const CBlockIndex* pAsOf = pindex->GetAncestor((int)nH);
                if (!pAsOf)
                    return false;
                hash = pAsOf->GetBlockHash();
                return true;
            };

            CBill billResult;
            CHouse houseResultBill;
            bool fHouseChangedBill = false;
            if (!CheckBillOperation(tx, state, pindex->nHeight, nTxFeeBill, fnGetBill, fnHaveBillHash,
                    fnGetHouseForBill, fnHouseHeaderSoFar, fnGetProofCoinForBill, fnGetBlockHashForBill,
                    billResult, houseResultBill, fHouseChangedBill, OpPath::BLOCK))
                return error("ConnectBlock(): CheckBillOperation on %s failed with %s",
                    tx.GetHash().ToString(), FormatStateMessage(state));

            // A bill op that changes a house (fHouseChangedBill) takes the owning house's one-op-per-house-per-block
            // slot, under the SAME collision rule as a governance op or a note MINT. RECOURSE's escrow form changes the
            // op-8 house, so it is counted here like ops 10/11; the plain form changes none (the pool holds one that
            // names a house to the slot anyway: stricter, never looser).
            if (fHouseChangedBill) {
                if (houseNew.Find(houseResultBill.nHouseID))
                    return state.DoS(100, error("ConnectBlock(): bill op on house %u registered this block",
                        houseResultBill.nHouseID), REJECT_INVALID, "bad-house-multiple-ops");
                if (!setHouseSlotTaken.insert(houseResultBill.nHouseID).second)
                    return state.DoS(100, error("ConnectBlock(): second house-state change for house %u this block",
                        houseResultBill.nHouseID), REJECT_INVALID, "bad-house-multiple-ops");
                if (!stageHouse.Stage(houseResultBill, tx.GetHash(), state))
                    return false;
            }

            if (GetOpRule(tx).apply & APPLY_BILL_NEW) {   // the op table: ISSUE creates its bill, the rest update one
                if (nBillIDNext == 0) {
                    uint32_t nIDLast = 0;
                    pbilltree->GetLastBillID(nIDLast);
                    nBillIDNext = nIDLast + 1;
                }
                billResult.nBillID = nBillIDNext++;
                billNew.Add(billResult);
                if (GetOpRule(tx).fTagLive)
                    nNewBillID = billResult.nBillID;
            } else {
                if (!billNew.Replace(billResult))   // an op on a bill this block issued replaces it there
                    mapBillUpdate[billResult.nBillID] = billResult;
            }
        }

        // House operations - validate against HouseDB plus houses already
        // touched in this block. Consensus rule: ONE house-slot op per house
        // per block (member and rate ops have their own slots, ESCROW_MERGE
        // none), so no op's verdict depends on another op of its house in the
        // block.
        uint32_t nNewHouseID = 0;
        if (fSideDBReplay && tx.nVersion == TRANSACTION_HOUSE_VERSION) {
            // Crash replay: effects already in HouseDB - recover the dense id for coin tagging only, from the op
            // table's tagId (the same call as RollforwardBlock's).
            nNewHouseID = OpReplayTagID(tx, ReplayBillIDByHash, ReplayHouseIDByHash);
        }
        else if (tx.nVersion == TRANSACTION_HOUSE_VERSION) {
            auto fnGetHouse = [&](uint32_t nID, CHouse& house) {
                OpRead(OpReadKind::KEY, "fnGetHouse");
                if (stageHouse.Get(nID, house))
                    return true;
                if (const CHouse* pNew = houseNew.Find(nID)) {
                    house = *pNew;
                    return true;
                }
                return phousetree->GetHouse(nID, house);
            };
            auto fnHaveHouseHash = [&](const uint256& hash) {
                OpRead(OpReadKind::INDEX, "fnHaveHouseHash");
                if (houseNew.HaveHash(hash))
                    return true;
                return phousetree->HaveHouseHash(hash);
            };
            auto fnHaveClassID = [&](const std::string& strClassID) {
                OpRead(OpReadKind::INDEX, "fnHaveClassID");
                if (houseNew.HaveClass(strClassID))
                    return true;
                return phousetree->HaveClassID(strClassID);
            };

            // ATTEST reserve proofs verify against the PARENT-chain state: a
            // coin spent by an EARLIER tx in this block was unspent at the
            // parent, so recover it from that tx's undo entry. This keeps
            // attestation validity order-independent within the block (no
            // feerate-ordering can invalidate a template) while any coin
            // already spent BEFORE this block stays a hard failure.
            auto fnGetProofCoin = [&](const COutPoint& out, Coin& coin) {
                OpReadCoin(out, "fnGetProofCoin");
                return ProofCoinAtParent(view, spentInBlock, blockundo, out, i, coin);   // HR1-12
            };
            auto fnGetBlockHash = [&](uint32_t nH, uint256& hash) {
                OpRead(OpReadKind::INDEX, "fnGetBlockHash");
                if ((int64_t)nH >= (int64_t)pindex->nHeight)
                    return false;
                const CBlockIndex* pAsOf = pindex->GetAncestor((int)nH);
                if (!pAsOf)
                    return false;
                hash = pAsOf->GetBlockHash();
                return true;
            };

            if (IsHouseMemberOp(tx.nHouseOp)) {
                // A member-list op: checked against the CONFIRMED house and member records only, so
                // its place in the block does not matter; one per house per block keeps its priors exact. Its
                // records are written with the block's house effects.
                auto fnGetHouseDB = [](uint32_t nID, CHouse& house) { OpRead(OpReadKind::KEY, "fnGetHouse"); return phousetree->GetHouse(nID, house); };
                auto fnGetMember = [](uint32_t nID, const uint160& key, CHouseMember& rec) { OpRead(OpReadKind::INDEX, "fnGetMember"); return phousetree->GetHouseMember(nID, key, rec); };
                auto fnGetCount = [](uint32_t nID) { OpRead(OpReadKind::INDEX, "fnGetCount"); return phousetree->GetHouseMemberCount(nID); };
                HouseMemberEffects eff;
                if (!CheckHouseMemberOperation(tx, state, pindex->nHeight, fnGetHouseDB, fnGetMember, fnGetCount, eff, OpPath::BLOCK))
                    return error("ConnectBlock(): CheckHouseMemberOperation on %s failed with %s",
                        tx.GetHash().ToString(), FormatStateMessage(state));
                for (const auto& kv : eff.mapCount) {
                    if (!setMemberOpHouse.insert(kv.first).second)
                        return state.DoS(100, error("ConnectBlock(): second member op in block for house %u", kv.first),
                            REJECT_INVALID, "bad-house-member-multiple-ops");
                    memberEffects.mapCount[kv.first] = kv.second;
                }
                for (const auto& kv : eff.mapRecord)
                    memberEffects.mapRecord[kv.first] = kv.second;
            } else if (IsHouseRateOp(tx.nHouseOp)) {
                // D-2026-11-11-3: a rate op changes no house record, so it takes the rate slot - one per house
                // per block, SETKEY and POST alike (a stolen key's POST never shares a block with its revocation) -
                // not the house slot. Checked against the CONFIRMED house record (status as HouseEffectiveStatus(parent
                // record, h); SETKEY's approvers), so no same-block op changes whether it is valid
                // and its place in the block doesn't matter. Nothing is staged; the key and rate are ConnectIssuedTx's.
                auto fnGetHouseDB = [](uint32_t nID, CHouse& house) { OpRead(OpReadKind::KEY, "fnGetHouse"); return phousetree->GetHouse(nID, house); };
                CHouse houseResult;
                if (!CheckHouseOperation(tx, state, pindex->nHeight, fnGetHouseDB, fnHaveHouseHash, fnHaveClassID, fnGetProofCoin, fnGetBlockHash, houseResult, OpPath::BLOCK))
                    return error("ConnectBlock(): CheckHouseOperation on %s failed with %s",
                        tx.GetHash().ToString(), FormatStateMessage(state));
                if (!setRateOpHouse.insert(houseResult.nHouseID).second)
                    return state.DoS(100, error("ConnectBlock(): second rate op in block for house %u", houseResult.nHouseID),
                        REJECT_INVALID, "bad-house-rate-multiple-ops");
            } else {
                CHouse houseResult;
                if (!CheckHouseOperation(tx, state, pindex->nHeight, fnGetHouse, fnHaveHouseHash, fnHaveClassID, fnGetProofCoin, fnGetBlockHash, houseResult, OpPath::BLOCK))
                    return error("ConnectBlock(): CheckHouseOperation on %s failed with %s",
                        tx.GetHash().ToString(), FormatStateMessage(state));

                if (IsHouseRegisterOp(tx.nHouseOp)) {
                    if (nHouseIDNext == 0) {
                        uint32_t nIDLast = 0;
                        phousetree->GetLastHouseID(nIDLast);
                        nHouseIDNext = nIDLast + 1;
                    }
                    houseResult.nHouseID = nHouseIDNext++;
                    houseNew.Add(houseResult);
                    if (GetOpRule(tx).fTagLive)
                        nNewHouseID = houseResult.nHouseID;
                } else {
                    // One op per house per block: a second mutation of a house
                    // already staged (registered or updated this block) is invalid
                    if (houseNew.Find(houseResult.nHouseID))
                        return state.DoS(100, error("ConnectBlock(): second house op in block for house %u",
                            houseResult.nHouseID), REJECT_INVALID, "bad-house-multiple-ops");
                    // D-2026-12-02-1: ESCROW_MERGE takes no slot (its op table row): it commutes with every op
                    // in the block (value-neutral, its inputs are its own, and no rule reads a list's size, order or
                    // count in a way one merge changes), so it neither needs nor blocks the slot. The pledge MERGE
                    // too: its verdict and its tranche fold read the block-start record, and two of one partner share
                    // an input. One slot op reads what it changes, TOPUP's cap on the partner's pledge outpoints; a
                    // merge only lowers that count, so an op valid on the block-start record stays valid in either
                    // order, and a TOPUP over the cap at the block's start is valid only after a same-block merge,
                    // like a spend of a same-block output.
                    if (GetOpRule(tx).slot != OpSlot::NONE && !setHouseSlotTaken.insert(houseResult.nHouseID).second)
                        return state.DoS(100, error("ConnectBlock(): second house op in block for house %u",
                            houseResult.nHouseID), REJECT_INVALID, "bad-house-multiple-ops");
                    if (!stageHouse.Stage(houseResult, tx.GetHash(), state))
                        return false;

                    // The ops whose row has fTagLive (TOPUP, ADMIT, DEFER, ESCROW_MERGE) create a new escrow output
                    // that AddCoins must tag - propagate the dense id (RollforwardBlock recovers the same id from the
                    // row's tagId). Without it the escrow enters chainstate UNTAGGED (anyone-can-spend, and a
                    // connect-vs-replay split). DEFER's output is the locked till: escrow custody like a pledge.
                    if (GetOpRule(tx).fTagLive)
                        nNewHouseID = houseResult.nHouseID;
                }
            }
        }

        // Note operations. MINT / REDEEM change house state (nMintedUnits)
        // and so ride the SAME one-op-per-house-per-block staging as
        // governance ops (stageHouse) - at most one house-state-changing
        // op per house per block, undone with the block's house undo record. TRANSFER
        // changes no house state (unlimited per block); its outputs are tagged
        // by AddCoins from the payload. Skipped on crash replay (effects
        // already in HouseDB; note coin tags are payload-self-contained).
        if (!fSideDBReplay && tx.nVersion == TRANSACTION_NOTE_VERSION) {
            uint64_t nNoteUnitsIn = 0;
            for (const CTxIn& in : tx.vin) {
                const Coin& coin = view.AccessCoin(in.prevout);
                if (coin.fNote)
                    nNoteUnitsIn += coin.nNoteUnits;
            }
            auto fnGetHouse = [&](uint32_t nID, CHouse& house) {
                OpRead(OpReadKind::KEY, "fnGetHouse");
                if (stageHouse.Get(nID, house)) return true;
                if (const CHouse* pNew = houseNew.Find(nID)) { house = *pNew; return true; }
                return phousetree->GetHouse(nID, house);
            };

            // Escrow / pot lookups against the block's running view: the
            // one-op-per-house rule means no other tx in this block can have
            // touched this house's escrow before us.
            auto fnGetCoin = [&](const COutPoint& out, Coin& coin) {
                OpReadCoin(out, "fnGetCoin");
                const Coin& c = view.AccessCoin(out);
                if (c.IsSpent())
                    return false;
                coin = c;
                return true;
            };
            // The MINT reserve proof resolves against PARENT-CHAIN state,
            // recovering a coin spent by an EARLIER tx in THIS block from that
            // tx's undo entry - exactly the HOUSE_OP_ATTEST resolver. This keeps
            // mint validity order-independent within the block: a same-block (or
            // mempool) spend of a proven reserve coin the mint does not itself
            // spend cannot invalidate it, so no feerate ordering can turn a valid
            // template invalid.
            auto fnGetProofCoin = [&](const COutPoint& out, Coin& coin) {
                OpReadCoin(out, "fnGetProofCoin");
                return ProofCoinAtParent(view, spentInBlock, blockundo, out, i, coin);   // HR1-12
            };
            // Reserve-proof recency challenge resolves against the block being
            // connected (as the HOUSE_OP_ATTEST as-of resolver does).
            auto fnGetBlockHash = [&](uint32_t nH, uint256& hash) {
                OpRead(OpReadKind::INDEX, "fnGetBlockHash");
                if ((int64_t)nH >= (int64_t)pindex->nHeight)
                    return false;
                const CBlockIndex* pAsOf = pindex->GetAncestor((int)nH);
                if (!pAsOf)
                    return false;
                hash = pAsOf->GetBlockHash();
                return true;
            };
            CHouse houseResult;
            bool fHouseChanged = false;
            if (tx.nNoteOp == NOTE_OP_CLAIM_REGISTER) {
                // A failed-house claim registration (D-2026-12-24-4) takes no house slot, so its place in the block
                // must not matter: it reads the CONFIRMED house and count, writes a record under its own key (a burned
                // outpoint), and its count is added to the house at the block's end (tokenEffects).
                auto fnGetHouseConfirmed = [](uint32_t nID, CHouse& house) { OpRead(OpReadKind::KEY, "fnGetHouse"); return phousetree->GetHouse(nID, house); };
                if (!CheckFailedClaimRegister(tx, state, pindex->nHeight, fnGetHouseConfirmed, fnGetCoin, tokenEffects,
                        OpPath::BLOCK, false))
                    return error("ConnectBlock(): CheckFailedClaimRegister on %s failed with %s",
                        tx.GetHash().ToString(), FormatStateMessage(state));
            } else if (tx.nNoteOp == NOTE_OP_CLAIM_COLLECT) {
                // A failed-house COLLECT takes the house's slot and reads the block's house, but only the CONFIRMED
                // claim records, so a registration in this block reads as unknown wherever it sits. The paid records
                // go to tokenEffects under their confirmed keys, which no registration in the block can write.
                if (!CheckFailedClaimCollect(tx, state, pindex->nHeight, fnGetHouse, fnGetCoin, ConfirmedFailedClaim,
                        tokenEffects, houseResult, fHouseChanged, OpPath::BLOCK))
                    return error("ConnectBlock(): CheckFailedClaimCollect on %s failed with %s",
                        tx.GetHash().ToString(), FormatStateMessage(state));
            } else if (IsTokenClaimOp(tx.nNoteOp)) {
                // Token claim ops. KEYSET, POST and CLAIM take no house slot, so their place in the block
                // must not matter: they read the CONFIRMED house (insolvency and E are pure functions of height; no op
                // in a block moves them) and confirmed keysets; POSTs and CLAIMs also see this block's earlier records,
                // so a record written twice keeps its first writer and a token claimed twice in one block is refused
                // (the mempool never holds two claims of one token). COLLECT takes the slot and reads the block's house.
                auto fnGetHouseConfirmed = [](uint32_t nID, CHouse& house) { OpRead(OpReadKind::KEY, "fnGetHouse"); return phousetree->GetHouse(nID, house); };
                TokenView tokenView = ConfirmedTokenView();
                tokenView.fnGetClaim = [&](uint32_t h, const uint256& y, CTokenClaim& r) {
                    OpRead(OpReadKind::INDEX, "fnGetClaim");
                    auto it = tokenEffects.mapClaim.find(std::make_pair(h, y));
                    if (it != tokenEffects.mapClaim.end()) { r = it->second; return true; }
                    return phousetree->GetTokenClaim(h, y, r);
                };
                tokenView.fnGetIssued = [&](uint32_t h, const std::vector<unsigned char>& b, CTokenMark& r) {
                    OpRead(OpReadKind::INDEX, "fnGetIssued");
                    auto it = tokenEffects.mapIssued.find(std::make_pair(h, b));
                    if (it != tokenEffects.mapIssued.end()) { r = it->second; return true; }
                    return phousetree->GetTokenIssued(h, b, r);
                };
                tokenView.fnGetSpent = [&](uint32_t h, const uint256& y, CTokenMark& r) {
                    OpRead(OpReadKind::INDEX, "fnGetSpent");
                    auto it = tokenEffects.mapSpent.find(std::make_pair(h, y));
                    if (it != tokenEffects.mapSpent.end()) { r = it->second; return true; }
                    return phousetree->GetTokenSpent(h, y, r);
                };
                const bool fCollect = tx.nNoteOp == NOTE_OP_TOKEN_COLLECT;
                if (!CheckTokenOperation(tx, state, pindex->nHeight,
                        fCollect ? std::function<bool(uint32_t, CHouse&)>(fnGetHouse)
                                 : std::function<bool(uint32_t, CHouse&)>(fnGetHouseConfirmed),
                        fCollect ? fnHouseHeaderSoFar : fnHouseHeaderAtBlockStart,
                        fnGetCoin, tokenView, tokenEffects, houseResult, fHouseChanged, OpPath::BLOCK))
                    return error("ConnectBlock(): CheckTokenOperation on %s failed with %s",
                        tx.GetHash().ToString(), FormatStateMessage(state));
            } else if (!CheckNoteOperation(tx, state, pindex->nHeight, nNoteUnitsIn, fnGetHouse, fnHouseHeaderSoFar, fnGetCoin,
                    fnGetProofCoin, fnGetBlockHash, houseResult, fHouseChanged, OpPath::BLOCK))
                return error("ConnectBlock(): CheckNoteOperation on %s failed with %s",
                    tx.GetHash().ToString(), FormatStateMessage(state));

            if (fHouseChanged) {
                if (houseNew.Find(houseResult.nHouseID))
                    return state.DoS(100, error("ConnectBlock(): note op on house %u registered this block",
                        houseResult.nHouseID), REJECT_INVALID, "bad-house-multiple-ops");
                if (!setHouseSlotTaken.insert(houseResult.nHouseID).second)
                    return state.DoS(100, error("ConnectBlock(): second house-state change for house %u this block",
                        houseResult.nHouseID), REJECT_INVALID, "bad-house-multiple-ops");
                if (!stageHouse.Stage(houseResult, tx.GetHash(), state))
                    return false;
            }
        }

        // Term-deposit ops. ORIGINATE/WITHDRAW/CLAIM change house
        // state (the D accounting) and take the one-house-state-change-per-block
        // slot, exactly like a note MINT; TRANSFER changes nothing. Deposits carry
        // no reserve proof (outside rho), so the resolver is the plain running
        // view (WITHDRAW/CLAIM read the receipt being spent, which is in the view).
        if (!fSideDBReplay && tx.nVersion == TRANSACTION_DEPOSIT_VERSION) {
            auto fnGetHouse = [&](uint32_t nID, CHouse& house) {
                OpRead(OpReadKind::KEY, "fnGetHouse");
                if (stageHouse.Get(nID, house)) return true;
                if (const CHouse* pNew = houseNew.Find(nID)) { house = *pNew; return true; }
                return phousetree->GetHouse(nID, house);
            };
            auto fnGetCoin = [&](const COutPoint& out, Coin& coin) {
                OpReadCoin(out, "fnGetCoin");
                const Coin& c = view.AccessCoin(out);
                if (c.IsSpent())
                    return false;
                coin = c;
                return true;
            };
            CHouse houseResult;
            bool fHouseChanged = false;
            if (tx.nDepositOp == DEPOSIT_OP_CLAIM_REGISTER) {
                // A failed-house claim registration (D-2026-12-24-4): no house slot, as the note form.
                auto fnGetHouseConfirmed = [](uint32_t nID, CHouse& house) { OpRead(OpReadKind::KEY, "fnGetHouse"); return phousetree->GetHouse(nID, house); };
                if (!CheckFailedClaimRegister(tx, state, pindex->nHeight, fnGetHouseConfirmed, fnGetCoin, tokenEffects,
                        OpPath::BLOCK, false))
                    return error("ConnectBlock(): CheckFailedClaimRegister on %s failed with %s",
                        tx.GetHash().ToString(), FormatStateMessage(state));
            } else if (!CheckDepositOperation(tx, state, pindex->nHeight, fnGetHouse, fnHouseHeaderSoFar, fnGetCoin, houseResult,
                    fHouseChanged, OpPath::BLOCK))
                return error("ConnectBlock(): CheckDepositOperation on %s failed with %s",
                    tx.GetHash().ToString(), FormatStateMessage(state));

            if (fHouseChanged) {
                if (houseNew.Find(houseResult.nHouseID))
                    return state.DoS(100, error("ConnectBlock(): deposit op on house %u registered this block",
                        houseResult.nHouseID), REJECT_INVALID, "bad-house-multiple-ops");
                if (!setHouseSlotTaken.insert(houseResult.nHouseID).second)
                    return state.DoS(100, error("ConnectBlock(): second house-state change for house %u this block",
                        houseResult.nHouseID), REJECT_INVALID, "bad-house-multiple-ops");
                if (!stageHouse.Stage(houseResult, tx.GetHash(), state))
                    return false;
            }
        }

        // Pool ops. Every op moves pool state. setPoolTouched keeps one op per
        // pool per block (the anti-sandwich rule): the payload priors alone
        // would not, since fnGetPool reads this block's own updates first. CREATE is
        // house-status-dependent but house-state-neutral: it reads the house
        // as of the block's start (ReadHouse at BlockStart) and takes NO house slot,
        // as a DEMAND.
        if (tx.nVersion == TRANSACTION_POOL_VERSION) {
            // A replay skips every pool op: the startup roll-forward has already brought every side DB to the
            // block.
            if (!fSideDBReplay) {
                auto fnGetPool = [&](uint32_t nID, CPool& pool) {
                    OpRead(OpReadKind::INDEX, "fnGetPool");
                    std::map<uint32_t, CPool>::const_iterator it = mapPoolUpdate.find(nID);
                    if (it != mapPoolUpdate.end()) { pool = it->second; return true; }
                    return ppooltree->GetPool(nID, pool);
                };
                auto fnGetHouse = [&](uint32_t nID, CHouse& house) {
                    OpRead(OpReadKind::KEY, "fnGetHouse");
                    if (stageHouse.Get(nID, house)) return true;
                    if (const CHouse* pNew = houseNew.Find(nID)) { house = *pNew; return true; }
                    return phousetree->GetHouse(nID, house);
                };
                CPool poolResult;
                CHouse houseResult;
                bool fHouseChanged = false, fPoolRetired = false;
                if (!CheckPoolOperation(tx, state, pindex->nHeight, fnGetPool, fnGetHouse,
                        poolResult, houseResult, fHouseChanged, fPoolRetired, OpPath::BLOCK))
                    return error("ConnectBlock(): CheckPoolOperation on %s failed with %s",
                        tx.GetHash().ToString(), FormatStateMessage(state));

                if (setPoolTouched.count(poolResult.nPoolID))
                    return state.DoS(100, error("ConnectBlock(): second pool op for pool %u this block",
                        poolResult.nPoolID), REJECT_INVALID, "bad-pool-multiple-ops");
                setPoolTouched.insert(poolResult.nPoolID);

                if (fPoolRetired) {
                    // Terminal: delete the record (NOT mapPoolUpdate). RETIRE also
                    // burns X from the house, so it takes the one-house-change slot
                    // too (deposit-op pattern): a same-block house-slot op on the
                    // same house, before or after it, is rejected at whichever
                    // comes second (setHouseSlotTaken), so neither verdict depends
                    // on the other.
                    vPoolRemove.push_back(poolResult.nPoolID);
                    if (fHouseChanged) {
                        if (houseNew.Find(houseResult.nHouseID))
                            return state.DoS(100, error("ConnectBlock(): pool retire on house %u registered this block",
                                houseResult.nHouseID), REJECT_INVALID, "bad-house-multiple-ops");
                        if (!setHouseSlotTaken.insert(houseResult.nHouseID).second)
                            return state.DoS(100, error("ConnectBlock(): second house-state change for house %u this block",
                                houseResult.nHouseID), REJECT_INVALID, "bad-house-multiple-ops");
                        if (!stageHouse.Stage(houseResult, tx.GetHash(), state))
                            return false;
                    }
                } else {
                    mapPoolUpdate[poolResult.nPoolID] = poolResult;
                }
            }
        }

        // Settle ops (v16): a multi-house-slot op - an exchange mutates BOTH
        // houses' records (nMintedUnits, the cadence stamp), a NET round every
        // house it names, so it takes every one of their one-op-per-house-per-
        // block slots; a same-block house-state change on any of them rejects,
        // whichever comes second, so no verdict depends on another same-house
        // op in the block. On a replay the section is skipped ENTIRELY - v16
        // tags no outputs and assigns no ids (as for notes).
        if (tx.nVersion == TRANSACTION_SETTLE_VERSION) {
            if (!fSideDBReplay) {
                auto fnGetHouse = [&](uint32_t nID, CHouse& house) {
                    OpRead(OpReadKind::KEY, "fnGetHouse");
                    if (stageHouse.Get(nID, house)) return true;
                    if (const CHouse* pNew = houseNew.Find(nID)) { house = *pNew; return true; }
                    return phousetree->GetHouse(nID, house);
                };
                std::vector<CHouse> vSettleHouses;
                if (!CheckSettleTx(tx, state, pindex->nHeight, fnGetHouse, vSettleHouses, OpPath::BLOCK))
                    return error("ConnectBlock(): CheckSettleOperation on %s failed with %s",
                        tx.GetHash().ToString(), FormatStateMessage(state));

                // Every slot (both houses of an exchange, every house of a NET round), checked against BOTH
                // staging structures. A house
                // registered this block cannot settle (its record is in
                // the block's new houses, not the DB the payload priors were signed
                // against); a house already changed this block cannot settle
                // again. Note the fnGetHouse closure reads staged-first, but
                // the slot check right here rejects any house whose slot an op
                // of this block took before the closure's answer could matter.
                // (A same-block ESCROW_MERGE stages only its list change, or a
                // pledge MERGE its partner's pledge list, parts and tranche
                // fold, none of which a settle reads, so the fields a settle
                // reads are the parent's.)
                for (const CHouse& hSettle : vSettleHouses) {
                    const uint32_t nID = hSettle.nHouseID;
                    if (houseNew.Find(nID))
                        return state.DoS(100, error("ConnectBlock(): settle on house %u registered this block",
                            nID), REJECT_INVALID, "bad-house-multiple-ops");
                    if (setHouseSlotTaken.count(nID))
                        return state.DoS(100, error("ConnectBlock(): second house-state change for house %u this block",
                            nID), REJECT_INVALID, "bad-house-multiple-ops");
                }
                for (const CHouse& hSettle : vSettleHouses) {
                    setHouseSlotTaken.insert(hSettle.nHouseID);
                    if (!stageHouse.Stage(hSettle, tx.GetHash(), state))
                        return false;
                }
            }
        }

        // Issued tokens against the units state (frozen units follow the annex; a v18 op's
        // keys, token and effects). Before UpdateCoins, while the inputs are still in the view; skipped with the rest
        // of the units sections when this block's units effects are already in the DB.
        if (!fSideDBReplay && !tx.IsCoinBase() &&
                !ConnectIssuedTx(tx, view, unitsView, pindex->nHeight, state, OpPath::BLOCK))
            return error("ConnectBlock(): ConnectIssuedTx on %s failed with %s", tx.GetHash().ToString(),
                         FormatStateMessage(state));
        // Regtest only, a log line (FB6CAPS): each issuing op's cap inputs and results as it connects, after its
        // effects, so a test gate checks every op exactly instead of the tip's figures.
        if (fRegtestCapsLog && !tx.IsCoinBase()) {
            const int64_t nTimeCapsLog = GetTimeMicros();
            const bool fMint = tx.nVersion == TRANSACTION_NOTE_VERSION && tx.nNoteOp == NOTE_OP_MINT;
            const bool fDiscount = tx.nVersion == TRANSACTION_BILL_VERSION && tx.nBillOp == BILL_OP_DISCOUNT;
            const bool fOriginate = tx.nVersion == TRANSACTION_DEPOSIT_VERSION && tx.nDepositOp == DEPOSIT_OP_ORIGINATE;
            const bool fExit = tx.nVersion == TRANSACTION_HOUSE_VERSION && tx.nHouseOp == HOUSE_OP_EXIT;
            const bool fReclaim = tx.nVersion == TRANSACTION_HOUSE_VERSION && tx.nHouseOp == HOUSE_OP_RECLAIM;
            std::vector<uint32_t> vCapsHouse;
            if ((GetOpRule(tx).apply & APPLY_CAPS_LOG) && GetHouseSlotSet(tx, vCapsHouse) && !vCapsHouse.empty()) {
                CHouse houseCaps;
                bool fFound = false;
                if (stageHouse.Get(vCapsHouse[0], houseCaps)) {
                    fFound = true;
                } else {
                    fFound = phousetree->GetHouse(vCapsHouse[0], houseCaps);
                }
                // The till the op's check used: a MINT's or DISCOUNT's own reserve proofs (their coins' value), else
                // the house's fresh attestation.
                CAmount amountTill = fFound ? HouseAttestedTillSats(houseCaps, pindex->nHeight) : 0;
                std::vector<AttestProof> vProofs;
                if (fMint) {
                    NoteMint mint;
                    if (DecodeNotePayload(tx.vchNotePayload, mint))
                        vProofs = mint.vReserveProofs;
                } else if (fDiscount) {
                    BillDiscount d;
                    if (DecodeBillPayload(tx.vchBillPayload, d))
                        vProofs = d.vReserveProofs;
                }
                if (fMint || fDiscount) {
                    amountTill = 0;
                    for (const AttestProof& pr : vProofs) {
                        const Coin& c = view.AccessCoin(pr.outpoint);
                        amountTill += (c.IsSpent() || c.fIssued) ? 0 : c.out.nValue;   // a token coin's carrier isn't till
                    }
                }
                if (fFound) {
                    const char chEff = HouseEffectiveStatus(houseCaps, pindex->nHeight);   // after the op (RECLAIM
                    const char* pszEff = chEff == HOUSE_STATUS_OPEN ? "open" :          //  checks only at effective Open)
                                         chEff == HOUSE_STATUS_STRESSED ? "stressed" :
                                         chEff == HOUSE_STATUS_DEFERRED ? "deferred" :
                                         chEff == HOUSE_STATUS_INSOLVENT ? "insolvent" :
                                         chEff == HOUSE_STATUS_WOUNDDOWN ? "wounddown" : "other";
                    LogPrintf("FB6CAPS height=%d house=%u op=%s txid=%s effective_status=%s till_source=%s %s\n", pindex->nHeight,
                              vCapsHouse[0], fMint ? "mint" : fDiscount ? "discount" : fOriginate ? "originate" : fExit ? "exit" :
                              fReclaim ? "reclaim" : GetOpRule(tx).pszName,
                              tx.GetHash().ToString(), pszEff, (fMint || fDiscount) ? "proofs" : "attested",
                              HouseCapsLogFields(houseCaps, pindex->nHeight, amountTill));
                }
            }
            nCapsLogMicros += GetTimeMicros() - nTimeCapsLog;
        }
        // The family rules decided from the bytes (the stray-output rule), from the switch: after the tx's contextual
        // checks, before its coins are updated, so both paths reach it in the same order and give the same reason. The
        // stray-output rule's tag half reads the coins UpdateCoins writes, below (vFamilyOut: the outputs it checks).
        std::vector<uint32_t> vFamilyOut;
        {
            std::string strReject;
            if (!CheckSwitchByteRules(tx, pindex->nHeight, strReject, &vFamilyOut))
                return state.DoS(100, error("ConnectBlock(): %s: %s", tx.GetHash().ToString(), strReject),
                                 REJECT_INVALID, strReject);
        }
        // The queued-demand index - the queued note coins this tx spends leave it (the coins they become join
        // it after the coins update below).
        if (!fSideDBReplay)
            UnitsQueueSpend(unitsView, tx, view);

        CTxUndo undoDummy;
        if (i > 0) {
            blockundo.vtxundo.push_back(CTxUndo());
        }

        // Asset colour is computed inside UpdateCoins from the spent coins;
        // the wallet reads colour from the UTXO set, so nothing about assets
        // is threaded to it through the connect trace.
        if (!UpdateCoins(tx, view, i == 0 ? undoDummy : blockundo.vtxundo.back(), pindex->nHeight, nullptr, nNewBillID, nNewHouseID)) {
            // The tx's coins weren't written, so the tag half can't read them. It belongs before this check (the rule's
            // place, above), so its refusal still comes first: decided here by its own tag pass, as the mempool does.
            std::string strReject;
            if (!vFamilyOut.empty() && !CheckFamilyOutputs(tx, strReject))
                return state.DoS(100, error("ConnectBlock(): %s: %s", tx.GetHash().ToString(), strReject),
                                 REJECT_INVALID, strReject);
            return state.DoS(100, error("ConnectBlock(): %s breaks an asset rule after validation", tx.GetHash().ToString()),
                             REJECT_INVALID, "bad-txns-asset-colour");
        }
        // The stray-output rule's tag half, on the tags AddCoins has just written for this tx. Nothing between the
        // rule's place and here refuses a tx or reads its new coins, so the verdict and the reason are the rule's at
        // its place. A damaged read in between (the demanded-note queue's) makes a refusal the one abort, as for any
        // check.
        if (!vFamilyOut.empty()) {
            std::string strReject;
            if (!CheckFamilyOutputCoins(tx, vFamilyOut, view, strReject))
                return state.DoS(100, error("ConnectBlock(): %s: %s", tx.GetHash().ToString(), strReject),
                                 REJECT_INVALID, strReject);
        }
        if (!fSideDBReplay)
            UnitsQueueCreate(unitsView, tx, view);
    }
    memoScope.Close();
    g_nReplayLogTx = -1;
    SetHouseReadGuardContext("the block's house writes");
    int64_t nTime3 = GetTimeMicros(); nTimeConnect += nTime3 - nTime2;
    LogPrint(BCLog::BENCH, "      - Connect %u transactions: %.2fms (%.3fms/tx, %.3fms/txin) [%.2fs (%.2fms/blk)]\n", (unsigned)block.vtx.size(), MILLI * (nTime3 - nTime2), MILLI * (nTime3 - nTime2) / block.vtx.size(), nInputs <= 1 ? 0 : MILLI * (nTime3 - nTime2) / (nInputs-1), nTimeConnect * MICRO, nTimeConnect * MILLI / nBlocksTotal);

    // Verify Withdrawal refunds
    // - Check that for every Withdrawal refund request tx in the block a refund payout
    // of the correct amount to the Withdrawal refund address exists in the coinbase tx.
    //
    // - Check that no refund payout outputs exist that aren't based on a valid
    // refund request tx. This is checked by making sure that the coinbase total
    // out amount is nFees + nDepositPayout + nRefundPayout. Any extra outputs
    // will make the block invalid.
    //
    // Loop through the refund outputs in the multimap. For each key, get the
    // range of values with the same key (the refund destination script).
    // Make sure that the correct number of coinbase payout outputs exist for
    // each bucket of keys.
    for (auto it = mapRefundOutputs.begin(); it != mapRefundOutputs.end();)
    {
        // Get range of outputs with this CTxDestination
        std::pair<std::multimap<std::pair<CScript, CAmount>, uint256>::iterator, std::multimap<std::pair<CScript, CAmount>, uint256>::iterator> range;
        range = mapRefundOutputs.equal_range(it->first);

        // Each refund claims its own output, never one a deposit
        // payout or another refund claimed, and never vout[0]
        int nOut = std::distance(range.first, range.second);
        int nFound = 0;
        const CTxOut required(it->first.second, it->first.first);
        while (nFound < nOut && payoutIndex.Claim(required, setClaimedPayouts))
            nFound++;

        if (nFound != nOut)
            return state.DoS(100, error("%s: Invalid Withdrawal refund!", __func__),
                        REJECT_INVALID, "verify-withdrawal-refund-missing-payout");

        // Move on to end of range
        it = range.second;
    }

    // The refunded withdrawals' status (WITHDRAWAL_SPENT) is written in
    // the sidechain section below, after every check on the block.

    CAmount blockReward = nFees + nDepositPayout + nRefundPayout;   // every block's fees go to its producer
    if (block.vtx[0]->GetValueOut() > blockReward)
        return state.DoS(100,
                         error("ConnectBlock(): coinbase pays too much (actual=%d vs limit=%d)",
                               block.vtx[0]->GetValueOut(), blockReward),
                               REJECT_INVALID, "bad-cb-amount");

    if (!control.Wait())
        return state.DoS(100, error("%s: CheckQueue failed", __func__), REJECT_INVALID, "block-validation-failed");
    if (!stateInlineScripts.IsValid())
        return state.DoS(100, false, REJECT_INVALID, "block-validation-failed", false, stateInlineScripts.GetRejectReason());
    int64_t nTime4 = GetTimeMicros(); nTimeVerify += nTime4 - nTime2;
    LogPrint(BCLog::BENCH, "    - Verify %u txins: %.2fms (%.3fms/txin) [%.2fs (%.2fms/blk)]\n", nInputs - 1, MILLI * (nTime4 - nTime2), nInputs <= 1 ? 0 : MILLI * (nTime4 - nTime2) / (nInputs-1), nTimeVerify * MICRO, nTimeVerify * MILLI / nBlocksTotal);

    // A check read a damaged record (a past clock record missing...): stop rather than judge, before anything is written.
    TestDamagePoint("connect-pertx", pindex->nHeight);
    if (DamageScope::PeekDamaged())
        return DamageAbort(state);

    if (fJustCheck)
        return true;

    // Refactor 2: every side-DB write of this block goes into this one batch on the shared side DB, committed once with
    // one undo record of them all (CommitSharedSideDBBatch, below). None on a replay: the DBs already hold the block.
    // While it exists, a side DB write outside it is refused (CommitSideDBOutsideBlock, security's change 2).
    // Not on VerifyDB's throwaway reconnect (fSideDB=false), which writes no side DB (security's review 12-04, nit d).
    std::unique_ptr<SideDBBlockBatch> pbatchSide;
    if (!fSideDBReplay && fSideDB)
        pbatchSide.reset(new SideDBBlockBatch(*psidedbroot));

    if (!WriteUndoDataForBlock(blockundo, state, pindex, chainparams))
        return false;

    if (!pindex->IsValid(BLOCK_VALID_SCRIPTS)) {
        pindex->RaiseValidity(BLOCK_VALID_SCRIPTS);
        setDirtyBlockIndex.insert(pindex);
    }

    if (!WriteTxIndexDataForBlock(block, state, pindex))
        return false;

    // VerifyDB's level-4 reconnect (fSideDB=false) leaves the sidechain DB
    // alone; level 3 does not disconnect it either.
    if (fSidechainIndex && fSideDB && fSidechainDBReplay) {
        // A replay sets only the index's deposit baseline as of this block
        uint256 hashLastDepositInBlock;
        for (const CTxOut& out : block.vtx[0]->vout) {
            std::vector<unsigned char> vch;
            if (!out.scriptPubKey.IsSidechainObj(vch))
                continue;
            std::unique_ptr<SidechainObj> obj(ParseSidechainObj(vch));
            if (obj && obj->sidechainop == DB_SIDECHAIN_DEPOSIT_OP)
                hashLastDepositInBlock = static_cast<const SidechainDeposit*>(obj.get())->GetID();
        }
        pindex->hashLastDeposit = !hashLastDepositInBlock.IsNull() ? hashLastDepositInBlock
            : (pindex->pprev ? pindex->pprev->hashLastDeposit : uint256());
        setDirtyBlockIndex.insert(pindex);
        // At the last replayed block (the marker's) the DB's deposit pointer
        // must be this block's as-of value (the startup check skipped it)
        uint256 hashSidechainBest, hashDepositPtr;
        if (psidechaintree->GetBestBlock(hashSidechainBest) && hashSidechainBest == pindex->GetBlockHash()) {
            const bool fPtr = psidechaintree->GetLastDepositID(hashDepositPtr);
            if (fPtr ? hashDepositPtr != pindex->hashLastDeposit : !pindex->hashLastDeposit.IsNull())
                return AbortNode(state, "SidechainDB deposit pointer does not match the replayed chain (crash damage?) - restart with -reindex");
        }
    } else if (fSidechainIndex && fSideDB) {
        // D-2026-11-13-3: the pending bundle is NOT handed to the mainchain from here. Only
        // MaybeReproposeWithdrawalBundle sends: never during IBD, only a buried bundle, only after asking the L1.
        SidechainWithdrawalBundle withdrawalBundleLatest;
        uint256 hashLatestWithdrawalBundle;
        const bool fLatestPointer = psidechaintree->GetLastWithdrawalBundleHash(hashLatestWithdrawalBundle);
        if (!psidechaintree->GetWithdrawalBundle(hashLatestWithdrawalBundle, withdrawalBundleLatest)) {
            // A set pointer whose bundle row is absent is damage: the pointer and the row are written together and
            // undone together. No pointer, or a null one, is "no bundle yet" (an unreadable pointer or row is recorded
            // by the read).
            if (fLatestPointer && !hashLatestWithdrawalBundle.IsNull())
                DamageScope::Record("the pending withdrawal bundle the last-bundle pointer names, missing");
            // Normal until the first withdrawal bundle exists, so only with -debug=coindb:
            // printed for every block it would read like an error to new users.
            LogPrint(BCLog::COINDB, "%s: Failed to get latest withdrawal bundle from ldb: %s!\n", __func__, hashLatestWithdrawalBundle.ToString());
        }
        // Check (1b): no refusal in this section (the bundle commit, the marks) is computed on a damaged read
        if (DamageScope::PeekDamaged())
            return DamageAbort(state);

        // Check version commit in coinbase
        bool fVersionCommitFound = false;
        for (const CTxOut& out : block.vtx[0]->vout) {
            int32_t nVersion;
            if (out.scriptPubKey.IsBlockVersionCommit(nVersion)) {
                if (block.nVersion != nVersion) {
                    LogPrintf("%s: Invalid block version commit.\n", __func__);
                    return state.DoS(25, false, REJECT_INVALID, "bad-version-commit", false, "invalid version commit");
                }
                fVersionCommitFound = true;
                break;
            }
        }
        if (!fVersionCommitFound) {
            LogPrintf("%s: Missing block version commit!\n", __func__);
            return state.DoS(25, false, REJECT_INVALID, "no-version-commit", false, "Block version commit not found!");
        }

        // Check current bundle hash in header and coinbase
        if (!hashLatestWithdrawalBundle.IsNull()) {
            bool fWithdrawalBundleCommitFound = false;
            for (const CTxOut& out : block.vtx[0]->vout) {
                uint256 hashWithdrawalBundle;
                if (out.scriptPubKey.IsWithdrawalBundleHashCommit(hashWithdrawalBundle)) {
                    if (hashWithdrawalBundle != hashLatestWithdrawalBundle) {
                        LogPrintf("%s: Invalid withdrawal bundle hash commit: %s != %s\n", __func__, hashLatestWithdrawalBundle.ToString(), hashWithdrawalBundle.ToString());
                        return state.DoS(25, false, REJECT_INVALID, "bad-withdrawal-bundle-commit", false, "invalid withdrawal bundle hash commit");
                    }
                    fWithdrawalBundleCommitFound = true;
                    break;
                }
            }
            if (!fWithdrawalBundleCommitFound) {
                LogPrintf("%s: Missing Withdrawal Bundle hash commit!\n", __func__);
                return state.DoS(25, false, REJECT_INVALID, "no-withdrawal-bundle-commit", false, "Withdrawal Bundle hash commit not found!");
            }

            if (block.hashWithdrawalBundle != hashLatestWithdrawalBundle) {
                LogPrintf("%s: Invalid Withdrawal Bundle hash in block header!\n", __func__);
                return state.DoS(25, false, REJECT_INVALID, "bad-header-withdrawal-bundle-commit", false, "Withdrawal Bundle hash in header is invalid!");
            }
        } else if (!block.hashWithdrawalBundle.IsNull()) {
            // While no bundle exists the header's bundle field is empty too.
            // With the check above, every connected block's field then equals
            // the pointer as it was before the block, which DisconnectBlock's
            // sidechain undo restores. The builder fills it only while a bundle
            // exists. No penalty: the answer depends on our database.
            LogPrintf("%s: Withdrawal Bundle hash %s in block header while no bundle exists\n", __func__,
                      block.hashWithdrawalBundle.ToString());
            return state.DoS(0, false, REJECT_INVALID, "bad-header-withdrawal-bundle-nonnull", false,
                             "Withdrawal Bundle hash in header while no bundle exists");
        }
        // Check for & validate Withdrawal Bundle status updates. The
        // updates are written after every check on the block, below.
        std::vector<SidechainWithdrawalBundle> vBundleMark;
        std::vector<std::pair<uint256, uint256>> vPaidL1;   // bundle tx hash -> the L1 block that paid it
        {
            // One mark per block, checked before any L1 question
            int nMark = 0;
            for (const CTxOut& txout : block.vtx[0]->vout) {
                uint256 hash;
                if (txout.scriptPubKey.IsWithdrawalBundleFailCommit(hash) || txout.scriptPubKey.IsWithdrawalBundleSpentCommit(hash))
                    nMark++;
            }
            if (nMark > 1)
                return state.DoS(90, error("%s: more than one withdrawal bundle mark", __func__),
                                 REJECT_INVALID, "bad-bundle-mark-duplicate");
        }
        for (const CTxOut& txout : block.vtx[0]->vout) {
            const CScript& scriptPubKey = txout.scriptPubKey;

            uint256 hashWithdrawalBundle;
            bool fFailCommit = scriptPubKey.IsWithdrawalBundleFailCommit(hashWithdrawalBundle);

            if (fFailCommit || scriptPubKey.IsWithdrawalBundleSpentCommit(hashWithdrawalBundle)) {
                // A mark only for the bundle that is pending (the pointer's
                // bundle, still CREATED). A mark on an older bundle would
                // rewrite its withdrawals' status while they sit in the pending
                // bundle: paid twice.
                if (hashLatestWithdrawalBundle.IsNull() || hashWithdrawalBundle != withdrawalBundleLatest.tx.GetHash() ||
                        withdrawalBundleLatest.status != WITHDRAWAL_BUNDLE_CREATED)
                    return state.DoS(0, error("%s: withdrawal bundle mark for %s, which is not the pending bundle",
                                              __func__, hashWithdrawalBundle.ToString()),
                                     REJECT_INVALID, "bad-bundle-mark-not-pending");

                // Confirmed with the L1 as of this block's own
                // L1 block. No answer: wait (state.Error: not marked invalid,
                // no penalty, retried when the next block arrives).
                uint256 hashPaidL1;
                if (fCheckBMM) {
                    char cOutcome = 0;
                    L1Answer answer = GetBundleOutcomeOnL1(withdrawalBundleLatest, pindex->pprev, block.hashMainchainBlock,
                                                           cOutcome, &hashPaidL1);
                    if (answer == L1Answer::YES && cOutcome != (fFailCommit ? 'F' : 'S'))
                        answer = L1Answer::NO;
                    if (answer == L1Answer::UNKNOWN)
                        return state.Error(strprintf("%s: %s: withdrawal bundle mark %s: the L1 cannot answer yet",
                                                     L1_UNKNOWN, __func__, hashWithdrawalBundle.ToString()));
                    if (answer == L1Answer::NO)
                        return state.DoS(0, error("%s: withdrawal bundle %s is not %s on the L1 as of %s", __func__,
                                                  hashWithdrawalBundle.ToString(), fFailCommit ? "failed" : "paid",
                                                  block.hashMainchainBlock.ToString()),
                                         REJECT_INVALID, "bad-bundle-mark-l1");
                }

                withdrawalBundleLatest.status = fFailCommit ? WITHDRAWAL_BUNDLE_FAILED : WITHDRAWAL_BUNDLE_SPENT;

                // Keep track of the height a Withdrawal Bundle was marked failed
                if (fFailCommit)
                    withdrawalBundleLatest.nFailHeight = pindex->nHeight;
                // Record the L1 block of the 'S' that paid it; an 'S' for this m6id in any
                // other L1 block is not its payment (IsUnexpectedPayout). Undone with the mark.
                else if (!hashPaidL1.IsNull())
                    vPaidL1.emplace_back(withdrawalBundleLatest.tx.GetHash(), hashPaidL1);

                vBundleMark.push_back(withdrawalBundleLatest);
            }
        }

        // D-2026-11-13-3: every slot-130 payout that isn't the pending bundle's own payment (an 'S' for any
        // other m6id, for a bundle marked failed, or for a paid bundle outside the L1 block its mark recorded) is
        // counted into the consensus shortfall, once per (m6id, L1 block). Each commit is confirmed with the L1: the
        // event is in the named L1 block, which is on the L1 main chain at or below this block's own L1 block. A
        // builder may leave one out; a later block counts it.
        std::vector<CSidechainTreeDB::Shortfall> vShortfall;
        {
            std::set<uint256> setPendingM6id;
            bool fHavePending = false;
            std::set<std::pair<uint256, uint256>> setSeen;
            L1BlockEventsMemo l1Events;
            for (const CTxOut& txout : block.vtx[0]->vout) {
                CSidechainTreeDB::Shortfall sf;
                if (!ParseUnexpectedPayoutCommit(txout.scriptPubKey, sf.m6id, sf.hashL1Block, sf.amount))
                    continue;
                if (!fHavePending) {
                    setPendingM6id = PendingBundleM6ids();
                    fHavePending = true;
                }
                if (!setSeen.insert(std::make_pair(sf.m6id, sf.hashL1Block)).second ||
                        psidechaintree->HaveShortfall(sf.m6id, sf.hashL1Block))
                    return state.DoS(90, error("%s: unexpected payout %s already counted", __func__, sf.m6id.ToString()),
                                     REJECT_INVALID, "bad-shortfall-duplicate");
                {
                    L1WithdrawalEvent evNamed;
                    evNamed.m6id = sf.m6id;
                    evNamed.hashMainBlock = sf.hashL1Block;
                    evNamed.status = 'S';
                    if (!IsUnexpectedPayout(evNamed, setPendingM6id))
                        return state.DoS(90, error("%s: payout %s in L1 block %s is FreeBank's own (the pending bundle's or "
                                                   "the one its paid mark records), not a shortfall", __func__,
                                                   sf.m6id.ToString(), sf.hashL1Block.ToString()),
                                         REJECT_INVALID, "bad-shortfall-expected");
                }
                if (fCheckBMM) {
                    // CR2-1: as CheckDepositWithL1. Only this block's own L1 block missing from our list is "can't tell
                    // yet" (state.Error). The commit's L1 block is judged against the list: below the chain's start
                    // (L1BlockBelowDepositStart, decided before any L1 call), off the list while this block's L1 block
                    // is on it, or above it, the block is invalid. A "can't tell" here let one won BMM bid naming an
                    // unlisted L1 block hold its height: never marked, it stayed a candidate and stopped every step.
                    // Regtest gates pin the list's start (-mainchainblockpin) at or below slot 130's activation, as
                    // the public networks' floors are, so a real payout is always on the list.
                    // Both positions from one list (PB1-11, as CheckDepositWithL1)
                    int nBlockPos = -1, nEventPos = -1;
                    bmmCache.GetMainchainBlockHeights(block.hashMainchainBlock, sf.hashL1Block, nBlockPos, nEventPos);
                    if (nBlockPos < 0)
                        return state.Error(strprintf("%s: %s: unexpected payout %s: this block's L1 block is not known yet",
                                                     L1_UNKNOWN, __func__, sf.m6id.ToString()));
                    // L1BlockBelowDepositStart's test, on the same read
                    const int nStartL1 = Params().GetConsensus().nDepositStartL1Height;
                    if (nStartL1 > 0 && nEventPos >= 0 && nEventPos + 1 < nStartL1)
                        return state.DoS(0, error("%s: unexpected payout %s in an L1 block below the chain's start",
                                                  __func__, sf.m6id.ToString()),
                                         REJECT_INVALID, "bad-shortfall-below-start");
                    if (nEventPos < 0)
                        return state.DoS(0, error("%s: unexpected payout %s in L1 block %s, which is not on the L1's main "
                                                  "chain below this block's", __func__, sf.m6id.ToString(),
                                                  sf.hashL1Block.ToString()),
                                         REJECT_INVALID, "bad-shortfall-l1-unlisted");
                    if (nEventPos > nBlockPos)
                        return state.DoS(0, error("%s: unexpected payout %s in an L1 block above this block's",
                                                  __func__, sf.m6id.ToString()),
                                         REJECT_INVALID, "bad-shortfall-l1-order");
                    const L1BlockEventsMemo::Answer& l1Answer = l1Events.Get(sf.hashL1Block);
                    const L1Answer answer = l1Answer.answer;
                    const L1PegEvents& events = l1Answer.events;
                    if (answer == L1Answer::UNKNOWN)
                        return state.Error(strprintf("%s: %s: unexpected payout %s: the L1 cannot answer yet",
                                                     L1_UNKNOWN, __func__, sf.m6id.ToString()));
                    bool fFound = false;
                    if (answer == L1Answer::YES) {
                        for (const L1WithdrawalEvent& ev : events.vWithdrawal) {
                            if (ev.m6id == sf.m6id && ev.status == 'S' && UnexpectedPayoutAmount(ev) == sf.amount) {
                                fFound = true;
                                break;
                            }
                        }
                    }
                    if (!fFound)
                        return state.DoS(0, error("%s: no L1 payout of %s for m6id %s in L1 block %s", __func__,
                                                  FormatMoney(sf.amount), sf.m6id.ToString(), sf.hashL1Block.ToString()),
                                         REJECT_INVALID, "bad-shortfall-l1");
                }
                LogPrintf("WARNING: PEG SHORTFALL: the L1 paid %s for m6id %s (L1 block %s), which is not the pending FreeBank "
                          "bundle; counted at block %d\n", FormatMoney(sf.amount), sf.m6id.ToString(),
                          sf.hashL1Block.ToString(), pindex->nHeight);
                vShortfall.push_back(sf);
            }
        }

        // Collect & verify sidechain objects
        std::vector<std::pair<uint256, const SidechainObj *> > vSidechainObjects;
        unsigned int nDepositIndexInBlock = 0;   // a deposit record's place among the block's deposit records
        // D-2026-12-30-1: the refunds waiting at the parent (counted to DEPOSIT_REFUND_WAITING_COUNTED, read at the block's
        // first deposit), and the refunds this block has queued so far
        bool fWaitingRefundsRead = false;
        uint64_t nWaitingRefunds = 0, nRefundsInBlock = 0;
        auto FreeSidechainObjects = [&vSidechainObjects]() {
            for (size_t i = 0; i < vSidechainObjects.size(); i++)
                delete vSidechainObjects[i].second;
            vSidechainObjects.clear();
        };
        bool fFoundWithdrawalBundle = false;
        // Withdrawal ids created by this block (duplicate refusal).
        std::set<uint256> setNewWithdrawalIDs;
        // The block's own last deposit (block order), for the pindex
        // deposit-CTIP baseline set after the DB write below.
        uint256 hashLastDepositInBlock;
        for (const CTransactionRef& tx : block.vtx) {
            // OP_RETURN burn outputs (by index into tx->vout) already claimed
            // by a withdrawal object in THIS transaction. Scoped per-tx
            // because the burn scan below reads tx->vout, so a withdrawal can
            // only be backed by a burn in its own transaction. A burn may back
            // at most one withdrawal row — the setClaimedPayouts discipline of
            // deposit payouts, here on the withdrawal-create path.
            std::set<size_t> setClaimedBurns;
            for (const CTxOut& txout : tx->vout) {
                const CScript& scriptPubKey = txout.scriptPubKey;

                std::vector<unsigned char> vch;
                if (!scriptPubKey.IsSidechainObj(vch))
                    continue;

                // NOT scope-guarded, unlike the other ParseSidechainObj sites:
                // here obj is handed to vSidechainObjects and freed by
                // FreeSidechainObjects after WriteBlockEffects, so a unique_ptr
                // guard would double-free. ParseSidechainObj frees its own on a
                // throw; every error return below deletes obj before the
                // hand-over and calls FreeSidechainObjects.
                SidechainObj *obj = ParseSidechainObj(vch);
                if (!obj) {
                    // Invalid (DoS), not an error to retry
                    FreeSidechainObjects();
                    return state.DoS(90, error("%s: invalid sidechain obj script", __func__),
                                     REJECT_INVALID, "invalid-sidechain-obj-script");
                }
                // Deposit and bundle records only in the coinbase, where they
                // are checked: one in an ordinary transaction would be written
                // to the database unchecked.
                if (tx != block.vtx[0] && (obj->sidechainop == DB_SIDECHAIN_DEPOSIT_OP ||
                                           obj->sidechainop == DB_SIDECHAIN_WITHDRAWAL_BUNDLE_OP)) {
                    delete obj;
                    FreeSidechainObjects();
                    return state.DoS(90, error("%s: a deposit or bundle record outside the coinbase", __func__),
                                     REJECT_INVALID, "bad-sidechain-obj-not-coinbase");
                }

                // TODO
                // Refactor. We are also loading SidechainWithdrawal later when
                // calculating the ID. Instead do it only once.

                // Check validity of withdrawals.
                if (obj->sidechainop == DB_SIDECHAIN_WITHDRAWAL_OP) {
                    const SidechainWithdrawal *withdrawal = (const SidechainWithdrawal *) obj;
                    // Claim a DISTINCT burn per withdrawal. A flag set on ANY
                    // matching OP_RETURN and never consumed would let one burn
                    // satisfy EVERY withdrawal object of the same amount in this
                    // tx (distinct dests -> distinct GetID -> distinct rows), each
                    // later paid: N* escrow draw on the bundle path, N* coinbase
                    // mint on the refund path. ClaimWithdrawalBurn marks the output
                    // used (setClaimedBurns, per-tx) - the withdrawal twin of
                    // ClaimDepositPayoutOutput.
                    if (!ClaimWithdrawalBurn(*withdrawal, tx->vout, setClaimedBurns)) {
                        // Invalid (DoS), not an error to retry
                        delete obj;
                        FreeSidechainObjects();
                        return state.DoS(90, error("%s: withdrawal without its burn", __func__),
                                         REJECT_INVALID, "bad-withdrawal-burn");
                    }
                    // The refund sentinel is the node's own. A user withdrawal carrying it would
                    // ride the refund queue and could never be cancelled; refused (IsDepositRefund, the builder's test).
                    if (IsDepositRefund(*withdrawal)) {
                        delete obj;
                        FreeSidechainObjects();
                        return state.DoS(100, error("%s: a withdrawal carries the deposit-refund sentinel", __func__),
                                         REJECT_INVALID, "bad-withdrawal-refund-sentinel");
                    }
                    // Poison-row guard (a soft fork from
                    // nWithdrawalGuardHeight): a withdrawal the mainchain can never
                    // pay is invalid. Family-independent, so every node agrees
                    // whatever L1 it probed.
                    std::string strPayable;
                    if (WithdrawalGuardActive(pindex->nHeight, chainparams.GetConsensus().nWithdrawalGuardHeight)
                            && !CheckWithdrawalPayable(*withdrawal, strPayable)) {
                        delete obj;
                        FreeSidechainObjects();
                        return state.DoS(100, error("ConnectBlock(): %s", strPayable), REJECT_INVALID, "bad-withdrawal-unpayable");
                    }
                    // A withdrawal must be NEW. A copy re-using an existing id
                    // would overwrite its row (status included) and, on a reorg,
                    // the disconnect would erase the victim's row by id - a split
                    // between nodes that lived through it and fresh ones. Honest wallets
                    // never collide: the id hashes the creating tx (hashBlindTx).
                    const uint256 wid = withdrawal->GetID();
                    SidechainWithdrawal held;
                    if (setNewWithdrawalIDs.count(wid) || psidechaintree->GetWithdrawal(wid, held)) {
                        delete obj;
                        FreeSidechainObjects();
                        return state.DoS(100, error("%s: withdrawal %s is not new", __func__, wid.ToString()),
                                         REJECT_INVALID, "bad-withdrawal-not-new");
                    }
                    setNewWithdrawalIDs.insert(wid);
                    // Stored as unspent whatever the record's status byte says
                    // (as a new bundle is stored as pending).
                    ((SidechainWithdrawal *) obj)->status = WITHDRAWAL_UNSPENT;
                }

                // If the object is a withdrawal we do not want the ID to change when
                // the withdrawal status is changed so that we can update the status
                // using the same ID in ldb.
                uint256 id;
                if (obj->sidechainop == DB_SIDECHAIN_WITHDRAWAL_OP) {
                    const SidechainWithdrawal *withdrawal = (const SidechainWithdrawal *) obj;
                    id = withdrawal->GetID();
                }
                else
                if (obj->sidechainop == DB_SIDECHAIN_WITHDRAWAL_BUNDLE_OP) {
                    // A block is invalid if it adds a new Withdrawal Bundle when the current
                    // Withdrawal Bundle status hasn't been updated to either WITHDRAWAL_BUNDLE_FAILED
                    // or WITHDRAWAL_BUNDLE_SPENT
                    if (!hashLatestWithdrawalBundle.IsNull()) {
                        if (withdrawalBundleLatest.status == WITHDRAWAL_BUNDLE_CREATED) {
                            // Invalid, not an error to retry
                            delete obj;
                            FreeSidechainObjects();
                            return state.DoS(0, error("%s: a new withdrawal bundle while one is pending", __func__),
                                             REJECT_INVALID, "bad-bundle-still-pending");
                        }
                    }

                    // A bundle must be new: one whose tx hash we already hold
                    // (a failed or paid bundle) would overwrite the old row.
                    {
                        SidechainWithdrawalBundle bundleHeld;
                        if (psidechaintree->GetWithdrawalBundle(((const SidechainWithdrawalBundle *) obj)->tx.GetHash(), bundleHeld)) {
                            delete obj;
                            FreeSidechainObjects();
                            return state.DoS(0, error("%s: withdrawal bundle %s is not new", __func__,
                                                      bundleHeld.tx.GetHash().ToString()),
                                             REJECT_INVALID, "bad-bundle-not-new");
                        }
                    }

                    // If we find a Withdrawal Bundle we will call VerifyWithdrawalBundles later
                    fFoundWithdrawalBundle = true;

                    SidechainWithdrawalBundle *withdrawalBundle = (SidechainWithdrawalBundle *) obj;

                    // Insert block height
                    withdrawalBundle->nHeight = pindex->nHeight;
                    // A new bundle is stored as pending whatever its
                    // record's last bytes say (see VerifyWithdrawalBundles)
                    withdrawalBundle->status = WITHDRAWAL_BUNDLE_CREATED;
                    withdrawalBundle->nFailHeight = 0;

                    id = withdrawalBundle->GetID();
                    obj = (SidechainObj *) withdrawalBundle;

                    LogPrintf("%s: Found new Withdrawal Bundle: %s.\n", __func__, withdrawalBundle->tx.GetHash().ToString());
                }
                else
                if (obj->sidechainop == DB_SIDECHAIN_DEPOSIT_OP) {
                    const SidechainDeposit *deposit = (const SidechainDeposit *) obj;
                    id = deposit->GetID();
                    hashLastDepositInBlock = id;
                }
                vSidechainObjects.push_back(std::make_pair(id, obj));
                // D-2026-11-19-1: a deposit FreeBank doesn't credit becomes a withdrawal row paid to an L1
                // script (MakeDepositRefund), written with the block's other rows; DisconnectBlock erases the same row.
                if (obj->sidechainop == DB_SIDECHAIN_DEPOSIT_OP) {
                    if (!fWaitingRefundsRead) {
                        nWaitingRefunds = psidechaintree->CountWaitingRefunds(DEPOSIT_REFUND_WAITING_COUNTED);
                        fWaitingRefundsRead = true;
                    }
                    SidechainWithdrawal refund;
                    if (MakeDepositRefund(*(const SidechainDeposit *) obj, pindex->nHeight, nDepositIndexInBlock,
                                          nWaitingRefunds + nRefundsInBlock, refund)) {
                        nRefundsInBlock++;
                        SidechainWithdrawal *pRefund = new SidechainWithdrawal(refund);
                        LogPrintf("%s: deposit %s is not credited on FreeBank: refund row %s to %s\n", __func__,
                                  id.ToString(), pRefund->GetID().ToString(), pRefund->strDestination);
                        vSidechainObjects.push_back(std::make_pair(pRefund->GetID(), (const SidechainObj *) pRefund));
                    }
                    nDepositIndexInBlock++;
                }
            }
        }

        // A block that creates a bundle carries no refund and no bundle mark
        // (the builder never adds either). The bundle is checked against the database as it
        // was before the block, and the refunds and marks are only written
        // after all checks, so the two must not meet in one block.
        if (fFoundWithdrawalBundle && (!vRefundedWithdrawal.empty() || !vBundleMark.empty())) {
            const bool fRefund = !vRefundedWithdrawal.empty();
            FreeSidechainObjects();
            return state.DoS(90, error("%s: a block that creates a withdrawal bundle carries a %s", __func__,
                                       fRefund ? "withdrawal refund" : "withdrawal bundle mark"),
                             REJECT_INVALID, fRefund ? "bad-bundle-block-refund" : "bad-bundle-block-mark");
        }

        // Handle Withdrawal Bundle verification & withdrawal status update
        std::vector<SidechainWithdrawal> vBundleWithdrawalUpdate;
        if (fFoundWithdrawalBundle) {
            std::string strFail = "";
            std::vector<SidechainWithdrawal> vWithdrawal;
            uint256 hashWithdrawalBundle;
            uint256 hashWithdrawalBundleID;

            // This will also return a list of withdrawal(s) from the Withdrawal Bundle
            // Invalid, not errors to retry
            if (!VerifyWithdrawalBundles(strFail, pindex->nHeight, block.vtx, vWithdrawal, hashWithdrawalBundle, hashWithdrawalBundleID, fCheckBMM /* fReplicate */)) {
                FreeSidechainObjects();
                return state.DoS(0, error("%s: invalid withdrawal bundle: %s", __func__, strFail),
                                 REJECT_INVALID, "bad-bundle-invalid");
            }

            if (hashWithdrawalBundle.IsNull() || SelfCheckFaultForTest("bad-bundle-hash-null")) {
                FreeSidechainObjects();
                return RefuseSelfCheck(state, "bad-bundle-hash-null",
                                       "ConnectBlock: withdrawal bundle hash null after VerifyWithdrawalBundles");
            }

            // The updated status of withdrawals in the Withdrawal Bundle
            // (Withdrawal_IN_WITHDRAWAL_BUNDLE), written with the rest below
            vBundleWithdrawalUpdate = vWithdrawal;
        }

        // Every check on the block has passed: all of its sidechain effects go into the block's batch - the refunded
        // withdrawals and the new bundle's (refunds first, the upstream order), the bundle marks, the block's objects,
        // the shortfalls and the paid marks' L1 blocks.
        std::vector<SidechainWithdrawal> vWithdrawalUpdate = vRefundedWithdrawal;
        vWithdrawalUpdate.insert(vWithdrawalUpdate.end(), vBundleWithdrawalUpdate.begin(), vBundleWithdrawalUpdate.end());
        // Refactor 2: staged into the block's batch, committed with every other side DB's writes below. The objects
        // are serialized into the batch here, so they can be freed.
        const bool fWritten = !pbatchSide ||
                              psidechaintree->StageBlockEffects(*pbatchSide, pindex->GetBlockHash(), block.hashPrevBlock,
                                                                vWithdrawalUpdate, vBundleMark, vSidechainObjects,
                                                                vShortfall, vPaidL1);
        FreeSidechainObjects();
        if (!fWritten)
            return state.Error(strprintf("%s: Failed to stage the block's sidechain effects!\n", __func__));

        // Cache the deposit-CTIP baseline as of this block in the index -
        // the block's own last deposit if it has any, else inherited from
        // pprev. DisconnectBlock restores DB_LAST_SIDECHAIN_DEPOSIT from
        // pprev's cached value, which is only correct if EVERY connected
        // block carries the as-of value (a no-deposit block must inherit).
        pindex->hashLastDeposit = !hashLastDepositInBlock.IsNull() ? hashLastDepositInBlock
            : (pindex->pprev ? pindex->pprev->hashLastDeposit : uint256());
        setDirtyBlockIndex.insert(pindex);
    }

    // The asset records of the RPC index (keyed by txid), staged into the block's batch (refactor 2): the one undo
    // record covers them, so a disconnect restores them with the rest. Not on VerifyDB's reconnect (fSideDB=false),
    // which writes no side DB, nor on a replay (the batch holds nothing then: the DB already has them).
    if (vAsset.size() && fSideDB && pbatchSide)
        passettree->StageBitAssets(*pbatchSide, vAsset);

    // Refactor 2: the bill, house, units and pool effects are staged into the block's batch with the sidechain DB's and
    // the asset index's, then one commit writes them all: the effects, one undo record of them all, every view's marker
    // and the shared one (this ties the side DBs to the chain lifecycle - see the fSideDBReplay logic above), and the
    // erase of the record -sidedbundodepth blocks down (0 keeps all). The marker advances on EVERY block, ops or not; on
    // a replay the side DBs already hold the block and nothing is staged or committed.
    uint256 hashUndoPrune;
    const uint256* pHashUndoPrune = SideDBUndoPruneTarget(pindex, hashUndoPrune);
    // Every check of this block, the scripts included (control.Wait above), is done before that commit, the block's only
    // side-DB write; nothing after it judges the block (what can still fail is a write or the unreachable claim-total
    // bound: node errors, not refusals). So a block that fails a check moves no side-DB marker, and a crash leaves the
    // side DBs at the parent or at this block, all of them.
    if (pbatchSide) {
        std::vector<CBill> vBillWrite = billNew.Records();
        for (const std::pair<const uint32_t, CBill>& p : mapBillUpdate)
            vBillWrite.push_back(p.second);
        const uint32_t nLastBillID = nBillIDNext - 1;

        // The token claims' totals (claims take no house slot), added to the house as the block left it: its staged
        // record, else its header alone (the totals are header fields: the block writes only the house's 'D').
        CHouse houseWhole;
        CHouseHeader houseHeader;
        bool fWhole = false;
        auto fnHouseAsLeft = [&](uint32_t nID) -> CHouseHeader* {
            fWhole = stageHouse.Get(nID, houseWhole);
            if (fWhole)
                return &houseWhole;
            if (stageHouse.GetHeader(nID, houseHeader))
                return &houseHeader;
            const bool fFound = phousetree->GetHouseHeader(nID, houseHeader);
            CheckHouseHeaderRead(nID, fFound, houseHeader, [nID](CHouse& house) {
                return phousetree->GetHouse(nID, house);
            }, "the block's claim totals");
            return fFound ? &houseHeader : nullptr;
        };
        auto fnStageAsLeft = [&]() {   // built on the staged record or header: never trips
            return fWhole ? stageHouse.Stage(houseWhole, uint256(), state)
                          : stageHouse.StageHeader(houseHeader, uint256(), state);
        };
        for (const auto& kv : tokenEffects.mapClaimTotals) {
            CHouseHeader* ph = fnHouseAsLeft(kv.first);
            if (!ph)
                return state.Error("Token claim totals for an unknown house!");
            if (ph->nTokenClaimed > TOKEN_CLAIM_FLUSH_MAX - kv.second.first)   // unreachable: see token.h
                return state.Error("Token claim totals overflow!");
            ph->nTokenClaimed += kv.second.first;
            ph->nTokenClaims += kv.second.second;
            if (!fnStageAsLeft())
                return false;
        }
        // The failed house's registered note and deposit claims (no house slot either; D-2026-12-24-4), counted the
        // same way.
        for (const auto& kv : tokenEffects.mapFailedClaimTotals) {
            CHouseHeader* ph = fnHouseAsLeft(kv.first);
            if (!ph)
                return state.Error("Failed-house claim counts for an unknown house!");
            if (ph->nFailedClaimRegs > std::numeric_limits<uint32_t>::max() - kv.second)   // unreachable: see token.h
                return state.Error("Failed-house claim counts overflow!");
            ph->nFailedClaimRegs += kv.second;
            if (!fnStageAsLeft())
                return false;
        }
        const std::vector<CHouseHeader> vHouseHeaderWrite = stageHouse.HeaderRecords();
        // Under -checkstages, each existing house whose header group the block writes is one whose write the walk units
        // charged (or, below the switch, named): their list of writers is complete. A new house's is its REGISTER's.
        if (g_fCheckStages && fWalkNames) {
            std::vector<uint32_t> vHeaderWritten;
            for (const CHouseHeader& h : vHouseHeaderWrite)
                vHeaderWritten.push_back(h.nHouseID);
            for (const CHouse& h : stageHouse.Records())
                vHeaderWritten.push_back(h.nHouseID);
            for (const uint32_t nHouseID : vHeaderWritten) {
                if (walkMeter.HeadersCharged().count(nHouseID))
                    continue;
                const std::string strMsg = strprintf("block cost: block %s writes house %u's header group, whose write "
                                                     "its walk units didn't charge", block.GetHash().ToString(),
                                                     nHouseID);
                LogPrintf("%s\n", strMsg);
                fprintf(stderr, "%s\n", strMsg.c_str());
                assert(!"a house header group write the block's walk units didn't charge (-checkstages)");
            }
        }
        std::vector<CHouse> vHouseWrite = houseNew.Records();
        // No episode-end record ('N') is written: the block's undo record keeps each house record's before-image,
        // nEpisodeEndHeight included.
        for (const CHouse& h : stageHouse.Records()) {   // with the block's list changes, as HouseDB writes them
            // Under -checkstages, each partner record the block rewrites is one the walk units charged (or, below the
            // switch, named): their list of rewriting ops is complete.
            if (g_fCheckStages && fWalkNames && !walkMeter.PartnersCharged().count(h.nHouseID) &&
                    (!h.pPartnersRead || *h.pPartnersRead != SerializeHousePartners(h))) {
                const std::string strMsg = strprintf("block cost: block %s rewrites house %u's partner record, which "
                                                     "its walk units didn't charge", block.GetHash().ToString(),
                                                     h.nHouseID);
                LogPrintf("%s\n", strMsg);
                fprintf(stderr, "%s\n", strMsg.c_str());
                assert(!"a partner record rewrite the block's walk units didn't charge (-checkstages)");
            }
            vHouseWrite.push_back(h);
        }
        const uint32_t nLastHouseID = nHouseIDNext - 1;

        // The chain clock steps to this block: by its median time past (one forward-dated L1 header can't move it;
        // moving it takes most of the last 11 blocks), made monotone, the active time capped per step.
        TestDamagePoint("connect-writephase", pindex->nHeight);
        AdvanceChainClock(unitsView, (uint32_t)pindex->nHeight, pindex->GetMedianTimePast(),
                          chainparams.GetConsensus().GramAt(pindex->nHeight));
        std::map<UnitsKey, UnitsSlot> mapUnitsChange, mapUnitsBefore;
        unitsView.GetChanges(mapUnitsChange, mapUnitsBefore);
        // Under -checkstages, each shortfall ledger the block writes is one whose store the walk units charged (or,
        // below the switch, named): SWAP_PAY and SWAP_CLAIM are its only writers.
        if (g_fCheckStages && fWalkNames) {
            for (const std::pair<const UnitsKey, UnitsSlot>& p : mapUnitsChange) {
                const std::vector<unsigned char>& k = p.first.v;
                if (k.size() != 5 || k[0] != UNITS_SHORTFALL)
                    continue;
                const uint32_t nLedger = ((uint32_t)k[1] << 24) | ((uint32_t)k[2] << 16) | ((uint32_t)k[3] << 8) | k[4];
                if (walkMeter.LedgersStored().count(nLedger))
                    continue;
                const std::string strMsg = strprintf("block cost: block %s writes house %u's shortfall ledger, whose "
                                                     "store its walk units didn't charge", block.GetHash().ToString(),
                                                     nLedger);
                LogPrintf("%s\n", strMsg);
                fprintf(stderr, "%s\n", strMsg.c_str());
                assert(!"a shortfall ledger write the block's walk units didn't charge (-checkstages)");
            }
            // ... and each existing token whose record the block rewrites is one whose write the walk units charged
            std::set<UnitsKey> setTokenKeys;
            for (const uint256& tokenID : walkMeter.TokensCharged())
                setTokenKeys.insert(IssuedTokenKey(tokenID));
            for (const std::pair<const UnitsKey, UnitsSlot>& p : mapUnitsChange) {
                if (p.first.v.empty() || p.first.v[0] != UNITS_ISSUED_TOKEN || setTokenKeys.count(p.first))
                    continue;
                const auto itBefore = mapUnitsBefore.find(p.first);
                if (itBefore == mapUnitsBefore.end() || !itBefore->second)
                    continue;   // a new token: its creation's weight pays
                const std::string strMsg = strprintf("block cost: block %s rewrites a token record (%s), whose write its "
                                                     "walk units didn't charge", block.GetHash().ToString(),
                                                     HexStr(p.first.v));
                LogPrintf("%s\n", strMsg);
                fprintf(stderr, "%s\n", strMsg.c_str());
                assert(!"a token record write the block's walk units didn't charge (-checkstages)");
            }
        }

        std::vector<CPool> vPoolWrite;
        for (const std::pair<const uint32_t, CPool>& p : mapPoolUpdate)
            vPoolWrite.push_back(p.second);

        SideDBBlockRedo redo;
        if (!phousetree->BlockEffectsWrites(vHouseWrite, vHouseHeaderWrite, houseNew.size() ? &nLastHouseID : nullptr,
                                            memberEffects.empty() ? nullptr : &memberEffects,
                                            tokenEffects.empty() ? nullptr : &tokenEffects, redo.house))
            return AbortNode(state, "A house partner record's kept bytes differ from the database's (RF-6 regtest check)");
        for (const std::pair<const UnitsKey, UnitsSlot>& p : mapUnitsChange)
            redo.units.vBefore.emplace_back(p.first, p.second);
        ppooltree->BlockEffectsWrites(vPoolWrite, vPoolRemove, redo.pool);

        // Refactor 2: staged into the block's batch with the sidechain DB's and the asset index's writes, then one
        // commit: one undo record of them all, every view's marker and the shared one, the prune. A crash leaves the
        // side DBs at the parent or at this block, all of them.
        pbilltree->StageBlockEffects(*pbatchSide, vBillWrite, std::vector<uint32_t>(),
                                     billNew.size() ? &nLastBillID : nullptr);
        if (!StageSideDBWrites(*pbatchSide, *phousetree, redo.house, "house"))
            return state.Error("Failed to stage the house writes!");
        if (!punitsdb->StageBlockChanges(*pbatchSide, redo.units, pindex->GetBlockHash()))
            return state.Error("Failed to stage the units writes!");
        if (!StageSideDBWrites(*pbatchSide, *ppooltree, redo.pool, "pool"))
            return state.Error("Failed to stage the pool writes!");
        TestCrashPoint("connect-before-sidedb", pindex->nHeight);
        // The write phase read a damaged record (the chain clock...): nothing of the block is committed, so the side DBs'
        // marker stays on the parent.
        if (DamageScope::PeekDamaged())
            return DamageAbort(state);
        const bool fSidechainMarker = fSideDB && fSidechainIndex;   // as before: no sidechain marker without its index
        // -checkstages checks each key the commit writes against the side DB's record kinds (g_fnSideDBBatchCheck),
        // and from the switch the batch's bytes against the bytes column's bound for the block's walk units and weight
        const SideDBBatchBoundScope batchBound(fWalkBudget, walkMeter.Total(), (uint64_t)GetBlockWeight(block));
        bool fSideCommitted = false;
        const int64_t nTimeSideCommit = GetTimeMicros();
        try {
            TestThrowPoint("connect-sidedb-throw", pindex->nHeight);
            fSideCommitted = CommitSharedSideDBBatch(*pbatchSide, *psidedbroot,
                                     SideDBViewMarkerKeys({fSidechainMarker ? psidechaintree.get() : nullptr,
                                                           pbilltree.get(), phousetree.get(), ppooltree.get()},
                                                          punitsdb.get()),
                                     {psidechaintree.get(), passettree.get(), pbilltree.get(), phousetree.get(),
                                      ppooltree.get(), punitsdb.get()},
                                     pindex->GetBlockHash(), pHashUndoPrune);
        } catch (const dbwrapper_error& e) {
            // CR1-7: a disk error throws out of WriteBatch (HandleError); it never returns false. Stop the node, as a
            // failed coins flush does, rather than let the throw unwind through ActivateBestChainStep with the node
            // running on. The block's side DB writes are one LevelDB batch, applied whole or not at all, so the side DBs
            // stand at the parent, or at this block if the write reached the log before failing: startup handles both
            // (the crash seam, refactor 2).
            return AbortNode(state, strprintf("Failed to write the side DBs at block %s (height %d): %s",
                                              pindex->GetBlockHash().ToString(), pindex->nHeight, e.what()));
        }
        if (!fSideCommitted)
            return state.Error("Failed to write the side DBs!");
        g_nLastSideDBCommitMicros = GetTimeMicros() - nTimeSideCommit;
        LogPrint(BCLog::BENCH, "    - Side DB commit: %.2fms\n", MILLI * g_nLastSideDBCommitMicros);
        TestCrashPoint("connect-after-sidedb", pindex->nHeight);
        for (const char* pszAlias : TEST_CRASH_POINTS_CONNECT_ALIASES)
            TestCrashPoint(pszAlias, pindex->nHeight);

        // Regtest only (testing's coverage check, refactor step 3c (d)): the record kinds each side DB wrote for this
        // block, read back from the block's undo records (the first byte of each key; bookkeeping keys are never in
        // them). "?" if a record can't be read.
        g_nLastSideDBKindsLogMicros = 0;
        g_nLastCapsLogMicros = nCapsLogMicros;
        if (fRegtestCapsLog) {
            const int64_t nTimeKindsLog = GetTimeMicros();
            const uint256 hashBlock = pindex->GetBlockHash();
            const auto fnKinds = [](bool fRead, const SideDBBlockUndo& undo) {
                if (!fRead)
                    return std::string("?");
                std::vector<std::string> vKeys;
                for (const SideDBBlockUndo::Before& b : undo.vBefore)
                    vKeys.push_back(b.strKey);
                return SideDBWriteKinds(vKeys);
            };
            // Refactor 2: one record holds every DB's keys, each behind its namespace byte; split them back.
            SideDBBlockUndo undoAll, undoHouse, undoBill, undoPool, undoUnits;
            const bool fRead = ReadSideDBBlockUndo(*psidedbroot, hashBlock, undoAll);
            for (const SideDBBlockUndo::Before& b : undoAll.vBefore) {
                if (b.strKey.empty())
                    continue;
                SideDBBlockUndo::Before bRel = b;
                bRel.strKey = b.strKey.substr(1);
                if (b.strKey[0] == SIDEDB_NS_HOUSE)
                    undoHouse.vBefore.push_back(bRel);
                else if (b.strKey[0] == SIDEDB_NS_BILL)
                    undoBill.vBefore.push_back(bRel);
                else if (b.strKey[0] == SIDEDB_NS_POOL)
                    undoPool.vBefore.push_back(bRel);
                else if (b.strKey[0] == SIDEDB_NS_UNITS)
                    undoUnits.vBefore.push_back(bRel);
            }
            LogPrintf("FBWRITES height=%d block=%s house=%s bill=%s units=%s pool=%s\n", pindex->nHeight,
                      hashBlock.ToString(), fnKinds(fRead, undoHouse), fnKinds(fRead, undoBill),
                      fnKinds(fRead, undoUnits), fnKinds(fRead, undoPool));
            g_nLastSideDBKindsLogMicros = GetTimeMicros() - nTimeKindsLog;
            LogPrint(BCLog::BENCH, "    - Side DB write kinds log (regtest): %.2fms\n", MILLI * g_nLastSideDBKindsLogMicros);
        }

    }

    assert(pindex->phashBlock);
    // add this block to the view's block chain
    view.SetBestBlock(pindex->GetBlockHash());

    int64_t nTime5 = GetTimeMicros(); nTimeIndex += nTime5 - nTime4;
    LogPrint(BCLog::BENCH, "    - Index writing: %.2fms [%.2fs (%.2fms/blk)]\n", MILLI * (nTime5 - nTime4), nTimeIndex * MICRO, nTimeIndex * MILLI / nBlocksTotal);

    int64_t nTime6 = GetTimeMicros(); nTimeCallbacks += nTime6 - nTime5;
    LogPrint(BCLog::BENCH, "    - Callbacks: %.2fms [%.2fs (%.2fms/blk)]\n", MILLI * (nTime6 - nTime5), nTimeCallbacks * MICRO, nTimeCallbacks * MILLI / nBlocksTotal);

    return true;
}

/**
 * Update the on-disk chain state.
 * The caches and indexes are flushed depending on the mode we're called with
 * if they're too large, if it's been a while since the last write,
 * or always and in all cases if we're in prune mode and are deleting files.
 */
bool static FlushStateToDisk(const CChainParams& chainparams, CValidationState &state, FlushStateMode mode, int nManualPruneHeight) {
    int64_t nMempoolUsage = mempool.DynamicMemoryUsage();
    LOCK(cs_main);
    static int64_t nLastWrite = 0;
    static int64_t nLastFlush = 0;
    static int64_t nLastSetChain = 0;
    std::set<int> setFilesToPrune;
    bool fFlushForPrune = false;
    bool fDoFullFlush = false;
    int64_t nNow = 0;
    try {
    {
        LOCK(cs_LastBlockFile);
        if (fPruneMode && (fCheckForPruning || nManualPruneHeight > 0) && !fReindex) {
            if (nManualPruneHeight > 0) {
                FindFilesToPruneManual(setFilesToPrune, nManualPruneHeight);
            } else {
                FindFilesToPrune(setFilesToPrune, chainparams.PruneAfterHeight());
                fCheckForPruning = false;
            }
            if (!setFilesToPrune.empty()) {
                fFlushForPrune = true;
                if (!fHavePruned) {
                    pblocktree->WriteFlag("prunedblockfiles", true);
                    fHavePruned = true;
                }
            }
        }
        nNow = GetTimeMicros();
        // Avoid writing/flushing immediately after startup.
        if (nLastWrite == 0) {
            nLastWrite = nNow;
        }
        if (nLastFlush == 0) {
            nLastFlush = nNow;
        }
        if (nLastSetChain == 0) {
            nLastSetChain = nNow;
        }
        int64_t nMempoolSizeMax = MaxMempoolBytes();
        int64_t cacheSize = pcoinsTip->DynamicMemoryUsage();
        int64_t nTotalSpace = nCoinCacheUsage + std::max<int64_t>(nMempoolSizeMax - nMempoolUsage, 0);
        // The cache is large and we're within 10% and 10 MiB of the limit, but we have time now (not in the middle of a block processing).
        bool fCacheLarge = mode == FLUSH_STATE_PERIODIC && cacheSize > std::max((9 * nTotalSpace) / 10, nTotalSpace - MAX_BLOCK_COINSDB_USAGE * 1024 * 1024);
        // The cache is over the limit, we have to write now.
        bool fCacheCritical = mode == FLUSH_STATE_IF_NEEDED && cacheSize > nTotalSpace;
        // It's been a while since we wrote the block index to disk. Do this frequently, so we don't need to redownload after a crash.
        bool fPeriodicWrite = mode == FLUSH_STATE_PERIODIC && nNow > nLastWrite + (int64_t)DATABASE_WRITE_INTERVAL * 1000000;
        // It's been very long since we flushed the cache. Do this infrequently, to optimize cache usage.
        bool fPeriodicFlush = mode == FLUSH_STATE_PERIODIC && nNow > nLastFlush + (int64_t)DATABASE_FLUSH_INTERVAL * 1000000;
        // Combine all conditions that result in a full cache flush.
        fDoFullFlush = (mode == FLUSH_STATE_ALWAYS) || fCacheLarge || fCacheCritical || fPeriodicFlush || fFlushForPrune;
        // Write blocks and block index to disk.
        if (fDoFullFlush || fPeriodicWrite) {
            if (!WriteBlockIndexToDisk(state))
                return false;
            // Finally remove any pruned files
            if (fFlushForPrune)
                UnlinkPrunedFiles(setFilesToPrune);
            nLastWrite = nNow;
        }
        // Flush best chain related state. This can only be done if the blocks / block index write was also done.
        if (fDoFullFlush && !pcoinsTip->GetBestBlock().IsNull()) {
            // Typical Coin structures on disk are around 48 bytes in size.
            // Pushing a new one to the database can cause it to be written
            // twice (once in the log, and once in the tables). This is already
            // an overestimation, as most will delete an existing entry or
            // overwrite one. Still, use a conservative safety factor of 2.
            if (!CheckDiskSpace(48 * 2 * 2 * pcoinsTip->GetCacheSize()))
                return state.Error("out of disk space");
            // Flush the chainstate (which may refer to block index entries).
            if (!pcoinsTip->Flush())
                return AbortNode(state, "Failed to write to coin database");
            nLastFlush = nNow;
        }
    }
    if (fDoFullFlush || ((mode == FLUSH_STATE_ALWAYS || mode == FLUSH_STATE_PERIODIC) && nNow > nLastSetChain + (int64_t)DATABASE_WRITE_INTERVAL * 1000000)) {
        // Update best block in wallet (so we can detect restored wallets).
        GetMainSignals().SetBestChain(chainActive.GetLocator());
        nLastSetChain = nNow;
    }
    } catch (const std::runtime_error& e) {
        return AbortNode(state, std::string("System error while flushing: ") + e.what());
    }
    return true;
}

void FlushStateToDisk() {
    CValidationState state;
    const CChainParams& chainparams = Params();
    FlushStateToDisk(chainparams, state, FLUSH_STATE_ALWAYS);
}

void PruneAndFlush() {
    CValidationState state;
    fCheckForPruning = true;
    const CChainParams& chainparams = Params();
    FlushStateToDisk(chainparams, state, FLUSH_STATE_NONE);
}

static void DoWarning(const std::string& strWarning)
{
    static bool fWarned = false;
    SetMiscWarning(strWarning);
    if (!fWarned) {
        AlertNotify(strWarning);
        fWarned = true;
    }
}

/** Check warning conditions and do some notifications on new chain tip set. */
void static UpdateTip(const CBlockIndex *pindexNew, const CChainParams& chainParams) {
    // New best block
    mempool.AddTransactionsUpdated(1);

    cvBlockChange.notify_all();

    std::vector<std::string> warningMessages;
    if (!IsInitialBlockDownload())
    {
        int nUpgraded = 0;
        const CBlockIndex* pindex = pindexNew;
        for (int bit = 0; bit < VERSIONBITS_NUM_BITS; bit++) {
            WarningBitsConditionChecker checker(bit);
            ThresholdState state = checker.GetStateFor(pindex, chainParams.GetConsensus(), warningcache[bit]);
            if (state == THRESHOLD_ACTIVE || state == THRESHOLD_LOCKED_IN) {
                const std::string strWarning = strprintf(_("Warning: unknown new rules activated (versionbit %i)"), bit);
                if (state == THRESHOLD_ACTIVE) {
                    DoWarning(strWarning);
                } else {
                    warningMessages.push_back(strWarning);
                }
            }
        }
        // Check the version of the last 100 blocks to see if we need to upgrade:
        for (int i = 0; i < 100 && pindex != nullptr; i++)
        {
            int32_t nExpectedVersion = ComputeBlockVersion(pindex->pprev, chainParams.GetConsensus());
            if (pindex->nVersion > VERSIONBITS_LAST_OLD_BLOCK_VERSION && (pindex->nVersion & ~nExpectedVersion) != 0)
                ++nUpgraded;
            pindex = pindex->pprev;
        }
        if (nUpgraded > 0)
            warningMessages.push_back(strprintf(_("%d of last 100 blocks have unexpected version"), nUpgraded));
        if (nUpgraded > 100/2)
        {
            std::string strWarning = _("Warning: Unknown block versions being mined! It's possible unknown rules are in effect");
            // notify GetWarnings(), called by Qt and the JSON-RPC code to warn the user:
            DoWarning(strWarning);
        }
    }
    LogPrintf("%s: new best=%s height=%d version=0x%08x tx=%lu date='%s' progress=%f cache=%.1fMiB(%utxo)", __func__,
      pindexNew->GetBlockHash().ToString(), pindexNew->nHeight, pindexNew->nVersion,
      (unsigned long)pindexNew->nChainTx,
      DateTimeStrFormat("%Y-%m-%d %H:%M:%S", pindexNew->GetBlockTime()),
      GuessVerificationProgress(chainParams.TxData(), pindexNew), pcoinsTip->DynamicMemoryUsage() * (1.0 / (1<<20)), pcoinsTip->GetCacheSize());
    if (!warningMessages.empty())
        LogPrintf(" warning='%s'", boost::algorithm::join(warningMessages, ", "));
    LogPrintf("\n");

}

/** Disconnect chainActive's tip.
  * After calling, the mempool will be in an inconsistent state, with
  * transactions from disconnected blocks being added to disconnectpool.  You
  * should make the mempool consistent again by calling UpdateMempoolForReorg.
  * with cs_main held.
  *
  * If disconnectpool is nullptr, then no disconnected transactions are added to
  * disconnectpool (note that the caller is responsible for mempool consistency
  * in any case).
  */
bool CChainState::DisconnectTip(CValidationState& state, const CChainParams& chainparams, DisconnectedBlockTransactions *disconnectpool)
{
    // The disconnect's owner of damaged reads: the body stops before its flush, and every other exit (a failed
    // DisconnectBlock included) becomes the abort.
    DamageScope scope(DamagePath::Disconnect);
    const bool fOk = DisconnectTipBody(state, chainparams, disconnectpool);
    if (scope.Damaged() && !IsDamageAbort(state)) {
        state = CValidationState();
        return DamageAbort(state);
    }
    return fOk;
}

bool CChainState::DisconnectTipBody(CValidationState& state, const CChainParams& chainparams, DisconnectedBlockTransactions *disconnectpool)
{
    CBlockIndex *pindexDelete = chainActive.Tip();
    assert(pindexDelete);
    // Read block from disk.
    std::shared_ptr<CBlock> pblock = std::make_shared<CBlock>();
    CBlock& block = *pblock;
    if (!ReadBlockFromDisk(block, pindexDelete, chainparams.GetConsensus()))
        return AbortNode(state, "Failed to read block");
    // Apply the block atomically to the chain state.
    int64_t nStart = GetTimeMicros();
    {
        CCoinsViewCache view(pcoinsTip.get());
        assert(view.GetBestBlock() == pindexDelete->GetBlockHash());
        if (DisconnectBlock(block, pindexDelete, view) != DISCONNECT_OK)
            return error("DisconnectTip(): DisconnectBlock %s failed", pindexDelete->GetBlockHash().ToString());
        if (DamageScope::PeekDamaged())
            return DamageAbort(state);
        bool flushed = view.Flush();
        assert(flushed);
        if (g_fReplayLog)
            ReplayLogSideDBHashes("disc", pindexDelete);
    }
    LogPrint(BCLog::BENCH, "- Disconnect block: %.2fms\n", (GetTimeMicros() - nStart) * MILLI);
    // Write the chain state to disk, if necessary.
    if (!FlushStateToDisk(chainparams, state, FLUSH_STATE_IF_NEEDED))
        return false;

    if (disconnectpool) {
        // Save transactions to re-add to mempool at end of reorg
        for (auto it = block.vtx.rbegin(); it != block.vtx.rend(); ++it) {
            disconnectpool->addTransaction(*it);
        }
        while (disconnectpool->DynamicMemoryUsage() > MAX_DISCONNECTED_TX_POOL_SIZE * 1000) {
            // Drop the earliest entry, and remove its children from the mempool.
            auto it = disconnectpool->queuedTx.get<insertion_order>().begin();
            mempool.removeRecursive(**it, MemPoolRemovalReason::REORG);
            disconnectpool->removeEntry(it);
        }
    }

    chainActive.SetTip(pindexDelete->pprev);

    UpdateTip(pindexDelete->pprev, chainparams);
    // Let wallets know transactions went from 1-confirmed to
    // 0-confirmed or conflicted:
    GetMainSignals().BlockDisconnected(pblock);
    return true;
}

static int64_t nTimeReadFromDisk = 0;
static int64_t nTimeConnectTotal = 0;
static int64_t nTimeFlush = 0;
static int64_t nTimeChainState = 0;
static int64_t nTimePostConnect = 0;


static bool SideDBUndoReachable(const CBlockIndex* pindexTip, const CBlockIndex* pindexFork, std::string& strWhy);

/** CR1-6: after an unclean stop the side DBs can stand ahead of the coins (they commit with each block; the coins flush
 *  later), and the reconnects normally replay those blocks (ConnectBlock's SideDBReplayStatus). If the chain takes
 *  another branch instead (the L1 orphaned one of those blocks' anchors while the node was down), ConnectBlock found the
 *  side DBs on a branch it can't connect onto and stopped the node, on every start ("HouseDB is out of sync ... restart
 *  with -reindex"). Roll them back to the tip first, a block at a time, with their own undo records, as a disconnect
 *  would: the coins never held those blocks, so nothing else moves. Only when the records reach (SideDBUndoReachable);
 *  otherwise ConnectBlock's message stands. False (after AbortNode) only if a restore fails. */
static bool RollBackSideDBsLeftAhead(const CBlockIndex* pindexNew)
{
    AssertLockHeld(cs_main);
    const CBlockIndex* pTip = pindexNew->pprev;
    uint256 hashSide;
    if (!psidedbroot || !pTip || !GetSharedSideDBMarker(*psidedbroot, hashSide) || hashSide.IsNull() ||
            hashSide == pTip->GetBlockHash())
        return true;
    BlockMap::iterator mi = mapBlockIndex.find(hashSide);
    if (mi == mapBlockIndex.end())
        return true;   // a marker on an unknown block: ConnectBlock decides
    const CBlockIndex* pSide = mi->second;
    if (pSide->nHeight <= pTip->nHeight || pSide->GetAncestor(pTip->nHeight) != pTip)
        return true;   // not ahead of the tip on the tip's chain: ConnectBlock decides
    if (pSide->GetAncestor(pindexNew->nHeight) == pindexNew)
        return true;   // ahead through this very block: the replay
    std::string strWhy;
    if (!SideDBUndoReachable(pSide, pTip, strWhy)) {
        LogPrintf("%s: the side DBs stand at %s (height %d), ahead of the tip on a branch the chain leaves, and can't be "
                  "rolled back: %s\n", __func__, hashSide.ToString(), pSide->nHeight, strWhy);
        return true;
    }
    LogPrintf("%s: the side DBs stand at %s (height %d), %d block(s) ahead of the tip %s (height %d) on a branch the "
              "chain leaves for %s: rolling them back to the tip with their undo records (CR1-6)\n", __func__,
              hashSide.ToString(), pSide->nHeight, pSide->nHeight - pTip->nHeight, pTip->GetBlockHash().ToString(),
              pTip->nHeight, pindexNew->GetBlockHash().ToString());
    for (const CBlockIndex* p = pSide; p != pTip; p = p->pprev)
        if (!RestoreSideDBsOneBlock(p, "RollBackSideDBsLeftAhead()"))
            return false;
    return true;
}

std::atomic<bool> g_fSideDBsAheadOfCoins{false};

void NoteSideDBsAheadOfCoins()
{
    LOCK(cs_main);
    uint256 hashSide;
    const CBlockIndex* pTip = chainActive.Tip();
    // No tip yet (-reindex-chainstate keeps the side DBs and rebuilds the coins from genesis) counts as behind them
    const bool fAhead = psidedbroot && GetSharedSideDBMarker(*psidedbroot, hashSide) && !hashSide.IsNull() &&
                        (!pTip || hashSide != pTip->GetBlockHash());
    g_fSideDBsAheadOfCoins = fAhead;
    if (fAhead)
        LogPrintf("The side DBs are at block %s, not the tip %s (an unclean stop or -reindex-chainstate): the house pledge "
                  "cache is off until the reconnects reach it (HR2-4)\n", hashSide.ToString(),
                  pTip ? pTip->GetBlockHash().ToString() : std::string("(none)"));
}

/**
 * Connect a new block to chainActive. pblock is either nullptr or a pointer to a CBlock
 * corresponding to pindexNew, to bypass loading it again from disk.
 *
 * The block is added to connectTrace if connection succeeds.
 */
bool CChainState::ConnectTip(CValidationState& state, const CChainParams& chainparams, CBlockIndex* pindexNew, const std::shared_ptr<const CBlock>& pblock, ConnectTrace& connectTrace, DisconnectedBlockTransactions &disconnectpool, bool fInReorg)
{
    assert(pindexNew->pprev == chainActive.Tip());
    {
        DamageScope scopeRollBack(DamagePath::Disconnect);   // its restore stops on a damaged read too
        const bool fRolledBack = RollBackSideDBsLeftAhead(pindexNew);   // CR1-6
        if (scopeRollBack.Damaged())
            return DamageAbort(state);
        if (!fRolledBack)
            return state.Error("Failed to roll the side DBs back to the tip");
    }
    // Read block from disk.
    int64_t nTime1 = GetTimeMicros();
    std::shared_ptr<const CBlock> pthisBlock;
    if (!pblock) {
        std::shared_ptr<CBlock> pblockNew = std::make_shared<CBlock>();
        if (!ReadBlockFromDisk(*pblockNew, pindexNew, chainparams.GetConsensus()))
            return AbortNode(state, "Failed to read block");
        pthisBlock = pblockNew;
    } else {
        pthisBlock = pblock;
    }
    const CBlock& blockConnecting = *pthisBlock;
    // Apply the block atomically to the chain state.
    int64_t nTime2 = GetTimeMicros(); nTimeReadFromDisk += nTime2 - nTime1;
    int64_t nTime3;
    LogPrint(BCLog::BENCH, "  - Load block from disk: %.2fms [%.2fs]\n", (nTime2 - nTime1) * MILLI, nTimeReadFromDisk * MICRO);
    {
        CCoinsViewCache view(pcoinsTip.get());
        // A verdict reached on a damaged record is void: ConnectBlock aborts (state.Error), never a refusal to mark.
        bool rv = ConnectBlock(blockConnecting, state, pindexNew, view, chainparams, false, true, &connectTrace);
        // The score the relaying peer gets (BlockChecked), from the reason's class on the block path; marks read the
        // reason, never the score
        ScoreRefusal(state, OpPath::BLOCK);
        if (g_fReplayLog) {
            if (rv) {
                for (const CTransactionRef& ptx : blockConnecting.vtx)
                    ReplayLogVerdict(*ptx, "block", true, state);
            } else if (g_nReplayLogTx >= 0 && (size_t)g_nReplayLogTx < blockConnecting.vtx.size()) {
                ReplayLogVerdict(*blockConnecting.vtx[g_nReplayLogTx], "block", false, state);
            } else {
                // Refused outside the per-tx loop: the line names the block.
                int nDoS = 0;
                state.IsInvalid(nDoS);
                ReplayLogLine(strprintf("FBREJ txid=%s fam=- op=- origin=block verdict=reject str=%s dos=%d",
                                        pindexNew->GetBlockHash().ToString(),
                                        state.GetRejectReason().empty() ? std::string("-") : state.GetRejectReason(),
                                        nDoS));
            }
        }
        GetMainSignals().BlockChecked(blockConnecting, state);
        if (!rv) {
            if (state.IsInvalid())
                InvalidBlockFound(pindexNew, state);
            return error("ConnectTip(): ConnectBlock %s failed. Reason: %s", pindexNew->GetBlockHash().ToString(), FormatStateMessage(state));
        }
        nTime3 = GetTimeMicros(); nTimeConnectTotal += nTime3 - nTime2;
        LogPrint(BCLog::BENCH, "  - Connect total: %.2fms [%.2fs (%.2fms/blk)]\n", (nTime3 - nTime2) * MILLI, nTimeConnectTotal * MICRO, nTimeConnectTotal * MILLI / nBlocksTotal);
        bool flushed = view.Flush();
        assert(flushed);
        if (g_fReplayLog)
            ReplayLogSideDBHashes("conn", pindexNew);
    }
    int64_t nTime4 = GetTimeMicros(); nTimeFlush += nTime4 - nTime3;
    LogPrint(BCLog::BENCH, "  - Flush: %.2fms [%.2fs (%.2fms/blk)]\n", (nTime4 - nTime3) * MILLI, nTimeFlush * MICRO, nTimeFlush * MILLI / nBlocksTotal);
    // Write the chain state to disk, if necessary.
    if (!FlushStateToDisk(chainparams, state, FLUSH_STATE_IF_NEEDED))
        return false;
    int64_t nTime5 = GetTimeMicros(); nTimeChainState += nTime5 - nTime4;
    LogPrint(BCLog::BENCH, "  - Writing chainstate: %.2fms [%.2fs (%.2fms/blk)]\n", (nTime5 - nTime4) * MILLI, nTimeChainState * MICRO, nTimeChainState * MILLI / nBlocksTotal);
    // Remove conflicting transactions from the mempool.;
    mempool.removeForBlock(blockConnecting.vtx, pindexNew->nHeight);
    disconnectpool.removeForBlock(blockConnecting.vtx);
    // Update chainActive & related variables.
    chainActive.SetTip(pindexNew);
    UpdateTip(pindexNew, chainparams);
    // HR2-4: the connect that brings the tip to the side DBs' block ends the catch-up (one marker read per connect, only
    // while it lasts)
    if (g_fSideDBsAheadOfCoins) {
        // Display: a damaged marker leaves the catch-up on (the pledge cache stays off; verdicts are the same)
        DamageScope scopeMarker(DamagePath::Display);
        uint256 hashSide;
        const bool fAtBlock = GetSharedSideDBMarker(*psidedbroot, hashSide) && hashSide == pindexNew->GetBlockHash();
        if (!scopeMarker.Damaged() && fAtBlock) {
            g_fSideDBsAheadOfCoins = false;
            LogPrintf("The tip reached the side DBs' block %s: the house pledge cache is back on (HR2-4)\n",
                      hashSide.ToString());
        }
    }
    // Connecting a block can strand a pending house/note op WITHOUT any input
    // conflict: the height alone can cross a house's lazy Stressed/Insolvent
    // boundary, and a confirmed op can retire an approver or overtake an
    // attestation's priors. Sweep, or every template fails on them until
    // CreateNewBlock has dropped them one by one. Runs AFTER SetTip: the sweep
    // evaluates at chainActive.Height()+1, the height the next template is
    // built at.
    // Not inside a reorg. There the intermediate tips are not where the pool ends up, the disconnected txs are not back
    // yet, and an op evicted here (a clock-gated protest valid at the final tip) is in no disconnectpool, so it would
    // be lost for good. UpdateMempoolForReorg runs these same three sweeps once, at the final tip, after the re-adds,
    // on every path out of ActivateBestChainStep that disconnected a block.
    if (!fInReorg) {
        EvictStaleHouseNoteOps();
        EvictAtFamilySwitch();   // the block may have brought the tip to the family rules' switch
        EvictStaleRatePosts();   // a block can stale a POST too (its restore's window, a newer post)
        // The same height-only staleness for withdrawals at nWithdrawalGuardHeight:
        // an admission from below that height that the guard rejects at the new tip.
        EvictUnpayableWithdrawals();
    }

    int64_t nTime6 = GetTimeMicros(); nTimePostConnect += nTime6 - nTime5; nTimeTotal += nTime6 - nTime1;
    LogPrint(BCLog::BENCH, "  - Connect postprocess: %.2fms [%.2fs (%.2fms/blk)]\n", (nTime6 - nTime5) * MILLI, nTimePostConnect * MICRO, nTimePostConnect * MILLI / nBlocksTotal);
    LogPrint(BCLog::BENCH, "- Connect block: %.2fms [%.2fs (%.2fms/blk)]\n", (nTime6 - nTime1) * MILLI, nTimeTotal * MICRO, nTimeTotal * MILLI / nBlocksTotal);

    connectTrace.BlockConnected(pindexNew, std::move(pthisBlock));
    return true;
}

/**
 * Return the tip of the chain with the most work in it, that isn't
 * known to be invalid (it's however far from certain to be valid).
 */
CBlockIndex* CChainState::FindMostWorkChain() {
    do {
        CBlockIndex *pindexNew = nullptr;

        // Find the best candidate header.
        {
            std::set<CBlockIndex*, CBlockIndexWorkComparator>::reverse_iterator it = setBlockIndexCandidates.rbegin();
            if (it == setBlockIndexCandidates.rend())
                return nullptr;
            pindexNew = *it;
        }

        // Check whether all blocks on the path between the currently active chain and the candidate are valid.
        // Just going until the active chain is an optimization, as we know all blocks in it are valid already.
        CBlockIndex *pindexTest = pindexNew;
        bool fInvalidAncestor = false;
        while (pindexTest && !chainActive.Contains(pindexTest)) {
            assert(pindexTest->nChainTx || pindexTest->nHeight == 0);

            // Pruned nodes may have entries in setBlockIndexCandidates for
            // which block files have been deleted.  Remove those as candidates
            // for the most work chain if we come across them; we can't switch
            // to a chain unless we have all the non-active-chain parent blocks.
            bool fFailedChain = pindexTest->nStatus & BLOCK_FAILED_MASK;
            bool fMissingData = !(pindexTest->nStatus & BLOCK_HAVE_DATA);
            if (fFailedChain || fMissingData) {
                // Candidate chain is not usable (either invalid or missing data)
                if (fFailedChain && (pindexBestInvalid == nullptr))
                    pindexBestInvalid = pindexNew;
                CBlockIndex *pindexFailed = pindexNew;
                // Remove the entire chain from the set.
                while (pindexTest != pindexFailed) {
                    if (fFailedChain) {
                        pindexFailed->nStatus |= BLOCK_FAILED_CHILD;
                    } else if (fMissingData) {
                        // If we're missing data, then add back to mapBlocksUnlinked,
                        // so that if the block arrives in the future we can try adding
                        // to setBlockIndexCandidates again.
                        mapBlocksUnlinked.insert(std::make_pair(pindexFailed->pprev, pindexFailed));
                    }
                    setBlockIndexCandidates.erase(pindexFailed);
                    pindexFailed = pindexFailed->pprev;
                }
                setBlockIndexCandidates.erase(pindexTest);
                fInvalidAncestor = true;
                break;
            }
            pindexTest = pindexTest->pprev;
        }
        if (!fInvalidAncestor)
            return pindexNew;
    } while(true);
}

/** Delete all entries in setBlockIndexCandidates that are worse than the current tip. */
void CChainState::PruneBlockIndexCandidates() {
    // Note that we can't delete the current block itself, as we may need to return to it later in case a
    // reorganization to a better block fails.
    std::set<CBlockIndex*, CBlockIndexWorkComparator>::iterator it = setBlockIndexCandidates.begin();
    while (it != setBlockIndexCandidates.end() && setBlockIndexCandidates.value_comp()(*it, chainActive.Tip())) {
        setBlockIndexCandidates.erase(it++);
    }
    // Either the current tip or a successor of it we're working towards is left in setBlockIndexCandidates.
    assert(!setBlockIndexCandidates.empty());
}

/**
 * Try to make some progress towards making pindexMostWork the active block.
 * pblock is either nullptr or a pointer to a CBlock corresponding to pindexMostWork.
 */
/** A disconnect from pindexTip down to pindexFork may begin only if every block it would undo still has its undo record
 *  in the shared side DB, if its marker stands on that block or above it (refactor 2: one record per block). Records are pruned -sidedbundodepth
 *  blocks down, so a deeper fork is refused before anything is disconnected, and a record missing once this check has
 *  passed is corruption. Checks each record's presence, not the depth from K (-sidedbundodepth), so K may change
 *  between restarts. strWhy names the block, the DB, its depth below the tip and K. */
static bool SideDBUndoReachable(const CBlockIndex* pindexTip, const CBlockIndex* pindexFork, std::string& strWhy)
{
    AssertLockHeld(cs_main);
    // Refactor 2: one record per block, in the shared side DB, under its one marker.
    const std::pair<const char*, CDBWrapper*> vDB[] = {{"side DB", psidedbroot.get()}};
    for (const std::pair<const char*, CDBWrapper*>& d : vDB) {
        if (!d.second)
            continue;
        std::string strMarker;
        if (!d.second->ReadSerialized(SideDBMarkerKey(), strMarker))
            continue;   // no marker: the DB holds no block's effects
        uint256 hashMarker;
        try {
            CDataStream ss(strMarker.data(), strMarker.data() + strMarker.size(), SER_DISK, CLIENT_VERSION);
            ss >> hashMarker;
        } catch (const std::exception&) {
            continue;   // DisconnectBlock's own marker checks report it
        }
        BlockMap::const_iterator mi = mapBlockIndex.find(hashMarker);
        if (mi == mapBlockIndex.end())
            continue;   // likewise
        const CBlockIndex* pMarker = mi->second;
        for (const CBlockIndex* p = pindexTip; p && p != pindexFork && p->nHeight > 0; p = p->pprev) {
            if (pMarker->nHeight < p->nHeight || pMarker->GetAncestor(p->nHeight) != p)
                continue;   // this DB doesn't hold p's effects: its undo of p is skipped
            if (HaveSideDBUndoRecord(*d.second, p->GetBlockHash()))
                continue;   // its chunk 0 is there (a chunk missing past it is damage, refused at the restore)
            // Past the depth a missing record is pruning; inside it, damage (or a depth raised since the record was
            // pruned at a smaller one). Refused up front either way: nothing has been disconnected.
            const int nBelow = pindexTip->nHeight - p->nHeight;
            if (g_nSideDBUndoDepth > 0 && nBelow >= (int)g_nSideDBUndoDepth)
                strWhy = strprintf("block %s (height %d) has no %s undo record: it is %d blocks below the tip %s (height %d), "
                                   "and side-DB undo records are kept for the last %u blocks (-sidedbundodepth)",
                                   p->GetBlockHash().ToString(), p->nHeight, d.first, nBelow,
                                   pindexTip->GetBlockHash().ToString(), pindexTip->nHeight, g_nSideDBUndoDepth);
            else
                strWhy = strprintf("block %s (height %d) has no %s undo record although it is %d blocks below the tip %s "
                                   "(height %d), inside the %s kept (-sidedbundodepth): the side DB is damaged (or the "
                                   "depth was raised after it was pruned); restart with -reindex",
                                   p->GetBlockHash().ToString(), p->nHeight, d.first, nBelow,
                                   pindexTip->GetBlockHash().ToString(), pindexTip->nHeight,
                                   g_nSideDBUndoDepth ? strprintf("last %u blocks", g_nSideDBUndoDepth)
                                                      : std::string("every block (0)"));
            return false;
        }
    }
    return true;
}

bool CChainState::ActivateBestChainStep(CValidationState& state, const CChainParams& chainparams, CBlockIndex* pindexMostWork, const std::shared_ptr<const CBlock>& pblock, bool& fInvalidFound, bool& fStopped, ConnectTrace& connectTrace)
{
    AssertLockHeld(cs_main);
    const CBlockIndex *pindexOldTip = chainActive.Tip();
    const CBlockIndex *pindexFork = chainActive.FindFork(pindexMostWork);

    // A fork deeper than the kept undo records stops the node before the first
    // disconnect; it never stays on the old chain silently.
    std::string strUndoWhy;
    if (pindexOldTip && pindexOldTip != pindexFork && !SideDBUndoReachable(pindexOldTip, pindexFork, strUndoWhy))
        return AbortNode(state, "Can't reorganize to the best chain: " + strUndoWhy + ". Restart with -reindex.");

    // Disconnect active blocks which are no longer in the best chain.
    bool fBlocksDisconnected = false;
    DisconnectedBlockTransactions disconnectpool;
    while (chainActive.Tip() && chainActive.Tip() != pindexFork) {
        if (!DisconnectTip(state, chainparams, &disconnectpool)) {
            // This is likely a fatal error, but keep the mempool consistent,
            // just in case. Only remove from the mempool in this case.
            UpdateMempoolForReorg(disconnectpool, false);
            return false;
        }
        fBlocksDisconnected = true;
    }

    // Build list of new blocks to connect.
    std::vector<CBlockIndex*> vpindexToConnect;
    bool fContinue = true;
    CValidationState stateStopped;
    int nHeight = pindexFork ? pindexFork->nHeight : -1;
    while (fContinue && nHeight != pindexMostWork->nHeight) {
        // Don't iterate the entire list of potential improvements toward the best tip, as we likely only need
        // a few blocks along the way.
        int nTargetHeight = std::min(nHeight + 32, pindexMostWork->nHeight);
        vpindexToConnect.clear();
        vpindexToConnect.reserve(nTargetHeight - nHeight);
        CBlockIndex *pindexIter = pindexMostWork->GetAncestor(nTargetHeight);
        while (pindexIter && pindexIter->nHeight != nHeight) {
            vpindexToConnect.push_back(pindexIter);
            pindexIter = pindexIter->pprev;
        }
        nHeight = nTargetHeight;

        // Connect new blocks.
        for (CBlockIndex *pindexConnect : reverse_iterate(vpindexToConnect)) {
            if (!ConnectTip(state, chainparams, pindexConnect, pindexConnect == pindexMostWork ? pblock : std::shared_ptr<const CBlock>(), connectTrace, disconnectpool, fBlocksDisconnected)) {
                if (state.IsInvalid()) {
                    // The block violates a consensus rule.
                    if (!state.CorruptionPossible())
                        InvalidChainFound(vpindexToConnect.back());
                    state = CValidationState();
                    fInvalidFound = true;
                    fContinue = false;
                    break;
                } else {
                    // Not invalid: the L1 can't tell yet (routine), or a system error (disk space, database error,
                    // ...). CR1-4: stop here like the invalid case, marking nothing. The blocks this step connected
                    // are announced (ActivateBestChain: BlockConnected, UpdatedBlockTip) and the disconnected txs go
                    // back to the mempool below; then ActivateBestChain returns the error. Returning at once would let
                    // the next SetBestChain move the wallet's locator past blocks it never saw, and drop those txs.
                    stateStopped = state;
                    state = CValidationState();
                    fStopped = true;
                    fContinue = false;
                    break;
                }
            } else {
                PruneBlockIndexCandidates();
                if (!pindexOldTip) {
                    // We're in a better position than we were. Return temporarily to release the lock.
                    fContinue = false;
                    break;
                }
            }
        }
        // CR1-13: with an old tip too, give up cs_main after each slice of up to 32 blocks once the tip is higher than
        // the old one (upstream's "better position", by height here); ActivateBestChain loops on, so RPC and P2P are
        // not held for a whole catch-up. Never mid-reorg below the old tip's height.
        if (fContinue && pindexOldTip && chainActive.Tip()->nHeight > pindexOldTip->nHeight)
            fContinue = false;
    }

    if (fBlocksDisconnected) {
        // If any blocks were disconnected, disconnectpool may be non empty.  Add
        // any disconnected transactions back to the mempool.
        UpdateMempoolForReorg(disconnectpool, true);
        // Save the chainstate after a reorg. The side DBs follow every block,
        // so after a reorg and a hard stop they would stand on the new branch
        // while the chainstate's last save was on the old one, and startup's
        // VerifyDB (level 4) would demand -reindex.
        if (!FlushStateToDisk(chainparams, state, FLUSH_STATE_ALWAYS))
            return false;
    }
    mempool.check(pcoinsTip.get());

    // CR2-13: a step that disconnected blocks and then stopped (CR1-4) leaves the tip short of the old branch's work.
    // The new tip, and the old branch's blocks above it, were dropped from the candidates (PruneBlockIndexCandidates,
    // as the old branch connected); DisconnectTip never puts them back. Put back every valid block with data and at
    // least the tip's work, as InvalidateBlock does: the index stays consistent (CheckBlockIndex) and the next step
    // can choose among them. Only after a reorg that stopped: the scan is O(index), and a reorg needs a won BMM.
    if (fStopped && fBlocksDisconnected) {
        for (const auto& entry : mapBlockIndex) {
            CBlockIndex* pindex = entry.second;
            if (pindex->IsValid(BLOCK_VALID_TRANSACTIONS) && pindex->nChainTx &&
                    !setBlockIndexCandidates.value_comp()(pindex, chainActive.Tip()))
                setBlockIndexCandidates.insert(pindex);
        }
    }

    // Callbacks/notifications for a new best chain.
    // CR1-18: the failing branch is measured from its top (pindexMostWork), down to where it meets the active chain:
    // vpindexToConnect is filled top-down, so its back() is the slice's lowest block, 1 above the fork (0 once the
    // blocks below a bad one connect), and the 7-block condition could never hold (testing's gate, 12-04).
    if (fInvalidFound)
        CheckForkWarningConditionsOnNewFork(pindexMostWork);
    else
        CheckForkWarningConditions();

    if (fStopped)
        state = stateStopped;   // ActivateBestChain announces what connected, then returns this
    return true;
}

static void NotifyHeaderTip() {
    bool fNotify = false;
    bool fInitialBlockDownload = false;
    static CBlockIndex* pindexHeaderOld = nullptr;
    CBlockIndex* pindexHeader = nullptr;
    {
        LOCK(cs_main);
        pindexHeader = pindexBestHeader;

        if (pindexHeader != pindexHeaderOld) {
            fNotify = true;
            fInitialBlockDownload = IsInitialBlockDownload();
            pindexHeaderOld = pindexHeader;
        }
    }
    // Send block tip changed notifications without cs_main
    if (fNotify) {
        uiInterface.NotifyHeaderTip(fInitialBlockDownload, pindexHeader);
    }
}

/**
 * Make the best chain active, in multiple steps. The result is either failure
 * or an activated best chain. pblock is either nullptr or a pointer to a block
 * that is already loaded (to avoid loading it again from disk).
 */
bool CChainState::ActivateBestChain(CValidationState &state, const CChainParams& chainparams, std::shared_ptr<const CBlock> pblock) {
    // Note that while we're often called here from ProcessNewBlock, this is
    // far from a guarantee. Things in the P2P/RPC will often end up calling
    // us in the middle of ProcessNewBlock - do not assume pblock is set
    // sanely for performance or correctness!
    AssertLockNotHeld(cs_main);

    CBlockIndex *pindexMostWork = nullptr;
    CBlockIndex *pindexNewTip = nullptr;
    int nStopAtHeight = gArgs.GetArg("-stopatheight", DEFAULT_STOPATHEIGHT);
    do {
        boost::this_thread::interruption_point();

        const size_t nPending = GetMainSignals().CallbacksPending();
        if (nPending > 10) {
            // Block until the validation queue drains. This should largely
            // never happen in normal operation, however may happen during
            // reindex, causing memory blowup if we run too far ahead.
            // Logged (rare outside a reindex: one line a 32-block step) with the thread named, for testing's deadlock
            // gate: the sync thread waits here, the scheduler would wait on itself (CHAIN_WORK_DESIGN section 9).
            LogPrintf("ActivateBestChain: waiting for %u pending validation callbacks (thread %s)\n",
                     nPending, L1SyncOnThisThread() ? "freebank-l1sync" : "other");
            SyncWithValidationInterfaceQueue();
        }

        const CBlockIndex *pindexFork;
        bool fInitialDownload;
        bool fStepStopped = false;              // CR1-4: the step stopped on a non-invalid failure
        const CBlockIndex *pindexStepOldTip = nullptr;
        {
            LOCK(cs_main);
            ConnectTrace connectTrace(mempool); // Destructed before cs_main is unlocked

            CBlockIndex *pindexOldTip = chainActive.Tip();
            pindexStepOldTip = pindexOldTip;
            if (pindexMostWork == nullptr) {
                pindexMostWork = FindMostWorkChain();
            }

            // Whether we have anything to do at all.
            if (pindexMostWork == nullptr || pindexMostWork == chainActive.Tip())
                return true;

            bool fInvalidFound = false;
            std::shared_ptr<const CBlock> nullBlockPtr;
            if (!ActivateBestChainStep(state, chainparams, pindexMostWork, pblock && pblock->GetHash() == pindexMostWork->GetBlockHash() ? pblock : nullBlockPtr, fInvalidFound, fStepStopped, connectTrace))
                return false;

            if (fInvalidFound) {
                // Wipe cache, we may need another branch now.
                pindexMostWork = nullptr;
            }
            pindexNewTip = chainActive.Tip();
            pindexFork = chainActive.FindFork(pindexOldTip);
            fInitialDownload = IsInitialBlockDownload();

            for (const PerBlockConnectTrace& trace : connectTrace.GetBlocksConnected()) {
                assert(trace.pblock && trace.pindex);
                GetMainSignals().BlockConnected(trace.mapAssetData, trace.pblock, trace.pindex, trace.conflictedTxs);
            }
        }
        // When we reach this point, we switched to a new tip (stored in pindexNewTip).

        // CR1-4: the step stopped on a non-invalid failure with nothing connected or disconnected: nothing to announce.
        if (fStepStopped && pindexNewTip == pindexStepOldTip)
            return false;

        // Notifications/callbacks that can run without cs_main

        // Notify external listeners about the new tip.
        GetMainSignals().UpdatedBlockTip(pindexNewTip, pindexFork, fInitialDownload);
        if (pindexFork != pindexNewTip)
            L1SyncNotify();   // the chain-work sync test, for the new tip

        // Always notify the UI if a new block tip was connected
        if (pindexFork != pindexNewTip) {
            uiInterface.NotifyBlockTip(fInitialDownload, pindexNewTip);
        }

        // CR1-4: what connected is announced; now the step's error (state holds it)
        if (fStepStopped)
            return false;

        if (nStopAtHeight && pindexNewTip && pindexNewTip->nHeight >= nStopAtHeight) StartShutdown();

        // We check shutdown only after giving ActivateBestChainStep a chance to run once so that we
        // never shutdown before connecting the genesis block during LoadChainTip(). Previously this
        // caused an assert() failure during shutdown in such cases as the UTXO DB flushing checks
        // that the best block hash is non-null.
        if (ShutdownRequested())
            break;
    } while (pindexNewTip != pindexMostWork);
    CheckBlockIndex(chainparams.GetConsensus());

    // Write changes periodically to disk, after relay.
    if (!FlushStateToDisk(chainparams, state, FLUSH_STATE_PERIODIC)) {
        return false;
    }

    return true;
}
bool ActivateBestChain(CValidationState &state, const CChainParams& chainparams, std::shared_ptr<const CBlock> pblock) {
    return g_chainstate.ActivateBestChain(state, chainparams, std::move(pblock));
}

bool CChainState::PreciousBlock(CValidationState& state, const CChainParams& params, CBlockIndex *pindex)
{
    return ActivateBestChain(state, params, std::shared_ptr<const CBlock>());
}
bool PreciousBlock(CValidationState& state, const CChainParams& params, CBlockIndex *pindex) {
    return g_chainstate.PreciousBlock(state, params, pindex);
}

static void ForgetOrphanedL1Mark(const uint256& hashBlock);

bool CChainState::InvalidateBlock(CValidationState& state, const CChainParams& chainparams, CBlockIndex *pindex,
                                  bool fForOrphanedL1)
{
    AssertLockHeld(cs_main);

    // We first disconnect backwards and then mark the blocks as invalid.
    // This prevents a case where pruned nodes may fail to invalidateblock
    // and be left unable to start as they have no tip candidates (as there
    // are no blocks that meet the "have data and are not invalid per
    // nStatus" criteria for inclusion in setBlockIndexCandidates).

    bool pindex_was_in_chain = false;
    CBlockIndex *invalid_walk_tip = chainActive.Tip();

    // Refused up front, before anything is disconnected, when a block it would
    // undo has no undo record left. The RPC returns the reason; the L1-orphan path stops the node on it.
    if (chainActive.Contains(pindex)) {
        std::string strUndoWhy;
        if (!SideDBUndoReachable(chainActive.Tip(), pindex->pprev, strUndoWhy))
            return state.Error(std::string(SIDEDB_UNDO_PRUNED) + ": " + strUndoWhy);
    }

    DisconnectedBlockTransactions disconnectpool;
    while (chainActive.Contains(pindex)) {
        pindex_was_in_chain = true;
        // ActivateBestChain considers blocks already in chainActive
        // unconditionally valid already, so force disconnect away from it.
        if (!DisconnectTip(state, chainparams, &disconnectpool)) {
            // It's probably hopeless to try to make the mempool consistent
            // here if DisconnectTip failed, but we can try.
            UpdateMempoolForReorg(disconnectpool, false);
            // RF1-2: a DisconnectBlock failure logs and leaves the state valid, so invalidateblock (and the L1-orphan
            // path) would answer OK with the block still on the chain. Say it failed.
            if (state.IsValid())
                state.Error(strprintf("couldn't disconnect block %s (see the log)", chainActive.Tip()->GetBlockHash().ToString()));
            return false;
        }
    }

    // Now mark the blocks we just disconnected as descendants invalid
    // (note this may not be all descendants).
    while (pindex_was_in_chain && invalid_walk_tip != pindex) {
        invalid_walk_tip->nStatus |= BLOCK_FAILED_CHILD;
        setDirtyBlockIndex.insert(invalid_walk_tip);
        setBlockIndexCandidates.erase(invalid_walk_tip);
        invalid_walk_tip = invalid_walk_tip->pprev;
    }

    // Mark the block itself as invalid.
    pindex->nStatus |= BLOCK_FAILED_VALID;
    pindex->nStatus &= ~BLOCK_FAILED_SELF;   // invalidated for another reason than a self-check of ours
    if (fForOrphanedL1) {
        // CR2-4: the reason is saved with the mark by this function's closing flush. Set later (only in memory), a
        // crash before the next flush left a plain FAILED_VALID on disk that no L1 flip-back would ever clear.
        pindex->nStatus |= BLOCK_FAILED_ORPHAN_L1;
    } else {
        // CR1-11 (security's nit 12-03): an invalidation here is not "failed only for an orphaned L1 anchor" any
        // more, so an L1 flip-back must not undo it.
        pindex->nStatus &= ~BLOCK_FAILED_ORPHAN_L1;
        ForgetOrphanedL1Mark(pindex->GetBlockHash());
    }
    setDirtyBlockIndex.insert(pindex);
    setBlockIndexCandidates.erase(pindex);
    g_failed_blocks.insert(pindex);

    // DisconnectTip will add transactions to disconnectpool; try to add these
    // back to the mempool.
    UpdateMempoolForReorg(disconnectpool, true);

    // The resulting new best tip may not be in setBlockIndexCandidates anymore, so
    // add it again.
    BlockMap::iterator it = mapBlockIndex.begin();
    while (it != mapBlockIndex.end()) {
        if (it->second->IsValid(BLOCK_VALID_TRANSACTIONS) && it->second->nChainTx && !setBlockIndexCandidates.value_comp()(it->second, chainActive.Tip())) {
            setBlockIndexCandidates.insert(it->second);
        }
        it++;
    }

    InvalidChainFound(pindex);
    uiInterface.NotifyBlockTip(IsInitialBlockDownload(), pindex->pprev);
    // Save the chainstate after the disconnects, as after a
    // reorg (ActivateBestChainStep): the side DBs already stand on the new tip.
    if (!FlushStateToDisk(chainparams, state, FLUSH_STATE_ALWAYS))
        return false;
    return true;
}
bool IsL1WaitReason(const std::string& strReason)
{
    return strReason.compare(0, strlen("bmm-unknown"), "bmm-unknown") == 0 ||
           strReason.compare(0, strlen(L1_UNKNOWN), L1_UNKNOWN) == 0;
}

bool InvalidateBlock(CValidationState& state, const CChainParams& chainparams, CBlockIndex *pindex, bool fForOrphanedL1) {
    return g_chainstate.InvalidateBlock(state, chainparams, pindex, fForOrphanedL1);
}

bool CChainState::ResetBlockFailureFlags(CBlockIndex *pindex) {
    AssertLockHeld(cs_main);

    int nHeight = pindex->nHeight;

    // Remove the invalidity flag from this block and all its descendants.
    BlockMap::iterator it = mapBlockIndex.begin();
    while (it != mapBlockIndex.end()) {
        if (!it->second->IsValid() && it->second->GetAncestor(nHeight) == pindex) {
            it->second->nStatus &= ~(BLOCK_FAILED_MASK | BLOCK_FAILED_ORPHAN_L1 | BLOCK_FAILED_SELF);
            setDirtyBlockIndex.insert(it->second);
            if (it->second->IsValid(BLOCK_VALID_TRANSACTIONS) && it->second->nChainTx && setBlockIndexCandidates.value_comp()(chainActive.Tip(), it->second)) {
                setBlockIndexCandidates.insert(it->second);
            }
            if (it->second == pindexBestInvalid) {
                // Reset invalid block marker if it was pointing to one of those.
                pindexBestInvalid = nullptr;
            }
            g_failed_blocks.erase(it->second);
        }
        it++;
    }

    // Remove the invalidity flag from all ancestors too, and drop them from
    // g_failed_blocks (as later Core does) - a stale entry there
    // trips AcceptBlockHeader's assert(BLOCK_FAILED_VALID).
    while (pindex != nullptr) {
        if (pindex->nStatus & BLOCK_FAILED_MASK) {
            pindex->nStatus &= ~(BLOCK_FAILED_MASK | BLOCK_FAILED_ORPHAN_L1 | BLOCK_FAILED_SELF);
            setDirtyBlockIndex.insert(pindex);
            g_failed_blocks.erase(pindex);
        }
        pindex = pindex->pprev;
    }
    return true;
}
bool ResetBlockFailureFlags(CBlockIndex *pindex) {
    return g_chainstate.ResetBlockFailureFlags(pindex);
}

void CChainState::MarkSideBlockFailed(CBlockIndex *pindex)
{
    AssertLockHeld(cs_main);
    // Not added to g_failed_blocks: a header on top of it is refused by its
    // own parent check (bad-prevblk), and a flood of marked copies there would
    // make AcceptBlockHeader's walk over g_failed_blocks expensive.
    pindex->nStatus |= BLOCK_FAILED_VALID;
    pindex->nStatus &= ~BLOCK_FAILED_SELF;   // a bit an older release left on the block is no self-check of this one
    setDirtyBlockIndex.insert(pindex);
    setBlockIndexCandidates.erase(pindex);
}

void CChainState::ResetBlockFailureFlagsBatch(const std::set<CBlockIndex*>& setReset)
{
    AssertLockHeld(cs_main);

    // Same effect as ResetBlockFailureFlags on each block of setReset: clear
    // every failed block that is one of them or descends from one, then their
    // ancestors. "Descends from one" is found by walking up to the active
    // chain, memoised so each block is resolved once even when a header flood
    // made a long branch (no quadratic walk).
    std::map<const CBlockIndex*, bool> mapUnder;
    std::set<CBlockIndex*> setCleared;
    auto IsUnderReset = [&](const CBlockIndex* pindexStart) {
        std::vector<const CBlockIndex*> vPath;
        bool fResult = false;
        for (const CBlockIndex* p = pindexStart; p != nullptr; p = p->pprev) {
            auto itMemo = mapUnder.find(p);
            if (itMemo != mapUnder.end()) { fResult = itMemo->second; break; }
            if (setReset.count(const_cast<CBlockIndex*>(p))) { fResult = true; vPath.push_back(p); break; }
            if (chainActive.Contains(p)) { fResult = false; break; }
            // A block failed for its own reason (another orphaned anchor, an
            // operator's invalidateblock, a genuinely invalid block) stays
            // failed, and so does everything under it.
            if (p->nStatus & BLOCK_FAILED_VALID) { fResult = false; vPath.push_back(p); break; }
            vPath.push_back(p);
        }
        for (const CBlockIndex* p : vPath)
            mapUnder[p] = fResult;
        return fResult;
    };
    BlockMap::iterator it = mapBlockIndex.begin();
    while (it != mapBlockIndex.end()) {
        CBlockIndex* pindexWalk = it->second;
        if (!pindexWalk->IsValid()) {
            if (IsUnderReset(pindexWalk)) {
                pindexWalk->nStatus &= ~(BLOCK_FAILED_MASK | BLOCK_FAILED_ORPHAN_L1 | BLOCK_FAILED_SELF);
                setDirtyBlockIndex.insert(pindexWalk);
                if (pindexWalk->IsValid(BLOCK_VALID_TRANSACTIONS) && pindexWalk->nChainTx &&
                        setBlockIndexCandidates.value_comp()(chainActive.Tip(), pindexWalk)) {
                    setBlockIndexCandidates.insert(pindexWalk);
                }
                if (pindexWalk == pindexBestInvalid)
                    pindexBestInvalid = nullptr;
                g_failed_blocks.erase(pindexWalk);
                setCleared.insert(pindexWalk);
            }
        }
        it++;
    }

    // No ancestor loop (unlike ResetBlockFailureFlags): HandleMainchainReorg
    // never flags an ancestor, so here it could only undo a failure that
    // still has a cause - an operator's invalidateblock included.

    // A block stored while its header-only parent was flagged skipped
    // mapBlocksUnlinked (ReceivedBlockTransactions); now that the parent is
    // clear, link it, or its data is never connected when the parent's arrives.
    if (!setCleared.empty()) {
        for (const auto& item : mapBlockIndex) {
            CBlockIndex* pindexChild = item.second;
            CBlockIndex* pindexParent = pindexChild->pprev;
            if (!pindexParent || !setCleared.count(pindexParent) || pindexParent->nChainTx != 0)
                continue;
            if (!(pindexChild->nStatus & BLOCK_HAVE_DATA) || pindexChild->nChainTx != 0)
                continue;
            bool fLinked = false;
            auto range = mapBlocksUnlinked.equal_range(pindexParent);
            for (auto itU = range.first; itU != range.second; ++itU)
                if (itU->second == pindexChild) { fLinked = true; break; }
            if (!fLinked)
                mapBlocksUnlinked.insert(std::make_pair(pindexParent, pindexChild));
        }
    }
}

CBlockIndex* CChainState::AddToBlockIndex(const CBlockHeader& block)
{
    // Check for duplicate
    uint256 hash = block.GetHash();
    BlockMap::iterator it = mapBlockIndex.find(hash);
    if (it != mapBlockIndex.end())
        return it->second;

    // Construct new block index object
    CBlockIndex* pindexNew = new CBlockIndex(block);

    // Add mainchain block hash to index
    uint256 hashMainBlock = block.hashMainchainBlock;
    pindexNew->hashMainBlock = hashMainBlock;

    // We assign the sequence id to blocks only when the full data is available,
    // to avoid miners withholding blocks but broadcasting headers, to get a
    // competitive advantage.
    pindexNew->nSequenceId = 0;
    BlockMap::iterator mi = mapBlockIndex.insert(std::make_pair(hash, pindexNew)).first;
    pindexNew->phashBlock = &((*mi).first);
    BlockMap::iterator miPrev = mapBlockIndex.find(block.hashPrevBlock);
    if (miPrev != mapBlockIndex.end())
    {
        pindexNew->pprev = (*miPrev).second;
        pindexNew->nHeight = pindexNew->pprev->nHeight + 1;
        pindexNew->BuildSkip();
    }
    pindexNew->nTimeMax = (pindexNew->pprev ? std::max(pindexNew->pprev->nTimeMax, pindexNew->nTime) : pindexNew->nTime);
    pindexNew->RaiseValidity(BLOCK_VALID_TREE);
    if (pindexBestHeader == nullptr || pindexBestHeader->nHeight < pindexNew->nHeight)
        pindexBestHeader = pindexNew;

    setDirtyBlockIndex.insert(pindexNew);

    return pindexNew;
}

/** Mark a block as having its data received and checked (up to BLOCK_VALID_TRANSACTIONS). */
bool CChainState::ReceivedBlockTransactions(const CBlock &block, CValidationState& state, CBlockIndex *pindexNew, const CDiskBlockPos& pos, const Consensus::Params& consensusParams)
{
    pindexNew->nTx = block.vtx.size();
    pindexNew->nChainTx = 0;
    pindexNew->nFile = pos.nFile;
    pindexNew->nDataPos = pos.nPos;
    pindexNew->nUndoPos = 0;
    pindexNew->nStatus |= BLOCK_HAVE_DATA;
    if (IsWitnessEnabled(pindexNew->pprev, consensusParams)) {
        pindexNew->nStatus |= BLOCK_OPT_WITNESS;
    }
    pindexNew->RaiseValidity(BLOCK_VALID_TRANSACTIONS);
    setDirtyBlockIndex.insert(pindexNew);

    if (pindexNew->pprev == nullptr || pindexNew->pprev->nChainTx) {
        // If pindexNew is the genesis block or all parents are BLOCK_VALID_TRANSACTIONS.
        std::deque<CBlockIndex*> queue;
        queue.push_back(pindexNew);

        // Recursively process any descendant blocks that now may be eligible to be connected.
        while (!queue.empty()) {
            CBlockIndex *pindex = queue.front();
            queue.pop_front();
            pindex->nChainTx = (pindex->pprev ? pindex->pprev->nChainTx : 0) + pindex->nTx;
            {
                LOCK(cs_nBlockSequenceId);
                pindex->nSequenceId = nBlockSequenceId++;
            }
            if (chainActive.Tip() == nullptr || !setBlockIndexCandidates.value_comp()(pindex, chainActive.Tip())) {
                setBlockIndexCandidates.insert(pindex);
            }
            std::pair<std::multimap<CBlockIndex*, CBlockIndex*>::iterator, std::multimap<CBlockIndex*, CBlockIndex*>::iterator> range = mapBlocksUnlinked.equal_range(pindex);
            while (range.first != range.second) {
                std::multimap<CBlockIndex*, CBlockIndex*>::iterator it = range.first;
                queue.push_back(it->second);
                range.first++;
                mapBlocksUnlinked.erase(it);
            }
        }
    } else {
        if (pindexNew->pprev && pindexNew->pprev->IsValid(BLOCK_VALID_TREE)) {
            mapBlocksUnlinked.insert(std::make_pair(pindexNew->pprev, pindexNew));
        }
    }

    return true;
}

static bool FindBlockPos(CDiskBlockPos &pos, unsigned int nAddSize, unsigned int nHeight, uint64_t nTime, bool fKnown = false)
{
    LOCK(cs_LastBlockFile);

    unsigned int nFile = fKnown ? pos.nFile : nLastBlockFile;
    if (vinfoBlockFile.size() <= nFile) {
        vinfoBlockFile.resize(nFile + 1);
    }

    if (!fKnown) {
        while (vinfoBlockFile[nFile].nSize + nAddSize >= MAX_BLOCKFILE_SIZE) {
            nFile++;
            if (vinfoBlockFile.size() <= nFile) {
                vinfoBlockFile.resize(nFile + 1);
            }
        }
        pos.nFile = nFile;
        pos.nPos = vinfoBlockFile[nFile].nSize;
    }

    if ((int)nFile != nLastBlockFile) {
        if (!fKnown) {
            LogPrintf("Leaving block file %i: %s\n", nLastBlockFile, vinfoBlockFile[nLastBlockFile].ToString());
        }
        FlushBlockFile(!fKnown);
        nLastBlockFile = nFile;
    }

    vinfoBlockFile[nFile].AddBlock(nHeight, nTime);
    if (fKnown)
        vinfoBlockFile[nFile].nSize = std::max(pos.nPos + nAddSize, vinfoBlockFile[nFile].nSize);
    else
        vinfoBlockFile[nFile].nSize += nAddSize;

    if (!fKnown) {
        unsigned int nOldChunks = (pos.nPos + BLOCKFILE_CHUNK_SIZE - 1) / BLOCKFILE_CHUNK_SIZE;
        unsigned int nNewChunks = (vinfoBlockFile[nFile].nSize + BLOCKFILE_CHUNK_SIZE - 1) / BLOCKFILE_CHUNK_SIZE;
        if (nNewChunks > nOldChunks) {
            if (fPruneMode)
                fCheckForPruning = true;
            if (CheckDiskSpace(nNewChunks * BLOCKFILE_CHUNK_SIZE - pos.nPos)) {
                FILE *file = OpenBlockFile(pos);
                if (file) {
                    LogPrintf("Pre-allocating up to position 0x%x in blk%05u.dat\n", nNewChunks * BLOCKFILE_CHUNK_SIZE, pos.nFile);
                    AllocateFileRange(file, pos.nPos, nNewChunks * BLOCKFILE_CHUNK_SIZE - pos.nPos);
                    fclose(file);
                }
            }
            else
                return error("out of disk space");
        }
    }

    setDirtyFileInfo.insert(nFile);
    return true;
}

static bool FindUndoPos(CValidationState &state, int nFile, CDiskBlockPos &pos, unsigned int nAddSize)
{
    pos.nFile = nFile;

    LOCK(cs_LastBlockFile);

    unsigned int nNewSize;
    pos.nPos = vinfoBlockFile[nFile].nUndoSize;
    nNewSize = vinfoBlockFile[nFile].nUndoSize += nAddSize;
    setDirtyFileInfo.insert(nFile);

    unsigned int nOldChunks = (pos.nPos + UNDOFILE_CHUNK_SIZE - 1) / UNDOFILE_CHUNK_SIZE;
    unsigned int nNewChunks = (nNewSize + UNDOFILE_CHUNK_SIZE - 1) / UNDOFILE_CHUNK_SIZE;
    if (nNewChunks > nOldChunks) {
        if (fPruneMode)
            fCheckForPruning = true;
        if (CheckDiskSpace(nNewChunks * UNDOFILE_CHUNK_SIZE - pos.nPos)) {
            FILE *file = OpenUndoFile(pos);
            if (file) {
                LogPrintf("Pre-allocating up to position 0x%x in rev%05u.dat\n", nNewChunks * UNDOFILE_CHUNK_SIZE, pos.nFile);
                AllocateFileRange(file, pos.nPos, nNewChunks * UNDOFILE_CHUNK_SIZE - pos.nPos);
                fclose(file);
            }
        }
        else
            return state.Error("out of disk space");
    }

    return true;
}

bool CheckBlock(const CBlock& block, CValidationState& state, const Consensus::Params& consensusParams, bool fCheckMerkleRoot, bool fCheckBMM)
{
    // These are checks that are independent of context.

    bool fGenesis = (block.GetHash() == Params().GetConsensus().hashGenesisBlock);

    // Check for mainchain connection
    if (!fGenesis && fCheckBMM && !CheckMainchainConnection()) {
        DisableNetworkForMainchain("Failed to connect to mainchain when checking block!");
        return false;
    }

    if (block.fChecked)
        return true;

    // A block from the network: verify its BMM header part before the merkle tree (CR2-14). The bid commits to the
    // header alone (BMMCommitment: the merkle root, not the transactions), and CheckBlockBMMHeader reads nothing else,
    // so no body a peer swaps in can make an honest header fail there, and a fake costs no tree hashing before its
    // bad-bmm. What reads the body (the coinbase's prev-block commit) waits for the tree, below. An import (-reindex,
    // -loadblock) keeps the whole check late: its L1 wait reads a coinbase hint, which the tree first ties to the header.
    const bool fBmmBeforeTree = !fGenesis && fCheckBMM && !(fImporting || fReindex);
    uint256 hashMainPrev;
    if (fBmmBeforeTree && !CheckBlockBMMHeader(block, state, hashMainPrev))
        return false;

    // Check the merkle root.
    if (fCheckMerkleRoot) {
        bool mutated;
        uint256 hashMerkleRoot2 = BlockMerkleRoot(block, &mutated);
        if (block.hashMerkleRoot != hashMerkleRoot2)
            return state.DoS(100, false, REJECT_INVALID, "bad-txnmrklroot", true, "hashMerkleRoot mismatch");

        // Check for merkle tree malleability (CVE-2012-2459): repeating sequences
        // of transactions in a block without affecting the merkle root of a block,
        // while still invalidating it.
        if (mutated)
            return state.DoS(100, false, REJECT_INVALID, "bad-txns-duplicate", true, "duplicate transaction");
    }
    // All potential-corruption validation must be done before we do any
    // transaction validation, as otherwise we may mark the header as invalid
    // because we receive the wrong transactions for it.
    // Note that witness malleability is checked in ContextualCheckBlock, so no
    // checks that use witness data may be performed here.

    // Size limits
    if (block.vtx.empty() || block.vtx.size() * WITNESS_SCALE_FACTOR > MAX_BLOCK_WEIGHT || ::GetSerializeSize(block, SER_NETWORK, PROTOCOL_VERSION | SERIALIZE_TRANSACTION_NO_WITNESS) * WITNESS_SCALE_FACTOR > MAX_BLOCK_WEIGHT)
        return state.DoS(100, false, REJECT_INVALID, "bad-blk-length", false, "size limits failed");

    // First transaction must be coinbase, the rest must not be
    if (block.vtx.empty() || !block.vtx[0]->IsCoinBase())
        return state.DoS(100, false, REJECT_INVALID, "bad-cb-missing", false, "first tx is not coinbase");
    for (unsigned int i = 1; i < block.vtx.size(); i++)
        if (block.vtx[i]->IsCoinBase())
            return state.DoS(100, false, REJECT_INVALID, "bad-cb-multiple", false, "more than one coinbase");

    // Verify BMM with mainchain: an import's header part (see fBmmBeforeTree above), then for every block the coinbase's
    // prev-block commit, now that the body is the header's
    if (!fGenesis && fCheckBMM) {
        if (!fBmmBeforeTree && !CheckBlockBMMHeader(block, state, hashMainPrev))
            return false;
        if (!CheckBlockPrevCommit(block, state, hashMainPrev))
            return false;
    }

    // Deposits are checked in ConnectBlock, against the enforcer's list of
    // the deposit's L1 block (CheckDepositWithL1), not here: a membership
    // check answered from a cache of txids already seen would let a deposit
    // approved under it skip any later check.

    // Check transactions
    for (const auto& tx : block.vtx)
        if (!CheckTransaction(*tx, state, true))
            return state.Invalid(false, state.GetRejectCode(), state.GetRejectReason(),
                                 strprintf("Transaction check failed (tx hash %s) %s", tx->GetHash().ToString(), state.GetDebugMessage()));

    unsigned int nSigOps = 0;
    for (const auto& tx : block.vtx)
    {
        nSigOps += GetLegacySigOpCount(*tx);
    }
    if (nSigOps * WITNESS_SCALE_FACTOR > MAX_BLOCK_SIGOPS_COST)
        return state.DoS(100, false, REJECT_INVALID, "bad-blk-sigops", false, "out-of-bounds SigOpCount");

    if (fCheckBMM && fCheckMerkleRoot)
        block.fChecked = true;

    return true;
}

std::atomic<int64_t> g_nLastBmmUnknown{0};
std::atomic<int> g_nImportL1WaitTries{60};

static void QueueMainchainOrphans(const std::vector<uint256>& vOrphan);

/** Does the sidechain DB stand exactly at pindex's parent, so AcceptBlock's pre-check replicates the bundle on the state
 *  this block builds on? A marker at or past pindex is a crash replay (its effects are in the DB already). A marker
 *  anywhere else (a sibling branch left ahead by an unclean stop, a block missing from the index, no marker) is
 *  ConnectBlock's to decide, after ConnectTip's roll-back: it runs the same check at connect. */
static bool SidechainDBAtParent(const CBlockIndex* pindex)
{
    uint256 hashSidechainBest;
    return psidechaintree && pindex->pprev && psidechaintree->GetBestBlock(hashSidechainBest) &&
           hashSidechainBest == pindex->pprev->GetBlockHash();
}

/** Consensus: a block's time is the header time of the L1 block that carries
 *  its bid. The bid's commitment (BMMCommitment) covers every header field
 *  but nTime and the L1 block, so without this rule a copy of a block with
 *  another time would be a second valid block on the same bid. Both producers
 *  set this time (SidechainClient::RefreshBMM, the BMM submit RPC). Runs on
 *  every check, after the bid itself is known: the verified-BMM cache is kept
 *  on disk, so a cached hash must not skip it. The time is cached by L1 hash, so this asks the L1 once
 *  per L1 block. */
static bool CheckBlockBMMTime(const CBlockHeader& block, CValidationState& state, bool fImport)
{
    uint32_t nTimeMain = 0;
    if (!bmmCache.GetMainBlockTime(block.hashMainchainBlock, nTimeMain)) {
        // (the L1 answers with E's time only for the commitment E carries: BMMCommitment)
        const uint256 hashCommitment = BMMCommitment(block);
        L1Answer answer = GetL1Oracle().BmmBlockTime(block.hashMainchainBlock, hashCommitment, nTimeMain);
        // The import's wait is g_nImportL1WaitTries asks in all, as the L1-list wait below, so the startup import's
        // retries (init.cpp's ImportL1WaitOnce: one ask a try) never sleep here under cs_main.
        for (int nTry = 0; fImport && answer == L1Answer::UNKNOWN && nTry + 1 < std::max(1, g_nImportL1WaitTries.load()) &&
                           !ShutdownRequested(); nTry++) {
            MilliSleep(5000);
            answer = GetL1Oracle().BmmBlockTime(block.hashMainchainBlock, hashCommitment, nTimeMain);
        }
        if (answer != L1Answer::YES) {
            g_nLastBmmUnknown = GetTime();
            return state.Error(strprintf("bmm-unknown: the L1 cannot tell yet the time of block %s",
                                         block.hashMainchainBlock.ToString()));
        }
        bmmCache.CacheMainBlockTime(block.hashMainchainBlock, nTimeMain);
    }
    if (block.nTime != nTimeMain)
        return state.DoS(10, false, REJECT_INVALID, "bad-bmm-time", false,
                         strprintf("block time %u is not the time %u of its L1 block %s", block.nTime, nTimeMain,
                                   block.hashMainchainBlock.ToString()));
    return true;
}

bool LaterRuleOn(int64_t nSwitchTime, int nHeight)
{
    if (nSwitchTime <= 0)
        return true;
    if (nSwitchTime == Consensus::LATER_RULE_NEVER)
        return false;
    AssertLockHeld(cs_main);
    const CBlockIndex* pprev = nHeight >= 1 ? chainActive[nHeight - 1] : nullptr;
    return pprev != nullptr && pprev->GetMedianTimePast() >= nSwitchTime;
}

bool NativeTokensOn(int nHeight)
{
    return Params().GetConsensus().NativeTokensOn(nHeight);
}

bool FamilyRulesOn(int nHeight)
{
    return Params().GetConsensus().FamilyRulesOn(nHeight);
}

bool CheckBlockBMMHeader(const CBlock& block, CValidationState& state, uint256& hashMainPrev)
{
    // Three answers (yes, no, can't tell). Does E carry the bid (asked of the
    // enforcer)? Is E on the L1's main chain (our list of L1 blocks, refreshed
    // as each block is processed)? Does the coinbase name E's parent? A "can't
    // tell" is state.Error: the block is neither stored nor marked, the peer
    // is not penalised, and the block is fetched again, so an E missing from
    // our list never marks an honest block invalid. Definite answers keep the
    // upstream drivechain scores.
    const uint256& hashMain = block.hashMainchainBlock;

    // During -reindex, -loadblock and replay our list of L1 blocks is filled
    // to the L1's tip first (FillMainBlockCacheForReplay). An L1 block missing
    // from it is either beside the L1's main chain (a definite no) or above its
    // tip: after an unclean stop the L1 can come back a block or two behind the
    // FreeBank blocks we stored (a "no" then would mark a good block invalid
    // for good). The enforcer's bid answer can't
    // tell them apart (it keeps the answers of blocks it disconnected), so the
    // L1 block's height decides: refresh the list from the L1, and if the block
    // is still missing, a height at or below the list's tip means the L1's main
    // chain holds another block there (no); a height above it, or none known,
    // means the L1 hasn't got there yet: wait (5 s steps, up to 5 minutes, as
    // the import's other L1 waits), then state.Error, which marks nothing (the
    // import reader stops a block file at a state.Error, and asks again next
    // start). The height comes from the coinbase's commit of E's parent when
    // that parent is on the list, else from the L1 (GetBlockHeight).
    const bool fImport = fImporting || fReindex;
    if (fImport && !bmmCache.HaveMainBlock(hashMain)) {
        uint256 hashCommitPrev;
        // A hint only. The guard covers an import that began after CheckBlock chose the early check (CR2-14).
        if (!block.vtx.empty()) {
            for (const CTxOut& out : block.vtx[0]->vout) {
                uint256 hashPrevSide;
                if (out.scriptPubKey.IsPrevBlockCommit(hashCommitPrev, hashPrevSide))
                    break;
                hashCommitPrev.SetNull();
            }
        }
        bool fOffMainChain = false;
        const int nTries = std::max(1, g_nImportL1WaitTries.load());
        for (int nTry = 0; nTry < nTries && !ShutdownRequested(); nTry++) {
            if (nTry > 0)
                MilliSleep(5000);
            bool fReorg = false;
            std::vector<uint256> vOrphan;
            if (!UpdateMainBlockHashCache(fReorg, vOrphan))
                continue;   // no fresh list: can't tell
            if (fReorg)
                QueueMainchainOrphans(vOrphan);
            if (bmmCache.HaveMainBlock(hashMain))
                break;
            const int nTipHeight = bmmCache.GetCachedBlockCount() - 1;
            int nHeightMain = -1;
            size_t nPrevPos = 0, nPrevPos2 = 0;   // the list's position = the L1 height (genesis at 0)
            if (!hashCommitPrev.IsNull() && bmmCache.GetMainBlockPositions(hashCommitPrev, hashCommitPrev, nPrevPos, nPrevPos2))
                nHeightMain = (int)nPrevPos + 1;
            else if (!GetL1Client().GetBlockHeight(hashMain, nHeightMain))
                nHeightMain = -1;
            if (nHeightMain >= 0 && nHeightMain <= nTipHeight) {
                fOffMainChain = true;
                break;
            }
            // Neither E nor the parent the coinbase commits to is known (a block anchored deep in an L1 branch the
            // L1 never saw would otherwise stall every -reindex). The block's time is E's header time (checked
            // below), so an L1 whose tip is two hours past it, without E, has passed E by: a definite no.
            uint32_t nTipTime = 0;
            if (nHeightMain < 0 && GetL1Client().GetBlockTime(bmmCache.GetLastMainBlockHash(), nTipTime) &&
                    (int64_t)nTipTime > (int64_t)block.nTime + 2 * 60 * 60) {
                fOffMainChain = true;
                break;
            }
            if (nTry == 0)
                LogPrintf("%s: block %s: its L1 block %s (height %d) is above the L1's tip (height %d) or unknown to it: "
                          "waiting for the L1 to catch up\n", __func__, block.GetHash().ToString(), hashMain.ToString(),
                          nHeightMain, nTipHeight);
        }
        if (!bmmCache.HaveMainBlock(hashMain)) {
            if (fOffMainChain)
                return state.DoS(0, false, REJECT_INVALID, L1_OFF_MAIN_CHAIN, false,
                                 strprintf("L1 block %s is not on the L1's main chain", hashMain.ToString()));
            g_nLastBmmUnknown = GetTime();
            return state.Error(strprintf("bmm-unknown: the L1 has not reached block %s yet (still catching up?)",
                                         hashMain.ToString()));
        }
    }

    if (!bmmCache.HaveVerifiedBMM(block.GetHash())) {
        // CR1-12: an anchor not on our L1 list (ProcessNewBlock refreshed it, at most once per freshness interval) is
        // "can't tell yet" with no L1 call, and it doesn't set g_nLastBmmUnknown: a peer's random anchors would
        // otherwise cost an L1 call each and switch off the unconnecting-headers penalty. (An import waited above.)
        if (!fImport && !bmmCache.HaveMainBlock(hashMain))
            return state.Error(strprintf("bmm-unknown: L1 block %s is not in our list of L1 main-chain blocks (yet)",
                                         hashMain.ToString()));
        // Switch-on: the bid commits to the header (BMMCommitment), not the merkle root alone
        const uint256 hashCommitment = BMMCommitment(block);
        // A pair already confirmed (another copy of this header) costs no L1 call, nor does any header on an L1
        // block whose one commitment is known
        bool fYesCached = false;
        L1Answer answer = bmmCache.HaveBmmPair(hashMain, hashCommitment) ? L1Answer::YES
                        : bmmCache.GetMainBlockCommitmentAnswer(hashMain, hashCommitment, fYesCached)
                              ? (fYesCached ? L1Answer::YES : L1Answer::NO)
                              : GetL1Oracle().BmmCommitment(hashMain, hashCommitment);
        // g_nImportL1WaitTries asks in all (see CheckBlockBMMTime)
        for (int nTry = 0; fImport && answer == L1Answer::UNKNOWN && nTry + 1 < std::max(1, g_nImportL1WaitTries.load()) &&
                           !ShutdownRequested(); nTry++) {
            MilliSleep(5000);
            answer = GetL1Oracle().BmmCommitment(hashMain, hashCommitment);
        }
        // A definite no is a fake: the L1 block's one commitment never changes. DoS(10), as on the header path
        // (CR2-14): at 1, a peer could make us ask the L1 about a hundred fakes before a ban.
        if (answer == L1Answer::NO)
            return state.DoS(10, false, REJECT_INVALID, "bad-bmm", false,
                             strprintf("L1 block %s does not carry this block's BMM bid", hashMain.ToString()));
        if (answer != L1Answer::YES) {
            g_nLastBmmUnknown = GetTime();
            return state.Error(strprintf("bmm-unknown: the L1 cannot tell yet whether block %s carries this block's BMM bid",
                                         hashMain.ToString()));
        }
        bmmCache.CacheBmmPair(hashMain, hashCommitment);
    }
    hashMainPrev = bmmCache.GetMainPrevBlockHash(hashMain);
    if (!bmmCache.HaveMainBlock(hashMain) || hashMainPrev.IsNull()) {
        g_nLastBmmUnknown = GetTime();
        return state.Error(strprintf("bmm-unknown: L1 block %s is not in our list of L1 main-chain blocks (yet)",
                                     hashMain.ToString()));
    }
    if (!CheckBlockBMMTime(block, state, fImport))
        return false;
    bmmCache.CacheVerifiedBMM(block.GetHash());
    return true;
}

bool CheckBlockPrevCommit(const CBlock& block, CValidationState& state, const uint256& hashMainPrev)
{
    // Reads the coinbase: only after CheckBlock's merkle, size and coinbase checks have tied a non-empty body with a
    // coinbase to the header (CR2-14). Before them, an empty body crashed here, and a swapped coinbase under an honest
    // header was refused as invalid instead of as possible corruption.
    if (block.vtx.empty())
        return state.DoS(100, false, REJECT_INVALID, "bad-cb-missing", false, "first tx is not coinbase");

    // Check required PrevBlockCommit
    bool fPrevCommitFound = false;
    for (const CTxOut& out : block.vtx[0]->vout) {
        uint256 hashPrevMain;
        uint256 hashPrevSide;
        if (out.scriptPubKey.IsPrevBlockCommit(hashPrevMain, hashPrevSide)) {
            if (hashPrevMain != hashMainPrev) {
                LogPrintf("%s: Invalid mainchain prevBlock commit: %s != %s\n", __func__, hashPrevMain.ToString(), hashMainPrev.ToString());
                return state.DoS(25, false, REJECT_INVALID, "bad-mc-prev", false, "invalid mainchin prevBlock commit");
            }
            if (hashPrevSide != block.hashPrevBlock) {
                LogPrintf("%s: Invalid sidechain prevBlock commit: %s != %s\n", __func__, hashPrevSide.ToString(), block.hashPrevBlock.ToString());
                return state.DoS(25, false, REJECT_INVALID, "bad-sc-prev", false, "invalid sidechain prevBlock commit");
            }
            fPrevCommitFound = true;
            break;
        }
    }
    if (!fPrevCommitFound) {
        LogPrintf("%s: Missing prevBlock commit!\n", __func__);
        return state.DoS(100, false, REJECT_INVALID, "no-prev-commit", false, "PrevBlockCommit not found!");
    }
    return true;
}

bool CheckBlockBMM(const CBlock& block, CValidationState& state)
{
    uint256 hashMainPrev;
    return CheckBlockBMMHeader(block, state, hashMainPrev) && CheckBlockPrevCommit(block, state, hashMainPrev);
}

bool IsWitnessEnabled(const CBlockIndex* pindexPrev, const Consensus::Params& params)
{
    LOCK(cs_main);
    return (VersionBitsState(pindexPrev, params, Consensus::DEPLOYMENT_SEGWIT, versionbitscache) == THRESHOLD_ACTIVE);
}

// Compute at which vout of the block's coinbase transaction the witness
// commitment occurs, or -1 if not found.
int GetWitnessCommitmentIndex(const CBlock& block)
{
    int commitpos = -1;
    if (!block.vtx.empty()) {
        for (size_t o = 0; o < block.vtx[0]->vout.size(); o++) {
            if (block.vtx[0]->vout[o].scriptPubKey.size() >= 38 && block.vtx[0]->vout[o].scriptPubKey[0] == OP_RETURN && block.vtx[0]->vout[o].scriptPubKey[1] == 0x24 && block.vtx[0]->vout[o].scriptPubKey[2] == 0xaa && block.vtx[0]->vout[o].scriptPubKey[3] == 0x21 && block.vtx[0]->vout[o].scriptPubKey[4] == 0xa9 && block.vtx[0]->vout[o].scriptPubKey[5] == 0xed) {
                commitpos = o;
            }
        }
    }
    return commitpos;
}

void UpdateUncommittedBlockStructures(CBlock& block, const CBlockIndex* pindexPrev, const Consensus::Params& consensusParams)
{
    int commitpos = GetWitnessCommitmentIndex(block);
    static const std::vector<unsigned char> nonce(32, 0x00);
    if (commitpos != -1 && IsWitnessEnabled(pindexPrev, consensusParams) && !block.vtx[0]->HasWitness()) {
        CMutableTransaction tx(*block.vtx[0]);
        tx.vin[0].scriptWitness.stack.resize(1);
        tx.vin[0].scriptWitness.stack[0] = nonce;
        block.vtx[0] = MakeTransactionRef(std::move(tx));
    }
}

std::vector<unsigned char> GenerateCoinbaseCommitment(CBlock& block, const CBlockIndex* pindexPrev, const Consensus::Params& consensusParams)
{
    std::vector<unsigned char> commitment;
    int commitpos = GetWitnessCommitmentIndex(block);
    std::vector<unsigned char> ret(32, 0x00);
    if (consensusParams.vDeployments[Consensus::DEPLOYMENT_SEGWIT].nTimeout != 0) {
        if (commitpos == -1) {
            uint256 witnessroot = BlockWitnessMerkleRoot(block, nullptr);
            CHash256().Write(witnessroot.begin(), 32).Write(ret.data(), 32).Finalize(witnessroot.begin());
            CTxOut out;
            out.nValue = 0;
            out.scriptPubKey.resize(38);
            out.scriptPubKey[0] = OP_RETURN;
            out.scriptPubKey[1] = 0x24;
            out.scriptPubKey[2] = 0xaa;
            out.scriptPubKey[3] = 0x21;
            out.scriptPubKey[4] = 0xa9;
            out.scriptPubKey[5] = 0xed;
            memcpy(&out.scriptPubKey[6], witnessroot.begin(), 32);
            commitment = std::vector<unsigned char>(out.scriptPubKey.begin(), out.scriptPubKey.end());
            CMutableTransaction tx(*block.vtx[0]);
            tx.vout.push_back(out);
            block.vtx[0] = MakeTransactionRef(std::move(tx));
        }
    }
    UpdateUncommittedBlockStructures(block, pindexPrev, consensusParams);
    return commitment;
}

CScript GenerateWithdrawalBundleFailCommit(const uint256& hashWithdrawalBundle)
{
    /*
     * Generate a script commit indicating that the Withdrawal Bundle failed on the mainchain
     */

    CScript scriptPubKey;

    // Add script header
    scriptPubKey.resize(37);
    scriptPubKey[0] = OP_RETURN;
    scriptPubKey[1] = 0xFA;
    scriptPubKey[2] = 0x86;
    scriptPubKey[3] = 0xC6;
    scriptPubKey[4] = 0x89;

    // Add Withdrawal Bundle hash
    memcpy(&scriptPubKey[5], hashWithdrawalBundle.begin(), 32);

    return scriptPubKey;
}

CScript GenerateWithdrawalBundleSpentCommit(const uint256& hashWithdrawalBundle)
{
    /*
     * Generate a script commit indicating that the Withdrawal Bundle was spent by mainchain
     */

    CScript scriptPubKey;

    // Add script header
    scriptPubKey.resize(37);
    scriptPubKey[0] = OP_RETURN;
    scriptPubKey[1] = 0xFB;
    scriptPubKey[2] = 0x53;
    scriptPubKey[3] = 0x45;
    scriptPubKey[4] = 0xDE;

    // Add Withdrawal Bundle hash
    memcpy(&scriptPubKey[5], hashWithdrawalBundle.begin(), 32);

    return scriptPubKey;
}

CScript GenerateUnexpectedPayoutCommit(const uint256& m6id, const uint256& hashL1Block, CAmount amount)
{
    CScript script;
    script.resize(77);
    script[0] = OP_RETURN;
    script[1] = 0xFC;
    script[2] = 0x5F;
    script[3] = 0x41;
    script[4] = 0x4C;
    memcpy(&script[5], m6id.begin(), 32);
    memcpy(&script[37], hashL1Block.begin(), 32);
    const uint64_t n = (uint64_t)amount;
    for (int k = 0; k < 8; k++)
        script[69 + k] = (unsigned char)(n >> (8 * k));
    return script;
}

bool ParseUnexpectedPayoutCommit(const CScript& script, uint256& m6id, uint256& hashL1Block, CAmount& amount)
{
    if (script.size() != 77 || script[0] != OP_RETURN || script[1] != 0xFC || script[2] != 0x5F || script[3] != 0x41 ||
            script[4] != 0x4C)
        return false;
    m6id = uint256(std::vector<unsigned char>(script.begin() + 5, script.begin() + 37));
    hashL1Block = uint256(std::vector<unsigned char>(script.begin() + 37, script.begin() + 69));
    uint64_t n = 0;
    for (int k = 0; k < 8; k++)
        n |= (uint64_t)script[69 + k] << (8 * k);
    amount = (CAmount)n;
    return !m6id.IsNull() && !hashL1Block.IsNull() && MoneyRange(amount);
}

std::set<uint256> PendingBundleM6ids()
{
    std::set<uint256> setPending;
    uint256 hashLatest;
    SidechainWithdrawalBundle bundle;
    if (psidechaintree->GetLastWithdrawalBundleHash(hashLatest) && !hashLatest.IsNull() &&
            psidechaintree->GetWithdrawalBundle(hashLatest, bundle) && bundle.status == WITHDRAWAL_BUNDLE_CREATED)
        setPending.insert(BundleM6id(bundle.tx));
    return setPending;
}

bool IsUnexpectedPayout(const L1WithdrawalEvent& ev, const std::set<uint256>& setPendingM6id)
{
    if (ev.status != 'S' || setPendingM6id.count(ev.m6id))
        return false;
    for (const SidechainWithdrawalBundle& b : psidechaintree->GetWithdrawalBundles(THIS_SIDECHAIN)) {
        if (BundleM6id(b.tx) != ev.m6id)
            continue;
        if (b.status == WITHDRAWAL_BUNDLE_CREATED)
            return false;   // ours, not yet marked paid: its own payout
        if (b.status == WITHDRAWAL_BUNDLE_FAILED)
            return true;    // marked failed here: not a payment FreeBank expects
        // The paid mark recorded the L1 block of the 'S' that paid it; an 'S' for this m6id in any
        // other L1 block is not that payment. No heights and no cache, so no "unknown" that could reject a block for good.
        uint256 hashPaidL1;
        if (!psidechaintree->GetBundlePaidL1(b.tx.GetHash(), hashPaidL1) || hashPaidL1.IsNull())
            return false;
        return ev.hashMainBlock != hashPaidL1;
    }
    return true;   // an m6id FreeBank never made
}

CAmount UnexpectedPayoutAmount(const L1WithdrawalEvent& ev)
{
    if (ev.vchTx.empty())
        return 0;
    try {
        L1MutableTransaction mtx;
        CDataStream ss(ev.vchTx, SER_NETWORK, PROTOCOL_VERSION);
        ss >> mtx;
        // The event carries the real M6: vout[0] is the treasury's change (OP_DRIVECHAIN <slot>
        // OP_TRUE), the payouts follow. Only the payouts left the treasury.
        CAmount total = 0;
        for (size_t i = 1; i < mtx.vout.size(); i++) {
            const CTxOut& out = mtx.vout[i];
            if (out.scriptPubKey.IsUnspendable() || !MoneyRange(out.nValue))
                continue;
            total += out.nValue;
            if (!MoneyRange(total))
                return MAX_MONEY;
        }
        return total;
    } catch (const std::exception&) {
        return 0;
    }
}

CScript GenerateWithdrawalRefundRequest(const uint256& id, const std::vector<unsigned char>& vchSig)
{
    /*
     * Generate a script commit indicating that the Withdrawal Bundle failed on the mainchain
     */

    CScript scriptPubKey;

    // Add script header
    scriptPubKey.resize(102);
    scriptPubKey[0] = OP_RETURN;
    scriptPubKey[1] = 0xFC;
    scriptPubKey[2] = 0xD2;
    scriptPubKey[3] = 0xE5;
    scriptPubKey[4] = 0x46;

    // Add Withdrawal ID (the ID it has in ldb)
    memcpy(&scriptPubKey[5], id.begin(), 32);

    // Add vchSig
    memcpy(&scriptPubKey[37], vchSig.data(), 65);

    return scriptPubKey;
}

CScript GeneratePrevBlockCommit(const uint256& hashPrevMain, const uint256& hashPrevSide)
{
    /*
     * Generate a script commit of previous mainchain & sidechain block hashes
     */

    CScript scriptPubKey;

    // Add script header
    scriptPubKey.resize(69);
    scriptPubKey[0] = OP_RETURN;
    scriptPubKey[1] = 0xFD;
    scriptPubKey[2] = 0x7A;
    scriptPubKey[3] = 0xD1;
    scriptPubKey[4] = 0xEF;

    // Add previous mainchain & previous sidechain block hash
    memcpy(&scriptPubKey[5], hashPrevMain.begin(), 32);
    memcpy(&scriptPubKey[37], hashPrevSide.begin(), 32);

    return scriptPubKey;
}

CScript GenerateWithdrawalBundleHashCommit(const uint256& hashWithdrawalBundle)
{
    /*
     * Generate a script commit of current Withdrawal Bundle hash
     */

    CScript scriptPubKey;

    // Add script header
    scriptPubKey.resize(37);
    scriptPubKey[0] = OP_RETURN;
    scriptPubKey[1] = 0xEF;
    scriptPubKey[2] = 0x5D;
    scriptPubKey[3] = 0x1D;
    scriptPubKey[4] = 0xFE;

    // Add Withdrawal Bundle hash
    memcpy(&scriptPubKey[5], hashWithdrawalBundle.begin(), 32);

    return scriptPubKey;
}

CScript GenerateBlockVersionCommit(const int32_t nVersion)
{
    /*
     * Generate a script commit of block version
     */

    CScript scriptPubKey;

    // Add script header
    scriptPubKey.resize(9);
    scriptPubKey[0] = OP_RETURN;
    scriptPubKey[1] = 0xA7;
    scriptPubKey[2] = 0xE6;
    scriptPubKey[3] = 0x7E;
    scriptPubKey[4] = 0x1F;

    CScriptNum num(nVersion);
    std::vector<unsigned char> vch = num.getvch();

    // Add version
    memcpy(&scriptPubKey[5], vch.data(), 4);

    return scriptPubKey;
}

static std::atomic<uint64_t> g_nRefundRecoverCalls{0};
uint64_t WithdrawalRefundRecoverCalls() { return g_nRefundRecoverCalls.load(std::memory_order_relaxed); }

bool VerifyWithdrawalRefundRequest(const uint256& id, const std::vector<unsigned char>& vchSig, SidechainWithdrawal& withdrawal, bool fRequireUnspent)
{
    if (id.IsNull()) {
        LogPrint(BCLog::MEMPOOLREJ, "%s: Null Withdrawal ID!\n", __func__);
        return false;
    }
    if (vchSig.size() != 65) {
        LogPrint(BCLog::MEMPOOLREJ, "%s: Invalid signature size!\n", __func__);
        return false;
    }

    // Regenerate standard refund message & get hash
    CHashWriter ss(SER_GETHASH, 0);
    ss << strMessageMagic;
    ss << strRefundMessageMagic;
    ss << id.ToString();

    // Recover the public key that signed the refund request
    CPubKey pubkey;
    g_nRefundRecoverCalls.fetch_add(1, std::memory_order_relaxed);
    if (!pubkey.RecoverCompact(ss.GetHash(), vchSig)) {
        LogPrint(BCLog::MEMPOOLREJ, "%s: Failed to recover pubkey!\n", __func__);
        return false;
    }

    // Lookup & verify status of Withdrawal
    if (!psidechaintree->GetWithdrawal(id, withdrawal)) {
        LogPrint(BCLog::MEMPOOLREJ, "%s: Withdrawal not found!\n", __func__);
        return false;
    }
    // Check status of Withdrawal
    if (fRequireUnspent && withdrawal.status != WITHDRAWAL_UNSPENT) {
        LogPrint(BCLog::MEMPOOLREJ, "%s: Withdrawal status != Withdrawal_UNSPENT\n", __func__);
        return false;
    }
    // Verify refund address matches the one recreated from signature
    if (DecodeDestination(withdrawal.strRefundDestination) != CTxDestination(pubkey.GetID())) {
        LogPrint(BCLog::MEMPOOLREJ, "%s: Refund address does not match signature!\n", __func__);
        return false;
    }

    return true;
}

/** Context-dependent validity checks.
 *  By "context", we mean only the previous block headers, but not the UTXO
 *  set; UTXO-related validity checks are done in ConnectBlock().
 *  NOTE: This function is not currently invoked by ConnectBlock(), so we
 *  should consider upgrade issues if we change which consensus rules are
 *  enforced in this function (eg by adding a new consensus rule). See comment
 *  in ConnectBlock().
 *  Note that -reindex-chainstate skips the validation that happens here!
 */
bool ContextualCheckBlockHeader(const CBlockHeader& block, CValidationState& state, const CChainParams& params, const CBlockIndex* pindexPrev, int64_t nAdjustedTime)
{
    assert(pindexPrev != nullptr);
    const int nHeight = pindexPrev->nHeight + 1;
    const Consensus::Params& consensusParams = params.GetConsensus();

    // A dormant chain (fChainDormant) has no block after genesis
    // (can't tell: our release's switch, not the block; no block after genesis is valid until a release switches it on)
    if (consensusParams.fChainDormant)
        return state.Error("chain-dormant");

    // Check against checkpoints
    if (fCheckpointsEnabled) {
        // Don't accept any forks from the main chain prior to last checkpoint.
        // GetLastCheckpoint finds the last checkpoint in MapCheckpoints that's in our
        // MapBlockIndex.
        CBlockIndex* pcheckpoint = Checkpoints::GetLastCheckpoint(params.Checkpoints());
        if (pcheckpoint && nHeight < pcheckpoint->nHeight)
            return state.DoS(100, error("%s: forked chain older than last checkpoint (height %d)", __func__, nHeight), REJECT_CHECKPOINT, "bad-fork-prior-to-checkpoint");
    }

    // Check timestamp against prev
    if (block.GetBlockTime() <= pindexPrev->GetMedianTimePast())
        return state.Invalid(false, REJECT_INVALID, "time-too-old", "block's timestamp is too early");

    // Check timestamp
    // (can't tell: our own clock, not the block; never marked, since a header's checks mark nothing)
    if (block.GetBlockTime() > nAdjustedTime + MAX_FUTURE_BLOCK_TIME)
        return state.Error("time-too-new");

    // Reject outdated version blocks when 95% (75% on testnet) of the network has upgraded:
    // check for version 2, 3 and 4 upgrades
    if((block.nVersion < 2 && nHeight >= consensusParams.BIP34Height) ||
       (block.nVersion < 3 && nHeight >= consensusParams.BIP66Height) ||
       (block.nVersion < 4 && nHeight >= consensusParams.BIP65Height))
            return state.Invalid(false, REJECT_OBSOLETE, strprintf("bad-version(0x%08x)", block.nVersion),
                                 strprintf("rejected nVersion=0x%08x block", block.nVersion));

    return true;
}

/** NOTE: This function is not currently invoked by ConnectBlock(), so we
 *  should consider upgrade issues if we change which consensus rules are
 *  enforced in this function (eg by adding a new consensus rule). See comment
 *  in ConnectBlock().
 *  Note that -reindex-chainstate skips the validation that happens here!
 */
bool ContextualCheckBlock(const CBlock& block, CValidationState& state, const Consensus::Params& consensusParams, const CBlockIndex* pindexPrev)
{
    const int nHeight = pindexPrev == nullptr ? 0 : pindexPrev->nHeight + 1;

    // A side block's L1 anchor must be at a STRICTLY higher L1 height than its
    // parent's. Honest chains always meet it (a child is BMM'd after its
    // parent); it keeps a chain in the L1's order, one block per L1 block.
    // A block not yet anchored (a template) has nothing to check. An anchor
    // missing from our list of L1 main-chain blocks is "can't tell".
    if (pindexPrev && !block.hashMainchainBlock.IsNull() && !pindexPrev->hashMainBlock.IsNull()) {
        if (block.hashMainchainBlock == pindexPrev->hashMainBlock)
            return state.DoS(100, false, REJECT_INVALID, "bad-mc-order", false, "same L1 anchor as the parent");
        // Both positions under one lock: the list changes under refreshbmm.
        size_t nL1 = 0, nL1Prev = 0;
        if (!bmmCache.GetMainBlockPositions(block.hashMainchainBlock, pindexPrev->hashMainBlock, nL1, nL1Prev))
            return state.Error(strprintf("bmm-unknown: L1 block %s or %s is not in our list of L1 main-chain blocks (yet)",
                                         block.hashMainchainBlock.ToString(), pindexPrev->hashMainBlock.ToString()));
        if (nL1 <= nL1Prev)
            return state.DoS(100, false, REJECT_INVALID, "bad-mc-order", false,
                             strprintf("L1 anchor at list position %u, the parent's at %u", (unsigned)nL1, (unsigned)nL1Prev));
    }

    // Start enforcing BIP113 (Median Time Past) using versionbits logic.
    int nLockTimeFlags = 0;
    if (VersionBitsState(pindexPrev, consensusParams, Consensus::DEPLOYMENT_CSV, versionbitscache) == THRESHOLD_ACTIVE) {
        nLockTimeFlags |= LOCKTIME_MEDIAN_TIME_PAST;
    }

    int64_t nLockTimeCutoff = (nHeight && nLockTimeFlags & LOCKTIME_MEDIAN_TIME_PAST)
                              ? pindexPrev->GetMedianTimePast()
                              : block.GetBlockTime();

    // Check that all transactions are finalized
    for (const auto& tx : block.vtx) {
        if (!IsFinalTx(*tx, nHeight, nLockTimeCutoff)) {
            return state.DoS(10, false, REJECT_INVALID, "bad-txns-nonfinal", false, "non-final transaction");
        }
    }

    // Enforce rule that the coinbase starts with serialized block height
    if (nHeight >= consensusParams.BIP34Height)
    {
        CScript expect = CScript() << nHeight;
        if (block.vtx[0]->vin[0].scriptSig.size() < expect.size() ||
            !std::equal(expect.begin(), expect.end(), block.vtx[0]->vin[0].scriptSig.begin())) {
            return state.DoS(100, false, REJECT_INVALID, "bad-cb-height", false, "block height mismatch in coinbase");
        }
    }

    // Validation for witness commitments.
    // * We compute the witness hash (which is the hash including witnesses) of all the block's transactions, except the
    //   coinbase (where 0x0000....0000 is used instead).
    // * The coinbase scriptWitness is a stack of a single 32-byte vector, containing a witness nonce (unconstrained).
    // * We build a merkle tree with all those witness hashes as leaves (similar to the hashMerkleRoot in the block header).
    // * There must be at least one output whose scriptPubKey is a single 36-byte push, the first 4 bytes of which are
    //   {0xaa, 0x21, 0xa9, 0xed}, and the following 32 bytes are SHA256^2(witness root, witness nonce). In case there are
    //   multiple, the last one is used.
    bool fHaveWitness = false;
    if (VersionBitsState(pindexPrev, consensusParams, Consensus::DEPLOYMENT_SEGWIT, versionbitscache) == THRESHOLD_ACTIVE) {
        int commitpos = GetWitnessCommitmentIndex(block);
        if (commitpos != -1) {
            bool malleated = false;
            uint256 hashWitness = BlockWitnessMerkleRoot(block, &malleated);
            // The malleation check is ignored; as the transaction tree itself
            // already does not permit it, it is impossible to trigger in the
            // witness tree.
            if (block.vtx[0]->vin[0].scriptWitness.stack.size() != 1 || block.vtx[0]->vin[0].scriptWitness.stack[0].size() != 32) {
                return state.DoS(100, false, REJECT_INVALID, "bad-witness-nonce-size", true, strprintf("%s : invalid witness nonce size", __func__));
            }
            CHash256().Write(hashWitness.begin(), 32).Write(&block.vtx[0]->vin[0].scriptWitness.stack[0][0], 32).Finalize(hashWitness.begin());
            if (memcmp(hashWitness.begin(), &block.vtx[0]->vout[commitpos].scriptPubKey[6], 32)) {
                return state.DoS(100, false, REJECT_INVALID, "bad-witness-merkle-match", true, strprintf("%s : witness merkle commitment mismatch", __func__));
            }
            fHaveWitness = true;
        }
    }

    // No witness data is allowed in blocks that don't commit to witness data, as this would otherwise leave room for spam
    if (!fHaveWitness) {
      for (const auto& tx : block.vtx) {
            if (tx->HasWitness()) {
                return state.DoS(100, false, REJECT_INVALID, "unexpected-witness", true, strprintf("%s : unexpected witness data found", __func__));
            }
        }
    }

    // After the coinbase witness nonce and commitment are verified,
    // we can check if the block weight passes (before we've checked the
    // coinbase witness, it would be possible for the weight to be too
    // large by filling up the coinbase witness, which doesn't change
    // the block hash, so we couldn't mark the block as permanently
    // failed).
    if (GetBlockWeight(block) > MAX_BLOCK_WEIGHT) {
        return state.DoS(100, false, REJECT_INVALID, "bad-blk-weight", false, strprintf("%s : weight limit failed", __func__));
    }

    return true;
}

/** A header on a failed parent, by the kind of the failure (FailedKind; status bits only, before any per-tx work). A
 *  parent failed only for an orphaned L1 anchor comes from a peer that hasn't seen the L1 reorg (CR1-11), and one failed
 *  only by our own self-check is our bug: both refused at 0, and the reorg or reconsiderblock brings the header back.
 *  Any other: 100. */
static bool RefuseFailedParent(CValidationState& state, BlockFailKind kind)
{
    if (kind == BlockFailKind::ORPHAN_L1)
        return state.DoS(0, error("AcceptBlockHeader: prev block failed for an orphaned L1 anchor"), REJECT_INVALID,
                         "bad-prevblk-l1-orphaned");
    if (kind == BlockFailKind::SELF)
        return state.DoS(0, error("AcceptBlockHeader: prev block failed only a self-check of ours"), REJECT_INVALID,
                         "bad-prevblk-selfcheck");
    return state.DoS(100, error("AcceptBlockHeader: prev block invalid"), REJECT_INVALID, "bad-prevblk");
}

bool CChainState::AcceptBlockHeader(const CBlockHeader& block, CValidationState& state, const CChainParams& chainparams, CBlockIndex** ppindex)
{
    AssertLockHeld(cs_main);

    uint256 hash = block.GetHash();

    bool fGenesis = (hash == Params().GetConsensus().hashGenesisBlock);

    // Check for duplicate
    BlockMap::iterator miSelf = mapBlockIndex.find(hash);
    CBlockIndex *pindex = nullptr;
    if (!fGenesis) {
        if (miSelf != mapBlockIndex.end()) {
            // Block header is already known.
            pindex = miSelf->second;
            if (ppindex)
                *ppindex = pindex;
            if (pindex->nStatus & BLOCK_FAILED_MASK)
                return state.Invalid(error("%s: block %s is marked invalid", __func__, hash.ToString()), 0, "duplicate");
            return true;
        }


        // Get prev block index
        CBlockIndex* pindexPrev = nullptr;
        BlockMap::iterator mi = mapBlockIndex.find(block.hashPrevBlock);
        if (mi == mapBlockIndex.end())
            return state.DoS(10, error("%s: prev block not found", __func__), 0, "prev-blk-not-found");
        pindexPrev = (*mi).second;
        if (pindexPrev->nStatus & BLOCK_FAILED_MASK)   // the parent, or the failed ancestor its FAILED_CHILD comes from
            return RefuseFailedParent(state, FailedKind(pindexPrev));

        // A dormant chain (fChainDormant) has no block after genesis.
        // Refused here, before any L1 call; ContextualCheckBlockHeader holds
        // the rule for every other path. No score: a peer on a switched-on
        // release is ahead of us, not hostile.
        if (chainparams.GetConsensus().fChainDormant)
            return state.Error("chain-dormant");   // can't tell: our release's switch, not the block

        // The L1-order rule, header half (ContextualCheckBlock has the
        // rest): a header anchored in its parent's own L1 block is invalid -
        // decided with no L1 call, so a fake header chain anchored in one L1
        // block costs its peer the ban and us nothing. Heights, when both are in our
        // list already, give the same definite answer; otherwise the block
        // check decides.
        if (!pindexPrev->hashMainBlock.IsNull()) {
            if (block.hashMainchainBlock == pindexPrev->hashMainBlock)
                return state.DoS(100, false, REJECT_INVALID, "bad-mc-order", false, "same L1 anchor as the parent");
            size_t nL1 = 0, nL1Prev = 0;
            if (bmmCache.GetMainBlockPositions(block.hashMainchainBlock, pindexPrev->hashMainBlock, nL1, nL1Prev) &&
                    nL1 <= nL1Prev)
                return state.DoS(100, false, REJECT_INVALID, "bad-mc-order", false,
                                 strprintf("L1 anchor at list position %u, the parent's at %u", (unsigned)nL1, (unsigned)nL1Prev));
        }

        // Three answers (yes, no, can't tell), the bid only (our list of L1 blocks is
        // refreshed as blocks, not headers, are processed), asked once the
        // parent is known: a header on no known parent costs its peer and no
        // L1 call. A "can't tell" is state.Error: the header is not accepted,
        // the peer not penalised.
        // CR1-8: the import reader (our own blk files: -reindex, -loadblock) leaves a header whose anchor isn't on our
        // list to the block check right after it (AcceptBlock -> CheckBlock -> CheckBlockBMM's import branch). That
        // check refreshes the list, waits for an L1 behind us, and tells an anchor off the L1's main chain (refused,
        // L1_OFF_MAIN_CHAIN, marked so an L1 flip-back clears it: CR2-3) from one the L1 hasn't reached (bmm-unknown
        // after the wait). Answered here, every orphaned anchor stopped the import with "bmm-unknown". No L1 call, no
        // time check and nothing cached as verified here: the block check does all three. The reader has no peer, so
        // the header path's reason (no L1 call for a peer's random anchors) doesn't apply; peers' headers keep it.
        const bool fImportOffList = g_fImportReaderThread && !bmmCache.HaveMainBlock(block.hashMainchainBlock);
        if (fImportOffList)
            LogPrint(BCLog::REINDEX, "%s: header %s: its L1 block %s is not on our list; the block check decides (import)\n",
                     __func__, hash.ToString(), block.hashMainchainBlock.ToString());
        if (!fImportOffList && !bmmCache.HaveVerifiedBMM(hash)) {
            // Answered from our own list of L1 main-chain blocks first
            // (refreshed at the start of each headers message,
            // ProcessNewBlockHeaders). A header anchored outside it costs no L1
            // call under cs_main: "can't tell" without asking, without a score,
            // and without relaxing the unconnecting-headers rule for every peer
            // (g_nLastBmmUnknown). The block itself needs the anchor in that
            // list anyway (ContextualCheckBlock).
            if (!bmmCache.HaveMainBlock(block.hashMainchainBlock))
                return state.Error(strprintf("bmm-unknown: L1 block %s is not in our list of L1 main-chain blocks (yet)",
                                             block.hashMainchainBlock.ToString()));
            // A pair already confirmed (another copy of this header) costs no
            // L1 call, not even the connection check.
            // Switch-on: one paid bid admits one header - the L1 is asked about BMMCommitment(header),
            // which covers every header field E doesn't fix, so a variant needs its own bid
            const uint256 hashCommitment = BMMCommitment(block);
            // Once E's one slot-130 commitment is known, every header naming E is answered
            // locally - its pair known or not - with no connection check and no L1 call (at most one call per L1 block)
            bool fYesCached = false;
            const bool fCommitKnown = bmmCache.GetMainBlockCommitmentAnswer(block.hashMainchainBlock, hashCommitment, fYesCached);
            if (fCommitKnown && !fYesCached)
                return state.DoS(10, false, REJECT_INVALID, "bad-bmm", false,
                                 "Invalid BMM in block header! (not the commitment its L1 block carries)");
            const bool fPairKnown = fCommitKnown || bmmCache.HaveBmmPair(block.hashMainchainBlock, hashCommitment);
            if (!fPairKnown && !CheckMainchainConnection()) {
                DisableNetworkForMainchain("Failed to connect to mainchain when checking block header!");
                return false;
            }
            const L1Answer answer = fPairKnown ? L1Answer::YES
                                  : GetL1Oracle().BmmCommitment(block.hashMainchainBlock, hashCommitment);
            if (answer == L1Answer::NO)   // 10, not 1 - such a header can't be honest (E's content is fixed)
                return state.DoS(10, false, REJECT_INVALID, "bad-bmm", false, "Invalid BMM in block header!");
            if (answer != L1Answer::YES) {
                g_nLastBmmUnknown = GetTime();
                return state.Error(strprintf("bmm-unknown: the L1 cannot tell yet whether block %s carries the BMM bid of header %s",
                                             block.hashMainchainBlock.ToString(), hash.ToString()));
            }
            bmmCache.CacheBmmPair(block.hashMainchainBlock, hashCommitment);
        }
        // The time rule (CheckBlockBMMTime) sits outside the cache check above,
        // which is kept on disk; a header is cached as verified only once its
        // time is right too
        if (!fImportOffList) {
            if (!CheckBlockBMMTime(block, state, false))
                return false;
            bmmCache.CacheVerifiedBMM(hash);
        }
        if (!ContextualCheckBlockHeader(block, state, chainparams, pindexPrev, GetAdjustedTime()))
            return error("%s: Consensus::ContextualCheckBlockHeader: %s, %s", __func__, hash.ToString(), FormatStateMessage(state));

        if (!pindexPrev->IsValid(BLOCK_VALID_SCRIPTS)) {
            for (const CBlockIndex* failedit : g_failed_blocks) {
                if (pindexPrev->GetAncestor(failedit->nHeight) == failedit) {
                    assert(failedit->nStatus & BLOCK_FAILED_VALID);
                    CBlockIndex* invalid_walk = pindexPrev;
                    while (invalid_walk != failedit) {
                        invalid_walk->nStatus |= BLOCK_FAILED_CHILD;
                        setDirtyBlockIndex.insert(invalid_walk);
                        invalid_walk = invalid_walk->pprev;
                    }
                    // failedit's own bits decide (a header accepted on it before it was marked, then a child of
                    // that header)
                    return RefuseFailedParent(state, FailedKind(failedit));
                }
            }
        }
    }
    if (pindex == nullptr)
        pindex = AddToBlockIndex(block);

    if (ppindex)
        *ppindex = pindex;

    CheckBlockIndex(chainparams.GetConsensus());

    return true;
}

// Exposed wrapper for AcceptBlockHeader
static bool PeerMayRefreshL1List(std::atomic<int64_t>* pnPeerMs);
static void StampPeerIfAnchorStillOff(std::atomic<int64_t>* pnPeerMs, const std::vector<CBlockHeader>& headers);

bool ProcessNewBlockHeaders(const std::vector<CBlockHeader>& headers, CValidationState& state, const CChainParams& chainparams, const CBlockIndex** ppindex, CBlockHeader *first_invalid, std::atomic<int64_t>* pnPeerL1RefreshMs)
{
    // No refresh of our L1 list when every header is anchored in an L1 block
    // already on it, with a bid pair the L1 already confirmed (copies of known
    // headers): nothing in them needs a newer list, and each refresh is an L1
    // call.
    bool fNeedRefresh = false;
    for (const CBlockHeader& header : headers) {
        // Nor when E's one commitment is known - the header is then answered locally, yes or no
        bool fYesCached = false;
        const uint256 hashCommitment = BMMCommitment(header);
        if (!bmmCache.HaveMainBlock(header.hashMainchainBlock) ||
                (!bmmCache.HaveBmmPair(header.hashMainchainBlock, hashCommitment) &&
                 !bmmCache.GetMainBlockCommitmentAnswer(header.hashMainchainBlock, hashCommitment, fYesCached))) {
            fNeedRefresh = true;
            break;
        }
    }
    // CR1-12 (security 12-03): not on every message. A header on a known parent with a random anchor would otherwise
    // cost two L1 round trips per headers message, free (bmm-unknown scores nothing). Per peer, not node-wide, and only
    // after a refresh that left an anchor off the list: an honest peer's header on a new L1 block always refreshes.
    if (fNeedRefresh && PeerMayRefreshL1List(pnPeerL1RefreshMs)) {
        bool fReorg = false;
        std::vector<uint256> vOrphan;
        if (!UpdateMainBlockHashCache(fReorg, vOrphan)) {
            LogPrintf("%s: Failed to update main block hash cache!\n", __func__);
            DisableNetworkForMainchain("Failed to update the mainchain block cache when processing headers (mainchain unreachable)");
            return false;
        }
        HandleL1ListRefresh(fReorg, vOrphan);
        StampPeerIfAnchorStillOff(pnPeerL1RefreshMs, headers);
    } else {
        // NX-46: no refresh here, but the list may have moved elsewhere (a block, GBT, refreshbmm, start-up): a mark
        // whose L1 block came back must clear before AcceptBlockHeader judges a child of the marked block.
        HandleL1ListRefresh(false, {});
    }

    if (first_invalid != nullptr) first_invalid->SetNull();
    {
        LOCK(cs_main);
        for (const CBlockHeader& header : headers) {
            CBlockIndex *pindex = nullptr; // Use a temp pindex instead of ppindex to avoid a const_cast
            if (!g_chainstate.AcceptBlockHeader(header, state, chainparams, &pindex)) {
                ScoreRefusal(state, OpPath::BLOCK);   // the score the peer gets for this header
                if (first_invalid) *first_invalid = header;
                return false;
            }
            if (ppindex) {
                *ppindex = pindex;
            }
        }
    }
    NotifyHeaderTip();
    return true;
}

/** Store block on disk. If dbp is non-nullptr, the file is known to already reside on disk */
static CDiskBlockPos SaveBlockToDisk(const CBlock& block, int nHeight, const CChainParams& chainparams, const CDiskBlockPos* dbp) {
    unsigned int nBlockSize = ::GetSerializeSize(block, SER_DISK, CLIENT_VERSION);
    CDiskBlockPos blockPos;
    if (dbp != nullptr)
        blockPos = *dbp;
    if (!FindBlockPos(blockPos, nBlockSize+8, nHeight, block.GetBlockTime(), dbp != nullptr)) {
        error("%s: FindBlockPos failed", __func__);
        return CDiskBlockPos();
    }
    if (dbp == nullptr) {
        if (!WriteBlockToDisk(block, blockPos, chainparams.MessageStart())) {
            AbortNode("Failed to write block");
            return CDiskBlockPos();
        }
    }
    return blockPos;
}

/** Store block on disk. If dbp is non-nullptr, the file is known to already reside on disk */
bool CChainState::AcceptBlock(const std::shared_ptr<const CBlock>& pblock, CValidationState& state, const CChainParams& chainparams, CBlockIndex** ppindex, bool fRequested, const CDiskBlockPos* dbp, bool* fNewBlock)
{
    const CBlock& block = *pblock;

    if (fNewBlock) *fNewBlock = false;
    AssertLockHeld(cs_main);

    CBlockIndex *pindexDummy = nullptr;
    CBlockIndex *&pindex = ppindex ? *ppindex : pindexDummy;

    if (!AcceptBlockHeader(block, state, chainparams, &pindex))
        return false;

    // Try to process all requested blocks that we don't have, but only
    // process an unrequested block if it's new and has enough work to
    // advance our tip, and isn't too many blocks ahead.
    bool fAlreadyHave = pindex->nStatus & BLOCK_HAVE_DATA;
    // Blocks that are too out-of-order needlessly limit the effectiveness of
    // pruning, because pruning will not delete block files that contain any
    // blocks which are too close in height to the tip.  Apply this test
    // regardless of whether pruning is enabled; it should generally be safe to
    // not process unrequested blocks.
    bool fTooFarAhead = (pindex->nHeight > int(chainActive.Height() + MIN_BLOCKS_TO_KEEP));

    // TODO: Decouple this function from the block download logic by removing fRequested
    // This requires some new chain data structure to efficiently look up if a
    // block is in a chain leading to a candidate for best tip, despite not
    // being such a candidate itself.

    // TODO: deal better with return value and error conditions for duplicate
    // and unrequested blocks.
    if (fAlreadyHave) return true;
    if (!fRequested) {  // If we didn't ask for it:
        if (pindex->nTx != 0) return true;    // This is a previously-processed block that was pruned
        if (fTooFarAhead) return true;        // Block height is too high
        // Upstream's "don't process less-work chains" gate. With no proof of
        // work, chain work is height, so an unsolicited block must EXTEND past
        // our tip (strictly higher): a new tip block still gets in, and a real
        // sibling we need for a reorg is fetched through headers sync
        // (requested).
        if (chainActive.Tip() && pindex->nHeight <= chainActive.Height()) return true;
    }
    if (fNewBlock) *fNewBlock = true;

    // Note that checkblock verifies BMM
    if (!CheckBlock(block, state, chainparams.GetConsensus()) ||
        !ContextualCheckBlock(block, state, chainparams.GetConsensus(), pindex->pprev)) {
        if (state.IsInvalid() && !state.CorruptionPossible()) {
            pindex->nStatus |= BLOCK_FAILED_VALID;
            pindex->nStatus &= ~BLOCK_FAILED_SELF;   // CheckBlock and ContextualCheckBlock run no self-check
            if (state.GetRejectReason() == L1_OFF_MAIN_CHAIN)
                RecordOrphanedL1Mark(pindex);   // an import's verdict: an L1 flip-back clears it (CR2-3)
            setDirtyBlockIndex.insert(pindex);
        }
        return error("%s: %s", __func__, FormatStateMessage(state));
    }

    bool fInitialBlockDownload = IsInitialBlockDownload();

    bool fNewTip = (chainActive.Tip() == pindex->pprev);
    bool fVerifyWithdrawalBundleAcceptBlock = gArgs.GetBoolArg("-verifywithdrawalbundleacceptblock", DEFAULT_VERIFY_WITHDRAWAL_BUNDLE_ACCEPT_BLOCK);
    // Only on the state the block builds on (SidechainDBAtParent): not for a block whose sidechain effects are already
    // in the DB (a replay after an unclean stop: its bundle's withdrawals are in the bundle already, and the check would
    // refuse the block for good, "Invalid withdrawal - spent"), nor against side DBs standing on another branch.
    if (fVerifyWithdrawalBundleAcceptBlock && fNewTip && !fInitialBlockDownload) {
        // The block path owns this check's reads: a damaged one aborts the node before the mark, so the block is
        // neither marked nor written and no peer is scored (BlockChecked sees an error).
        DamageScope scope(DamagePath::Block);
        // Note that here we call VerifyWithdrawalBundles with fReplicate set so that we
        // replicate the Withdrawal Bundle on our own and verify that it matches the Withdrawal Bundle in
        // this new block if there are any.
        std::string strFail = "";
        std::vector<SidechainWithdrawal> vWithdrawal;
        uint256 hashWithdrawalBundle;
        uint256 hashWithdrawalBundleID;
        bool fOk = true;
        if (SidechainDBAtParent(pindex))   // the marker read is inside the scope: an unreadable one aborts too
            fOk = VerifyWithdrawalBundles(strFail, pindex->nHeight, block.vtx, vWithdrawal, hashWithdrawalBundle,
                                          hashWithdrawalBundleID, true /* fReplicate */);
        if (scope.Damaged())
            return DamageAbort(state);
        if (!fOk) {
            // CR1-15: a definite answer (our DB only, no L1 question), so the block is invalid and marked, as
            // ConnectBlock calls the same failure (bad-bundle-invalid, no score); not a state.Error that leaves it
            // unmarked to be fetched again from every peer.
            pindex->nStatus |= BLOCK_FAILED_VALID;
            pindex->nStatus &= ~BLOCK_FAILED_SELF;
            setDirtyBlockIndex.insert(pindex);
            return state.DoS(0, error("%s: invalid withdrawal bundle: %s", __func__, strFail), REJECT_INVALID,
                             "bad-bundle-invalid");
        }
    }

    // Header is valid/has work, merkle tree and segwit merkle tree are good...RELAY NOW
    // (but if it does not build on our best tip, let the SendMessages loop relay it)
    if (!fInitialBlockDownload && chainActive.Tip() == pindex->pprev)
        GetMainSignals().NewPoWValidBlock(pindex, pblock);

    // Write block to history file
    try {
        CDiskBlockPos blockPos = SaveBlockToDisk(block, pindex->nHeight, chainparams, dbp);
        if (blockPos.IsNull()) {
            state.Error(strprintf("%s: Failed to find position to write new block to disk", __func__));
            return false;
        }
        if (!ReceivedBlockTransactions(block, state, pindex, blockPos, chainparams.GetConsensus()))
            return error("AcceptBlock(): ReceivedBlockTransactions failed");
    } catch (const std::runtime_error& e) {
        return AbortNode(state, std::string("System error: ") + e.what());
    }

    if (fCheckForPruning)
        FlushStateToDisk(chainparams, state, FLUSH_STATE_NONE); // we just allocated more disk space for block files

    CheckBlockIndex(chainparams.GetConsensus());

    return true;
}

static bool MainBlockCacheFresh();

bool ProcessNewBlock(const CChainParams& chainparams, const std::shared_ptr<const CBlock> pblock, bool fForceProcessing, bool *fNewBlock, bool fUnitTest, CValidationState* pstateRefused)
{
    // Refresh our L1 list only when it was last brought to the L1's tip L1_ANSWER_FRESH_MS ago or more (see there),
    // whatever the block's anchor (CR1-12): a block anchored in an L1 block that isn't on a fresh list can't make a
    // peer's random anchors cost an L1 call each. Such a block is "can't tell yet" (CheckBlockBMM), with no L1 call.
    if (fUnitTest || !MainBlockCacheFresh()) {
        bool fReorg = false;
        std::vector<uint256> vOrphan;
        if (!UpdateMainBlockHashCache(fReorg, vOrphan)) {
            LogPrintf("%s: Failed to update main block hash cache!\n", __func__);
            if (!fUnitTest)
                return false;
        }
        if (fReorg)
            HandleMainchainReorg(vOrphan);
    }
    ReconsiderSideBlocksOfReturnedL1Blocks();   // ActivateBestChain follows below

    AssertLockNotHeld(cs_main);

    {
        CBlockIndex *pindex = nullptr;
        if (fNewBlock) *fNewBlock = false;
        CValidationState state;
        // Ensure that CheckBlock() passes before calling AcceptBlock, as
        // belt-and-suspenders.
        bool ret = CheckBlock(*pblock, state, chainparams.GetConsensus());

        LOCK(cs_main);

        if (ret) {
            // Store to disk
            ret = g_chainstate.AcceptBlock(pblock, state, chainparams, &pindex, fForceProcessing, nullptr, fNewBlock);
        }
        if (!ret) {
            ScoreRefusal(state, OpPath::BLOCK);   // the score the peer gets (BlockChecked, pstateRefused)
            GetMainSignals().BlockChecked(*pblock, state);
            if (pstateRefused)
                *pstateRefused = state;
            return error("%s: AcceptBlock FAILED (%s)", __func__, state.GetDebugMessage());
        }
    }

    NotifyHeaderTip();

    CValidationState state; // Only used to report errors, not invalidity - ignore it
    if (!g_chainstate.ActivateBestChain(state, chainparams, pblock))
        return error("%s: ActivateBestChain failed", __func__);

    return true;
}

bool TestBlockValidity(CValidationState& state, const CChainParams& chainparams, const CBlock& block, CBlockIndex* pindexPrev, bool fCheckMerkleRoot, bool fCheckBMM, bool fReorg)
{
    AssertLockHeld(cs_main);
    assert(pindexPrev);
    if (!fReorg)
        assert(pindexPrev == chainActive.Tip());
    CCoinsViewCache viewNew(pcoinsTip.get());
    CBlockIndex indexDummy(block);
    indexDummy.pprev = pindexPrev;
    indexDummy.nHeight = pindexPrev->nHeight + 1;

    if (!ContextualCheckBlockHeader(block, state, chainparams, pindexPrev, GetAdjustedTime()))
        return error("%s: Consensus::ContextualCheckBlockHeader: %s", __func__, FormatStateMessage(state));
    if (!CheckBlock(block, state, chainparams.GetConsensus(), fCheckMerkleRoot, fCheckBMM))
        return error("%s: Consensus::CheckBlock: %s", __func__, FormatStateMessage(state));
    if (!ContextualCheckBlock(block, state, chainparams.GetConsensus(), pindexPrev))
        return error("%s: Consensus::ContextualCheckBlock: %s", __func__, FormatStateMessage(state));

    if (!fReorg) {
        if (!g_chainstate.ConnectBlock(block, state, &indexDummy, viewNew, chainparams, true, fCheckBMM))
            return false;
    }

    assert(state.IsValid());

    return true;
}

/**
 * BLOCK PRUNING CODE
 */

/* Calculate the amount of disk space the block & undo files currently use */
uint64_t CalculateCurrentUsage()
{
    LOCK(cs_LastBlockFile);

    uint64_t retval = 0;
    for (const CBlockFileInfo &file : vinfoBlockFile) {
        retval += file.nSize + file.nUndoSize;
    }
    return retval;
}

/* Prune a block file (modify associated database entries)*/
void PruneOneBlockFile(const int fileNumber)
{
    LOCK(cs_LastBlockFile);

    for (const auto& entry : mapBlockIndex) {
        CBlockIndex* pindex = entry.second;
        if (pindex->nFile == fileNumber) {
            pindex->nStatus &= ~BLOCK_HAVE_DATA;
            pindex->nStatus &= ~BLOCK_HAVE_UNDO;
            pindex->nFile = 0;
            pindex->nDataPos = 0;
            pindex->nUndoPos = 0;
            setDirtyBlockIndex.insert(pindex);

            // Prune from mapBlocksUnlinked -- any block we prune would have
            // to be downloaded again in order to consider its chain, at which
            // point it would be considered as a candidate for
            // mapBlocksUnlinked or setBlockIndexCandidates.
            std::pair<std::multimap<CBlockIndex*, CBlockIndex*>::iterator, std::multimap<CBlockIndex*, CBlockIndex*>::iterator> range = mapBlocksUnlinked.equal_range(pindex->pprev);
            while (range.first != range.second) {
                std::multimap<CBlockIndex *, CBlockIndex *>::iterator _it = range.first;
                range.first++;
                if (_it->second == pindex) {
                    mapBlocksUnlinked.erase(_it);
                }
            }
        }
    }

    vinfoBlockFile[fileNumber].SetNull();
    setDirtyFileInfo.insert(fileNumber);
}


void UnlinkPrunedFiles(const std::set<int>& setFilesToPrune)
{
    for (std::set<int>::iterator it = setFilesToPrune.begin(); it != setFilesToPrune.end(); ++it) {
        CDiskBlockPos pos(*it, 0);
        fs::remove(GetBlockPosFilename(pos, "blk"));
        fs::remove(GetBlockPosFilename(pos, "rev"));
        LogPrintf("Prune: %s deleted blk/rev (%05u)\n", __func__, *it);
    }
}

/* Calculate the block/rev files to delete based on height specified by user with RPC command pruneblockchain */
static void FindFilesToPruneManual(std::set<int>& setFilesToPrune, int nManualPruneHeight)
{
    assert(fPruneMode && nManualPruneHeight > 0);

    LOCK2(cs_main, cs_LastBlockFile);
    if (chainActive.Tip() == nullptr)
        return;

    // last block to prune is the lesser of (user-specified height, MIN_BLOCKS_TO_KEEP from the tip)
    unsigned int nLastBlockWeCanPrune = std::min((unsigned)nManualPruneHeight, chainActive.Tip()->nHeight - MIN_BLOCKS_TO_KEEP);
    int count=0;
    for (int fileNumber = 0; fileNumber < nLastBlockFile; fileNumber++) {
        if (vinfoBlockFile[fileNumber].nSize == 0 || vinfoBlockFile[fileNumber].nHeightLast > nLastBlockWeCanPrune)
            continue;
        PruneOneBlockFile(fileNumber);
        setFilesToPrune.insert(fileNumber);
        count++;
    }
    LogPrintf("Prune (Manual): prune_height=%d removed %d blk/rev pairs\n", nLastBlockWeCanPrune, count);
}

/* This function is called from the RPC code for pruneblockchain */
void PruneBlockFilesManual(int nManualPruneHeight)
{
    CValidationState state;
    const CChainParams& chainparams = Params();
    FlushStateToDisk(chainparams, state, FLUSH_STATE_NONE, nManualPruneHeight);
}

/**
 * Prune block and undo files (blk???.dat and undo???.dat) so that the disk space used is less than a user-defined target.
 * The user sets the target (in MB) on the command line or in config file.  This will be run on startup and whenever new
 * space is allocated in a block or undo file, staying below the target. Changing back to unpruned requires a reindex
 * (which in this case means the blockchain must be re-downloaded.)
 *
 * Pruning functions are called from FlushStateToDisk when the global fCheckForPruning flag has been set.
 * Block and undo files are deleted in lock-step (when blk00003.dat is deleted, so is rev00003.dat.)
 * Pruning cannot take place until the longest chain is at least a certain length (100000 on mainnet, 1000 on testnet, 1000 on regtest).
 * Pruning will never delete a block within a defined distance (currently 288) from the active chain's tip.
 * The block index is updated by unsetting HAVE_DATA and HAVE_UNDO for any blocks that were stored in the deleted files.
 * A db flag records the fact that at least some block files have been pruned.
 *
 * @param[out]   setFilesToPrune   The set of file indices that can be unlinked will be returned
 */
static void FindFilesToPrune(std::set<int>& setFilesToPrune, uint64_t nPruneAfterHeight)
{
    LOCK2(cs_main, cs_LastBlockFile);
    if (chainActive.Tip() == nullptr || nPruneTarget == 0) {
        return;
    }
    if ((uint64_t)chainActive.Tip()->nHeight <= nPruneAfterHeight) {
        return;
    }

    unsigned int nLastBlockWeCanPrune = chainActive.Tip()->nHeight - MIN_BLOCKS_TO_KEEP;
    uint64_t nCurrentUsage = CalculateCurrentUsage();
    // We don't check to prune until after we've allocated new space for files
    // So we should leave a buffer under our target to account for another allocation
    // before the next pruning.
    uint64_t nBuffer = BLOCKFILE_CHUNK_SIZE + UNDOFILE_CHUNK_SIZE;
    uint64_t nBytesToPrune;
    int count=0;

    if (nCurrentUsage + nBuffer >= nPruneTarget) {
        for (int fileNumber = 0; fileNumber < nLastBlockFile; fileNumber++) {
            nBytesToPrune = vinfoBlockFile[fileNumber].nSize + vinfoBlockFile[fileNumber].nUndoSize;

            if (vinfoBlockFile[fileNumber].nSize == 0)
                continue;

            if (nCurrentUsage + nBuffer < nPruneTarget)  // are we below our target?
                break;

            // don't prune files that could have a block within MIN_BLOCKS_TO_KEEP of the main chain's tip but keep scanning
            if (vinfoBlockFile[fileNumber].nHeightLast > nLastBlockWeCanPrune)
                continue;

            PruneOneBlockFile(fileNumber);
            // Queue up the files for removal
            setFilesToPrune.insert(fileNumber);
            nCurrentUsage -= nBytesToPrune;
            count++;
        }
    }

    LogPrint(BCLog::PRUNE, "Prune: target=%dMiB actual=%dMiB diff=%dMiB max_prune_height=%d removed %d blk/rev pairs\n",
           nPruneTarget/1024/1024, nCurrentUsage/1024/1024,
           ((int64_t)nPruneTarget - (int64_t)nCurrentUsage)/1024/1024,
           nLastBlockWeCanPrune, count);
}

bool CheckDiskSpace(uint64_t nAdditionalBytes)
{
    uint64_t nFreeBytesAvailable = fs::space(GetDataDir()).available;

    // Check for nMinDiskSpace bytes (currently 50MB)
    if (nFreeBytesAvailable < nMinDiskSpace + nAdditionalBytes)
        return AbortNode("Disk space is low!", _("Error: Disk space is low!"));

    return true;
}

static FILE* OpenDiskFile(const CDiskBlockPos &pos, const char *prefix, bool fReadOnly)
{
    if (pos.IsNull())
        return nullptr;
    fs::path path = GetBlockPosFilename(pos, prefix);
    fs::create_directories(path.parent_path());
    FILE* file = fsbridge::fopen(path, fReadOnly ? "rb": "rb+");
    if (!file && !fReadOnly)
        file = fsbridge::fopen(path, "wb+");
    if (!file) {
        LogPrintf("Unable to open file %s\n", path.string());
        return nullptr;
    }
    if (pos.nPos) {
        if (fseek(file, pos.nPos, SEEK_SET)) {
            LogPrintf("Unable to seek to position %u of %s\n", pos.nPos, path.string());
            fclose(file);
            return nullptr;
        }
    }
    return file;
}

FILE* OpenBlockFile(const CDiskBlockPos &pos, bool fReadOnly) {
    return OpenDiskFile(pos, "blk", fReadOnly);
}

/** Open an undo file (rev?????.dat) */
static FILE* OpenUndoFile(const CDiskBlockPos &pos, bool fReadOnly) {
    return OpenDiskFile(pos, "rev", fReadOnly);
}

fs::path GetBlockPosFilename(const CDiskBlockPos &pos, const char *prefix)
{
    return GetDataDir() / "blocks" / strprintf("%s%05u.dat", prefix, pos.nFile);
}

CBlockIndex * CChainState::InsertBlockIndex(const uint256& hash, const uint256& hashMainBlock)
{
    if (hash.IsNull())
        return nullptr;

    // Return existing
    BlockMap::iterator mi = mapBlockIndex.find(hash);
    if (mi != mapBlockIndex.end())
        return (*mi).second;

    // Create new
    CBlockIndex* pindexNew = new CBlockIndex();
    mi = mapBlockIndex.insert(std::make_pair(hash, pindexNew)).first;
    pindexNew->phashBlock = &((*mi).first);

    return pindexNew;
}

bool CChainState::LoadBlockIndex(const Consensus::Params& consensus_params, CBlockTreeDB& blocktree)
{
    if (!blocktree.LoadBlockIndexGuts(consensus_params, [this](const uint256& hash, const uint256& hashMainBlock){ return this->InsertBlockIndex(hash, hashMainBlock); }))
        return false;

    boost::this_thread::interruption_point();

    // Calculate nChainWork
    std::vector<std::pair<int, CBlockIndex*> > vSortedByHeight;
    vSortedByHeight.reserve(mapBlockIndex.size());
    for (const std::pair<uint256, CBlockIndex*>& item : mapBlockIndex)
    {
        CBlockIndex* pindex = item.second;
        vSortedByHeight.push_back(std::make_pair(pindex->nHeight, pindex));
    }
    sort(vSortedByHeight.begin(), vSortedByHeight.end());
    for (const std::pair<int, CBlockIndex*>& item : vSortedByHeight)
    {
        CBlockIndex* pindex = item.second;
        pindex->nTimeMax = (pindex->pprev ? std::max(pindex->pprev->nTimeMax, pindex->nTime) : pindex->nTime);
        // We can link the chain of blocks for which we've received transactions at some point.
        // Pruned nodes may have deleted the block.
        if (pindex->nTx > 0) {
            if (pindex->pprev) {
                if (pindex->pprev->nChainTx) {
                    pindex->nChainTx = pindex->pprev->nChainTx + pindex->nTx;
                } else {
                    pindex->nChainTx = 0;
                    mapBlocksUnlinked.insert(std::make_pair(pindex->pprev, pindex));
                }
            } else {
                pindex->nChainTx = pindex->nTx;
            }
        }
        if (!(pindex->nStatus & BLOCK_FAILED_MASK) && pindex->pprev && (pindex->pprev->nStatus & BLOCK_FAILED_MASK)) {
            pindex->nStatus |= BLOCK_FAILED_CHILD;
            setDirtyBlockIndex.insert(pindex);
        }
        if (pindex->IsValid(BLOCK_VALID_TRANSACTIONS) && (pindex->nChainTx || pindex->pprev == nullptr))
            setBlockIndexCandidates.insert(pindex);
        if (pindex->nStatus & BLOCK_FAILED_MASK && (!pindexBestInvalid))
            pindexBestInvalid = pindex;
        if (pindex->pprev)
            pindex->BuildSkip();
        if (pindex->IsValid(BLOCK_VALID_TREE) && (pindexBestHeader == nullptr || CBlockIndexWorkComparator()(pindexBestHeader, pindex)))
            pindexBestHeader = pindex;
    }

    return true;
}

bool static LoadBlockIndexDB(const CChainParams& chainparams)
{
    if (!g_chainstate.LoadBlockIndex(chainparams.GetConsensus(), *pblocktree))
        return false;

    // Load block file info
    pblocktree->ReadLastBlockFile(nLastBlockFile);
    vinfoBlockFile.resize(nLastBlockFile + 1);
    LogPrintf("%s: last block file = %i\n", __func__, nLastBlockFile);
    for (int nFile = 0; nFile <= nLastBlockFile; nFile++) {
        pblocktree->ReadBlockFileInfo(nFile, vinfoBlockFile[nFile]);
    }
    LogPrintf("%s: last block file info: %s\n", __func__, vinfoBlockFile[nLastBlockFile].ToString());
    for (int nFile = nLastBlockFile + 1; true; nFile++) {
        CBlockFileInfo info;
        if (pblocktree->ReadBlockFileInfo(nFile, info)) {
            vinfoBlockFile.push_back(info);
        } else {
            break;
        }
    }

    // Check presence of blk files
    LogPrintf("Checking all blk files are present...\n");
    std::set<int> setBlkDataFiles;
    for (const std::pair<uint256, CBlockIndex*>& item : mapBlockIndex)
    {
        CBlockIndex* pindex = item.second;
        if (pindex->nStatus & BLOCK_HAVE_DATA) {
            setBlkDataFiles.insert(pindex->nFile);
        }
    }
    for (std::set<int>::iterator it = setBlkDataFiles.begin(); it != setBlkDataFiles.end(); it++)
    {
        CDiskBlockPos pos(*it, 0);
        if (CAutoFile(OpenBlockFile(pos, true), SER_DISK, CLIENT_VERSION).IsNull()) {
            return false;
        }
    }

    // Check whether we have ever pruned block & undo files
    pblocktree->ReadFlag("prunedblockfiles", fHavePruned);
    if (fHavePruned)
        LogPrintf("LoadBlockIndexDB(): Block files have previously been pruned\n");

    // Check whether we need to continue reindexing
    bool fReindexing = false;
    pblocktree->ReadReindexing(fReindexing);
    if(fReindexing) fReindex = true;

    // Check whether we have a transaction index
    pblocktree->ReadFlag("txindex", fTxIndex);
    LogPrintf("%s: transaction index %s\n", __func__, fTxIndex ? "enabled" : "disabled");

    return true;
}

bool LoadChainTip(const CChainParams& chainparams)
{
    if (chainActive.Tip() && chainActive.Tip()->GetBlockHash() == pcoinsTip->GetBestBlock()) return true;

    if (pcoinsTip->GetBestBlock().IsNull() && mapBlockIndex.size() == 1) {
        // In case we just added the genesis block, connect it now, so
        // that we always have a chainActive.Tip() when we return.
        LogPrintf("%s: Connecting genesis block...\n", __func__);
        CValidationState state;
        if (!ActivateBestChain(state, chainparams)) {
            return false;
        }
    }

    // Load pointer to end of best chain
    BlockMap::iterator it = mapBlockIndex.find(pcoinsTip->GetBestBlock());
    if (it == mapBlockIndex.end())
        return false;
    chainActive.SetTip(it->second);

    g_chainstate.PruneBlockIndexCandidates();

    LogPrintf("Loaded best chain: hashBestChain=%s height=%d date=%s progress=%f\n",
        chainActive.Tip()->GetBlockHash().ToString(), chainActive.Height(),
        DateTimeStrFormat("%Y-%m-%d %H:%M:%S", chainActive.Tip()->GetBlockTime()),
        GuessVerificationProgress(chainparams.TxData(), chainActive.Tip()));
    return true;
}

CVerifyDB::CVerifyDB()
{
    uiInterface.ShowProgress(_("Verifying blocks..."), 0, false);
}

CVerifyDB::~CVerifyDB()
{
    uiInterface.ShowProgress("", 100, false);
}

bool CVerifyDB::VerifyDB(const CChainParams& chainparams, CCoinsView *coinsview, int nCheckLevel, int nCheckDepth)
{
    LOCK(cs_main);
    if (chainActive.Tip() == nullptr || chainActive.Tip()->pprev == nullptr)
        return true;

    // Verify blocks in the best chain
    if (nCheckDepth <= 0 || nCheckDepth > chainActive.Height())
        nCheckDepth = chainActive.Height();
    nCheckLevel = std::max(0, std::min(4, nCheckLevel));
    LogPrintf("Verifying last %i blocks at level %i\n", nCheckDepth, nCheckLevel);
    CCoinsViewCache coins(coinsview);
    CBlockIndex* pindexState = chainActive.Tip();
    CBlockIndex* pindexFailure = nullptr;
    int nGoodTransactions = 0;
    CValidationState state;
    int reportDone = 0;
    LogPrintf("[0%%]...");
    for (CBlockIndex* pindex = chainActive.Tip(); pindex && pindex->pprev; pindex = pindex->pprev)
    {
        boost::this_thread::interruption_point();
        int percentageDone = std::max(1, std::min(99, (int)(((double)(chainActive.Height() - pindex->nHeight)) / (double)nCheckDepth * (nCheckLevel >= 4 ? 50 : 100))));
        if (reportDone < percentageDone/10) {
            // report every 10% step
            LogPrintf("[%d%%]...", percentageDone);
            reportDone = percentageDone/10;
        }
        uiInterface.ShowProgress(_("Verifying blocks..."), percentageDone, false);
        if (pindex->nHeight < chainActive.Height()-nCheckDepth)
            break;
        if (fPruneMode && !(pindex->nStatus & BLOCK_HAVE_DATA)) {
            // If pruning, only go back as far as we have data.
            LogPrintf("VerifyDB(): block verification stopping at height %d (pruning, no data)\n", pindex->nHeight);
            break;
        }
        CBlock block;
        // check level 0: read from disk
        if (!ReadBlockFromDisk(block, pindex, chainparams.GetConsensus()))
            return error("VerifyDB(): *** ReadBlockFromDisk failed at %d, hash=%s", pindex->nHeight, pindex->GetBlockHash().ToString());
        // check level 1: verify block validity
        if (nCheckLevel >= 1 && !CheckBlock(block, state, chainparams.GetConsensus(),
                    true /* fCheckMerkleRoot */, false /* fCheckBMM */))
            return error("%s: *** found bad block at %d, hash=%s (%s)\n", __func__,
                         pindex->nHeight, pindex->GetBlockHash().ToString(), FormatStateMessage(state));
        // check level 2: verify undo validity
        if (nCheckLevel >= 2 && pindex) {
            CBlockUndo undo;
            if (!pindex->GetUndoPos().IsNull()) {
                if (!UndoReadFromDisk(undo, pindex)) {
                    return error("VerifyDB(): *** found bad undo data at %d, hash=%s\n", pindex->nHeight, pindex->GetBlockHash().ToString());
                }
            }
        }
        // check level 3: check for inconsistencies during memory-only disconnect of tip blocks
        if (nCheckLevel >= 3 && pindex == pindexState && (coins.DynamicMemoryUsage() + pcoinsTip->DynamicMemoryUsage()) <= nCoinCacheUsage) {
            assert(coins.GetBestBlock() == pindex->GetBlockHash());
            // fSideDB=false: this is a throwaway-view verification pass - the
            // side-DB undo writes would hit the REAL side DBs and roll them
            // back on every restart without ever reconnecting.
            DisconnectResult res = g_chainstate.DisconnectBlock(block, pindex, coins, false /* fSideDB */);
            if (res == DISCONNECT_FAILED) {
                return error("VerifyDB(): *** irrecoverable inconsistency in block data at %d, hash=%s", pindex->nHeight, pindex->GetBlockHash().ToString());
            }
            pindexState = pindex->pprev;
            if (res == DISCONNECT_UNCLEAN) {
                nGoodTransactions = 0;
                pindexFailure = pindex;
            } else {
                nGoodTransactions += block.vtx.size();
            }
        }
        if (ShutdownRequested())
            return true;
    }
    if (pindexFailure)
        return error("VerifyDB(): *** coin database inconsistencies found (last %i blocks, %i good transactions before that)\n", chainActive.Height() - pindexFailure->nHeight + 1, nGoodTransactions);

    // check level 4: try reconnecting blocks
    if (nCheckLevel >= 4) {
        CBlockIndex *pindex = pindexState;
        while (pindex != chainActive.Tip()) {
            boost::this_thread::interruption_point();
            uiInterface.ShowProgress(_("Verifying blocks..."), std::max(1, std::min(99, 100 - (int)(((double)(chainActive.Height() - pindex->nHeight)) / (double)nCheckDepth * 50))), false);
            pindex = chainActive.Next(pindex);
            CBlock block;
            if (!ReadBlockFromDisk(block, pindex, chainparams.GetConsensus()))
                return error("VerifyDB(): *** ReadBlockFromDisk failed at %d, hash=%s", pindex->nHeight, pindex->GetBlockHash().ToString());
            if (!g_chainstate.ConnectBlock(block, state, pindex, coins,
                        chainparams, false /* fJustCheck */, false /* fCheckBMM */, nullptr /* connectTrace */,
                        false /* fSideDB */))
                return error("VerifyDB(): *** found unconnectable block at %d, hash=%s.\n Error: %s\n", pindex->nHeight, pindex->GetBlockHash().ToString(), FormatStateMessage(state));
        }
    }

    LogPrintf("[DONE].\n");
    LogPrintf("No coin database inconsistencies in last %i blocks (%i transactions)\n", chainActive.Height() - pindexState->nHeight, nGoodTransactions);

    return true;
}

/** Apply the effects of a block on the utxo cache, ignoring that it may already have been applied. */
bool CChainState::RollforwardBlock(const CBlockIndex* pindex, CCoinsViewCache& inputs, const CChainParams& params)
{
    // TODO: merge with ConnectBlock
    CBlock block;
    if (!ReadBlockFromDisk(block, pindex, params.GetConsensus())) {
        return error("ReplayBlock(): ReadBlockFromDisk failed at %d, hash=%s", pindex->nHeight, pindex->GetBlockHash().ToString());
    }
    CBlockUndo blockundo;
    if (!UndoReadFromDisk(blockundo, pindex) || blockundo.vtxundo.size() + 1 != block.vtx.size()) {
        return error("ReplayBlock(): no usable undo data at %d, hash=%s (-reindex)", pindex->nHeight, pindex->GetBlockHash().ToString());
    }
    size_t nTxUndo = 0;

    for (const CTransactionRef& tx : block.vtx) {
        // The coinbase spends nothing but its outputs (the reward, deposit and
        // refund payouts) must come back too, or an interrupted flush would
        // lose them on the replaying node (upstream 0.16 adds them).
        if (tx->IsCoinBase()) {
            AddCoins(inputs, *tx, pindex->nHeight, AssetTags(), 0, 0, true);
            continue;
        }

        // Asset colour: from the block's UNDO
        // data, never the live view. The rev file is on disk before the
        // chainstate flush, and a partial flush may already have erased the
        // inputs here, which would replay their outputs as plain ECX. Same
        // rule as ConnectBlock (ComputeAssetTags), so connect == rollforward.
        const CTxUndo& txundo = blockundo.vtxundo[nTxUndo++];
        AssetTags assetTags;
        {
            std::vector<const Coin*> vSpent;
            for (const Coin& c : txundo.vprevout)
                vSpent.push_back(&c);
            std::string strReason;
            if (!ComputeAssetTags(*tx, vSpent, assetTags, strReason))
                return error("ReplayBlock(): %s at %d breaks an asset rule (%s)", tx->GetHash().ToString(), pindex->nHeight, strReason);
        }
        for (size_t x = 0; x < tx->vin.size(); x++)
            inputs.SpendCoin(tx->vin[x].prevout);

        // Re-tag bill title / escrow and house escrow outputs. BillDB and HouseDB are written synchronously per
        // block in ConnectBlock, so they are already current here (only the coins DB lags): the dense id comes from
        // the op table's tagId, the same call as ConnectBlock's replay arm.
        uint32_t nBillID = 0;
        if (tx->nVersion == TRANSACTION_BILL_VERSION)
            nBillID = OpReplayTagID(*tx, ReplayBillIDByHash, ReplayHouseIDByHash);
        uint32_t nHouseID = 0;
        if (tx->nVersion == TRANSACTION_HOUSE_VERSION)
            nHouseID = OpReplayTagID(*tx, ReplayBillIDByHash, ReplayHouseIDByHash);

        // Pass check = true as every addition may be an overwrite.
        AddCoins(inputs, *tx, pindex->nHeight, assetTags, nBillID, nHouseID, true);
    }
    return true;
}

bool CChainState::ReplayBlocks(const CChainParams& params, CCoinsView* view, bool* pfDamaged)
{
    // The replay's owner of damaged reads: the body stops before its flush; on any exit, damage refuses the start.
    DamageScope scope(DamagePath::Replay);
    const bool fOk = ReplayBlocksBody(params, view);
    const bool fDamaged = scope.Damaged();
    if (pfDamaged)
        *pfDamaged = fDamaged;
    if (fDamaged)
        return error("ReplayBlocks(): %s", DamageAdvice());
    return fOk;
}

bool CChainState::ReplayBlocksBody(const CChainParams& params, CCoinsView* view)
{
    LOCK(cs_main);

    CCoinsViewCache cache(view);

    std::vector<uint256> hashHeads = view->GetHeadBlocks();
    if (hashHeads.empty()) return true; // We're already in a consistent state.
    if (hashHeads.size() != 2) return error("ReplayBlocks(): unknown inconsistent state");

    uiInterface.ShowProgress(_("Replaying blocks..."), 0, false);
    LogPrintf("Replaying blocks\n");

    const CBlockIndex* pindexOld = nullptr;  // Old tip during the interrupted flush.
    const CBlockIndex* pindexNew;            // New tip during the interrupted flush.
    const CBlockIndex* pindexFork = nullptr; // Latest block common to both the old and the new tip.

    if (mapBlockIndex.count(hashHeads[0]) == 0) {
        return error("ReplayBlocks(): reorganization to unknown block requested");
    }
    pindexNew = mapBlockIndex[hashHeads[0]];

    if (!hashHeads[1].IsNull()) { // The old tip is allowed to be 0, indicating it's the first flush.
        if (mapBlockIndex.count(hashHeads[1]) == 0) {
            return error("ReplayBlocks(): reorganization from unknown block requested");
        }
        pindexOld = mapBlockIndex[hashHeads[1]];
        pindexFork = LastCommonAncestor(pindexOld, pindexNew);
        assert(pindexFork != nullptr);
    }

    // Every block the rollback undoes must still have its side-DB undo records.
    std::string strUndoWhy;
    if (pindexOld && !SideDBUndoReachable(pindexOld, pindexFork, strUndoWhy))
        return error("ReplayBlocks(): can't roll back the interrupted flush: %s. Restart with -reindex.", strUndoWhy);

    // Rollback along the old branch.
    while (pindexOld != pindexFork) {
        if (pindexOld->nHeight > 0) { // Never disconnect the genesis block.
            CBlock block;
            if (!ReadBlockFromDisk(block, pindexOld, params.GetConsensus())) {
                return error("RollbackBlock(): ReadBlockFromDisk() failed at %d, hash=%s", pindexOld->nHeight, pindexOld->GetBlockHash().ToString());
            }
            LogPrintf("Rolling back %s (%i)\n", pindexOld->GetBlockHash().ToString(), pindexOld->nHeight);
            DisconnectResult res = DisconnectBlock(block, pindexOld, cache);
            if (res == DISCONNECT_FAILED) {
                return error("RollbackBlock(): DisconnectBlock failed at %d, hash=%s", pindexOld->nHeight, pindexOld->GetBlockHash().ToString());
            }
            if (g_fReplayLog)
                ReplayLogSideDBHashes("disc", pindexOld);
            // If DISCONNECT_UNCLEAN is returned, it means a non-existing UTXO was deleted, or an existing UTXO was
            // overwritten. It corresponds to cases where the block-to-be-disconnect never had all its operations
            // applied to the UTXO set. However, as both writing a UTXO and deleting a UTXO are idempotent operations,
            // the result is still a version of the UTXO set with the effects of that block undone.
        }
        pindexOld = pindexOld->pprev;
    }

    // Roll forward from the forking point to the new tip.
    int nForkHeight = pindexFork ? pindexFork->nHeight : 0;
    for (int nHeight = nForkHeight + 1; nHeight <= pindexNew->nHeight; ++nHeight) {
        const CBlockIndex* pindex = pindexNew->GetAncestor(nHeight);
        LogPrintf("Rolling forward %s (%i)\n", pindex->GetBlockHash().ToString(), nHeight);
        if (!RollforwardBlock(pindex, cache, params)) return false;
        if (g_fReplayLog)
            ReplayLogSideDBHashes("roll", pindex);
        TestDamagePoint("replay", nHeight);
    }

    if (DamageScope::PeekDamaged())   // nothing is flushed on a damaged read
        return false;
    cache.SetBestBlock(pindexNew->GetBlockHash());
    cache.Flush();
    uiInterface.ShowProgress("", 100, false);
    return true;
}

bool ReplayBlocks(const CChainParams& params, CCoinsView* view, bool* pfDamaged) {
    return g_chainstate.ReplayBlocks(params, view, pfDamaged);
}

bool CChainState::RewindBlockIndex(const CChainParams& params)
{
    LOCK(cs_main);

    // Note that during -reindex-chainstate we are called with an empty chainActive!

    int nHeight = 1;
    while (nHeight <= chainActive.Height()) {
        if (IsWitnessEnabled(chainActive[nHeight - 1], params.GetConsensus()) && !(chainActive[nHeight]->nStatus & BLOCK_OPT_WITNESS)) {
            break;
        }
        nHeight++;
    }

    // nHeight is now the height of the first insufficiently-validated block, or tipheight + 1
    CValidationState state;
    CBlockIndex* pindex = chainActive.Tip();
    // The side-DB undo records must reach the rewind's fork point.
    if (chainActive.Height() >= nHeight) {
        std::string strUndoWhy;
        if (!SideDBUndoReachable(chainActive.Tip(), chainActive[nHeight - 1], strUndoWhy))
            return error("RewindBlockIndex: %s. Restart with -reindex.", strUndoWhy);
    }
    while (chainActive.Height() >= nHeight) {
        if (fPruneMode && !(chainActive.Tip()->nStatus & BLOCK_HAVE_DATA)) {
            // If pruning, don't try rewinding past the HAVE_DATA point;
            // since older blocks can't be served anyway, there's
            // no need to walk further, and trying to DisconnectTip()
            // will fail (and require a needless reindex/redownload
            // of the blockchain).
            break;
        }
        if (!DisconnectTip(state, params, nullptr)) {
            return error("RewindBlockIndex: unable to disconnect block at height %i", pindex->nHeight);
        }
        // Occasionally flush state to disk.
        if (!FlushStateToDisk(params, state, FLUSH_STATE_PERIODIC))
            return false;
    }

    // Reduce validity flag and have-data flags.
    // We do this after actual disconnecting, otherwise we'll end up writing the lack of data
    // to disk before writing the chainstate, resulting in a failure to continue if interrupted.
    for (const auto& entry : mapBlockIndex) {
        CBlockIndex* pindexIter = entry.second;

        // Note: If we encounter an insufficiently validated block that
        // is on chainActive, it must be because we are a pruning node, and
        // this block or some successor doesn't HAVE_DATA, so we were unable to
        // rewind all the way.  Blocks remaining on chainActive at this point
        // must not have their validity reduced.
        if (IsWitnessEnabled(pindexIter->pprev, params.GetConsensus()) && !(pindexIter->nStatus & BLOCK_OPT_WITNESS) && !chainActive.Contains(pindexIter)) {
            // Reduce validity
            pindexIter->nStatus = std::min<unsigned int>(pindexIter->nStatus & BLOCK_VALID_MASK, BLOCK_VALID_TREE) | (pindexIter->nStatus & ~BLOCK_VALID_MASK);
            // Remove have-data flags.
            pindexIter->nStatus &= ~(BLOCK_HAVE_DATA | BLOCK_HAVE_UNDO);
            // Remove storage location.
            pindexIter->nFile = 0;
            pindexIter->nDataPos = 0;
            pindexIter->nUndoPos = 0;
            // Remove various other things
            pindexIter->nTx = 0;
            pindexIter->nChainTx = 0;
            pindexIter->nSequenceId = 0;
            // Make sure it gets written.
            setDirtyBlockIndex.insert(pindexIter);
            // Update indexes
            setBlockIndexCandidates.erase(pindexIter);
            std::pair<std::multimap<CBlockIndex*, CBlockIndex*>::iterator, std::multimap<CBlockIndex*, CBlockIndex*>::iterator> ret = mapBlocksUnlinked.equal_range(pindexIter->pprev);
            while (ret.first != ret.second) {
                if (ret.first->second == pindexIter) {
                    mapBlocksUnlinked.erase(ret.first++);
                } else {
                    ++ret.first;
                }
            }
        } else if (pindexIter->IsValid(BLOCK_VALID_TRANSACTIONS) && pindexIter->nChainTx) {
            setBlockIndexCandidates.insert(pindexIter);
        }
    }

    if (chainActive.Tip() != nullptr) {
        // We can't prune block index candidates based on our tip if we have
        // no tip due to chainActive being empty!
        PruneBlockIndexCandidates();

        CheckBlockIndex(params.GetConsensus());
    }

    return true;
}

bool CChainState::FinishInterruptedSideDBDisconnect(const CChainParams& params)
{
    // DisconnectBlock commits each side DB's undo, with its marker, one DB after another, and the chainstate keeps the
    // tip until its later flush. A crash in between restarts with the tip still at B and some side DBs at B-1: "behind
    // with gaps", which otherwise only a -reindex clears. A side DB marker can sit at the tip's parent only that way (a
    // connect writes every side DB before the chainstate can flush past the block), so finish that disconnect:
    // DisconnectBlock undoes the DBs still at the tip and skips the rest by their markers, the coins roll back, and
    // ActivateBestChain reconnects the block (or not, if it was being invalidated: invalidate it again).
    LOCK(cs_main);
    CBlockIndex* pTip = chainActive.Tip();
    if (!pTip || !psidedbroot)
        return true;
    uint256 hashSide;
    if (!GetSharedSideDBMarker(*psidedbroot, hashSide) || hashSide.IsNull() || hashSide == pTip->GetBlockHash())
        return true;
    BlockMap::iterator mi = mapBlockIndex.find(hashSide);
    if (mi == mapBlockIndex.end())
        return true;   // a marker on an unknown block: the next ConnectBlock stops with -reindex (SideDBReplayStatus)
    const CBlockIndex* pSide = mi->second;
    if (pSide->nHeight >= pTip->nHeight && pSide->GetAncestor(pTip->nHeight) == pTip)
        return true;   // ahead on the tip's chain (the coins lagged a connect): the reconnects replay it
    const CBlockIndex* pFork = chainActive.FindFork(pSide);
    if (!pFork)
        return true;   // no common block: the next ConnectBlock stops with -reindex (SideDBReplayStatus)
    const int nBack = pTip->nHeight - pFork->nHeight;
    if (g_nSideDBUndoDepth > 0 && nBack > (int)g_nSideDBUndoDepth)
        return error("FinishInterruptedSideDBDisconnect: the coins (tip %s, height %d) and the side DBs (%s, height %d) "
                     "are %d blocks apart, more than -sidedbundodepth (%u): restart with -reindex",
                     pTip->GetBlockHash().ToString(), pTip->nHeight, hashSide.ToString(), pSide->nHeight, nBack,
                     g_nSideDBUndoDepth);
    LogPrintf("%s: the side DBs are at %s (height %d), the coins at %s (height %d): a disconnect of the tip was "
              "interrupted (or a reorg's). Rolling the coins back %d block(s) to %s; the chain reconnects as it "
              "activates.\n",
              __func__, hashSide.ToString(), pSide->nHeight, pTip->GetBlockHash().ToString(), pTip->nHeight, nBack,
              pFork->GetBlockHash().ToString());
    CValidationState state;
    while (chainActive.Tip() != pFork) {
        const CBlockIndex* pDisconnect = chainActive.Tip();
        if (!DisconnectTip(state, params, nullptr))
            return error("FinishInterruptedSideDBDisconnect: unable to disconnect block %s (%s)",
                         pDisconnect->GetBlockHash().ToString(), FormatStateMessage(state));
    }
    return FlushStateToDisk(params, state, FLUSH_STATE_ALWAYS);
}

bool FinishInterruptedSideDBDisconnect(const CChainParams& params)
{
    return g_chainstate.FinishInterruptedSideDBDisconnect(params);
}


bool RewindBlockIndex(const CChainParams& params) {
    if (!g_chainstate.RewindBlockIndex(params)) {
        return false;
    }

    if (chainActive.Tip() != nullptr) {
        // FlushStateToDisk can possibly read chainActive. Be conservative
        // and skip it here, we're about to -reindex-chainstate anyway, so
        // it'll get called a bunch real soon.
        CValidationState state;
        if (!FlushStateToDisk(params, state, FLUSH_STATE_ALWAYS)) {
            return false;
        }
    }

    return true;
}

void CChainState::UnloadBlockIndex() {
    nBlockSequenceId = 1;
    g_failed_blocks.clear();
    setBlockIndexCandidates.clear();
}

// May NOT be used after any connections are up as much
// of the peer-processing logic assumes a consistent
// block index state
void UnloadBlockIndex()
{
    LOCK(cs_main);
    chainActive.SetTip(nullptr);
    pindexBestInvalid = nullptr;
    pindexBestHeader = nullptr;
    // The fork-warning pointers point into the index freed below; left set,
    // the next CheckForkWarningConditions would read freed memory (unit
    // fixtures).
    pindexBestForkTip = nullptr;
    pindexBestForkBase = nullptr;
    mempool.clear();
    mapBlocksUnlinked.clear();
    vinfoBlockFile.clear();
    nLastBlockFile = 0;
    setDirtyBlockIndex.clear();
    setDirtyFileInfo.clear();
    versionbitscache.Clear();
    for (int b = 0; b < VERSIONBITS_NUM_BITS; b++) {
        warningcache[b].clear();
    }

    for (BlockMap::value_type& entry : mapBlockIndex) {
        delete entry.second;
    }
    mapBlockIndex.clear();
    fHavePruned = false;

    g_chainstate.UnloadBlockIndex();
}

bool LoadBlockIndex(const CChainParams& chainparams)
{
    // Load block index from databases
    bool needs_init = fReindex;
    if (!fReindex) {
        bool ret = LoadBlockIndexDB(chainparams);
        if (!ret) return false;
        needs_init = mapBlockIndex.empty();
    }

    if (needs_init) {
        // Everything here is for *new* reindex/DBs. Thus, though
        // LoadBlockIndexDB may have set fReindex if we shut down
        // mid-reindex previously, we don't check fReindex and
        // instead only check it prior to LoadBlockIndexDB to set
        // needs_init.

        LogPrintf("Initializing databases...\n");
        // Use the provided setting for -txindex in the new database
        fTxIndex = gArgs.GetBoolArg("-txindex", DEFAULT_TXINDEX);
        pblocktree->WriteFlag("txindex", fTxIndex);
        pblocktree->WriteFlag("sidechain", fSidechainIndex);
    }

    // Stamp the undo record format. Also on a RESUMED reindex - fReindex set
    // from the on-disk flag with the block index already partly rebuilt, so
    // needs_init is false - because the rev*.dat this run is producing ARE
    // current-format, and without the stamp the startup gate would abort a
    // resumable reindex and demand yet another one.
    if (needs_init || fReindex) {
        // The layout stamp first: only a fresh datadir or a full -reindex writes it (init.cpp's gate), and a format
        // marker without one is refused there as an older build's
        pblocktree->WriteDiskLayoutStamp(nDiskLayoutStamp);
        pblocktree->WriteDiskFormatVersion(nDiskFormatVersion);
    }

    return true;
}

bool CChainState::LoadGenesisBlock(const CChainParams& chainparams)
{
    LOCK(cs_main);

    // Check whether we're already initialized by checking for genesis in
    // mapBlockIndex. Note that we can't use chainActive here, since it is
    // set based on the coins db, not the block index db, which is the only
    // thing loaded at this point.
    if (mapBlockIndex.count(chainparams.GenesisBlock().GetHash()))
        return true;

    try {
        CBlock &block = const_cast<CBlock&>(chainparams.GenesisBlock());
        CDiskBlockPos blockPos = SaveBlockToDisk(block, 0, chainparams, nullptr);
        if (blockPos.IsNull())
            return error("%s: writing genesis block to disk failed", __func__);
        CBlockIndex *pindex = AddToBlockIndex(block);
        CValidationState state;
        if (!ReceivedBlockTransactions(block, state, pindex, blockPos, chainparams.GetConsensus()))
            return error("%s: genesis block not accepted", __func__);
    } catch (const std::runtime_error& e) {
        return error("%s: failed to write genesis block: %s", __func__, e.what());
    }

    return true;
}

bool LoadGenesisBlock(const CChainParams& chainparams)
{
    return g_chainstate.LoadGenesisBlock(chainparams);
}

/** CR1-10: a block the import could not process (a state.Error, not a refusal) stops the node, so the import is not
 *  declared finished with the chain cut short: ThreadImport keeps the reindex flag on a shutdown request, and the next
 *  start continues the import. Before, only a top-level bmm-unknown stopped it; any other error, and every error of an
 *  out-of-order child, dropped the block (and the child's subtree) and read on. */
static void StopImportAt(const uint256& hash, const CValidationState& state, bool fReindexFile)
{
    if (ShutdownRequested())
        return;   // the error's own AbortNode (a disk write) already stopped the node: one message, not two
    // A -reindex keeps its flag and bootstrap.dat its file, so both carry on by themselves; a -loadblock file needs
    // the same -loadblock again (security 12-04 nit)
    const std::string strResume = fReindexFile ?
        "the import carries on by itself (no -reindex needed)" :
        "bootstrap.dat is imported again by itself; a -loadblock file needs the same -loadblock again";
    if (IsL1WaitReason(state.GetRejectReason()))
        AbortNode("The L1 (enforcer) did not answer during the block import: " + state.GetRejectReason() +
                  ". Start the node again once it answers: " + strResume + ".");
    else
        AbortNode(strprintf("The block import could not process block %s: %s. Start the node again: %s.",
                            hash.ToString(), FormatStateMessage(state), strResume));
}

bool LoadExternalBlockFile(const CChainParams& chainparams, FILE* fileIn, CDiskBlockPos *dbp)
{
    // Map of disk positions for blocks with unknown parent (only used for reindex)
    static std::multimap<uint256, CDiskBlockPos> mapBlocksUnknownParent;
    int64_t nStart = GetTimeMillis();

    int nLoaded = 0;
    struct ImportReaderScope {   // CR1-8 (g_fImportReaderThread)
        ImportReaderScope() { g_fImportReaderThread = true; }
        ~ImportReaderScope() { g_fImportReaderThread = false; }
    } importReaderScope;
    bool fStopImport = false;   // CR1-10: an out-of-order child the import couldn't process stops the file (StopImportAt)
    try {
        // This takes over fileIn and calls fclose() on it in the CBufferedFile destructor
        CBufferedFile blkdat(fileIn, 2*MAX_BLOCK_SERIALIZED_SIZE, MAX_BLOCK_SERIALIZED_SIZE+8, SER_DISK, CLIENT_VERSION);
        uint64_t nRewind = blkdat.GetPos();
        while (!blkdat.eof()) {
            boost::this_thread::interruption_point();

            blkdat.SetPos(nRewind);
            nRewind++; // start one byte further next time, in case of failure
            blkdat.SetLimit(); // remove former limit
            unsigned int nSize = 0;
            try {
                // locate a header
                unsigned char buf[CMessageHeader::MESSAGE_START_SIZE];
                blkdat.FindByte(chainparams.MessageStart()[0]);
                nRewind = blkdat.GetPos()+1;
                blkdat >> FLATDATA(buf);
                if (memcmp(buf, chainparams.MessageStart(), CMessageHeader::MESSAGE_START_SIZE))
                    continue;
                // read size
                blkdat >> nSize;
                if (nSize < 80 || nSize > MAX_BLOCK_SERIALIZED_SIZE)
                    continue;
            } catch (const std::exception&) {
                // no valid block header found; don't complain
                break;
            }
            try {
                // read block
                uint64_t nBlockPos = blkdat.GetPos();
                if (dbp)
                    dbp->nPos = nBlockPos;
                blkdat.SetLimit(nBlockPos + nSize);
                blkdat.SetPos(nBlockPos);
                std::shared_ptr<CBlock> pblock = std::make_shared<CBlock>();
                CBlock& block = *pblock;
                blkdat >> block;
                nRewind = blkdat.GetPos();

                // detect out of order blocks, and store them for later
                uint256 hash = block.GetHash();
                if (hash != chainparams.GetConsensus().hashGenesisBlock && mapBlockIndex.find(block.hashPrevBlock) == mapBlockIndex.end()) {
                    LogPrint(BCLog::REINDEX, "%s: Out of order block %s, parent %s not known\n", __func__, hash.ToString(),
                            block.hashPrevBlock.ToString());
                    if (dbp)
                        mapBlocksUnknownParent.insert(std::make_pair(block.hashPrevBlock, *dbp));
                    continue;
                }

                // process in case the block isn't known yet
                if (mapBlockIndex.count(hash) == 0 || (mapBlockIndex[hash]->nStatus & BLOCK_HAVE_DATA) == 0) {
                    LOCK(cs_main);
                    CValidationState state;
                    if (g_chainstate.AcceptBlock(pblock, state, chainparams, nullptr, true, dbp, nullptr))
                        nLoaded++;
                    else if (state.IsInvalid())
                        // Said out loud: a refused block's descendants wait as out-of-order blocks, so without this
                        // line a -reindex of an older datadir could end at genesis with nothing in the log. One line
                        // per refused block (its descendants are not tried).
                        LogPrintf("%s: block %s refused: %s\n", __func__, hash.ToString(), FormatStateMessage(state));
                    if (state.IsError()) {
                        // The L1 could not answer even after waiting, or the block couldn't be processed. Skipping
                        // the rest of this file would leave the chain short without a word: stop instead; the import
                        // runs again on the next start (CR1-10).
                        StopImportAt(hash, state, dbp != nullptr);
                        break;
                    }
                } else if (hash != chainparams.GetConsensus().hashGenesisBlock && mapBlockIndex[hash]->nHeight % 1000 == 0) {
                    LogPrint(BCLog::REINDEX, "Block Import: already had block %s at height %d\n", hash.ToString(), mapBlockIndex[hash]->nHeight);
                }

                // Activate the genesis block so normal node progress can continue
                if (hash == chainparams.GetConsensus().hashGenesisBlock) {
                    CValidationState state;
                    if (!ActivateBestChain(state, chainparams)) {
                        break;
                    }
                }

                NotifyHeaderTip();

                // Recursively process earlier encountered successors of this block
                std::deque<uint256> queue;
                queue.push_back(hash);
                while (!queue.empty()) {
                    uint256 head = queue.front();
                    queue.pop_front();
                    std::pair<std::multimap<uint256, CDiskBlockPos>::iterator, std::multimap<uint256, CDiskBlockPos>::iterator> range = mapBlocksUnknownParent.equal_range(head);
                    while (range.first != range.second) {
                        std::multimap<uint256, CDiskBlockPos>::iterator it = range.first;
                        std::shared_ptr<CBlock> pblockrecursive = std::make_shared<CBlock>();
                        if (ReadBlockFromDisk(*pblockrecursive, it->second, chainparams.GetConsensus()))
                        {
                            LogPrint(BCLog::REINDEX, "%s: Processing out of order child %s of %s\n", __func__, pblockrecursive->GetHash().ToString(),
                                    head.ToString());
                            LOCK(cs_main);
                            CValidationState stateChild;
                            if (g_chainstate.AcceptBlock(pblockrecursive, stateChild, chainparams, nullptr, true, &it->second, nullptr))
                            {
                                nLoaded++;
                                queue.push_back(pblockrecursive->GetHash());
                            } else if (stateChild.IsInvalid()) {
                                // As at the top level: said out loud (its descendants are not tried)
                                LogPrintf("%s: block %s refused: %s\n", __func__, pblockrecursive->GetHash().ToString(),
                                          FormatStateMessage(stateChild));
                            } else if (stateChild.IsError()) {
                                // CR1-10: as at the top level, stop rather than drop the child and its subtree
                                StopImportAt(pblockrecursive->GetHash(), stateChild, dbp != nullptr);
                                fStopImport = true;
                            }
                        }
                        range.first++;
                        mapBlocksUnknownParent.erase(it);
                        NotifyHeaderTip();
                        if (fStopImport)
                            break;
                    }
                    if (fStopImport)
                        break;
                }
                if (fStopImport)
                    break;
            } catch (const std::exception& e) {
                LogPrintf("%s: Deserialize or I/O error - %s\n", __func__, e.what());
            }
        }
    } catch (const std::runtime_error& e) {
        AbortNode(std::string("System error: ") + e.what());
    }
    if (nLoaded > 0)
        LogPrintf("Loaded %i blocks from external file in %dms\n", nLoaded, GetTimeMillis() - nStart);
    return nLoaded > 0;
}

void CChainState::CheckBlockIndex(const Consensus::Params& consensusParams)
{
    if (!fCheckBlockIndex) {
        return;
    }

    LOCK(cs_main);

    // During a reindex, we read the genesis block and call CheckBlockIndex before ActivateBestChain,
    // so we have the genesis block in mapBlockIndex but no active chain.  (A few of the tests when
    // iterating the block tree require that chainActive has been initialized.)
    if (chainActive.Height() < 0) {
        assert(mapBlockIndex.size() <= 1);
        return;
    }

    // Build forward-pointing map of the entire block tree.
    std::multimap<CBlockIndex*,CBlockIndex*> forward;
    for (auto& entry : mapBlockIndex) {
        forward.insert(std::make_pair(entry.second->pprev, entry.second));
    }

    assert(forward.size() == mapBlockIndex.size());

    std::pair<std::multimap<CBlockIndex*,CBlockIndex*>::iterator,std::multimap<CBlockIndex*,CBlockIndex*>::iterator> rangeGenesis = forward.equal_range(nullptr);
    CBlockIndex *pindex = rangeGenesis.first->second;
    rangeGenesis.first++;
    assert(rangeGenesis.first == rangeGenesis.second); // There is only one index entry with parent nullptr.

    // Iterate over the entire block tree, using depth-first search.
    // Along the way, remember whether there are blocks on the path from genesis
    // block being explored which are the first to have certain properties.
    size_t nNodes = 0;
    int nHeight = 0;
    CBlockIndex* pindexFirstInvalid = nullptr; // Oldest ancestor of pindex which is invalid.
    CBlockIndex* pindexFirstMissing = nullptr; // Oldest ancestor of pindex which does not have BLOCK_HAVE_DATA.
    CBlockIndex* pindexFirstNeverProcessed = nullptr; // Oldest ancestor of pindex for which nTx == 0.
    CBlockIndex* pindexFirstNotTreeValid = nullptr; // Oldest ancestor of pindex which does not have BLOCK_VALID_TREE (regardless of being valid or not).
    CBlockIndex* pindexFirstNotTransactionsValid = nullptr; // Oldest ancestor of pindex which does not have BLOCK_VALID_TRANSACTIONS (regardless of being valid or not).
    CBlockIndex* pindexFirstNotChainValid = nullptr; // Oldest ancestor of pindex which does not have BLOCK_VALID_CHAIN (regardless of being valid or not).
    CBlockIndex* pindexFirstNotScriptsValid = nullptr; // Oldest ancestor of pindex which does not have BLOCK_VALID_SCRIPTS (regardless of being valid or not).
    while (pindex != nullptr) {
        nNodes++;
        if (pindexFirstInvalid == nullptr && pindex->nStatus & BLOCK_FAILED_VALID) pindexFirstInvalid = pindex;
        if (pindexFirstMissing == nullptr && !(pindex->nStatus & BLOCK_HAVE_DATA)) pindexFirstMissing = pindex;
        if (pindexFirstNeverProcessed == nullptr && pindex->nTx == 0) pindexFirstNeverProcessed = pindex;
        if (pindex->pprev != nullptr && pindexFirstNotTreeValid == nullptr && (pindex->nStatus & BLOCK_VALID_MASK) < BLOCK_VALID_TREE) pindexFirstNotTreeValid = pindex;
        if (pindex->pprev != nullptr && pindexFirstNotTransactionsValid == nullptr && (pindex->nStatus & BLOCK_VALID_MASK) < BLOCK_VALID_TRANSACTIONS) pindexFirstNotTransactionsValid = pindex;
        if (pindex->pprev != nullptr && pindexFirstNotChainValid == nullptr && (pindex->nStatus & BLOCK_VALID_MASK) < BLOCK_VALID_CHAIN) pindexFirstNotChainValid = pindex;
        if (pindex->pprev != nullptr && pindexFirstNotScriptsValid == nullptr && (pindex->nStatus & BLOCK_VALID_MASK) < BLOCK_VALID_SCRIPTS) pindexFirstNotScriptsValid = pindex;

        // Begin: actual consistency checks.
        if (pindex->pprev == nullptr) {
            // Genesis block checks.
            assert(pindex->GetBlockHash() == consensusParams.hashGenesisBlock); // Genesis block's hash must match.
            assert(pindex == chainActive.Genesis()); // The current active chain's genesis block must be this block.
        }
        if (pindex->nChainTx == 0) assert(pindex->nSequenceId <= 0);  // nSequenceId can't be set positive for blocks that aren't linked (negative is used for preciousblock)
        // VALID_TRANSACTIONS is equivalent to nTx > 0 for all nodes (whether or not pruning has occurred).
        // HAVE_DATA is only equivalent to nTx > 0 (or VALID_TRANSACTIONS) if no pruning has occurred.
        if (!fHavePruned) {
            // If we've never pruned, then HAVE_DATA should be equivalent to nTx > 0
            assert(!(pindex->nStatus & BLOCK_HAVE_DATA) == (pindex->nTx == 0));
            assert(pindexFirstMissing == pindexFirstNeverProcessed);
        } else {
            // If we have pruned, then we can only say that HAVE_DATA implies nTx > 0
            if (pindex->nStatus & BLOCK_HAVE_DATA) assert(pindex->nTx > 0);
        }
        if (pindex->nStatus & BLOCK_HAVE_UNDO) assert(pindex->nStatus & BLOCK_HAVE_DATA);
        assert(((pindex->nStatus & BLOCK_VALID_MASK) >= BLOCK_VALID_TRANSACTIONS) == (pindex->nTx > 0)); // This is pruning-independent.
        // All parents having had data (at some point) is equivalent to all parents being VALID_TRANSACTIONS, which is equivalent to nChainTx being set.
        assert((pindexFirstNeverProcessed != nullptr) == (pindex->nChainTx == 0)); // nChainTx != 0 is used to signal that all parent blocks have been processed (but may have been pruned).
        assert((pindexFirstNotTransactionsValid != nullptr) == (pindex->nChainTx == 0));
        assert(pindex->nHeight == nHeight); // nHeight must be consistent.
        assert(nHeight < 2 || (pindex->pskip && (pindex->pskip->nHeight < nHeight))); // The pskip pointer must point back for all but the first 2 blocks.
        assert(pindexFirstNotTreeValid == nullptr); // All mapBlockIndex entries must at least be TREE valid
        if ((pindex->nStatus & BLOCK_VALID_MASK) >= BLOCK_VALID_TREE) assert(pindexFirstNotTreeValid == nullptr); // TREE valid implies all parents are TREE valid
        if ((pindex->nStatus & BLOCK_VALID_MASK) >= BLOCK_VALID_CHAIN) assert(pindexFirstNotChainValid == nullptr); // CHAIN valid implies all parents are CHAIN valid
        if ((pindex->nStatus & BLOCK_VALID_MASK) >= BLOCK_VALID_SCRIPTS) assert(pindexFirstNotScriptsValid == nullptr); // SCRIPTS valid implies all parents are SCRIPTS valid
        if (pindexFirstInvalid == nullptr) {
            // Checks for not-invalid blocks.
            assert((pindex->nStatus & BLOCK_FAILED_MASK) == 0); // The failed mask cannot be set for blocks without invalid parents.
        }
        if (!CBlockIndexWorkComparator()(pindex, chainActive.Tip()) && pindexFirstNeverProcessed == nullptr) {
            if (pindexFirstInvalid == nullptr) {
                // If this block sorts at least as good as the current tip and
                // is valid and we have all data for its parents, it must be in
                // setBlockIndexCandidates.  chainActive.Tip() must also be there
                // even if some data has been pruned.
                if (pindexFirstMissing == nullptr || pindex == chainActive.Tip()) {
                    assert(setBlockIndexCandidates.count(pindex));
                }
                // If some parent is missing, then it could be that this block was in
                // setBlockIndexCandidates but had to be removed because of the missing data.
                // In this case it must be in mapBlocksUnlinked -- see test below.
            }
        } else { // If this block sorts worse than the current tip or some ancestor's block has never been seen, it cannot be in setBlockIndexCandidates.
            assert(setBlockIndexCandidates.count(pindex) == 0);
        }
        // Check whether this block is in mapBlocksUnlinked.
        std::pair<std::multimap<CBlockIndex*,CBlockIndex*>::iterator,std::multimap<CBlockIndex*,CBlockIndex*>::iterator> rangeUnlinked = mapBlocksUnlinked.equal_range(pindex->pprev);
        bool foundInUnlinked = false;
        while (rangeUnlinked.first != rangeUnlinked.second) {
            assert(rangeUnlinked.first->first == pindex->pprev);
            if (rangeUnlinked.first->second == pindex) {
                foundInUnlinked = true;
                break;
            }
            rangeUnlinked.first++;
        }
        if (pindex->pprev && (pindex->nStatus & BLOCK_HAVE_DATA) && pindexFirstNeverProcessed != nullptr && pindexFirstInvalid == nullptr) {
            // If this block has block data available, some parent was never received, and has no invalid parents, it must be in mapBlocksUnlinked.
            assert(foundInUnlinked);
        }
        if (!(pindex->nStatus & BLOCK_HAVE_DATA)) assert(!foundInUnlinked); // Can't be in mapBlocksUnlinked if we don't HAVE_DATA
        if (pindexFirstMissing == nullptr) assert(!foundInUnlinked); // We aren't missing data for any parent -- cannot be in mapBlocksUnlinked.
        if (pindex->pprev && (pindex->nStatus & BLOCK_HAVE_DATA) && pindexFirstNeverProcessed == nullptr && pindexFirstMissing != nullptr) {
            // We HAVE_DATA for this block, have received data for all parents at some point, but we're currently missing data for some parent.
            assert(fHavePruned); // We must have pruned.
            // This block may have entered mapBlocksUnlinked if:
            //  - it has a descendant that at some point had more work than the
            //    tip, and
            //  - we tried switching to that descendant but were missing
            //    data for some intermediate block between chainActive and the
            //    tip.
            // So if this block is itself better than chainActive.Tip() and it wasn't in
            // setBlockIndexCandidates, then it must be in mapBlocksUnlinked.
            if (!CBlockIndexWorkComparator()(pindex, chainActive.Tip()) && setBlockIndexCandidates.count(pindex) == 0) {
                if (pindexFirstInvalid == nullptr) {
                    assert(foundInUnlinked);
                }
            }
        }
        // assert(pindex->GetBlockHash() == pindex->GetBlockHeader().GetHash()); // Perhaps too slow
        // End: actual consistency checks.

        // Try descending into the first subnode.
        std::pair<std::multimap<CBlockIndex*,CBlockIndex*>::iterator,std::multimap<CBlockIndex*,CBlockIndex*>::iterator> range = forward.equal_range(pindex);
        if (range.first != range.second) {
            // A subnode was found.
            pindex = range.first->second;
            nHeight++;
            continue;
        }
        // This is a leaf node.
        // Move upwards until we reach a node of which we have not yet visited the last child.
        while (pindex) {
            // We are going to either move to a parent or a sibling of pindex.
            // If pindex was the first with a certain property, unset the corresponding variable.
            if (pindex == pindexFirstInvalid) pindexFirstInvalid = nullptr;
            if (pindex == pindexFirstMissing) pindexFirstMissing = nullptr;
            if (pindex == pindexFirstNeverProcessed) pindexFirstNeverProcessed = nullptr;
            if (pindex == pindexFirstNotTreeValid) pindexFirstNotTreeValid = nullptr;
            if (pindex == pindexFirstNotTransactionsValid) pindexFirstNotTransactionsValid = nullptr;
            if (pindex == pindexFirstNotChainValid) pindexFirstNotChainValid = nullptr;
            if (pindex == pindexFirstNotScriptsValid) pindexFirstNotScriptsValid = nullptr;
            // Find our parent.
            CBlockIndex* pindexPar = pindex->pprev;
            // Find which child we just visited.
            std::pair<std::multimap<CBlockIndex*,CBlockIndex*>::iterator,std::multimap<CBlockIndex*,CBlockIndex*>::iterator> rangePar = forward.equal_range(pindexPar);
            while (rangePar.first->second != pindex) {
                assert(rangePar.first != rangePar.second); // Our parent must have at least the node we're coming from as child.
                rangePar.first++;
            }
            // Proceed to the next one.
            rangePar.first++;
            if (rangePar.first != rangePar.second) {
                // Move to the sibling.
                pindex = rangePar.first->second;
                break;
            } else {
                // Move up further.
                pindex = pindexPar;
                nHeight--;
                continue;
            }
        }
    }

    // Check that we actually traversed the entire map.
    assert(nNodes == forward.size());
}

std::string CBlockFileInfo::ToString() const
{
    return strprintf("CBlockFileInfo(blocks=%u, size=%u, heights=%u...%u, time=%s...%s)", nBlocks, nSize, nHeightFirst, nHeightLast, DateTimeStrFormat("%Y-%m-%d", nTimeFirst), DateTimeStrFormat("%Y-%m-%d", nTimeLast));
}

CBlockFileInfo* GetBlockFileInfo(size_t n)
{
    LOCK(cs_LastBlockFile);

    return &vinfoBlockFile.at(n);
}

ThresholdState VersionBitsTipState(const Consensus::Params& params, Consensus::DeploymentPos pos)
{
    LOCK(cs_main);
    return VersionBitsState(chainActive.Tip(), params, pos, versionbitscache);
}

BIP9Stats VersionBitsTipStatistics(const Consensus::Params& params, Consensus::DeploymentPos pos)
{
    LOCK(cs_main);
    return VersionBitsStatistics(chainActive.Tip(), params, pos);
}

int VersionBitsTipStateSinceHeight(const Consensus::Params& params, Consensus::DeploymentPos pos)
{
    LOCK(cs_main);
    return VersionBitsStateSinceHeight(chainActive.Tip(), params, pos, versionbitscache);
}

static const uint64_t MEMPOOL_DUMP_VERSION = 1;

bool LoadMempool(void)
{
    const CChainParams& chainparams = Params();
    int64_t nExpiryTimeout = gArgs.GetArg("-mempoolexpiry", DEFAULT_MEMPOOL_EXPIRY) * 60 * 60;
    FILE* filestr = fsbridge::fopen(GetDataDir() / "mempool.dat", "rb");
    CAutoFile file(filestr, SER_DISK, CLIENT_VERSION);
    if (file.IsNull()) {
        LogPrintf("Failed to open mempool file from disk. Continuing anyway.\n");
        return false;
    }

    int64_t count = 0;
    int64_t expired = 0;
    int64_t failed = 0;
    int64_t already_there = 0;
    int64_t nNow = GetTime();

    try {
        uint64_t version;
        file >> version;
        if (version != MEMPOOL_DUMP_VERSION) {
            return false;
        }
        uint64_t num;
        file >> num;
        while (num--) {
            CTransactionRef tx;
            int64_t nTime;
            int64_t nFeeDelta;
            file >> tx;
            file >> nTime;
            file >> nFeeDelta;

            CAmount amountdelta = nFeeDelta;
            if (amountdelta) {
                mempool.PrioritiseTransaction(tx->GetHash(), amountdelta);
            }
            CValidationState state;
            if (nTime + nExpiryTimeout > nNow) {
                LOCK(cs_main);
                AcceptToMemoryPoolWithTime(chainparams, mempool, state, tx, nullptr /* pfMissingInputs */, nTime,
                                           nullptr /* plTxnReplaced */, false /* bypass_limits */, 0 /* nAbsurdFee */);
                if (state.IsValid()) {
                    ++count;
                } else {
                    // mempool may contain the transaction already, e.g. from
                    // wallet(s) having loaded it while we were processing
                    // mempool transactions; consider these as valid, instead of
                    // failed, but mark them as 'already there'
                    if (mempool.exists(tx->GetHash())) {
                        ++already_there;
                    } else {
                        ++failed;
                    }
                }
            } else {
                ++expired;
            }
            if (ShutdownRequested())
                return false;
        }
        std::map<uint256, CAmount> mapDeltas;
        file >> mapDeltas;

        for (const auto& i : mapDeltas) {
            mempool.PrioritiseTransaction(i.first, i.second);
        }
    } catch (const std::exception& e) {
        LogPrintf("Failed to deserialize mempool data on disk: %s. Continuing anyway.\n", e.what());
        return false;
    }

    LogPrintf("Imported mempool transactions from disk: %i succeeded, %i failed, %i expired, %i already there\n", count, failed, expired, already_there);
    return true;
}

bool DumpMempool(void)
{
    int64_t start = GetTimeMicros();

    std::map<uint256, CAmount> mapDeltas;
    std::vector<TxMempoolInfo> vinfo;

    {
        LOCK(mempool.cs);
        for (const auto &i : mempool.mapDeltas) {
            mapDeltas[i.first] = i.second;
        }
        vinfo = mempool.infoAll();
    }

    int64_t mid = GetTimeMicros();

    try {
        FILE* filestr = fsbridge::fopen(GetDataDir() / "mempool.dat.new", "wb");
        if (!filestr) {
            return false;
        }

        CAutoFile file(filestr, SER_DISK, CLIENT_VERSION);

        uint64_t version = MEMPOOL_DUMP_VERSION;
        file << version;

        file << (uint64_t)vinfo.size();
        for (const auto& i : vinfo) {
            file << *(i.tx);
            file << (int64_t)i.nTime;
            file << (int64_t)i.nFeeDelta;
            mapDeltas.erase(i.tx->GetHash());
        }

        file << mapDeltas;
        FileCommit(file.Get());
        file.fclose();
        RenameOver(GetDataDir() / "mempool.dat.new", GetDataDir() / "mempool.dat");
        int64_t last = GetTimeMicros();
        LogPrintf("Dumped mempool: %gs to copy, %gs to dump\n", (mid-start)*MICRO, (last-mid)*MICRO);
    } catch (const std::exception& e) {
        LogPrintf("Failed to dump mempool: %s. Continuing anyway.\n", e.what());
        return false;
    }
    return true;
}

void LoadBMMCache()
{
    fs::path path = GetDataDir() / "bmm.dat";
    CAutoFile filein(fsbridge::fopen(path, "rb"), SER_DISK, CLIENT_VERSION);
    if (filein.IsNull()) {
        // Said out loud, so a replay against an empty cache leaves a trace in
        // the log.
        LogPrintf("%s: no bmm.dat; BMM and deposit checks start uncached and ask the mainchain\n", __func__);
        return;
    }

    std::vector<uint256> vHashWithdrawal;
    std::vector<uint256> vHashBMM;
    std::vector<uint256> vDepositTXID;
    bool fBmmBeforeS5X2 = false;
    try {
        int nVersionRequired, nVersionThatWrote;
        filein >> nVersionRequired;
        filein >> nVersionThatWrote;
        // Verified-BMM hashes from a file requiring less than BMM_CACHE_S5X2_MIN_VERSION (written while the bid was
        // the merkle root) are dropped: they prove nothing under BMMCommitment
        fBmmBeforeS5X2 = nVersionRequired < BMM_CACHE_S5X2_MIN_VERSION;
        // LEGACY STAMP. A cache file written without FREEBANK_CACHE_MIN_VERSION
        // says "required 160000" - Bitcoin Core 0.16's number, which this
        // fork's own binaries wrote unconditionally. The nVersionThatWrote
        // field proves that provenance (required=160000 wrote=20500), and the
        // format is the same, so these files are readable and are read:
        // refusing one would throw away a cache the node must then rebuild
        // from the L1.
        const bool fLegacyStamp = (nVersionRequired == 160000 &&
                                   nVersionThatWrote <= CLIENT_VERSION);
        if (nVersionRequired > CLIENT_VERSION && !fLegacyStamp) {
            // NEVER silent: a cache that is not read back changes what the
            // next -reindex or replay sees (with the main-block cache empty,
            // GetMainPrevBlockHash returns null), so the skip must show in the
            // log.
            LogPrintf("%s: SKIPPED - file requires client version %d, this is %d. "
                      "Cache not loaded; it will be rebuilt and rewritten.\n",
                      __func__, nVersionRequired, CLIENT_VERSION);
            return;
        }

        int nWithdrawal = 0;
        filein >> nWithdrawal;
        for (int i = 0; i < nWithdrawal; i++) {
            uint256 hash;
            filein >> hash;
            vHashWithdrawal.push_back(hash);
        }
        int nBMM = 0;
        filein >> nBMM;
        for (int i = 0; i < nBMM; i++) {
            uint256 hash;
            filein >> hash;
            vHashBMM.push_back(hash);
        }
        int nDeposit = 0;
        filein >> nDeposit;
        for (int i = 0; i < nDeposit; i++) {
            uint256 hash;
            filein >> hash;
            vDepositTXID.push_back(hash);
        }
    }
    catch (const std::exception& e) {
        LogPrintf("%s: Error reading BMM cache: %s\n", __func__, e.what());
        return;
    }

    for (const uint256& u : vHashWithdrawal) {
        bmmCache.StoreBroadcastedWithdrawalBundle(u);
    }
    if (fBmmBeforeS5X2 && !vHashBMM.empty()) {
        LogPrintf("%s: dropped %u verified-BMM entries written before the bid committed to the header: "
                  "those blocks are checked again\n", __func__, vHashBMM.size());
        vHashBMM.clear();
    }
    for (const uint256& u : vHashBMM) {
        bmmCache.CacheVerifiedBMM(u);
    }
    for (const uint256& u : vDepositTXID) {
        bmmCache.CacheVerifiedDeposit(u);
    }
    LogPrintf("%s: loaded %u withdrawal-bundle, %u BMM, %u deposit entries\n", __func__,
              vHashWithdrawal.size(), vHashBMM.size(), vDepositTXID.size());
}

void DumpBMMCache()
{
    std::vector<uint256> vHashWithdrawal = bmmCache.GetBroadcastedWithdrawalBundleCache();
    std::vector<uint256> vHashBMM = bmmCache.GetVerifiedBMMCache();
    std::vector<uint256> vDepositTXID = bmmCache.GetVerifiedDepositCache();

    int nWithdrawal = vHashWithdrawal.size();
    int nBMM = vHashBMM.size();
    int nDeposit = vDepositTXID.size();

    fs::path path = GetDataDir() / "bmm.dat.new";
    CAutoFile fileout(fsbridge::fopen(path, "wb"), SER_DISK, CLIENT_VERSION);
    if (fileout.IsNull()) {
        return;
    }

    static_assert(BMM_CACHE_S5X2_MIN_VERSION <= CLIENT_VERSION, "this build must read its own bmm.dat");
    try {
        fileout << BMM_CACHE_S5X2_MIN_VERSION; // minimum client version able to read this (its BMM entries)
        fileout << CLIENT_VERSION; // version that wrote the file

        // Broadcasted Withdrawal Bundle hash cache
        fileout << nWithdrawal; // Number of Withdrawal Bundle hashes in file
        for (const uint256& u : vHashWithdrawal) {
            fileout << u;
        }
        // Verified BMM hash cache
        fileout << nBMM; // Number of Withdrawal Bundle hashes in file
        for (const uint256& u : vHashBMM) {
            fileout << u;
        }

        // Verified deposit txid cache
        fileout << nDeposit; // Number of Withdrawal Bundle hashes in file
        for (const uint256& u : vDepositTXID) {
            fileout << u;
        }

    }
    catch (const std::exception& e) {
        LogPrintf("%s: Error writing BMM cache: %s\n", __func__, e.what());
        return;
    }

    FileCommit(fileout.Get());
    fileout.fclose();
    RenameOver(GetDataDir() / "bmm.dat.new", GetDataDir() / "bmm.dat");

    LogPrintf("%s: Wrote BMM cache.\n", __func__);
}

// The producer's bid blocks across a clean stop (chain work, 12-04). The L1 block after a producer's last refreshbmm
// carries its bid, and the bid block lived only in memory: a daemon stopped cleanly in that L1 block left the block
// unpublished for good, and every node read the dangling commitment. Saved here and loaded at start, the sync thread's
// timer (BMMTimerTick) connects it if the L1 holds its commitment; a stale one is never submitted (the scan submits
// only a block whose commitment the L1 holds, and validation decides as for any block). The tips bid on come with them,
// so a restart in the same L1 block never bids twice on one tip.
void DumpBMMBids()
{
    const fs::path pathFile = GetDataDir() / "bmmbids.dat";
    const std::vector<CBlock> vBlock = bmmCache.GetBMMBlockCache();
    const std::vector<uint256> vPrev = bmmCache.GetPrevBlocksBMMCreated();
    if (vBlock.empty()) {
        boost::system::error_code ec;
        fs::remove(pathFile, ec);
        return;
    }
    const fs::path pathNew = GetDataDir() / "bmmbids.dat.new";
    CAutoFile fileout(fsbridge::fopen(pathNew, "wb"), SER_DISK, CLIENT_VERSION);
    if (fileout.IsNull())
        return;
    try {
        fileout << CLIENT_VERSION << Params().GenesisBlock().GetHash() << vPrev << vBlock;
    } catch (const std::exception& e) {
        LogPrintf("%s: Error writing the bid blocks: %s\n", __func__, e.what());
        return;
    }
    FileCommit(fileout.Get());
    fileout.fclose();
    RenameOver(pathNew, pathFile);
    LogPrintf("%s: Wrote %u bid block(s).\n", __func__, vBlock.size());
}

void LoadBMMBids()
{
    const fs::path pathFile = GetDataDir() / "bmmbids.dat";
    CAutoFile filein(fsbridge::fopen(pathFile, "rb"), SER_DISK, CLIENT_VERSION);
    if (filein.IsNull())
        return;
    int nVersion = 0;
    uint256 hashGenesis;
    std::vector<uint256> vPrev;
    std::vector<CBlock> vBlock;
    try {
        filein >> nVersion >> hashGenesis >> vPrev >> vBlock;
    } catch (const std::exception& e) {
        LogPrintf("%s: Error reading the bid blocks (ignored): %s\n", __func__, e.what());
        vBlock.clear();
    }
    filein.fclose();
    boost::system::error_code ec;
    fs::remove(pathFile, ec);   // loaded once: a later crash never brings these back
    if (hashGenesis != Params().GenesisBlock().GetHash() || vBlock.empty())
        return;
    for (const CBlock& block : vBlock)
        bmmCache.StoreBMMBlock(block);
    for (const uint256& hash : vPrev)
        bmmCache.StorePrevBlockBMMCreated(hash);
    LogPrintf("%s: Loaded %u bid block(s) saved at the last clean stop.\n", __func__, vBlock.size());
}

void LoadMainBlockCache()
{
    fs::path path = GetDataDir() / "mainblockhash.dat";
    CAutoFile filein(fsbridge::fopen(path, "rb"), SER_DISK, CLIENT_VERSION);
    if (filein.IsNull()) {
        // Said out loud, as for bmm.dat: see LoadBMMCache.
        LogPrintf("%s: no mainblockhash.dat; the cache starts empty and is filled from the mainchain\n", __func__);
        return;
    }

    std::vector<uint256> vHash;
    try {
        int nVersionRequired, nVersionThatWrote;
        filein >> nVersionRequired;
        filein >> nVersionThatWrote;
        // LEGACY STAMP. A cache file written without FREEBANK_CACHE_MIN_VERSION
        // says "required 160000" - Bitcoin Core 0.16's number, which this
        // fork's own binaries wrote unconditionally. The nVersionThatWrote
        // field proves that provenance (required=160000 wrote=20500), and the
        // format is the same, so these files are readable and are read:
        // refusing one would throw away a cache the node must then rebuild
        // from the L1.
        const bool fLegacyStamp = (nVersionRequired == 160000 &&
                                   nVersionThatWrote <= CLIENT_VERSION);
        if (nVersionRequired > CLIENT_VERSION && !fLegacyStamp) {
            // NEVER silent: a cache that is not read back changes what the
            // next -reindex or replay sees (with the main-block cache empty,
            // GetMainPrevBlockHash returns null), so the skip must show in the
            // log.
            LogPrintf("%s: SKIPPED - file requires client version %d, this is %d. "
                      "Cache not loaded; it will be rebuilt and rewritten.\n",
                      __func__, nVersionRequired, CLIENT_VERSION);
            return;
        }

        int count = 0;
        filein >> count;
        for (int i = 0; i < count; i++) {
            uint256 hash;
            filein >> hash;
            vHash.push_back(hash);
        }
    }
    catch (const std::exception& e) {
        LogPrintf("%s: Error reading main block cache: %s\n", __func__, e.what());
        return;
    }

    for (const uint256& u : vHash)
        bmmCache.CacheMainBlockHash(u);
    // N is the file's count, so it matches DumpMainBlockCache's "Wrote N" from
    // the stop that wrote it (the integration gates compare the two).
    LogPrintf("%s: loaded %u L1 block hashes (tip %s)\n", __func__, vHash.size(),
              vHash.empty() ? std::string("none") : vHash.back().ToString());
}

void DumpMainBlockCache()
{
    std::vector<uint256> vHash = bmmCache.GetMainBlockHashCache();
    if (vHash.empty())
        return;

    int count = vHash.size();

    fs::path path = GetDataDir() / "mainblockhash.dat.new";
    CAutoFile fileout(fsbridge::fopen(path, "wb"), SER_DISK, CLIENT_VERSION);
    if (fileout.IsNull()) {
        return;
    }

    // A list filled from the pin starts with null placeholders
    const bool fFromPin = vHash.size() > 1 && vHash.front().IsNull();

    try {
        fileout << (fFromPin ? MAIN_BLOCK_CACHE_PIN_MIN_VERSION : FREEBANK_CACHE_MIN_VERSION); // minimum client version able to read this
        fileout << CLIENT_VERSION; // version that wrote the file
        fileout << count; // Number of Withdrawal Bundle hashes in file

        for (const uint256& u : vHash) {
            fileout << u;
        }
    }
    catch (const std::exception& e) {
        LogPrintf("%s: Error writing main block cache: %s\n", __func__, e.what());
        return;
    }

    FileCommit(fileout.Get());
    fileout.fclose();
    RenameOver(GetDataDir() / "mainblockhash.dat.new", GetDataDir() / "mainblockhash.dat");

    LogPrintf("%s: Wrote %u\n", __func__, count);
}

void DumpWithdrawalIDCache()
{
    std::set<uint256> setWithdrawalID = bmmCache.GetCachedWithdrawalID();
    if (setWithdrawalID.empty())
        return;

    int count = setWithdrawalID.size();

    fs::path path = GetDataDir() / "withdrawalid.dat.new";
    CAutoFile fileout(fsbridge::fopen(path, "wb"), SER_DISK, CLIENT_VERSION);
    if (fileout.IsNull()) {
        return;
    }

    try {
        fileout << FREEBANK_CACHE_MIN_VERSION; // minimum client version able to read this
        fileout << CLIENT_VERSION; // version that wrote the file
        fileout << count; // Number of Withdrawal IDs in file

        for (const uint256& u : setWithdrawalID) {
            fileout << u;
        }
    }
    catch (const std::exception& e) {
        LogPrintf("%s: Error writing Withdrawal ID cache: %s\n", __func__, e.what());
        return;
    }

    FileCommit(fileout.Get());
    fileout.fclose();
    RenameOver(GetDataDir() / "withdrawalid.dat.new", GetDataDir() / "withdrawalid.dat");

    LogPrintf("%s: Wrote %u\n", __func__, count);
}

void LoadWithdrawalIDCache()
{
    fs::path path = GetDataDir() / "withdrawalid.dat";
    CAutoFile filein(fsbridge::fopen(path, "rb"), SER_DISK, CLIENT_VERSION);
    if (filein.IsNull()) {
        return;
    }

    std::vector<uint256> vWithdrawalID;
    try {
        int nVersionRequired, nVersionThatWrote;
        filein >> nVersionRequired;
        filein >> nVersionThatWrote;
        // LEGACY STAMP. A cache file written without FREEBANK_CACHE_MIN_VERSION
        // says "required 160000" - Bitcoin Core 0.16's number, which this
        // fork's own binaries wrote unconditionally. The nVersionThatWrote
        // field proves that provenance (required=160000 wrote=20500), and the
        // format is the same, so these files are readable and are read:
        // refusing one would throw away a cache the node must then rebuild
        // from the L1.
        const bool fLegacyStamp = (nVersionRequired == 160000 &&
                                   nVersionThatWrote <= CLIENT_VERSION);
        if (nVersionRequired > CLIENT_VERSION && !fLegacyStamp) {
            // NEVER silent: a cache that is not read back changes what the
            // next -reindex or replay sees (with the main-block cache empty,
            // GetMainPrevBlockHash returns null), so the skip must show in the
            // log.
            LogPrintf("%s: SKIPPED - file requires client version %d, this is %d. "
                      "Cache not loaded; it will be rebuilt and rewritten.\n",
                      __func__, nVersionRequired, CLIENT_VERSION);
            return;
        }

        int count = 0;
        filein >> count;
        for (int i = 0; i < count; i++) {
            uint256 id;
            filein >> id;
            vWithdrawalID.push_back(id);
        }
    }
    catch (const std::exception& e) {
        LogPrintf("%s: Error reading Withdrawal ID cache: %s\n", __func__, e.what());
        return;
    }

    for (const uint256& u : vWithdrawalID)
        bmmCache.CacheWithdrawalID(u);
}

/** Create joined Withdrawal Bundle to be sent to the mainchain */
/** The L1 script a bundle pays for a withdrawal row. User rows: the CONSENSUS-FROZEN decode
 *  (DecodeDestination(fMainchain=true); mainchainaddress.h carriers rely on it, do not change it). Deposit
 *  refunds: MainchainPayoutScriptAnyFamily, because the node itself wrote the row in ConnectBlock and every node must
 *  read it alike, whatever L1 family it probed (MainchainRefundCarrier stores P2PKH with prefix 0). */
CScript WithdrawalPayoutScript(const SidechainWithdrawal& w)
{
    if (IsDepositRefund(w))
        return MainchainPayoutScriptAnyFamily(w.strDestination);
    return GetScriptForDestination(DecodeDestination(w.strDestination, true /* fMainchain */));
}

/** Would a bundle pay this row? The withdrawal poison-row guard's test - no fee or nothing left after
 *  it, a destination the bundle's own decode can't turn into a standard, non-NULL_DATA script, or a dust payout - one
 *  copy for the guard in CreateWithdrawalBundleTx and for creating a deposit refund. */
bool WithdrawalPayoutRefused(const SidechainWithdrawal& w)
{
    if (!(w.amount > w.mainchainFee && w.mainchainFee > 0))
        return true;
    const CScript scriptPayout = WithdrawalPayoutScript(w);
    txnouttype whichType;
    std::string strReasonSkip;
    if (scriptPayout.empty() || !CoreIsStandard(scriptPayout, whichType, strReasonSkip) || whichType == TX_NULL_DATA)
        return true;
    return CoreIsDust(CTxOut(w.amount - w.mainchainFee, scriptPayout), CFeeRate(DUST_RELAY_TX_FEE));
}

/** The one test for "this row is a deposit refund" - the consensus ban on user withdrawals
 *  carrying the sentinel and the bundle builder's classification both use it. */
bool IsDepositRefund(const SidechainWithdrawal& w)
{
    return w.strRefundDestination.compare(0, DEPOSIT_REFUND_TAG.size(), DEPOSIT_REFUND_TAG) == 0;
}

/** D-2026-11-19-1: the refund row for a deposit FreeBank does not
 *  credit, or false for none. A pure function of the deposit record and its place (FreeBank height, index among the
 *  block's deposit records), so ConnectBlock creates it and DisconnectBlock erases the same row.
 *  - Only when GetDepositPayoutOutput pays nothing on FreeBank (that is the frozen split), and never for a
 *    bundle's change return. A return is a record to "D" that credits nothing: CheckDepositWithL1 lets a return
 *    credit only 0 (amtUserPayout == nCredit). A record to "D" that credits something is a real deposit the
 *    enforcer listed, made out to the address "D", and is refunded like any other (PB1-12).
 *  - Paid to (1) the L1 address the depositor named (any family: ParseMainchainAddressAnyFamily), else (2) the deposit
 *    transaction's single other output - exactly one output that is neither the treasury output nor an OP_RETURN;
 *    else no refund. Stored as MainchainRefundCarrier and paid by WithdrawalPayoutScript, neither of which
 *    depends on the L1 family the node probed, so every node writes and pays the same row.
 *  - Its fee is DepositRefundFee(nWaiting) (D-2026-12-30-1), nWaiting being the refunds waiting when it is queued:
 *    those in the unspent index at the parent, counted to DEPOSIT_REFUND_WAITING_COUNTED, and the block's earlier
 *    refunds. It goes to the eCash miners as the row's mainchainFee. Created only if a bundle would pay the row after
 *    that fee (WithdrawalPayoutRefused): a deposit too small to pay it and leave a payable amount gets no row.
 *  - strRefundDestination is the sentinel "refund:<height>:<index>": no refund request can match it, and
 *    its text orders refunds first in, first out. The index must stay below 10^6 for that text order.
 *  - hashBlindTx is a tagged hash of the L1 outpoint, so the row's id never meets a user withdrawal's. */
CAmount DepositRefundFee(uint64_t nWaiting)
{
    return DEPOSIT_REFUND_MAINCHAIN_FEE
        << std::min<uint64_t>(nWaiting / DEPOSIT_REFUND_FEE_STEP, DEPOSIT_REFUND_FEE_MAX_DOUBLINGS);
}

bool MakeDepositRefund(const SidechainDeposit& d, int nHeight, unsigned int nIndex, uint64_t nWaiting,
                       SidechainWithdrawal& refund)
{
    if (d.strDest == SIDECHAIN_WITHDRAWAL_BUNDLE_RETURN_DEST && d.amtUserPayout <= 0)
        return false;   // a bundle's change return
    CTxOut credit;
    if (GetDepositPayoutOutput(d, credit))
        return false;   // credited on FreeBank
    if (d.nBurnIndex >= d.dtx.vout.size() || nHeight < 0 || nIndex >= DEPOSIT_REFUND_MAX_INDEX)
        return false;

    SidechainWithdrawal w;
    w.nSidechain = THIS_SIDECHAIN;
    w.amount = d.amtUserPayout;
    w.mainchainFee = DepositRefundFee(nWaiting);
    w.status = WITHDRAWAL_UNSPENT;
    w.strRefundDestination = strprintf("%s%010d:%06u", DEPOSIT_REFUND_TAG, nHeight, nIndex);
    CHashWriter ss(SER_GETHASH, 0);
    ss << std::string("FreeBank deposit refund") << COutPoint(d.dtx.GetHash(), d.nBurnIndex);
    w.hashBlindTx = ss.GetHash();

    // (1) The depositor's own destination, if it is an L1 address (any family) the bundle can pay
    CScript spkNamed;
    if (ParseMainchainAddressAnyFamily(d.strDest, spkNamed)) {
        w.strDestination = MainchainRefundCarrier(spkNamed);
        if (!w.strDestination.empty() && !WithdrawalPayoutRefused(w)) {
            refund = w;
            return true;
        }
    }

    // (2) The deposit transaction's single other output
    const CScript* pOther = nullptr;
    size_t nOther = 0;
    for (size_t i = 0; i < d.dtx.vout.size(); i++) {
        if (i == d.nBurnIndex)
            continue;
        const CScript& spk = d.dtx.vout[i].scriptPubKey;
        if (!spk.empty() && spk[0] == OP_RETURN)
            continue;
        pOther = &spk;
        nOther++;
    }
    if (nOther != 1)
        return false;
    w.strDestination = MainchainRefundCarrier(*pOther);
    if (w.strDestination.empty())
        return false;
    if (WithdrawalPayoutRefused(w))
        return false;
    refund = w;
    return true;
}

/** Switch-on consensus: a bundle's nLockTime comes from the previous bundle's hash (low 64 bits mod 500,000,000, read
 *  as a height; 0 with no previous bundle). After a fail the retry follows the failed bundle, so it differs (a new
 *  m6id), where the same rows would rebuild a byte-identical bundle that is refused for good (a bundle must be new, and
 *  a held m6id is never proposed again) - and a refund row, which has no owner to refund or re-file it, would wait for
 *  some unrelated withdrawal, on a quiet chain forever. A rebuild of the same bundle on another branch follows the same
 *  previous bundle and reproduces the same m6id (no second payable copy on the L1). The enforcer keeps lock_time in the
 *  M6 and its m6id; the M6's inputs are final, so the L1 ignores it. Replication reads the latest bundle as it was
 *  before the block writes the new one. */
uint32_t WithdrawalBundleLockTime(const uint256& hashPrevBundle)
{
    return hashPrevBundle.IsNull() ? 0 : (uint32_t)(hashPrevBundle.GetUint64(0) % 500000000);
}

/** The largest standard output script a bundle can pay: bare 3-of-3 multisig with uncompressed keys. */
static const size_t LARGEST_STANDARD_SCRIPT_BYTES = 1 + 3 * (1 + 65) + 2;
// D-2026-12-30-1's reserved places always fit: the bundle's fixed part (under 200 bytes) and RESERVED_REFUND_PLACES
// outputs of the largest standard script (value, length, script)
static_assert(CORE_WITNESS_SCALE_FACTOR * (200 + RESERVED_REFUND_PLACES * (8 + 3 + LARGEST_STANDARD_SCRIPT_BYTES)) <=
                  MAX_WITHDRAWAL_BUNDLE_WEIGHT,
              "the reserved refund places must fit in a bundle");

bool CreateWithdrawalBundleTx(int nHeight, CTransactionRef& withdrawalBundleTx, CTransactionRef& withdrawalBundleDataTx, bool fReplicationCheck, bool fCheckUnique, int nL1TracksBundle)
{
    unsigned int nMinWithdrawal = gArgs.GetArg("-minwithdrawal", DEFAULT_MIN_WITHDRAWAL_CREATE_BUNDLE);

    // Load the latest Withdrawal Bundle
    bool fHaveWithdrawalBundles = false;
    uint256 hashLatestWithdrawalBundle;
    SidechainWithdrawalBundle withdrawalBundleLatest;
    psidechaintree->GetLastWithdrawalBundleHash(hashLatestWithdrawalBundle);
    if (psidechaintree->GetWithdrawalBundle(hashLatestWithdrawalBundle, withdrawalBundleLatest)) {
        fHaveWithdrawalBundles = true;
    }

    // If the last Withdrawal Bundle failed - wait Withdrawal_FAIL_WAIT_PERIOD blocks before creating
    // a new one.
    if (fHaveWithdrawalBundles && withdrawalBundleLatest.status == WITHDRAWAL_BUNDLE_FAILED) {
        if (nHeight - withdrawalBundleLatest.nFailHeight < WITHDRAWAL_BUNDLE_FAIL_WAIT_PERIOD) {
            LogPrintf("%s: Not enough blocks since last failed Withdrawal Bundle!\n", __func__);
            return false;
        }
    }

    if (!fReplicationCheck) {
        if (fHaveWithdrawalBundles) {
            if (withdrawalBundleLatest.status == WITHDRAWAL_BUNDLE_CREATED) {
                LogPrintf("%s: Current Withdrawal Bundle for this sidechain still pending!\n", __func__);
                return false;
            }
            // Check for existing Withdrawal Bundle in mainchain SCDB for this sidechain (the template asks before its
            // lock and passes the answer in, MP1-6; -1 asks here)
            bool fTracked = nL1TracksBundle == 1;
            if (nL1TracksBundle < 0) {
                SidechainClient client;
                std::vector<uint256> vHashWithdrawalBundle;
                fTracked = client.ListWithdrawalBundleStatus(vHashWithdrawalBundle);
            }
            if (fTracked) {
                LogPrintf("%s: Mainchain SCDB already tracking Withdrawal Bundle for this sidechain\n", __func__);
                return false;
            }
        }
    }

    // The rows come from the unspent index by class (sidechain.h), each stream in its order and read only as far as the
    // fill takes it. The poison-row guard (from nWithdrawalGuardHeight) is the index's refused class, never read: a
    // row whose payout the mainchain would refuse (undecodable destination, non-standard script, dust) would
    // otherwise fail every bundle, and so block every peg-out until refunded. Below the guard (regtest tests only),
    // every unspent row is read, the refused ones among the user withdrawals by fee.
    const bool fGuard = WithdrawalGuardActive(nHeight, Params().GetConsensus().nWithdrawalGuardHeight);
    if (!fGuard && Params().NetworkIDString() != CBaseChainParams::REGTEST) {
        LogPrintf("%s: ERROR: below the withdrawal guard height off regtest\n", __func__);
        return false;
    }
    std::vector<SidechainWithdrawal> vRefundAll, vUserAll;
    if (!fGuard) {
        for (const SidechainWithdrawal& w : psidechaintree->GetUnspentWithdrawals())
            (IsDepositRefund(w) ? vRefundAll : vUserAll).push_back(w);
        SortWithdrawalByFee(vUserAll);
        std::sort(vRefundAll.begin(), vRefundAll.end(), [](const SidechainWithdrawal& a, const SidechainWithdrawal& b) {
            return a.strRefundDestination < b.strRefundDestination;
        });
    }
    // A source of one class's rows in its order (refunds first in, first out; user withdrawals by mainchain fee, then
    // id), from the nSkip'th, until fn returns false
    typedef std::function<bool(const SidechainWithdrawal&)> RowFn;
    typedef std::function<void(unsigned char, size_t, const RowFn&)> RowSource;
    const auto fnVectorSource = [](const std::vector<SidechainWithdrawal>& vRefund,
                                   const std::vector<SidechainWithdrawal>& vUser) -> RowSource {
        return [&vRefund, &vUser](unsigned char nClass, size_t nSkip, const RowFn& fn) {
            const std::vector<SidechainWithdrawal>& v = nClass == UNSPENT_CLASS_REFUND ? vRefund : vUser;
            for (size_t i = nSkip; i < v.size(); i++)
                if (!fn(v[i]))
                    return;
        };
    };
    const RowSource fnIndexSource = [](unsigned char nClass, size_t nSkip, const RowFn& fn) {
        psidechaintree->ForEachUnspentWithdrawal(nClass, fn, nSkip);
    };

    if (!fReplicationCheck) {   // a template: keys counted, at most nMinWithdrawal, no rows read
        uint64_t nPayable = vRefundAll.size() + vUserAll.size();
        if (fGuard) {
            nPayable = psidechaintree->CountUnspentWithdrawalKeys(UNSPENT_CLASS_REFUND, nMinWithdrawal);
            if (nPayable < nMinWithdrawal)
                nPayable += psidechaintree->CountUnspentWithdrawalKeys(UNSPENT_CLASS_USER, nMinWithdrawal - nPayable);
        }
        if (nPayable == 0 || nPayable < nMinWithdrawal) {
            LogPrintf("%s: Not enough Withdrawal(s) to create Withdrawal Bundle\n", __func__);
            return false;
        }
    }

    // Withdrawal Bundle database object for psidechaintree (sidechain only)
    SidechainWithdrawalBundle withdrawalBundle;
    withdrawalBundle.nSidechain = THIS_SIDECHAIN;

    CMutableTransaction wjtx; // Withdrawal Bundle

    // Bundle wire format is a per-network consensus rule (see CUSFBundleFormat):
    // - legacy: vout[0] = OP_RETURN "D" marker, vout[1] = fee (LE), payouts after
    // - CUSF:   vout[0] = OP_RETURN PUSH8(fee BE), payouts after (BlindedM6)
    const bool fCUSF = UseCUSFBundleFormat();

    CAmount amountMainchainFees = 0;
    if (fCUSF) {
        // Fee output placeholder at vout[0] (final size already; updated later)
        wjtx.vout.push_back(CTxOut(0, EncodeWithdrawalFeesCUSF(0)));
    } else {
        // Add SIDECHAIN_WITHDRAWAL_BUNDLE_RETURN_DEST OP_RETURN output
        wjtx.vout.push_back(CTxOut(0, CScript() << OP_RETURN << ParseHex(HexStr(SIDECHAIN_WITHDRAWAL_BUNDLE_RETURN_DEST))));

        // Add a dummy output for mainchain fee encoding (updated later)
        wjtx.vout.push_back(CTxOut(0, CScript() << OP_RETURN << CScriptNum(1LL << 40)));
    }

    wjtx.nVersion = 2;
    wjtx.nLockTime = WithdrawalBundleLockTime(hashLatestWithdrawalBundle);   // follows the previous bundle
    wjtx.vin.resize(1); // Dummy vin for serialization...
    wjtx.vin[0].scriptSig = CScript() << OP_0;
    // D-2026-12-30-1: up to RESERVED_REFUND_PLACES refunds first; then user withdrawals, to the first that doesn't fit;
    // then more refunds, to the first that doesn't fit. Outputs in that order. Each source stops at the first row that
    // doesn't fit, so the rows read are at most those bundled and one more for each of the last two.
    struct BundleFill {
        CMutableTransaction tx;
        std::vector<uint256> vID;
        CAmount nFees = 0;
    };
    const auto fnFill = [&wjtx](const RowSource& source) -> BundleFill {
        BundleFill f;
        f.tx = wjtx;
        bool fFull = false;
        const RowFn fnAdd = [&](const SidechainWithdrawal& withdrawal) {
            // CONSENSUS-FROZEN: stored destinations include carrier strings
            // (mainchainaddress.h) that rely on this exact decode; do not change it.
            // A deposit refund row reads any family (WithdrawalPayoutScript).
            f.tx.vout.push_back(CTxOut(withdrawal.amount - withdrawal.mainchainFee, WithdrawalPayoutScript(withdrawal)));
            if (GetTransactionWeight(f.tx) > MAX_WITHDRAWAL_BUNDLE_WEIGHT) {   // over: undo this output and stop
                f.tx.vout.pop_back();
                fFull = true;
                return false;
            }
            f.nFees += withdrawal.mainchainFee;
            f.vID.push_back(withdrawal.GetID());
            return true;
        };
        size_t nReserved = 0;
        source(UNSPENT_CLASS_REFUND, 0, [&](const SidechainWithdrawal& w) {
            return fnAdd(w) && ++nReserved < RESERVED_REFUND_PLACES;
        });
        const bool fMoreRefunds = !fFull && nReserved == RESERVED_REFUND_PLACES;
        if (!fFull)
            source(UNSPENT_CLASS_USER, 0, fnAdd);
        if (fMoreRefunds)
            source(UNSPENT_CLASS_REFUND, RESERVED_REFUND_PLACES, fnAdd);
        return f;
    };
    const BundleFill fill = fnFill(fGuard ? fnIndexSource : fnVectorSource(vRefundAll, vUserAll));
    if (fGuard && g_fCheckStages && !DamageScope::PeekDamaged()) {
        // The bounded fill against a reference (regtest, the unit tests): every row read, those a bundle would refuse
        // left out, each class fully sorted, the same three steps
        std::vector<SidechainWithdrawal> vRefundRef, vUserRef;
        for (const SidechainWithdrawal& w : psidechaintree->GetWithdrawals(THIS_SIDECHAIN))
            if (w.status == WITHDRAWAL_UNSPENT && !WithdrawalPayoutRefused(w))
                (IsDepositRefund(w) ? vRefundRef : vUserRef).push_back(w);
        SortWithdrawalByFee(vUserRef);
        std::sort(vRefundRef.begin(), vRefundRef.end(), [](const SidechainWithdrawal& a, const SidechainWithdrawal& b) {
            return a.strRefundDestination < b.strRefundDestination;
        });
        const BundleFill ref = fnFill(fnVectorSource(vRefundRef, vUserRef));
        if (CTransaction(ref.tx) != CTransaction(fill.tx) || ref.vID != fill.vID || ref.nFees != fill.nFees) {
            LogPrintf("%s: the bundle from the unspent index (%u rows) differs from the reference (%u rows) "
                      "(-checkstages)\n", __func__, fill.vID.size(), ref.vID.size());
            assert(!"the bundle from the unspent index differs from the reference (-checkstages)");
        }
    }
    if (DamageScope::PeekDamaged())   // a damaged index read: no bundle from it
        return false;
    if (fill.vID.empty()) {
        LogPrintf("%s: No payable withdrawal(s) to create bundle!\n", __func__);
        return false;
    }
    wjtx = fill.tx;
    withdrawalBundle.vWithdrawalID = fill.vID;
    amountMainchainFees = fill.nFees;

    // Update mainchain fee encoding output.
    if (fCUSF)
        wjtx.vout[0].scriptPubKey = EncodeWithdrawalFeesCUSF(amountMainchainFees);
    else
        wjtx.vout[1].scriptPubKey = EncodeWithdrawalFees(amountMainchainFees);

    // Did anything make it into the Withdrawal Bundle?
    if (!wjtx.vout.size()) {
        LogPrintf("%s: ERROR: Withdrawal Bundle empty!\n", __func__);
        return false;
    }

    // If the Withdrawal Bundle hash will be the same as a previous Withdrawal Bundle return false. It is
    // possible for a new Withdrawal Bundle to have the same hash as a previous Withdrawal Bundle if all of
    // the outputs (destinations & amounts) are exactly the same. In that case,
    // wait for a new Withdrawal to be added to the database so that this Withdrawal Bundle will have
    // a unique hash. It would also be possible to remove one of the outputs to
    // obtain a unique Withdrawal Bundle hash (TODO?)
    if (fCheckUnique && psidechaintree->HaveWithdrawalBundle(wjtx.GetHash())) {
        LogPrintf("%s: ERROR: Withdrawal Bundle is not unique!\n", __func__);
        return false;
    }

    // Check that the Withdrawal Bundle is valid by mainchain policy
    CFeeRate dust = CFeeRate(DUST_RELAY_TX_FEE);
    std::string strReason = "";
    if (!CoreIsStandardTx(wjtx, true, dust, strReason)) {
        LogPrintf("%s: ERROR: Withdrawal Bundle failed core standardness tests! Reason: %s\n", __func__, strReason);
        return false;
    }

    // Add Withdrawal Bundle transaction to the Withdrawal Bundle database object
    withdrawalBundle.tx = wjtx;

    // Return the Withdrawal Bundle transaction itself by reference
    withdrawalBundleTx = MakeTransactionRef(wjtx);

    // Output data
    CMutableTransaction mtx;
    mtx.vout.push_back(CTxOut(0, withdrawalBundle.GetScript()));

    // Return the Withdrawal Bundle data transaction by reference
    withdrawalBundleDataTx = MakeTransactionRef(mtx);

    LogPrintf("%s: Withdrawal Bundle created! Hash: %s\n", __func__, wjtx.GetHash().ToString());
    return true;
}

bool VerifyWithdrawalBundles(std::string& strFail, int nHeight, const std::vector<CTransactionRef>& vtx, std::vector<SidechainWithdrawal>& vWithdrawal, uint256& hashWithdrawalBundle, uint256& hashWithdrawalBundleID, bool fReplicate) {
    // Keep track of how many Withdrawal Bundle(s) are in the block, only 1 is allowed
    int nWithdrawalBundle = 0;

    // Loop through the blocks txns and look for Withdrawal Bundle(s) to verify
    CAmount amountMainchainFees = 0;
    for (const CTransactionRef& tx : vtx) {
        for (const CTxOut& txout : tx->vout) {
            const CScript& scriptPubKey = txout.scriptPubKey;

            std::vector<unsigned char> vch;
            if (!scriptPubKey.IsSidechainObj(vch))
                continue;

            SidechainObj *obj = ParseSidechainObj(vch);
            if (!obj)  {
                strFail = "Invalid sidechain obj!\n";
                return false;
            }
            // Owns obj on every exit, the `continue` and `return false` paths
            // below included.
            std::unique_ptr<SidechainObj> objOwner(obj);

            if (obj->sidechainop != DB_SIDECHAIN_WITHDRAWAL_BUNDLE_OP)
                continue;

            nWithdrawalBundle++;
            if (nWithdrawalBundle > 1) {
                strFail = "Invalid Withdrawal Bundle - multiple in block!\n";
                return false;
            }

            const SidechainWithdrawalBundle *withdrawalBundle = (const SidechainWithdrawalBundle *) obj;

            // Data outputs by network bundle format: legacy = return-dest
            // marker + fee output; CUSF = fee output only (BlindedM6).
            const bool fCUSF = UseCUSFBundleFormat();
            const size_t nDataOutputs = fCUSF ? 1 : 2;

            // PB2-1: the checks that cost nothing come before any DB read or decode. Each refuses only records that
            // were refused anyway, later (the replication check refuses a repeated id; the weight and output-count
            // checks used to run after the DB reads and the matching loop), so no verdict changes, only how soon it
            // comes: the matching loop is quadratic in the outputs, and a record the size of a block took many
            // minutes under cs_main.
            // - Within the bundle weight, which bounds the outputs (a few hundred)
            if (GetTransactionWeight(withdrawalBundle->tx) > MAX_WITHDRAWAL_BUNDLE_WEIGHT) {
                strFail = "Invalid Withdrawal Bundle - too large!\n";
                return false;
            }
            // - One output per listed withdrawal, plus the data output(s), so the list is bounded too
            if (withdrawalBundle->tx.vout.size() != withdrawalBundle->vWithdrawalID.size() + nDataOutputs) {
                strFail = "Invalid Withdrawal Bundle - missing / extra outputs!\n";
                return false;
            }
            // - Each withdrawal listed once
            std::set<uint256> setListed;
            for (const uint256& id : withdrawalBundle->vWithdrawalID) {
                if (!setListed.insert(id).second) {
                    strFail = "Invalid Withdrawal Bundle - repeated withdrawal!\n";
                    return false;
                }
            }

            // Check that every Withdrawal this Withdrawal Bundle has listed is in the db
            // and verify the status is not spent.
            for (const uint256& id : withdrawalBundle->vWithdrawalID) {
                SidechainWithdrawal withdrawal;

                if (!psidechaintree->GetWithdrawal(id, withdrawal)) {
                    strFail = "Invalid withdrawal - does not exist!\n";
                    return false;
                }
                if (withdrawal.status != WITHDRAWAL_UNSPENT) {
                    strFail = "Invalid withdrawal - spent!\n";
                    return false;
                }

                amountMainchainFees += withdrawal.mainchainFee;

                vWithdrawal.push_back(withdrawal);
            }

            // Check that there are actually enough outputs for this to be valid
            if (withdrawalBundle->tx.vout.size() < nDataOutputs + 1) {
                strFail = "Invalid Withdrawal Bundle - too few outputs!\n";
                return false;
            }

            // Check that the amount in the encoded mainchain fee output is
            // equal to the sum of fees from the withdrawals
            CAmount amountRead = 0;
            const CScript& scriptFee = withdrawalBundle->tx.vout[fCUSF ? 0 : 1].scriptPubKey;
            if (!(fCUSF ? DecodeWithdrawalFeesCUSF(scriptFee, amountRead)
                        : DecodeWithdrawalFees(scriptFee, amountRead))) {
                strFail = "Invalid Withdrawal Bundle - failed to decode mainchain fee output!\n";
                return false;
            }

            if (amountRead != amountMainchainFees) {
                strFail = "Invalid Withdrawal Bundle - invalid encoded mainchain fee output!\n";
                return false;
            }

            // Check that every Withdrawal listed in the Withdrawal Bundle is included
            for (const SidechainWithdrawal& w : vWithdrawal) {
                bool fFound = false;
                // CONSENSUS-FROZEN decode (see mainchainaddress.h: carrier strings); deposit refunds read any family.
                // Decoded once per withdrawal, not once per output of the right value (PB2-1)
                const CScript scriptPayout = WithdrawalPayoutScript(w);
                const CAmount nPayout = w.amount - w.mainchainFee;
                for (const CTxOut& out : withdrawalBundle->tx.vout) {
                    if (out.nValue == nPayout && scriptPayout == out.scriptPubKey) {
                        fFound = true;
                        break;
                    }
                }
                if (!fFound) {
                    strFail = "Invalid Withdrawal Bundle - missing output!\n";
                    return false;
                }
            }

            // Check if standard by mainchain bitcoin core standards
            CFeeRate dust = CFeeRate(DUST_RELAY_TX_FEE);
            std::string strReason = "";
            if (!CoreIsStandardTx(withdrawalBundle->tx, true, dust, strReason)) {
                strFail = "Invalid Withdrawal Bundle - failed CoreIsStandardTx!\n";
                return false;
            }

            // Verify that we can replicate this Withdrawal Bundle if fReplicate is set
            if (fReplicate) {
                // Try to create the same Withdrawal Bundle
                CTransactionRef withdrawalBundleTx;
                CTransactionRef withdrawalBundleDataTx;
                if (!CreateWithdrawalBundleTx(nHeight, withdrawalBundleTx, withdrawalBundleDataTx, true /* fReplicationCheck */ )) {
                    strFail = "Invalid Withdrawal Bundle - failed to create replicant Withdrawal Bundle!\n";
                    return false;
                }
                // Verify that our Withdrawal Bundle matches the one in this block
                if (*withdrawalBundleTx != CTransaction(withdrawalBundle->tx)) {
                    strFail = "Invalid Withdrawal Bundle - replicated Withdrawal Bundle does not match!\n";
                    return false;
                }
                // The record, not only its tx, must be the one this node
                // builds: the same withdrawal list (no repeats, none left out).
                // A record listing one withdrawal twice and leaving out another
                // that the tx pays would leave that one spendable here after the
                // L1 paid it. Compared by GetID, which covers the sidechain, the
                // tx and the list and zeroes status and heights: older producers
                // wrote junk there (ConnectBlock stores those as "created", no
                // fail height).
                bool fRecordMatches = false;
                for (const CTxOut& out : withdrawalBundleDataTx->vout) {
                    std::vector<unsigned char> vchRep;
                    if (!out.scriptPubKey.IsSidechainObj(vchRep))
                        continue;
                    std::unique_ptr<SidechainObj> objRep(ParseSidechainObj(vchRep));
                    if (objRep && objRep->sidechainop == DB_SIDECHAIN_WITHDRAWAL_BUNDLE_OP &&
                            static_cast<const SidechainWithdrawalBundle*>(objRep.get())->GetID() == withdrawalBundle->GetID())
                        fRecordMatches = true;
                }
                if (!fRecordMatches) {
                    strFail = "Invalid Withdrawal Bundle - the record is not the replicated record!\n";
                    return false;
                }
            }

            hashWithdrawalBundle = withdrawalBundle->tx.GetHash();
            hashWithdrawalBundleID = withdrawalBundle->GetID();

            // Update the status of withdrawals included in the Withdrawal Bundle - returned by
            // reference and applied to the DB if needed
            for (size_t i = 0; i < vWithdrawal.size(); i++)
                vWithdrawal[i].status = WITHDRAWAL_IN_BUNDLE;
        }
    }
    if (!hashWithdrawalBundle.IsNull()) {
        std::string strReplicated = fReplicate ? "true" : "false";
        LogPrintf("%s Verified Withdrawal Bundle: %s.\n Replicated? %s\n", __func__, hashWithdrawalBundle.ToString(), strReplicated);
    }
    return true;
}

bool SortDeposits(const std::vector<SidechainDeposit>& vDeposit, std::vector<SidechainDeposit>& vDepositSorted)
{
    if (vDeposit.empty())
        return true;

    if (vDeposit.size() == 1) {
        vDepositSorted = vDeposit;
        return true;
    }

    // Find the first deposit in the list by looking for the deposit which
    // spends a CTIP not in the list. There can only be one. We are also going
    // to check that there is only one missing CTIP input here.
    int nMissingCTIP = 0;
    for (size_t x = 0; x < vDeposit.size(); x++) {
        const SidechainDeposit dx = vDeposit[x];

        // Look for the input of this deposit
        bool fFound = false;
        for (size_t y = 0; y < vDeposit.size(); y++) {
            const SidechainDeposit dy = vDeposit[y];

            // The CTIP output of the deposit that might be the input
            const COutPoint prevout(dy.dtx.GetHash(), dy.nBurnIndex);

            // Look for the CTIP output
            for (const CTxIn& in : dx.dtx.vin) {
                if (in.prevout == prevout) {
                    fFound = true;
                    break;
                }
            }
            if (fFound)
                break;
        }

        // If we didn't find the CTIP input, this should be the first and only
        // deposit without one.
        if (!fFound) {
            nMissingCTIP++;
            if (nMissingCTIP > 1) {
                LogPrintf("%s: Error: Multiple missing CTIP!\n", __func__);
                return false;
            }
            // Add the first deposit to the result
            vDepositSorted.push_back(dx);
            // We found the first deposit but do not stop the loop here
            // because we are also checking to make sure there aren't any
            // other deposits missing a CTIP input from the list.
        }
    }

    // Now that we know which deposit is first in the list we can add the rest
    // in CTIP spend order.

    if (vDepositSorted.empty()) {
        LogPrintf("%s: Error: Coult not find first deposit in list!\n", __func__);
        return false;
    }

    // Track the CTIP output of the latest deposit we have sorted
    COutPoint prevout(vDepositSorted.back().dtx.GetHash(), vDepositSorted.back().nBurnIndex);

    // Look for the deposit that spends the last sorted CTIP output and sort it.
    // If we cannot find a deposit spending the CTIP, that should mean we
    // reached the end of sorting.
    std::vector<SidechainDeposit>::const_iterator it = vDeposit.begin();
    while (it != vDeposit.end()) {
        bool fFound = false;
        for (const CTxIn& in : it->dtx.vin) {
            if (in.prevout == prevout) {
                // Add the sorted deposit to the list
                vDepositSorted.push_back(*it);

                // Update the CTIP output we are looking for
                const SidechainDeposit deposit = vDepositSorted.back();
                prevout = COutPoint(deposit.dtx.GetHash(), deposit.nBurnIndex);

                // Start from begin() again
                fFound = true;
                it = vDeposit.begin();

                break;
            }
        }
        if (!fFound)
            it++;
    }

    if (vDeposit.size() != vDepositSorted.size()) {
        LogPrintf("%s: Error: Invalid result size! In: %u Out: %u\n", __func__,
                vDeposit.size(), vDepositSorted.size());
        return false;
    }

    // Double check proper CTIP UTXO ordering.
    // Loop backwards keeping track of the previous value and verify that the
    // r-next item in the vector is the CTIP input for the previous value.
    std::vector<SidechainDeposit>::const_reverse_iterator rit;
    rit = vDepositSorted.rbegin();
    SidechainDeposit prev;
    for (; rit != vDepositSorted.rend(); rit++) {
        // For the last element in the list we track the value and move on
        if (rit == vDepositSorted.rbegin())  {
            prev = *rit;
            continue;
        }

        // Check if the r-next item is the CTIP for the previous deposit
        bool fFound = false;
        for (const CTxIn& in : prev.dtx.vin) {
            if (in.prevout.hash == rit->dtx.GetHash()
                && rit->dtx.vout.size() > in.prevout.n
                && rit->nBurnIndex == in.prevout.n) {
                fFound = true;
                break;
            }
        }
        if (!fFound) {
            LogPrintf("%s: Error: Deposit in sorted list (not first) missing CTIP! Deposit: \n%s\n", __func__, rit->ToString());
            return false;
        }
        // Update the previous object to this index before moving to r-next
        prev = *rit;
    }

    return true;
}

//! How long an L1 answer counts as fresh. Without it, during a sync each block
//! asks the L1 for its tip about six times (CheckBlock's connection check runs
//! several times per block, and each refresh of the L1 list reads the tip
//! twice), each a round trip: over the internet (a light-mode node through a
//! gateway) about a second per block. An L1 block comes every ten minutes, so a
//! few seconds of staleness changes nothing: an L1 reorg is met at the next
//! refresh, as one just after a refresh would be.
static const int64_t L1_ANSWER_FRESH_MS = 5000;
//! When the L1 last answered a tip call; 0 after a failure.
static std::atomic<int64_t> g_nL1AnsweredMs{0};
//! When our L1 list was last brought to the L1's tip; 0 after a failure.
static std::atomic<int64_t> g_nMainCacheAtTipMs{0};

static bool IsFresh(const std::atomic<int64_t>& nMs)
{
    const int64_t n = nMs.load();
    const int64_t nAge = GetTimeMillis() - n;
    // a clock set back makes the age negative: not fresh
    return n != 0 && nAge >= 0 && nAge < L1_ANSWER_FRESH_MS;
}

bool MainBlockCacheAtTipWithinMs(int64_t nMs)
{
    const int64_t n = g_nMainCacheAtTipMs.load();
    const int64_t nAge = GetTimeMillis() - n;
    return n != 0 && nAge >= 0 && nAge < nMs;
}

static bool MainBlockCacheFresh()
{
    return IsFresh(g_nMainCacheAtTipMs);
}

/** CR1-12 (security 12-03): may a headers message from this peer refresh our L1 list? Yes when the list is stale (then
 *  the refresh makes it fresh for every peer), or when this peer's last refresh found every anchor it needed, or was
 *  more than L1_ANSWER_FRESH_MS ago. No peer (a local caller): yes. The caller stamps the peer only when its refresh
 *  left an anchor off the list (StampPeerIfAnchorStillOff), so an honest anchor on a new L1 block always refreshes,
 *  however soon after the last one (unstamped refreshes each need a new L1 block on the list: bounded by the L1 block
 *  rate), and random anchors get one refresh per interval per connection. */
static bool PeerMayRefreshL1List(std::atomic<int64_t>* pnPeerMs)
{
    return !(pnPeerMs && MainBlockCacheFresh() && IsFresh(*pnPeerMs));
}

/** After a peer's refresh: stamp the peer if any of its headers' anchors is still off the list (testing 12-03, an
 *  earlier stamp on every refresh stranded an honest follower whose L1 blocks came less than 5 s apart). */
static void StampPeerIfAnchorStillOff(std::atomic<int64_t>* pnPeerMs, const std::vector<CBlockHeader>& headers)
{
    if (!pnPeerMs)
        return;
    for (const CBlockHeader& header : headers) {
        if (!bmmCache.HaveMainBlock(header.hashMainchainBlock)) {
            *pnPeerMs = GetTimeMillis();
            return;
        }
    }
}

bool CheckMainchainConnection()
{
    if (g_pProofsL1) return true;   // fbrules only: the eCash list is the program's, answered through its asks
    if (IsFresh(g_nL1AnsweredMs))
        return true;

    SidechainClient client;

    int nMainchainBlocks = 0;
    if (!client.GetBlockCount(nMainchainBlocks)) {
        g_nL1AnsweredMs = 0;
        LogPrintf("%s: Mainchain connection not detected!\n", __func__);
        return false;
    }

    g_nL1AnsweredMs = GetTimeMillis();
    return true;
}

std::atomic<bool> g_fNetworkDisabledByMainchain{false};

void MaybeRestoreMainchainConnection()
{
    if (!g_fNetworkDisabledByMainchain)
        return;
    if (!CheckMainchainConnection())
        return;
    SetNetworkActive(true, "mainchain connection restored (periodic re-check)");
}

void DisableNetworkForMainchain(const std::string& strReason)
{
    // The next check asks the L1 again
    g_nL1AnsweredMs = 0;
    g_nMainCacheAtTipMs = 0;
    if (!g_connman)
        return;
    // Only a disable this code makes is one it may undo later: if the operator
    // already switched P2P off (setnetworkactive false), the flag stays clear
    // and no mainchain recovery turns it back on.
    if (g_connman->GetNetworkActive())
        g_fNetworkDisabledByMainchain = true;
    SetNetworkActive(false, strReason);
}

void SetNetworkActive(bool fActive, const std::string& strReason)
{
    if (!g_connman)
        return;
    if (fActive)
        g_fNetworkDisabledByMainchain = false;

    bool fCurrentState = g_connman->GetNetworkActive();
    if (fActive == fCurrentState)
        return;

    g_connman->SetNetworkActive(fActive);

    LogPrintf("%s: Network activity set to: %s\n", __func__, fActive ? "Enabled" : "Disabled");
    if (strReason.size()) {
        LogPrintf("Reason for network activity change: %s\n", strReason);
    }

    if (!fActive) {
        LogPrintf("If you are using the GUI please follow prompts on screen about mainchain connection!\n");
        LogPrintf("If you are running the daemon check mainchain & sidechain configuration files.\n");
        LogPrintf("To retry connection, use the 'refreshbmm' RPC command.\n");
    }
}

//! Mainchain hashes requested per ancestor batch during a header-cache walk.
//! The enforcer answers a batch in a single call, so this is the difference
//! between one request per block and one per thousand.
static const uint32_t MAIN_BLOCK_CACHE_BATCH = 1000;

//! Mainchain orphans found while blocks are imported or replayed.
//! HandleMainchainReorg cannot act on them yet: the side blocks anchored in
//! them may not be indexed or active until the replay reaches them, and the
//! cache has already dropped them (BMMCache::UpdateMainBlockCache), so nothing
//! would find them again. ThreadImport handles them once the import is done.
static std::mutex mutexQueuedMainOrphans;
static std::vector<uint256> vQueuedMainOrphans;

static void QueueMainchainOrphans(const std::vector<uint256>& vOrphan)
{
    std::lock_guard<std::mutex> lock(mutexQueuedMainOrphans);
    vQueuedMainOrphans.insert(vQueuedMainOrphans.end(), vOrphan.begin(), vOrphan.end());
    LogPrintf("%s: %u mainchain orphans held until the block import finishes (%u queued)\n", __func__,
              vOrphan.size(), vQueuedMainOrphans.size());
}

void HandleQueuedMainchainReorgs()
{
    std::vector<uint256> vOrphan;
    {
        std::lock_guard<std::mutex> lock(mutexQueuedMainOrphans);
        vOrphan.swap(vQueuedMainOrphans);
    }
    if (vOrphan.empty())
        return;
    LogPrintf("%s: handling %u mainchain orphans queued during the block import\n", __func__, vOrphan.size());
    HandleMainchainReorg(vOrphan);
}

// The walk itself; mainBlockCacheMutex is held. fFresh: ignore the
// cache, walk down to the genesis block and swap the result in whole
// (BMMCache::ReplaceMainBlockCache); on a failure the cache is left as it was.
/** The main block list holds real hashes from one below this L1
 *  height up (placeholders below): the -mainchainblockpin height, or this
 *  network's fork height if that is lower. Nothing FreeBank anchors or credits
 *  can be below a network's fork block, so a pin set higher (any block works
 *  as an identity pin) does not move the floor above it. 0: none, the list
 *  goes down to genesis. On regtest the pin is the floor (the gates choose
 *  it). */
static int MainCacheStopHeight(int nPinHeight)
{
    if (nPinHeight <= 0)
        return 0;
    const std::string strNetwork = Params().NetworkIDString();
    if (strNetwork == CBaseChainParams::REGTEST)
        return nPinHeight;
    if (strNetwork == CBaseChainParams::MAIN)
        return std::min(nPinHeight, 973728);   // eCash mainnet's fork block
    if (strNetwork == CBaseChainParams::BETA)
        return std::min(nPinHeight, 967680);   // eCash betanet's fork block
    return 0;
}

static bool UpdateMainBlockHashCacheLocked(bool& fReorg, std::vector<uint256>& vDisconnected, MainBlockCacheWalk* pWalk, bool fFresh)
{
    //
    // Note: bitcoin core does not count genesis block towards block count but
    // we will cache it.
    //

    SidechainClient client;

    // Get the current mainchain block height
    int nMainBlocks = 0;
    if (!client.GetBlockCount(nMainBlocks)) {
        LogPrintf("%s: Failed to update - cannot get block count from mainchain. (connection issue?)\n", __func__);
        return false;
    }

    uint256 hashMainTip;
    if (!client.GetBlockHash(nMainBlocks, hashMainTip)) {
        LogPrintf("%s: Failed to get to mainchain tip block hash!\n", __func__);
        return false;
    }

    uint256 hashCachedTip = bmmCache.GetLastMainBlockHash();

    // If the block height hasn't changed, check that if cached chain tip is the
    // same as the current mainchain tip. If it is we don't need to do anything
    // else. If it isn't we will continue to update / reorg handling.
    int nCachedBlocks = bmmCache.GetCachedBlockCount();
    if (!fFresh && nMainBlocks + 1 == nCachedBlocks && hashCachedTip == hashMainTip) {
        if (pWalk)
            pWalk->deqHash.clear();
        return true;
    }

    // A tip below the cached one that is itself a cached block at that height
    // is the L1 (a restored or resyncing enforcer) behind on the same chain,
    // not a reorg: a reorg replaces blocks, it does not make the tip an older
    // block of the same chain. Keep the cache. Treated as a reorg it would pop
    // the cached blocks above, and HandleMainchainReorg would throw away the
    // FreeBank blocks anchored in them.
    std::vector<uint256> vCachedAtTipHeight;
    if (!fFresh && nMainBlocks + 1 < nCachedBlocks &&
            bmmCache.GetMainBlockHashesFrom(nMainBlocks, 1, vCachedAtTipHeight) &&
            vCachedAtTipHeight.size() == 1 && vCachedAtTipHeight[0] == hashMainTip) {
        static uint256 hashLogged;
        if (hashLogged != hashMainTip) {
            LogPrintf("%s: the mainchain reports tip %s at height %d, below the %d blocks cached and on the same chain: "
                      "waiting for it to catch up, not a reorg\n", __func__, hashMainTip.ToString(), nMainBlocks, nCachedBlocks - 1);
            hashLogged = hashMainTip;
        }
        if (pWalk)
            pWalk->deqHash.clear();
        return true;
    }

    // Otherwise;
    // From the new mainchain tip, start walking back through mainchain blocks
    // while keeping track of them in order until we find one that connects to
    // one of our cached blocks by prevblock.
    //
    // The walk is BATCHED (see L1Client::GetAncestorHashes): asking each
    // transport for a run of ancestors at a time, rather than one hash per
    // call. On the enforcer transport a per-block walk is quadratic - every
    // GetBlockHash() re-walks from the tip - which made a cold sync of a few
    // thousand blocks take the better part of an hour.
    uint256 hashPrevBlock;
    std::deque<uint256> deqHashNew;
    std::vector<uint256> vBatch;
    size_t nBatchPos = 0;
    uint256 hashCursor = hashMainTip;
    int nCursor = nMainBlocks;

    // Resume the walk an earlier failed attempt saved (pWalk): at its
    // cursor if the L1 tip has not moved; otherwise walk down from the new tip
    // until the old tip turns up and splice the saved hashes in below it.
    // Without this a cold refill (~970 batches on production) that fails
    // anywhere starts again from the tip and may never finish.
    bool fSplice = pWalk && !pWalk->deqHash.empty();
    if (fSplice && pWalk->hashTip == hashMainTip) {
        deqHashNew.swap(pWalk->deqHash);
        hashCursor = pWalk->hashCursor;
        nCursor = pWalk->nCursor;
        fSplice = false;
        LogPrintf("%s: resuming at mainchain block %d (%u hashes kept)\n", __func__, nCursor, deqHashNew.size());
    }
    // On a failure keep the longer walk: the saved one until it is spliced in.
    const auto SaveWalk = [&]() {
        if (!pWalk || fSplice || deqHashNew.empty())
            return;
        pWalk->hashTip = hashMainTip;
        pWalk->deqHash.swap(deqHashNew);
        pWalk->hashCursor = hashCursor;
        pWalk->nCursor = nCursor;
    };

    // The walk stops one block below MainCacheStopHeight (the pin, or this
    // network's fork height if that is lower). Nothing in FreeBank reads an L1
    // block below it, and walking down to the L1's genesis would cost a fresh
    // node ~970,000 hashes (two minutes over the tailnet, far more over the
    // internet). The list stays indexed by L1 height: the heights below are
    // null placeholders, never looked up. Whenever a walk passes the pin height
    // the block there must be the pinned hash, so an L1 without the pin (a
    // wrong network, or an enforcer moved to another chain) is refused here,
    // before the list changes, with or without a REST endpoint. With no pin, no
    // known fork height (a network other than regtest, mainnet and betanet), or
    // an L1 still below the pin, the walk goes down to genesis.
    int nPinHeight = 0;
    uint256 hashPin;
    const bool fPin = ParseMainchainBlockPin(MainchainBlockPinArg() /* built-in pin included */, nPinHeight, hashPin) &&
                      nPinHeight > 0 && nPinHeight <= nMainBlocks;
    const int nStop = fPin ? MainCacheStopHeight(nPinHeight) : 0;
    bool fPinStop = false;
    const auto RefuseWrongL1 = [&](const uint256& hashAtPin) {
        LogPrintf("ERROR: %s: the mainchain has block %s at the pinned height %d, not the pinned %s: "
                  "this is a different L1 (-mainchainblockpin). The cache is left as it was.\n",
                  __func__, hashAtPin.ToString(), nPinHeight, hashPin.ToString());
        if (pWalk)
            pWalk->deqHash.clear();
        return false;
    };
    if (fPin && nMainBlocks == nPinHeight && hashMainTip != hashPin)
        return RefuseWrongL1(hashMainTip);

    unsigned int nBatches = 0;
    while (nCursor > 0) {
        // Refill the batch when exhausted. The batch starts AT the cursor
        // block, so skip its first entry (already consumed as the cursor).
        if (nBatchPos >= vBatch.size()) {
            // A cold refill is many serial calls; do not hold up a shutdown.
            if (ShutdownRequested()) {
                LogPrintf("%s: Shutdown requested; stopped at mainchain block %d\n", __func__, nCursor);
                SaveWalk();
                return false;
            }
            // Ask for no more than the walk needs to reach one below the stop
            uint32_t nWant = MAIN_BLOCK_CACHE_BATCH;
            if (nStop > 0 && nCursor >= nStop && (uint32_t)(nCursor - nStop + 2) < nWant)
                nWant = nCursor - nStop + 2;
            if (!client.GetAncestorHashes(hashCursor, nCursor, nWant, vBatch) || vBatch.size() < 2) {
                LogPrintf("%s: Failed to get to mainchain block: %u\n", __func__, nCursor - 1);
                SaveWalk();
                return false;
            }
            nBatchPos = 1;
            if (pWalk) {
                pWalk->nLastProgress = GetTime();
                if (++nBatches % 50 == 0)
                    LogPrintf("%s: walked down to mainchain block %d\n", __func__, nCursor);
            }
        }

        hashPrevBlock = vBatch[nBatchPos++];

        // Advance the cursor to the oldest hash consumed so the next refill
        // continues from there.
        hashCursor = hashPrevBlock;
        nCursor--;

        // Passing the pin height: the block there must be the pin (before the
        // cached-block check, so a list already holding older blocks does not
        // skip it)
        if (fPin && nCursor == nPinHeight && hashPrevBlock != hashPin)
            return RefuseWrongL1(hashPrevBlock);

        // Check if the prevblock is in our cache. Once we find a prevblock in
        // our cache we can update our cache from that block up to the new
        // mainchain tip.
        if (!fFresh && bmmCache.HaveMainBlock(hashPrevBlock)) {
            deqHashNew.push_front(hashPrevBlock);
            break;
        }

        deqHashNew.push_front(hashPrevBlock);

        // Reached the tip the saved walk started from: everything below it is
        // already fetched, so continue from the saved cursor.
        if (fSplice && hashPrevBlock == pWalk->hashTip) {
            deqHashNew.insert(deqHashNew.begin(), pWalk->deqHash.begin(), pWalk->deqHash.end());
            hashCursor = pWalk->hashCursor;
            nCursor = pWalk->nCursor;
            pWalk->deqHash.clear();
            vBatch.clear();
            nBatchPos = 0;
            fSplice = false;
            LogPrintf("%s: resuming at mainchain block %d (%u hashes kept)\n", __func__, nCursor, deqHashNew.size());
        }

        // Reached one below the stop
        if (nStop > 0 && nCursor == nStop - 1) {
            fPinStop = true;
            break;
        }
    }
    if (pWalk)
        pWalk->deqHash.clear();

    // Also add the new mainchain tip
    deqHashNew.push_back(hashMainTip);

    // A walk that reached the pin without meeting a cached block replaces the
    // whole list. Fresh or cold (an empty list), that is the refill. A list
    // with entries that never linked to this L1 above the pin is the case of a
    // walk to genesis where only genesis links: then every cached block is
    // disconnected, as UpdateMainBlockCache does in that case.
    if (fPinStop) {
        if (!fFresh && bmmCache.GetCachedBlockCount() > 0) {
            // Only the heights the new list holds (a list filled without
            // placeholders also has every block below the stop, the same on
            // any L1 that has the pin)
            const std::vector<uint256> vOld = bmmCache.GetMainBlockHashCache();
            const std::set<uint256> setNew(deqHashNew.begin(), deqHashNew.end());
            for (size_t i = vOld.size(); i-- > (size_t)(nStop - 1);) {
                if (!vOld[i].IsNull() && !setNew.count(vOld[i]))
                    vDisconnected.push_back(vOld[i]);
            }
            fReorg = !vDisconnected.empty();
            LogPrintf("%s: the mainchain did not link to the cached L1 blocks above the pin; %u cached blocks disconnected\n",
                      __func__, vDisconnected.size());
        }
        const size_t nWalked = deqHashNew.size();
        deqHashNew.insert(deqHashNew.begin(), (size_t)(nStop - 1), uint256());
        bmmCache.ReplaceMainBlockCache(deqHashNew);
        LogPrintf("%s: main block cache filled from the pin: %u hashes from mainchain block %d (tip %s)\n", __func__,
                  nWalked, nStop - 1, hashMainTip.ToString());
        return true;
    }

    if (fFresh) {
        if (nCursor != 0) {
            LogPrintf("%s: fresh refill stopped at mainchain block %d; cache left as it was\n", __func__, nCursor);
            return false;
        }
        bmmCache.ReplaceMainBlockCache(deqHashNew);
        LogPrintf("%s: main block cache refilled from scratch: %u hashes (tip %s)\n", __func__,
                  deqHashNew.size(), hashMainTip.ToString());
        return true;
    }

    return bmmCache.UpdateMainBlockCache(deqHashNew, fReorg, vDisconnected);
}

//! An update that notes when the list was last brought to the L1's
//! tip (the tip is read at its start), for MainBlockCacheFresh.
std::atomic<uint64_t> g_nL1ListRefreshes{0};

static bool UpdateMainBlockHashCacheNoted(bool& fReorg, std::vector<uint256>& vDisconnected, MainBlockCacheWalk* pWalk)
{
    const int64_t nStart = GetTimeMillis();
    const bool fOK = UpdateMainBlockHashCacheLocked(fReorg, vDisconnected, pWalk, false);
    g_nMainCacheAtTipMs = fOK ? nStart : 0;
    g_nL1AnsweredMs = fOK ? nStart : 0;
    if (fOK)
        ++g_nL1ListRefreshes;   // CR1-33
    return fOK;
}

bool UpdateMainBlockHashCache(bool& fReorg, std::vector<uint256>& vDisconnected, MainBlockCacheWalk* pWalk)
{
    std::lock_guard<std::timed_mutex> lock(mainBlockCacheMutex);
    return UpdateMainBlockHashCacheNoted(fReorg, vDisconnected, pWalk);
}

bool TryUpdateMainBlockHashCache(bool& fReorg, std::vector<uint256>& vDisconnected, int nWaitSeconds, bool& fBusy)
{
    fBusy = false;
    std::unique_lock<std::timed_mutex> lock(mainBlockCacheMutex, std::defer_lock);
    if (!lock.try_lock_for(std::chrono::seconds(nWaitSeconds))) {
        fBusy = true;
        return false;
    }
    return UpdateMainBlockHashCacheNoted(fReorg, vDisconnected, nullptr);
}

static bool RefillMainBlockCacheFresh()
{
    std::lock_guard<std::timed_mutex> lock(mainBlockCacheMutex);
    bool fReorg = false;
    std::vector<uint256> vIgnore;
    const bool fOK = UpdateMainBlockHashCacheLocked(fReorg, vIgnore, nullptr, true);
    if (fOK)
        ++g_nL1ListRefreshes;   // CR1-33
    return fOK;
}

bool FillMainBlockCacheForReplay(int64_t nNoProgressSeconds, std::string& strError)
{
    SidechainClient client;
    MainBlockCacheWalk walk;
    int64_t nLastProgress = GetTime();
    int nLastMainBlocks = -1;
    int64_t nBackoff = 1;
    while (!ShutdownRequested()) {
        // Behind-enforcer guard. An L1 view shorter than the cache loaded from
        // disk (an enforcer still syncing after a restart) would make the
        // refill pop good cached hashes as a mainchain reorg
        // (BMMCache::UpdateMainBlockCache), and every replayed block anchored
        // in them would fail bad-mc-prev. Wait for it to catch up; its height
        // rising counts as progress. Only while its tip is one of the cached
        // hashes, i.e. it is behind on the cached chain: a shorter L1 whose
        // tip is not cached is a different chain (an L1 reset or a reorg to a
        // shorter chain), and the refill below handles it as the reorg it is.
        int nMainBlocks = 0;
        bool fAnswered = client.GetBlockCount(nMainBlocks);
        if (fAnswered && nMainBlocks > nLastMainBlocks) {
            if (nLastMainBlocks >= 0) {
                nLastProgress = GetTime();
                nBackoff = 1;
            }
            nLastMainBlocks = nMainBlocks;
        }
        const int nCached = bmmCache.GetCachedBlockCount();
        bool fBehind = false;
        if (fAnswered && nMainBlocks + 1 < nCached) {
            uint256 hashMainTip;
            fAnswered = client.GetBlockHash(nMainBlocks, hashMainTip);
            fBehind = fAnswered && bmmCache.HaveMainBlock(hashMainTip);
            if (fAnswered && !fBehind)
                LogPrintf("%s: the mainchain tip %s (height %d) is below the %d blocks cached and not one of them: "
                          "a different or reorged mainchain; updating the cache from it\n", __func__,
                          hashMainTip.ToString(), nMainBlocks, nCached - 1);
        }

        std::string strWhy;
        if (!fAnswered) {
            strWhy = "the mainchain (enforcer) does not answer";
        } else if (fBehind) {
            strWhy = strprintf("the mainchain reports tip height %d, below the %d blocks already cached and on the same chain; "
                               "waiting for it to catch up. If the mainchain was rolled back or restored from an older copy "
                               "for good, stop freebankd and delete mainblockhash.dat in the data directory",
                               nMainBlocks, nCached - 1);
        } else {
            const int64_t nBefore = walk.nLastProgress;
            bool fReorg = false;
            std::vector<uint256> vOrphan;
            if (UpdateMainBlockHashCache(fReorg, vOrphan, &walk)) {
                // The replay has not built anything yet, so the side blocks
                // anchored in the orphans can only be found after it.
                if (fReorg) {
                    LogPrintf("%s: Mainchain reorg detected. Orphans: %u\n", __func__, vOrphan.size());
                    QueueMainchainOrphans(vOrphan);
                }
                LogPrintf("%s: cache ready for replay: %d L1 block hashes (tip %s)\n", __func__,
                          bmmCache.GetCachedBlockCount(), bmmCache.GetLastMainBlockHash().ToString());
                return true;
            }
            if (walk.nLastProgress != nBefore) {
                nLastProgress = std::max(nLastProgress, walk.nLastProgress);
                nBackoff = 1;
            }
            strWhy = walk.deqHash.empty() ? std::string("the refill failed")
                : strprintf("the refill failed at mainchain block %d", walk.nCursor);
        }
        if (ShutdownRequested())
            break;

        const int64_t nStalled = GetTime() - nLastProgress;
        if (nNoProgressSeconds > 0 && nStalled >= nNoProgressSeconds) {
            strError = strprintf("no progress for %d seconds (%s)", nStalled, strWhy);
            return false;
        }
        LogPrintf("%s: %s; no progress for %d s, retrying in %d s\n", __func__, strWhy, nStalled, nBackoff);
        int64_t nRetry = GetTime() + nBackoff;
        if (nNoProgressSeconds > 0)
            nRetry = std::min(nRetry, nLastProgress + nNoProgressSeconds);
        while (GetTime() < nRetry && !ShutdownRequested())
            MilliSleep(200);
        nBackoff = std::min<int64_t>(nBackoff * 2, 30);
    }
    strError = "shutdown requested";
    return false;
}

bool VerifyMainBlockCache(std::string& strError, MainBlockCacheCheck* pCheck)
{
    // Only the newest MAIN_BLOCK_CACHE_VERIFY_TAIL cached heights, in one
    // ancestor batch. The cache is built by walking prevblock links, so if its
    // entry at the tail's oldest height still matches the L1, everything below
    // it does too. A per-height walk would be one GetBlockHash per cached
    // block, and on the enforcer transport each of those walks back from the
    // tip: it would never finish on a production cache.
    MainBlockCacheCheck check;
    const auto Finish = [&](bool fOK) {
        if (pCheck)
            *pCheck = check;
        return fOK;
    };

    SidechainClient client;

    const int nCached = bmmCache.GetCachedBlockCount();
    if (nCached <= 0) {
        strError = "No mainchain blocks in cache!";
        return Finish(false);
    }

    int nMainBlocks = 0;
    if (!client.GetBlockCount(nMainBlocks)) {
        strError = "Failed to request the mainchain block count!";
        check.fL1Failed = true;
        return Finish(false);
    }

    const int nTop = nCached - 1;
    if (nTop > nMainBlocks) {
        strError = strprintf("The cache reaches mainchain height %d, above the mainchain tip at %d", nTop, nMainBlocks);
        // The heights up to the L1 tip are checked below; only what is above
        // it is unknown to the L1.
    }
    const int nHeight = std::min(nTop, nMainBlocks);

    uint256 hashAtHeight;
    if (!client.GetBlockHash(nHeight, hashAtHeight)) {
        strError = "Failed to request mainchain block hash!";
        check.fL1Failed = true;
        return Finish(false);
    }

    uint32_t nWant = std::min<uint32_t>(nHeight + 1, MAIN_BLOCK_CACHE_VERIFY_TAIL);
    // Not below one under the stop, where the list holds placeholders
    int nPinHeight = 0;
    uint256 hashPin;
    const int nStop = ParseMainchainBlockPin(MainchainBlockPinArg() /* built-in pin included */, nPinHeight, hashPin)
                          ? MainCacheStopHeight(nPinHeight) : 0;
    if (nStop > 0 && nHeight >= nStop - 1)
        nWant = std::min<uint32_t>(nWant, nHeight - (nStop - 1) + 1);
    std::vector<uint256> vL1;
    if (!client.GetAncestorHashes(hashAtHeight, nHeight, nWant, vL1) || vL1.size() != nWant) {
        strError = "Failed to request mainchain ancestor hashes!";
        check.fL1Failed = true;
        return Finish(false);
    }

    const int nFrom = nHeight + 1 - (int)nWant;
    std::vector<uint256> vCache;
    if (!bmmCache.GetMainBlockHashesFrom(nFrom, nWant, vCache)) {
        strError = "The cache changed while it was checked";
        check.fL1Failed = true; // nothing learned; not a reason to reset
        return Finish(false);
    }

    // vL1 is newest first, vCache oldest first.
    check.nFrom = nFrom;
    check.nTo = nHeight;
    check.fBoundaryOK = vL1.back() == vCache.front();
    for (uint32_t i = 0; i < nWant; i++) {
        const uint256& hashCached = vCache[nWant - 1 - i];
        if (vL1[i] != hashCached) {
            strError = "Invalid hash cached: " + hashCached.ToString() + " height: " + std::to_string(nHeight - (int)i);
            return Finish(false);
        }
    }

    if (nTop > nMainBlocks)
        return Finish(false);

    return Finish(true);
}

/** Side blocks HandleMainchainReorg marked failed because their
 *  L1 block was orphaned, by that L1 block. If the L1 block returns to the L1's
 *  main chain (the L1 flipped back), the mark is cleared. The marks are saved (BLOCK_FAILED_ORPHAN_L1, CR1-11), so the
 *  first call after a start rebuilds this map from the index. Guarded by cs_main. */
static std::multimap<uint256, uint256> mapFailedForOrphanedL1;
/** NX-46: bumped whenever a mark is added to or dropped from mapFailedForOrphanedL1, so the clear can skip a pass
 *  when neither the marks nor the L1 list changed. Guarded by cs_main. */
static uint64_t nOrphanedL1MarkChanges = 0;

static void ForgetOrphanedL1Mark(const uint256& hashBlock)
{
    AssertLockHeld(cs_main);
    for (auto it = mapFailedForOrphanedL1.begin(); it != mapFailedForOrphanedL1.end();)
        it = it->second == hashBlock ? (nOrphanedL1MarkChanges++, mapFailedForOrphanedL1.erase(it)) : std::next(it);
}

/** CR2-3: a block the import refused because its L1 block is off the L1's main chain (L1_OFF_MAIN_CHAIN) is failed for
 *  that reason only, as HandleMainchainReorg's marks are: the reason bit (saved with the index) and an entry here, so an
 *  L1 flip-back clears it, and headers on it are not scored as on an invalid block (FailedOnlyForOrphanedL1). */
static void RecordOrphanedL1Mark(CBlockIndex* pindex)
{
    AssertLockHeld(cs_main);
    pindex->nStatus |= BLOCK_FAILED_ORPHAN_L1;
    setDirtyBlockIndex.insert(pindex);
    if (pindex->hashMainBlock.IsNull())
        return;
    const uint256 hashBlock = pindex->GetBlockHash();
    const auto range = mapFailedForOrphanedL1.equal_range(pindex->hashMainBlock);
    for (auto it = range.first; it != range.second; ++it)
        if (it->second == hashBlock)
            return;
    mapFailedForOrphanedL1.emplace(pindex->hashMainBlock, hashBlock);
    nOrphanedL1MarkChanges++;
}

BlockFailKind FailedKind(const CBlockIndex* pindex)
{
    AssertLockHeld(cs_main);
    // A FAILED_CHILD mark comes from the nearest FAILED_VALID ancestor.
    for (const CBlockIndex* p = pindex; p != nullptr; p = p->pprev) {
        if (p->nStatus & BLOCK_FAILED_VALID) {
            if (p->nStatus & BLOCK_FAILED_ORPHAN_L1)
                return BlockFailKind::ORPHAN_L1;
            return (p->nStatus & BLOCK_FAILED_SELF) ? BlockFailKind::SELF : BlockFailKind::PLAIN;
        }
        if (!(p->nStatus & BLOCK_FAILED_CHILD))
            return BlockFailKind::NONE;
    }
    return BlockFailKind::NONE;
}

bool FailedOnlyForOrphanedL1(const CBlockIndex* pindex)
{
    return FailedKind(pindex) == BlockFailKind::ORPHAN_L1;
}

bool ReconsiderSideBlocksOfReturnedL1Blocks()
{
    LOCK(cs_main);
    static bool fRebuilt = false;   // after a start: the saved marks, by their anchors (CR1-11)
    // NX-46: called on every headers message and block, so a pass runs only when something it reads has changed since
    // the last pass: the L1 list's tip (a flip-back always moves it; a peer can't) or the marks. A refresh made anywhere
    // (GBT, refreshbmm, start-up) is therefore picked up by the next call.
    static uint256 hashListTipAtLastPass;
    static uint64_t nMarkChangesAtLastPass = 0;
    const uint256 hashListTip = bmmCache.GetLastMainBlockHash();
    if (fRebuilt && hashListTip == hashListTipAtLastPass && nOrphanedL1MarkChanges == nMarkChangesAtLastPass)
        return false;
    if (!fRebuilt) {
        fRebuilt = true;
        for (const auto& item : mapBlockIndex) {
            const CBlockIndex* p = item.second;
            if ((p->nStatus & BLOCK_FAILED_VALID) && (p->nStatus & BLOCK_FAILED_ORPHAN_L1) && !p->hashMainBlock.IsNull()) {
                bool fHave = false;
                const auto range = mapFailedForOrphanedL1.equal_range(p->hashMainBlock);
                for (auto it = range.first; it != range.second; ++it)
                    fHave = fHave || it->second == item.first;
                if (!fHave) {
                    mapFailedForOrphanedL1.emplace(p->hashMainBlock, item.first);
                    nOrphanedL1MarkChanges++;
                }
            }
        }
    }
    std::set<CBlockIndex*> setReset;
    for (auto it = mapFailedForOrphanedL1.begin(); it != mapFailedForOrphanedL1.end(); ) {
        if (!bmmCache.HaveMainBlock(it->first)) {
            ++it;
            continue;
        }
        BlockMap::iterator mi = mapBlockIndex.find(it->second);
        if (mi != mapBlockIndex.end()) {
            LogPrintf("%s: L1 block %s is on the L1's main chain again; clearing the mark on block %s\n", __func__,
                      it->first.ToString(), it->second.ToString());
            setReset.insert(mi->second);
        }
        it = mapFailedForOrphanedL1.erase(it);
        nOrphanedL1MarkChanges++;
    }
    // One pass for all of them (ResetBlockFailureFlags is a full index
    // scan per block, and a header flood can anchor many blocks in one L1 block).
    if (!setReset.empty())
        g_chainstate.ResetBlockFailureFlagsBatch(setReset);
    // The pass is recorded as done only now, after the clear ran in full (the key is the tip's hash, not its height:
    // Avalanche can move the L1 tip back to another block at the same height).
    hashListTipAtLastPass = hashListTip;
    nMarkChangesAtLastPass = nOrphanedL1MarkChanges;
    return !setReset.empty();
}

void HandleL1ListRefresh(bool fReorg, const std::vector<uint256>& vOrphan)
{
    AssertLockNotHeld(cs_main);
    L1SyncNotify();   // the chain-work sync test reads the refreshed list
    if (fReorg)
        HandleMainchainReorg(vOrphan);
    // NX-46: every refresh is followed by the clear, so a node that only follows (no ProcessNewBlock until it asks for
    // a block, and it never asks for a child of a marked block) still leaves a mark whose L1 block came back. A block
    // the clear frees that we hold the data of connects now, not at the next block.
    if (ReconsiderSideBlocksOfReturnedL1Blocks()) {
        CValidationState state;
        if (!ActivateBestChain(state, Params()))
            LogPrintf("%s: Error activating best chain after clearing marks: %s\n", __func__, FormatStateMessage(state));
    }
}

void HandleMainchainReorg(const std::vector<uint256>& vOrphan)
{
    // During a block import or replay, hold the orphans for ThreadImport
    // (QueueMainchainOrphans). If the import finished between the check and
    // the push, its drain may already have run, so drain here instead.
    if (fImporting || fReindex) {
        QueueMainchainOrphans(vOrphan);
        if (!fImporting && !fReindex)
            HandleQueuedMainchainReorgs();
        return;
    }

    std::lock_guard<std::mutex> lock(mainBlockCacheReorgMutex);

    // For mainchain blocks that were orphaned - invalidate bmm blocks with
    // commitments from them.
    //
    // vOrphan contains a list of mainchain block hashes that were orphaned

    // Before invalidating any blocks, check the sanity of the mainchain block
    // cache and then verify that the blocks to be orphaned actually are missing
    // from the mainchain.

    // Check the mainchain block cache (its tail only, one batch).
    //  - The L1 did not answer: the update that found this reorg just read
    //    the L1, so go on with the cache as it is.
    //  - A mismatch above the tail's oldest height: the L1 moved again since
    //    that update; the next update handles it as a reorg.
    //  - A mismatch at the oldest height: the cache is wrong deeper than the
    //    tail. Refill it from scratch into a temporary and swap it in, so no
    //    reader ever sees an empty cache; if the refill fails the old cache
    //    stays and the orphans are not acted on.
    std::string strError = "";
    MainBlockCacheCheck check;
    if (!VerifyMainBlockCache(strError, &check)) {
        if (check.fL1Failed) {
            LogPrintf("%s: could not check the main block cache (%s); continuing with it\n", __func__, strError);
        } else if (check.fBoundaryOK) {
            LogPrintf("%s: main block cache tail differs from the mainchain (%s), but not at height %d; "
                      "the next update handles it\n", __func__, strError, check.nFrom);
        } else {
            LogPrintf("%s: Main block cache invalid: %s. Refilling it from scratch...\n", __func__, strError);
            if (!RefillMainBlockCacheFresh()) {
                LogPrintf("%s: Failed to refill the main block cache; kept the old one\n", __func__);
                return;
            }
        }
    }

    // Check that the alleged orphans actually don't exist on the mainchain
    std::vector<uint256> vOrphanFinal;
    for (const uint256& u : vOrphan) {
        if (!bmmCache.HaveMainBlock(u))
            vOrphanFinal.push_back(u);
    }

    // Side blocks anchored in the orphaned L1 blocks: one scan of the block
    // index finds every block anchored in each orphan, however many. A
    // single-valued map from L1 block to side block would let a second header
    // naming one L1 block displace the real block (which would then escape this
    // function and split the chain) - BMMCommitment and the nTime pin admit one
    // valid block per bid, so that is defence in depth - and it would lose
    // entries on reload (a parent created by its child's record first). This
    // runs rarely; a scan cannot go stale.
    std::set<uint256> setOrphan(vOrphanFinal.begin(), vOrphanFinal.end());
    std::map<uint256, std::vector<CBlockIndex*>> mapAnchored;
    if (!setOrphan.empty()) {
        LOCK(cs_main);
        for (const auto& item : mapBlockIndex) {
            CBlockIndex* pindex = item.second;
            if (!pindex->hashMainBlock.IsNull() && setOrphan.count(pindex->hashMainBlock))
                mapAnchored[pindex->hashMainBlock].push_back(pindex);
        }
    }

    if (mapAnchored.empty())
        return;

    // Mark every anchored block of every orphan first, under one lock, then
    // activate once: activating between orphans would let ActivateBestChain
    // try a stored block anchored in a not-yet-processed orphan, fail on
    // bmm-unknown and return before the rest were marked.
    CValidationState state;
    {
        LOCK(cs_main);
        for (const uint256& u : vOrphanFinal) {
            auto itAnchored = mapAnchored.find(u);
            if (itAnchored == mapAnchored.end())
                continue;

            for (CBlockIndex* pindex : itAnchored->second) {
                // Stored or header-only blocks too, not only the active
                // chain's. Left alone, a stored block anchored in the orphaned
                // L1 block would stay a candidate that CheckBlockBMM can never
                // answer for (its L1 block is off our list), and the node would
                // keep retrying it instead of its siblings. Re-read per block: an
                // earlier InvalidateBlock may already have failed this one.
                // FAILED_VALID already: maybe genuinely invalid - leave it, and
                // do not record it (a later reset must not clear it). Failed
                // only as a CHILD (an earlier InvalidateBlock here disconnected
                // it): give it its own mark and record it, so it stays failed
                // while its own anchor is off the L1.
                if (pindex->nStatus & BLOCK_FAILED_VALID)
                    continue;

                // Only a block on the active chain needs InvalidateBlock (a
                // disconnect and a full index scan). Any other is marked
                // failed in O(1): an attacker's flood of nTime copies would
                // otherwise cost one full scan each, under cs_main.
                // FindMostWorkChain fails the descendants of a failed block
                // when it meets them.
                if (chainActive.Contains(pindex)) {
                    const bool fInvalidated = InvalidateBlock(state, Params(), pindex, /*fForOrphanedL1=*/true);
                    if (state.GetRejectReason().compare(0, strlen(SIDEDB_UNDO_PRUNED), SIDEDB_UNDO_PRUNED) == 0) {
                        // Never stay on the old chain silently.
                        AbortNode("Can't invalidate a block whose L1 block was orphaned: " + state.GetRejectReason() +
                                  ". Restart with -reindex.");
                        return;
                    }
                    if (!fInvalidated || !state.IsValid()) {
                        LogPrintf("%s: Error while invalidating blocks: %s\n",
                                __func__, FormatStateMessage(state));
                        return;
                    }
                    LogPrintf("%s: Invalidated block: %s because mainchain block: %s was orphaned!\n",
                            __func__, pindex->GetBlockHash().ToString(), u.ToString());
                } else {
                    g_chainstate.MarkSideBlockFailed(pindex);
                }
                pindex->nStatus |= BLOCK_FAILED_ORPHAN_L1;   // saved with the index (CR1-11); InvalidateBlock set it already (CR2-4)
                setDirtyBlockIndex.insert(pindex);
                mapFailedForOrphanedL1.emplace(u, pindex->GetBlockHash());
                nOrphanedL1MarkChanges++;
            }
            if (itAnchored->second.size() > 1)
                LogPrintf("%s: mainchain block %s was orphaned; %u side blocks were anchored in it\n",
                          __func__, u.ToString(), (unsigned)itAnchored->second.size());
        }
    }

    ActivateBestChain(state, Params());
    if (!state.IsValid()) {
        LogPrintf("%s: Error activating best chain: %s\n",
                __func__, FormatStateMessage(state));
    }
}

CScript EncodeWithdrawalFees(const CAmount& amount)
{
    CDataStream s(SER_NETWORK, PROTOCOL_VERSION);
    s << amount;

    CScript script;
    script << OP_RETURN;
    script << std::vector<unsigned char>(s.begin(), s.end());

    return script;
}

bool DecodeWithdrawalFees(const CScript& script, CAmount& amount)
{
    if (script[0] != OP_RETURN || script.size() != 10) {
        LogPrintf("%s: Error: Invalid script!\n", __func__);
        return false;
    }

    CScript::const_iterator it = script.begin() + 1;
    std::vector<unsigned char> vch;
    opcodetype opcode;

    if (!script.GetOp(it, opcode, vch)) {
        LogPrintf("%s: Error: GetOp failed!\n", __func__);
        return false;
    }

    if (vch.empty()) {
        LogPrintf("%s: Error: Amount bytes empty!\n", __func__);
        return false;
    }

    if (vch.size() > 8) {
        LogPrintf("%s: Error: Amount bytes too large!\n", __func__);
        return false;
    }

    try {
        CDataStream ds(vch, SER_NETWORK, PROTOCOL_VERSION);
        ds >> amount;
    } catch (const std::exception&) {
        LogPrintf("%s: Error: Failed to deserialize amount!\n", __func__);
        return false;
    }

    return true;
}

bool UseCUSFBundleFormat()
{
    if (Params().CUSFBundleFormat())
        return true;

    // Bench/test override: regtest only, so a stray flag can never fork a
    // public network (init refuses it elsewhere).
    return Params().NetworkIDString() == CBaseChainParams::REGTEST &&
        gArgs.GetBoolArg("-cusfbundleformat", false);
}

CScript EncodeWithdrawalFeesCUSF(const CAmount& amount)
{
    // The enforcer's BlindedM6 requires vout[0] to be exactly
    // OP_RETURN PUSH8(fee) with the fee in BIG-endian byte order
    // (bip300301_enforcer lib/types.rs BlindedM6::try_from).
    std::vector<unsigned char> vch(8, 0);
    uint64_t n = (uint64_t)amount;
    for (int i = 7; i >= 0; i--) {
        vch[i] = n & 0xff;
        n >>= 8;
    }

    CScript script;
    script << OP_RETURN;
    script << vch;
    return script;
}

bool DecodeWithdrawalFeesCUSF(const CScript& script, CAmount& amount)
{
    // Expect exactly: OP_RETURN PUSH8 <8 bytes big-endian>
    if (script.size() != 10 || script[0] != OP_RETURN)
        return false;

    CScript::const_iterator it = script.begin() + 1;
    std::vector<unsigned char> vch;
    opcodetype opcode;
    if (!script.GetOp(it, opcode, vch))
        return false;

    if (vch.size() != 8)
        return false;

    uint64_t n = 0;
    for (int i = 0; i < 8; i++)
        n = (n << 8) | vch[i];

    // A mainchain fee cannot exceed the money range
    if (n > (uint64_t)MAX_MONEY)
        return false;

    amount = (CAmount)n;
    return true;
}

uint256 GetWithdrawalRefundMessageHash(const uint256& id)
{
    // Standard format of refund request message
    CHashWriter ss(SER_GETHASH, 0);
    ss << strMessageMagic;
    ss << strRefundMessageMagic;
    ss << id.ToString();

    return ss.GetHash();
}

//! Guess how far we are in the verification process at the given block index
//! require cs_main if pindex has not been validated yet (because nChainTx might be unset)
double GuessVerificationProgress(const ChainTxData& data, const CBlockIndex *pindex) {
    if (pindex == nullptr)
        return 0.0;

    int64_t nNow = time(nullptr);

    double fTxTotal;

    if (pindex->nChainTx <= data.nTxCount) {
        fTxTotal = data.nTxCount + (nNow - data.nTime) * data.dTxRate;
    } else {
        fTxTotal = pindex->nChainTx + (nNow - pindex->GetBlockTime()) * data.dTxRate;
    }

    return pindex->nChainTx / fTxTotal;
}

class CMainCleanup
{
public:
    CMainCleanup() {}
    ~CMainCleanup() {
        // block headers
        BlockMap::iterator it1 = mapBlockIndex.begin();
        for (; it1 != mapBlockIndex.end(); it1++)
            delete (*it1).second;
        mapBlockIndex.clear();
    }
} instance_of_cmaincleanup;
