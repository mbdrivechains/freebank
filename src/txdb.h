// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2017 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_TXDB_H
#define BITCOIN_TXDB_H

#include <coins.h>
#include <dbwrapper.h>
#include <chain.h>
#include <sidechain.h>
#include <units.h>   // CUnitsBlockUndo, the redo record's units part

#include <atomic>
#include <deque>
#include <list>
#include <map>
#include <mutex>
#include <set>
#include <string>
#include <utility>
#include <vector>

class BitAssetObj;
class BitAsset;
struct CBill;
struct CHouse;
class CPool;
class CBlockIndex;
class CCoinsViewDBCursor;
class SidechainObj;
class SidechainDeposit;
class SidechainTransfer;
class SidechainWithdrawal;
class SidechainWithdrawalBundle;
class uint256;

//! No need to periodic flush if at least this much space still available.
static constexpr int MAX_BLOCK_COINSDB_USAGE = 10;
//! -dbcache default (MiB)
static const int64_t nDefaultDbCache = 450;
//! -dbbatchsize default (bytes)
static const int64_t nDefaultDbBatchSize = 16 << 20;
//! max. -dbcache (MiB)
static const int64_t nMaxDbCache = sizeof(void*) > 4 ? 16384 : 1024;
//! min. -dbcache (MiB)
static const int64_t nMinDbCache = 4;
//! Max memory allocated to block tree DB specific cache, if no -txindex (MiB)
static const int64_t nMaxBlockDBCache = 2;
//! Max memory allocated to block tree DB specific cache, if -txindex (MiB)
// Unlike for the UTXO database, for the txindex scenario the leveldb cache make
// a meaningful difference: https://github.com/bitcoin/bitcoin/pull/8273#issuecomment-229601991
static const int64_t nMaxBlockDBAndTxIndexCache = 1024;
//! Max memory allocated to coin DB specific cache (MiB)
static const int64_t nMaxCoinsDBCache = 8;
//! The shared side DB's LevelDB write buffer (bytes), whatever -dbcache: a burst of five of the largest block batches the
//! block cost rules allow, begun after the idle switch (SideDBIdleSwitch), stays in the memtable, so no block of
//! it waits for a level-0 table to be written. LevelDB holds up to two memtables at once (the one taking writes and the
//! one being written out), each up to one batch past this.
static const size_t SIDEDB_WRITE_BUFFER_SIZE = 128 << 20;
//! The largest side DB batch of a block the block cost rules allow, in CDBBatch::SizeEstimate bytes (sidedb_records_tests'
//! block_batch_bytes_bound).
static const uint64_t SIDEDB_BLOCK_BATCH_MAX_BYTES = 20500000;
//! The most a block's side DB batch grows the memtable (SideDBMemtableGrowthBound of its bytes and entries), at the
//! block cost rules' budgets (sidedb_records_tests' block_memtable_growth_bound).
static const uint64_t SIDEDB_BLOCK_MEMTABLE_MAX_BYTES = 30000000;
//! A start-up rebuild's batches (BuildDepositOutpointIndex): each committed once it reaches this many bytes
//! (CDBBatch::SizeEstimate), so its memory and the table it leaves don't grow with the count of rows.
static const size_t SIDEDB_STARTUP_BATCH_BYTES = 4 << 20;
//! The idle switch (SideDBIdleSwitchDue): at this much memtable growth bound since the last, after 2 s without a block
//! commit, and 10 s after the last (and 10 s without a commit once the bound reaches the write buffer).
static const size_t SIDEDB_IDLE_SWITCH_MIN_BYTES = 8 << 20;
static const int64_t SIDEDB_IDLE_SWITCH_IDLE_MICROS = 2 * 1000 * 1000;
static const int64_t SIDEDB_IDLE_SWITCH_APART_MICROS = 10 * 1000 * 1000;
//! After the idle switch the memtable holds less than SIDEDB_IDLE_SWITCH_MIN_BYTES, so four of the largest block
//! batches after it leave room for a fifth (LevelDB's room test is before each write).
static_assert(SIDEDB_IDLE_SWITCH_MIN_BYTES + 4 * SIDEDB_BLOCK_MEMTABLE_MAX_BYTES <= SIDEDB_WRITE_BUFFER_SIZE,
              "a burst of five of the largest block batches after the idle switch fits the side DB's write buffer");
/** The idle switch's own thread (freebank-sidedbidle): SwitchAndCompactSideDBLevelZero runs there, never on the
 *  scheduler's thread, which also runs the validation callbacks a block's connection may wait for. Started once the
 *  side DB is loaded (init; a test case that wants it); stopped before the side DB closes, after the scheduler's
 *  thread: the stop waits for a switch under way. */
void StartSideDBIdleThread();
void StopSideDBIdleThread();

/** If the thread runs with no switch handed over and the idle switch is due on db (SideDBIdleSwitchDue), the thread is
 *  handed SwitchAndCompactSideDBLevelZero over db's marker key (SideDBMarkerKey); as it begins it drops it (due again)
 *  if a block has committed since or cs_main is held. Returns whether it was handed over. db outlives the switch:
 *  StopSideDBIdleThread waits for it. */
bool HandSideDBIdleSwitch(CDBWrapper& db, size_t nMinBytes, int64_t nIdleMicros, int64_t nApartMicros);

/** The thread's idle switches: how many have ended, how many were dropped as they began (a block committed since the
 *  hand-over, or cs_main held), the last begun one's begin and end (GetTimeMicros; nEnd 0 while it runs), and whether
 *  one is handed over and not yet ended. */
struct SideDBIdleSwitchTimes {
    uint64_t nEnded = 0;
    uint64_t nDropped = 0;
    int64_t nBegin = 0;
    int64_t nEnd = 0;
    bool fBusy = false;
};
SideDBIdleSwitchTimes SideDBIdleSwitchLast();

/** The scheduler's task (init, each second): HandSideDBIdleSwitch on psidedbroot with the constants above, if cs_main
 *  is free (no block connecting). Returns whether the thread was handed a switch. */
bool SideDBIdleSwitch();

//! The on-disk record format version this node writes and demands. Equals
//! FREEBANK_DISK_FORMAT_VERSION except under the regtest-only
//! -diskformatversion override, which exists so the startup gate can be tested
//! (bring a chain up under one version, restart demanding another).
extern int nDiskFormatVersion;
//! The layout stamp this node writes and demands (coins.h FREEBANK_DISK_LAYOUT_STAMP), except under the regtest-only
//! -disklayoutstamp override, which exists so the stamp gate can be tested.
extern uint64_t nDiskLayoutStamp;

struct CDiskTxPos : public CDiskBlockPos
{
    unsigned int nTxOffset; // after header

    ADD_SERIALIZE_METHODS;

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        READWRITE(*static_cast<CDiskBlockPos*>(this));
        READWRITE(VARINT(nTxOffset));
    }

    CDiskTxPos(const CDiskBlockPos &blockIn, unsigned int nTxOffsetIn) : CDiskBlockPos(blockIn.nFile, blockIn.nPos), nTxOffset(nTxOffsetIn) {
    }

    CDiskTxPos() {
        SetNull();
    }

    void SetNull() {
        CDiskBlockPos::SetNull();
        nTxOffset = 0;
    }
};

/** CCoinsView backed by the coin database (chainstate/) */
class CCoinsViewDB final : public CCoinsView
{
protected:
    CDBWrapper db;
public:
    explicit CCoinsViewDB(size_t nCacheSize, bool fMemory = false, bool fWipe = false);

    bool GetCoin(const COutPoint &outpoint, Coin &coin) const override;
    bool HaveCoin(const COutPoint &outpoint) const override;
    uint256 GetBestBlock() const override;
    std::vector<uint256> GetHeadBlocks() const override;
    bool BatchWrite(CCoinsMap &mapCoins, const uint256 &hashBlock) override;
    CCoinsViewCursor *Cursor() const override;

    //! Attempt to update from an older database format. Returns whether an error occurred.
    bool Upgrade();

    //! Read the record-format marker. Returns false when ABSENT, which means
    //! "written by a build that predates the marker" - treat as unknown, never
    //! as current. Written by BatchWrite in the same batch that opens the
    //! transition, so it lands no later than the first record it describes.
    bool ReadDiskFormatVersion(int &nVersion) const;
    size_t EstimateSize() const override;
};

/** Specialization of CCoinsViewCursor to iterate over a CCoinsViewDB */
class CCoinsViewDBCursor: public CCoinsViewCursor
{
public:
    ~CCoinsViewDBCursor() {}

    bool GetKey(COutPoint &key) const override;
    bool GetValue(Coin &coin) const override;
    unsigned int GetValueSize() const override;

    bool Valid() const override;
    void Next() override;

private:
    CCoinsViewDBCursor(CDBIterator* pcursorIn, const uint256 &hashBlockIn):
        CCoinsViewCursor(hashBlockIn), pcursor(pcursorIn) {}
    std::unique_ptr<CDBIterator> pcursor;
    std::pair<char, COutPoint> keyTmp;

    friend class CCoinsViewDB;
};

/** Access to the block database (blocks/index/) */
class CBlockTreeDB : public CDBWrapper
{
public:
    explicit CBlockTreeDB(size_t nCacheSize, bool fMemory = false, bool fWipe = false);

    CBlockTreeDB(const CBlockTreeDB&) = delete;
    CBlockTreeDB& operator=(const CBlockTreeDB&) = delete;

    bool WriteBatchSync(const std::vector<std::pair<int, const CBlockFileInfo*> >& fileInfo, int nLastFile, const std::vector<const CBlockIndex*>& blockinfo);
    bool ReadBlockFileInfo(int nFile, CBlockFileInfo &info);
    bool ReadLastBlockFile(int &nFile);
    bool WriteReindexing(bool fReindexing);
    bool ReadReindexing(bool &fReindexing);
    bool ReadTxIndex(const uint256 &txid, CDiskTxPos &pos);
    bool WriteTxIndex(const std::vector<std::pair<uint256, CDiskTxPos> > &vect);
    bool WriteFlag(const std::string &name, bool fValue);
    bool ReadFlag(const std::string &name, bool &fValue);
    //! Record-format marker for blocks/rev*.dat. It lives HERE rather than in
    //! the chainstate because this DB is wiped by exactly the operation that
    //! regenerates undo data (a full -reindex) and not by -reindex-chainstate.
    bool WriteDiskFormatVersion(int nVersion);
    bool ReadDiskFormatVersion(int &nVersion);
    //! The layout stamp of the records -reindex rebuilds (coins.h FREEBANK_DISK_LAYOUT_STAMP), beside the format marker
    //! and for the same reason: only a full -reindex rewrites it.
    bool WriteDiskLayoutStamp(uint64_t nStamp);
    bool ReadDiskLayoutStamp(uint64_t &nStamp);
    bool LoadBlockIndexGuts(const Consensus::Params& consensusParams, std::function<CBlockIndex*(const uint256&, const uint256&)> insertBlockIndex);
};

/** Access to the sidechain database (blocks/sidechain/) */
/** Refactor 2: the six side DBs are views on one LevelDB (blocks/sidedb), each in its own one-byte namespace. A view's
 *  keys and values are byte for byte what its DB of its own held, under the namespace byte. */
static const char SIDEDB_NS_SIDECHAIN = '\x01';
static const char SIDEDB_NS_ASSET = '\x02';
static const char SIDEDB_NS_BILL = '\x03';
static const char SIDEDB_NS_HOUSE = '\x04';
static const char SIDEDB_NS_POOL = '\x05';
static const char SIDEDB_NS_UNITS = '\x06';

/** The highest recorded deposit: a deposit row's ID, its L1 block and that block's BMM cache height
 *  (CSidechainTreeDB::LastRecordedDepositPos; in memory only) */
struct DepositHighMark {
    uint256 id;
    int nHeight = -1;
    uint256 hashL1;
};

class CSidechainTreeDB : public CSideDBView
{
public:
    CSidechainTreeDB(size_t nCacheSize, bool fMemory = false, bool fWipe = false);
    //! Refactor 2: a view on the shared side DB (blocks/sidedb).
    explicit CSidechainTreeDB(CDBWrapper& root);

    /** An L1 payout from slot 130 FreeBank did not expect, counted once per (m6id, L1 block). */
    struct Shortfall {
        uint256 m6id;
        uint256 hashL1Block;
        CAmount amount = 0;
    };
    /** Refactor 2: the block's sidechain effects (the withdrawals' new statuses, the bundle marks, the block's objects,
     *  the shortfall and paid-L1 records), into batch (a recording batch on the shared
     *  side DB, or on this DB of its own), without the marker, the record or the prune. Reads this DB as it stands, at
     *  hashParent; sets or erases the highest recorded deposit's mark at hashBlock (in memory, not in the batch). */
    bool StageBlockEffects(WriteSetBatch& batch, const uint256& hashBlock, const uint256& hashParent,
                           const std::vector<SidechainWithdrawal>& vWithdrawalUpdate,
                           const std::vector<SidechainWithdrawalBundle>& vBundleMark,
                           const std::vector<std::pair<uint256, const SidechainObj *> >& vObject,
                           const std::vector<Shortfall>& vShortfall,
                           const std::vector<std::pair<uint256, uint256>>& vPaidL1);
    /** The L1 block of the 'S' a bundle's paid mark recorded (by bundle tx hash). */
    bool GetBundlePaidL1(const uint256& hashBundle, uint256& hashL1Block) const;
    /** Has this (m6id, L1 block) payout been counted; the shortfall so far (sats, events). */
    bool HaveShortfall(const uint256& m6id, const uint256& hashL1Block) const;
    /** Known(0, 0) before the first counted shortfall; Unknown (and recorded as damage) if the total doesn't decode,
     *  never a total restarted at 0. */
    FB_NODISCARD Readout<std::pair<CAmount, int64_t>> GetShortfallTotal() const;
    bool GetBestBlock(uint256& hashBlock);

    bool GetWithdrawal(const uint256 & /* Withdrawal ID */, SidechainWithdrawal &withdrawal);
    bool GetWithdrawalBundle(const uint256 & /* Withdrawal Bundle ID */, SidechainWithdrawalBundle &withdrawalBundle);
    bool GetDeposit(const uint256 & /* Deposit ID */, SidechainDeposit &deposit);
    bool HaveDeposits();
    bool HaveDepositNonAmount(const uint256& hashNonAmount);
    /** (DEPOSITS_664_SPEC R3) Is this L1 treasury output already
     *  recorded? Each one is credited once; the record ID is no substitute,
     *  since it also hashes fields the L1 does not fix (nTx). */
    bool HaveDepositOutpoint(const COutPoint& outpoint);
    /** What BuildDepositOutpointIndex read and wrote. */
    struct DepositIndexRebuild {
        size_t nRows = 0, nEntriesBefore = 0, nErased = 0, nWritten = 0, nChunks = 0;
        uint64_t nBytes = 0;
        int64_t nMicros = 0;
    };
    /** Rebuild the outpoint index from the deposit rows (at startup: a DB
     *  written before the index existed has rows but no index, and one an older
     *  build ran on since may have stale entries). False on an unreadable row
     *  (nothing written) or a write failure. Its batches are committed at
     *  nChunkBytes each; tests: nStopAfterChunks > 0 ends it (true) after that
     *  many, as a start cut short would; pStats gets the counts. */
    bool BuildDepositOutpointIndex(size_t nChunkBytes = SIDEDB_STARTUP_BATCH_BYTES, size_t nStopAfterChunks = 0,
                                   DepositIndexRebuild* pStats = nullptr);
    /** The deposit-CTIP baseline. pfPointerSet (optional) distinguishes the two
     *  ways this returns false: no pointer at all (no deposits yet - false) from
     *  a pointer whose ROW is missing (true = a DANGLING baseline, i.e. a
     *  corrupt DB). Callers that size payouts MUST tell them apart: treating a
     *  dangling pointer as "no deposits yet" skips the CTIP-input check and sets
     *  amountPrev=0, which authorises paying out the whole cumulative CTIP. */
    bool GetLastDeposit(SidechainDeposit& deposit, bool* pfPointerSet = nullptr);
    /** Raw read of the baseline pointer, without needing its row to exist.
     *  Used as the deposit DB's crash-replay marker. */
    bool GetLastDepositID(uint256& hashID);
    bool GetLastWithdrawalBundleHash(uint256& hash);

    bool HaveWithdrawalBundle(const uint256& hashWithdrawalBundle) const;

    std::vector<SidechainWithdrawal> GetWithdrawals(const uint8_t & /* nSidechain */);
    /** Every row with status WITHDRAWAL_UNSPENT, from the unspent index, every class (refunds, then users, then rows
     *  a bundle refuses, each in its key order). Each key's row is read and checked as ForEachUnspentWithdrawal does. */
    std::vector<SidechainWithdrawal> GetUnspentWithdrawals();
    /** The unspent rows of one class (UNSPENT_CLASS_*), in key order, one row read a key, until fn returns false;
     *  the first nSkip keys are passed over without reading their rows. A key of the wrong length for its class, or
     *  whose row is missing, not unspent, or keys to another key, is damage (DamageScope): the walk stops there. Each
     *  row read counts in UnspentWithdrawalRowsRead(). */
    void ForEachUnspentWithdrawal(unsigned char nClass, const std::function<bool(const SidechainWithdrawal&)>& fn,
                                  size_t nSkip = 0);
    /** The keys of one class, counted up to nMax: at most nMax keys read, no rows. */
    uint64_t CountUnspentWithdrawalKeys(unsigned char nClass, uint64_t nMax);
    /** The deposit refunds waiting (D-2026-12-30-1's Q at the parent): CountUnspentWithdrawalKeys of the refund class. */
    uint64_t CountWaitingRefunds(uint64_t nMax);
    /** Start-up (security's condition 6): one walk of the rows against the index; on any difference, log it loudly and
     *  make the index match (keys erased and written, in batches of SIDEDB_STARTUP_BATCH_BYTES; a start cut short is
     *  finished by the next). Also builds it on a datadir from before the index, and erases keys of an older layout.
     *  False on an unreadable row or a write failure. Runs on the DB as opened (after a -reindex wipe, the wiped DB). */
    bool CheckUnspentWithdrawalIndex();
    std::vector<SidechainWithdrawalBundle> GetWithdrawalBundles(const uint8_t & /* nSidechain */);
    std::vector<SidechainDeposit> GetDeposits(const uint8_t & /* nSidechain */);
    /** Each deposit row indexed by its ID, in ID order, one at a time from the DB (fn false: stop there); returns the
     *  rows read. */
    uint64_t ForEachDeposit(const std::function<bool(const SidechainDeposit&)>& fn);
    /** The highest BMM cache height of any recorded deposit's L1 block (-1: none, or none the cache knows), as every
     *  row read gives it, with this DB at FreeBank block hashTip. From the mark at hashTip when it holds: its row
     *  recorded and the cache putting its L1 block at its height. Otherwise every row is read (*pnRowsRead gets the
     *  count), and the mark at hashTip made again from them if the cache knows each row's L1 block (else dropped). A
     *  DB whose marker isn't hashTip: every row read, nothing kept. Caller holds cs_main. */
    int LastRecordedDepositPos(const uint256& hashTip, uint64_t* pnRowsRead = nullptr);

private:
    friend struct SideDBTestAccess;
    /** The highest recorded deposit at each of the last FreeBank blocks this DB stood at (HIGH_MARK_BLOCKS of
     *  them): the mark made from the rows at that block, by LastRecordedDepositPos's read there or raised from the
     *  parent's in the block's stage. The rows at a block are the same whenever the DB stands there (deposit rows are
     *  written by a block's stage alone and never erased by one), so an entry stays right for its block, and a
     *  disconnect needs nothing: the parent's entry is the parent's. A block staged and never written leaves an entry
     *  nothing reads, since the DB never stands at that block. This node's own and in memory only: never in the side
     *  DB, so the side DBs of two nodes at one tip are the same whatever each one's calls. Empty at start. Guarded by
     *  cs_main (LastRecordedDepositPos and StageBlockEffects, both under it). */
    struct HighMarkEntry {
        DepositHighMark mark;
        uint64_t nSeq;
    };
    static const size_t HIGH_MARK_BLOCKS = 1000;
    std::map<uint256, HighMarkEntry> m_mapHighMark;
    std::deque<std::pair<uint256, uint64_t>> m_deqHighMark;   // each entry set, oldest first, for the bound
    uint64_t m_nHighMarkSeq = 0;
    uint64_t m_nHighMarksEvicted = 0;   // kept entries pushed out by the bound (tests read it)
    const DepositHighMark* HighMarkAt(const uint256& hashBlock) const;
    void SetHighMark(const uint256& hashBlock, const DepositHighMark& mark);
    void EraseHighMark(const uint256& hashBlock);
    /** Does mark hold here: its row recorded, and the BMM cache putting its L1 block at its height? */
    bool DepositHighMarkHolds(const DepositHighMark& mark);
    /** The mark at hashBlock from the parent's and the block's deposits (StageBlockEffects, with this DB at
     *  hashParent): the parent's, raised to the block's highest deposit; none when the parent has none, the DB isn't
     *  at hashParent, or the block records deposits and the parent's doesn't hold or the cache doesn't know a
     *  deposit's L1 block. Every stage sets or erases the block's entry. */
    void StageDepositHighMark(const uint256& hashBlock, const uint256& hashParent,
                              const std::vector<std::pair<uint256, const SidechainObj *> >& vObject);
    /** Test-only (refactor 2: a side DB never commits by itself; SideDBTestAccess reaches these). One block's sidechain
     *  effects as a DB of its own wrote them before refactor 2: the effects, the marker = hashBlock and the block's
     *  undo record in one batch, the record of pHashPrune erased. */
    bool WriteBlockEffects(const std::vector<SidechainWithdrawal>& vWithdrawalUpdate,
                           const std::vector<SidechainWithdrawalBundle>& vBundleMark,
                           const std::vector<std::pair<uint256, const SidechainObj *> >& vObject,
                           const uint256& hashBlock,
                           const std::vector<Shortfall>& vShortfall = std::vector<Shortfall>(),
                           const std::vector<std::pair<uint256, uint256>>& vPaidL1 = std::vector<std::pair<uint256, uint256>>(),
                           const uint256* pHashPrune = nullptr);
    bool WriteBestBlock(const uint256& hashBlock);
    bool WriteWithdrawalUpdate(const std::vector<SidechainWithdrawal>& vWithdrawal);
    bool WriteWithdrawalBundleUpdate(const SidechainWithdrawalBundle& withdrawalBundle);
};

/** The blocks that dropped the highest recorded deposit's mark (CSidechainTreeDB::LastRecordedDepositPos), since start. */
uint64_t DepositHighMarksDropped();
/** The LastRecordedDepositPos reads that couldn't make the mark again (a row's L1 block outside the BMM cache),
 *  since start. */
uint64_t DepositHighMarkRemakesSkipped();

/** Access to the BitAsset database (blocks/BitAssets/) */
class BitAssetDB : public CSideDBView
{
public:
    BitAssetDB(size_t nCacheSize, bool fMemory = false, bool fWipe = false);
    //! Refactor 2: a view on the shared side DB (blocks/sidedb).
    explicit BitAssetDB(CDBWrapper& root);
    // An RPC index keyed by genesis txid. Consensus never reads it.
    //! Refactor 2: the block's asset records into batch (the shared block batch), so the undo record covers them and a
    //! disconnect's restore erases them.
    void StageBitAssets(WriteSetBatch& batch, const std::vector<BitAsset>& vAsset);

    /** Up to nMax records with txid >= start, in txid order. */
    std::vector<BitAsset> GetAssets(const uint256& start = uint256(), size_t nMax = SIZE_MAX);
    bool GetAsset(const uint256& txid, BitAsset& asset);
};

/** Pruning: each block's WriteBlockEffects in HouseDB, BillDB and PoolDB
 *  also erases the undo record of its ancestor -sidedbundodepth blocks down (pHashPrune), in the same batch, past the
 *  recording. A disconnect never restores a pruned record. 0 keeps every record. A node setting, not a rule: the same
 *  blocks are valid; a reorg deeper than the kept records is refused (SideDBUndoReachable). Below the default only on
 *  regtest. */
static const uint32_t DEFAULT_SIDEDB_UNDO_DEPTH = 2016;
extern uint32_t g_nSideDBUndoDepth;

/** The raw key a side DB's undo record for a block starts with ('u' + the hash; each of its chunks' keys adds the
 *  chunk's index: SideDBUndoChunkKey, dbwrapper.h), and the raw key of the marker. */
std::string SideDBUndoRecordKey(const uint256& hashBlock);
std::string SideDBMarkerKey();
/** A block's undo record in db as its serialized bytes, put together from its chunks (ReadSideDBUndoChunks: Absent,
 *  no record; Unreadable, with strWhy). */
ReadResult ReadSideDBUndoRecordBytes(const CDBWrapper& db, const uint256& hashBlock, std::string& strRecord,
                                     std::string& strWhy, uint32_t* pnChunks = nullptr);
/** Does db hold the block's undo record (its chunk 0)? False: none (pruned, never written, or erased). */
bool HaveSideDBUndoRecord(const CDBWrapper& db, const uint256& hashBlock);
/** Into batch: the block's undo record in db replaced by strRecord's bytes, in chunks (tests, and the conversion). */
void StageSideDBUndoRecordBytes(CDBBatch& batch, const CDBWrapper& db, const uint256& hashBlock,
                                const std::string& strRecord);
/** Into batch: every chunk of the block's undo record in db erased; the number of keys erased. */
size_t StageEraseSideDBUndoRecord(CDBBatch& batch, const CDBWrapper& db, const uint256& hashBlock);
/** Start-up, on the shared side DB before any other read: each block undo record and each house partner record stored
 *  whole (a datadir from before chunks) rewritten in chunks, one batch a record (its key erased, its chunks written),
 *  then the format record. Resumable: a run cut short leaves each record whole or in chunks, and the next start goes
 *  on. Nothing to do once the format record is there. False with strError if the format record doesn't read or names an
 *  unknown format, or a write fails. nUndo, nPartners: the records of each kind converted this run. */
bool ConvertSideDBToChunks(CDBWrapper& root, size_t& nUndo, size_t& nPartners, std::string& strError);
/** getsidedbhashes 3's "sidedb" line: HashAllRecords over the shared side DB's own records, the views' namespaces
 *  (strViews) left out and counted in *pnViews, each undo record hashed whole, the format record left out: the same
 *  hash before and after the conversion. */
uint256 HashSharedSideDBRecords(CDBWrapper& root, size_t& nCount, const std::string& strViews, size_t* pnViews);
/** Regtest only (testing's coverage check, refactor step 3c (d)): the record kinds in a block's undo record, i.e. the
 *  first byte of each key its batch wrote or erased, sorted and once each; ASCII letters and digits as themselves, other
 *  bytes as \xNN; "-" when there are none. */
std::string SideDBWriteKinds(const std::vector<std::string>& vKeys);

/** Undo one block in a side DB from its undo record, in one synced batch: every recorded key
 *  back to its before-image (raw), the record erased, the marker set to hashParent. Reads LevelDB only. False, writing
 *  nothing, if the record is missing, unreadable or names a reserved key; strError says which
 *  ("is missing", ...). */
bool RestoreSideDBBlockUndo(CDBWrapper& db, const uint256& hashBlock, const uint256& hashParent, std::string& strError,
                            const std::string* pstrAlsoErase = nullptr,
                            const std::vector<std::string>* pvAlsoMarkers = nullptr);

/** A key whose serialized bytes are exactly str (no length prefix), for Write, Erase, Exists and Seek. */
struct RawSideKey {
    std::string str;
    template <typename Stream>
    void Serialize(Stream& s) const { s.write(str.data(), str.size()); }
};

/** A withdrawal row's unspent-index key (sidechain.h, DB_SIDECHAIN_UNSPENT_WITHDRAWAL), its bytes relative to the
 *  sidechain DB: the prefix, the class byte, the row's place in its class (a refund's sentinel text, a user
 *  withdrawal's inverted fee; nothing for a row a bundle would refuse), then the row's id. */
std::string UnspentWithdrawalKeyBytes(const SidechainWithdrawal& wt);

/** The withdrawal rows the bundle builder's reads of the unspent index have read, since start. */
uint64_t UnspentWithdrawalRowsRead();

/** Refactor 2: a view's write set (keys relative to the view, final values) into batch, a recording batch on the shared
 *  side DB (or on the view's DB of its own). False, writing nothing more, if a key is reserved. */
bool StageSideDBWrites(WriteSetBatch& batch, const CDBWrapper& view, const SideDBBlockUndo& writes, const char* pszDB);

/** Refactor 2: the raw keys of each view's marker, relative to the shared side DB (the views' namespaces in front):
 *  DB_SIDE_BEST_BLOCK for each of vViews, the units marker for pUnits. Null views are left out. */
std::vector<std::string> SideDBViewMarkerKeys(const std::vector<const CDBWrapper*>& vViews, const CUnitsDB* pUnits);

/** Refactor 2: close a block's batch on the shared side DB: one undo record of every staged write (keys relative to
 *  root), then past the record each view's marker (vMarkers) and the shared one at hashBlock, the record of pHashPrune
 *  erased; one synced commit; then OnBatchCommitted on each of vViews. False if a staged key is reserved or the
 *  write fails. */
bool CommitSharedSideDBBatch(UndoRecordingBatch& batch, CDBWrapper& root, const std::vector<std::string>& vMarkers,
                             const std::vector<CDBWrapper*>& vViews, const uint256& hashBlock, const uint256* pHashPrune);

/** A block's undo record in db (the shared side DB's, or a DB of its own's). False if there is none or it is
 *  unreadable. */
bool ReadSideDBBlockUndo(const CDBWrapper& db, const uint256& hashBlock, SideDBBlockUndo& undo);
/** Refactor 2: the shared side DB's marker (the block its views stand at). False if there is none. */
bool GetSharedSideDBMarker(const CDBWrapper& root, uint256& hashBlock);
/** The same, with its three answers (an unreadable marker is recorded as damage on a marked root). */
FB_NODISCARD ReadResult GetSharedSideDBMarkerRecord(const CDBWrapper& root, uint256& hashBlock);
/** Refactor 2 (security 12-04): every view's marker (vMarkers, as SideDBViewMarkerKeys gives them) must hold the shared
 *  marker's bytes, since one batch writes them all. A view's marker missing counts as different unless the shared one is
 *  missing too (a fresh DB). False with the first that differs in strError: a write to one view outside the batch,
 *  checked at start before anything moves (old per-DB code would act on a split silently). */
bool CheckSideDBViewMarkers(const CDBWrapper& root, const std::vector<std::string>& vMarkers, std::string& strError);
/** Unit tests only: CommitSharedSideDBBatch fails just before its commit (nothing written). */
extern std::atomic<bool> g_fTestFailSideDBCommit;
/** Tests only (a crash state): set the shared side DB's marker alone. */
bool WriteSharedSideDBMarker(CDBWrapper& root, const uint256& hashBlock);

/** One block's final writes in the three side DBs that
 *  commit after BillDB at connect (house, units, pool), kept in BillDB's batch under 'r' + block hash, so they are
 *  durable before any of the three changes. A crash between the commits rolls the lagging DBs forward from it at the
 *  next start (RollForwardInterruptedSideDBConnect). Each list holds every key's FINAL value (raw key, present, raw
 *  value), not a before-image: house and pool in the undo record's format, units in its own. The markers are left out:
 *  applying a list writes the DB's marker as the block. One record at most: the next block's bill batch erases it, and
 *  so does the block's disconnect. */
struct SideDBBlockRedo
{
    SideDBBlockUndo house;
    CUnitsBlockUndo units;   //!< vBefore holds the final values here
    SideDBBlockUndo pool;

    template <typename Stream>
    void Serialize(Stream& s) const
    {
        ::Serialize(s, house);
        ::Serialize(s, units);
        ::Serialize(s, pool);
    }
    template <typename Stream>
    void Unserialize(Stream& s)
    {
        ::Unserialize(s, house);
        ::Unserialize(s, units);
        ::Unserialize(s, pool);
    }
};

/** Writer guard: HouseDB, BillDB and PoolDB are written only by a
 *  block's WriteBlockEffects (the recording batch) and its undo (RestoreBlockUndo / RestoreSideDBBlockUndo). Their named
 *  raw writers are private; tests reach them through this friend, defined in src/test/sidedb_test_access.h.
 *  CDBWrapper's own Write, Erase and WriteBatch stay public on every DB: test/refactor/sidedb_writers_check.py (local CI)
 *  refuses those, and this name, outside the DB layer and the tests. */
struct SideDBTestAccess;

/** On regtest, a house partner record a block skips writing is checked against the
 *  database's bytes (init sets it for regtest; tests may set it). */
extern bool g_fCheckHousePartnersSkip;

/** Access to the house database (blocks/Houses/) */
#include <house.h>   // CHouseMember, HouseMemberPrior, HouseMemberEffects
#include <token.h>   // the token claim records

class HouseDB : public CSideDBView, public HouseEscrowListSource
{
public:
    /** The escrow lists' keys (house.h HouseEscrowListSource). */
    bool IsEscrowListed(uint32_t nHouseID, uint8_t nList, const COutPoint& out) const override;
    std::vector<COutPoint> GetEscrowList(uint32_t nHouseID, uint8_t nList) const override;
    bool ForEachEscrowListed(uint32_t nHouseID, uint8_t nList,
                             const std::function<bool(const COutPoint&)>& fn) const override;
    uint64_t WriteGeneration() const override;   // the house cache's generation: bumped by every write
    /** (Regtest getsidedbhashes) Every house record's list counts equal its keys, and no key names
     *  a house with no record. A full scan; false with the first difference. */
    bool CheckEscrowListCounts(std::string& strError);

    HouseDB(size_t nCacheSize, bool fMemory = false, bool fWipe = false);
    //! Refactor 2: a view on the shared side DB (blocks/sidedb).
    explicit HouseDB(CDBWrapper& root);


    /** WriteBlockEffects in two halves, which ConnectBlock runs apart (the write set goes into the
     *  block's redo record, in BillDB's batch, first). BlockEffectsWrites writes nothing: it gives every key the block's
     *  effects write with its final value, the marker left out. ApplyBlockWrites writes a write set as the block's:
     *  through the recording batch (so the undo record holds the before-images), the marker at the block and the prune
     *  erase, in one synced batch, the house cache cleared around it. The startup roll-forward runs the same
     *  ApplyBlockWrites on the redo record's copy. */
    /** False only on regtest, when a skipped partner record's kept bytes differ from the database's. vHeader: the
     *  houses the block changed only in their header (HouseBlockStage::HeaderRecords), whose 'D' alone it writes. */
    bool BlockEffectsWrites(const std::vector<CHouse>& vHouse, const std::vector<CHouseHeader>& vHeader,
                            const uint32_t* pnLastID,
                            const HouseMemberEffects* pMembers, const TokenEffects* pTokens, SideDBBlockUndo& writes);
    bool BlockEffectsWrites(const std::vector<CHouse>& vHouse, const uint32_t* pnLastID,
                            const HouseMemberEffects* pMembers, const TokenEffects* pTokens, SideDBBlockUndo& writes)
    {
        return BlockEffectsWrites(vHouse, std::vector<CHouseHeader>(), pnLastID, pMembers, pTokens, writes);
    }

    /** The block's undo record (every key WriteBlockEffects wrote, with its value before the block),
     *  read from LevelDB. */
    bool GetBlockUndo(const uint256& hashBlock, SideDBBlockUndo& undo) const;

    /** Token claim records (token.h), written by WriteBlockEffects (TokenEffects). */
    bool GetTokenKeyset(uint32_t nHouseID, uint64_t nKeysetID, CTokenKeyset& rec);
    bool GetTokenIssued(uint32_t nHouseID, const std::vector<unsigned char>& vchB, CTokenMark& rec);
    bool GetTokenSpent(uint32_t nHouseID, const uint256& y, CTokenMark& rec);
    bool GetTokenClaim(uint32_t nHouseID, const uint256& y, CTokenClaim& rec);
    /** A failed house's two-step claim record (token.h CFailedClaim), written by WriteBlockEffects (TokenEffects). */
    bool GetFailedClaim(uint32_t nHouseID, const COutPoint& out, CFailedClaim& rec);
    /** For the RPC: a house's keysets, and up to nMax claims from y start (inclusive), in key order. */
    std::vector<std::pair<uint64_t, CTokenKeyset>> ListTokenKeysets(uint32_t nHouseID);
    std::vector<std::pair<uint256, CTokenClaim>> ListTokenClaims(uint32_t nHouseID, const uint256& start, size_t nMax);
    /** For the RPC and the wallet's collect: up to nMax of a house's two-step claim records from the key start
     *  (inclusive), in key order. Read-only; consensus reads records one at a time (GetFailedClaim). */
    std::vector<std::pair<COutPoint, CFailedClaim>> ListFailedClaims(uint32_t nHouseID, const COutPoint& start, size_t nMax);

    /** Members-only houses: one record per (house, keyid), and the house's record count. */
    bool GetHouseMember(uint32_t nHouseID, const uint160& keyid, CHouseMember& rec);
    uint32_t GetHouseMemberCount(uint32_t nHouseID);
    /** Up to nMax records of one house from keyid start (inclusive), in key order. */
    std::vector<std::pair<uint160, CHouseMember>> ListHouseMembers(uint32_t nHouseID, const uint160& start, size_t nMax);

    bool GetBestBlock(uint256& hashBlock);

    std::vector<CHouse> GetHouses();

    bool GetLastHouseID(uint32_t& nID);
    /** (Regtest getsidedbhashes lastid_by_meaning) The last-id record holding 0, as raw key and value bytes.
     *  Every reader takes it the same as no record (GetLastHouseID's callers start from 0). */
    static std::pair<std::string, std::string> LastIdZeroRecord();
    /** House nHouseID's partner record key ('P' and the id, serialized): its chunks' prefix (SideDBChunkKey). */
    static std::string PartnersRecordKey(uint32_t nHouseID);
    /** The partner records are stored in chunks under their keys (PartnersRecordKey). */
    std::vector<SideDBChunkedKind> ChunkedKinds() const override;
    /** (getsidedbhashes 4, -replaylogbymeaning=4; regtest test hook) HashAllRecords with each house record ('D')
     *  hashed as the whole house's single-record v15 CHouse bytes, rebuilt from the house stored apart (its lists as
     *  'O' keys, its partners as 'P'), so the hash compares by meaning with a single-record store. */
    uint256 HashRecordsByMeaning(size_t& nCount, const std::pair<std::string, std::string>* pSkipRecord,
                                 const std::string& strSkipPrefixes, size_t* pnSkipped);
    bool GetHouse(const uint32_t nID, CHouse& house);
    /** House nID's header alone (its 'D' record; the partner record isn't read): from the cache of decoded records
     *  when it holds the house, else one read of 'D'. Not a house record read for the read guard
     *  (HousePartnersChargedScope). False for no such house, or a header that doesn't decode. */
    bool GetHouseHeader(const uint32_t nID, CHouseHeader& header) const;
    bool GetHouseIDByHash(const uint256& houseID, uint32_t& nID);
    bool HaveHouseHash(const uint256& houseID);
    bool HaveClassID(const std::string& strClassID);
    bool GetHouseIDByClassID(const std::string& strClassID, uint32_t& nID);

    /** GetHouse keeps decoded records, so admission and block reads of a large house
     *  (25,000 listed outpoints cost ~2.4 ms to decode) decode once per database state. Every write clears it, before
     *  and after (WriteBlockEffects, RestoreBlockUndo). Bounded (LRU) by HOUSE_CACHE_MAX_BYTES of serialized size. */
    static const size_t HOUSE_CACHE_MAX_BYTES = 64 * 1024 * 1024;
    size_t HouseCacheBytes() const;
    size_t HouseCacheEntries() const;
    void ClearHouseCache();
    //! Refactor 2: the shared batch wrote this view: drop the decoded records (and bump the generation).
    void OnBatchCommitted() override { ClearHouseCache(); }

private:
    friend struct SideDBTestAccess;
    /** Test-only (refactor 2: a side DB never commits by itself; SideDBTestAccess reaches these). A block's house
     *  effects as a DB of its own wrote them before refactor 2 (BlockEffectsWrites, then ApplyBlockWrites: the write
     *  set, the marker and the block's undo record in one batch); RestoreBlockUndo undoes one such block, the house
     *  cache cleared before and after. */
    bool WriteBlockEffects(const std::vector<CHouse>& vHouse, const uint32_t* pnLastID, const uint256& hashBestBlock,
                           const HouseMemberEffects* pMembers = nullptr,
                           const TokenEffects* pTokens = nullptr,
                           const uint256* pHashPrune = nullptr);
    bool ApplyBlockWrites(const SideDBBlockUndo& writes, const uint256& hashBlock, const uint256* pHashPrune = nullptr);
    bool RestoreBlockUndo(const uint256& hashBlock, const uint256& hashParent, std::string& strError);
    bool WriteHouse(const CHouse& house);
    /** A house's record, its two index keys, its partner record if changed and its lists' staged changes, into a
     *  batch. False only on regtest, when a skipped partner record differs from the database's. */
    bool WriteHouseRecords(CDBBatch& batch, const CHouse& house) const;
    /** A house's header records alone: its 'D', its hash and class indexes and its lists' staged changes (no 'P'). */
    void WriteHouseHeaderRecords(CDBBatch& batch, const CHouseHeader& header) const;
    /** Reads the house's partner record into it, keeping its bytes; sets the lists' source. */
    bool ReadHousePartners(CHouse& house) const;
    bool WriteBestBlock(const uint256& hashBlock);
    bool WriteLastHouseID(const uint32_t nID);

    mutable std::mutex m_cacheMutex;
    mutable std::list<uint32_t> m_lru;   // most recently used first
    struct CacheEntry { CHouse house; size_t nBytes; std::list<uint32_t>::iterator itLru; };
    mutable std::map<uint32_t, CacheEntry> m_cache;
    mutable size_t m_nCacheBytes = 0;
    mutable uint64_t m_nCacheGen = 0;   // bumped by every clear: a read that began before one doesn't insert
};

/** The house record read guard, for its life on this thread: every HouseDB::GetHouse (the house record and its partner
 *  record) must be of a house in *pCharged (the houses whose partner record read the block's walk units charged so far:
 *  BlockWalkMeter::PartnersRead()).
 *  A read outside it is a miss, counted and logged once a house and served as any read (the units never depend on what
 *  was read); under -checkstages (regtest and the unit tests) it asserts, or with HousePartnersChargeMissesKept() set
 *  (the unit tests) its line is kept for HousePartnersChargeMissesTake. Null pCharged: no guard (the walk meter's own
 *  reads). Nests. */
class HousePartnersChargedScope
{
public:
    explicit HousePartnersChargedScope(const std::set<uint32_t>* pCharged);
    ~HousePartnersChargedScope();
    HousePartnersChargedScope(const HousePartnersChargedScope&) = delete;
    HousePartnersChargedScope& operator=(const HousePartnersChargedScope&) = delete;
private:
    const std::set<uint32_t>* const pPrev;
};
/** What the guarded thread is doing, for a miss's line (a static string, e.g. the op's name; null: nothing named). */
void SetHouseReadGuardContext(const char* pszContext);
/** The bill record read guard, as HousePartnersChargedScope for houses: every BillDB::GetBill must be of a bill in
 *  *pCharged (the bills whose read the block's walk units charged so far: BlockWalkMeter::BillsCharged()). A miss is
 *  counted, logged once a bill and served; under -checkstages it asserts, or with g_fHousePartnersChargeMissesKept set
 *  (the unit tests) its line is kept for BillChargeMissesTake. Null pCharged: no guard. Nests. */
class BillsChargedScope
{
public:
    explicit BillsChargedScope(const std::set<uint32_t>* pCharged);
    ~BillsChargedScope();
    BillsChargedScope(const BillsChargedScope&) = delete;
    BillsChargedScope& operator=(const BillsChargedScope&) = delete;
private:
    const std::set<uint32_t>* const pPrev;
};
/** The bill guard's misses since the process started. */
uint64_t BillChargeMisses();
/** The bill misses kept since the last take (the first 20 lines into vOut), and their count; both cleared. */
uint64_t BillChargeMissesTake(std::vector<std::string>& vOut);
/** The guard's misses since the process started. */
uint64_t HousePartnersChargeMisses();
/** The unit tests: keep each miss's line in place of the assert. */
extern std::atomic<bool> g_fHousePartnersChargeMissesKept;
/** The misses kept since the last take (the first 20 lines into vOut), and their count; both cleared. */
uint64_t HousePartnersChargeMissesTake(std::vector<std::string>& vOut);
/** Regtest and the unit tests (-checkstages): each header read a block's checks make (HouseDB::GetHouseHeader through
 *  ConnectBlock's views) also reads the whole house the way the full read does, outside the read guard, and asserts
 *  the two give the same header ('D' bytes) or both nothing. Off by default; a measurement turns it off. */
extern std::atomic<bool> g_fCheckHouseHeaderReads;
/** The check: header (fFound) against fnWhole's read, at pszWhere, house nID. */
void CheckHouseHeaderRead(uint32_t nID, bool fFound, const CHouseHeader& header,
                          const std::function<bool(CHouse&)>& fnWhole, const char* pszWhere);

/** Access to the pool database (blocks/Pools/). nPoolID == nHouseID (one pool
 * per house), so there is NO dense-id assignment and no hash index. */
class PoolDB : public CSideDBView
{
public:
    PoolDB(size_t nCacheSize, bool fMemory = false, bool fWipe = false);
    //! Refactor 2: a view on the shared side DB (blocks/sidedb).
    explicit PoolDB(CDBWrapper& root);

    /** As HouseDB::BlockEffectsWrites: every key the block's pools write (vRemove: the pools it RETIREs), with its
     *  final value; writes nothing. */
    void BlockEffectsWrites(const std::vector<CPool>& vPool, const std::vector<uint32_t>& vRemove, SideDBBlockUndo& writes);
    /** As HouseDB::GetBlockUndo. */
    bool GetBlockUndo(const uint256& hashBlock, SideDBBlockUndo& undo) const;
    bool GetBestBlock(uint256& hashBlock);

    std::vector<CPool> GetPools();

    bool GetPool(const uint32_t nID, CPool& pool);
    bool HavePool(const uint32_t nID);

private:
    friend struct SideDBTestAccess;
    /** Test-only (refactor 2; SideDBTestAccess): as HouseDB's. */
    bool WriteBlockEffects(const std::vector<CPool>& vPool, const std::vector<uint32_t>& vRemove, const uint256& hashBestBlock,
                           const uint256* pHashPrune = nullptr);
    bool ApplyBlockWrites(const SideDBBlockUndo& writes, const uint256& hashBlock, const uint256* pHashPrune = nullptr);
    bool WriteBestBlock(const uint256& hashBlock);
};

/** Access to the bill database (blocks/Bills/) */
class BillDB : public CSideDBView
{
public:
    BillDB(size_t nCacheSize, bool fMemory = false, bool fWipe = false);
    //! Refactor 2: a view on the shared side DB (blocks/sidedb).
    explicit BillDB(CDBWrapper& root);

    //! Refactor 2: the block's bill writes (vRemove: bills to delete, record and hash-index rows) into batch.
    void StageBlockEffects(WriteSetBatch& batch, const std::vector<CBill>& vBill, const std::vector<uint32_t>& vRemove,
                           const uint32_t* pnLastID);
    /** As HouseDB::GetBlockUndo. */
    bool GetBlockUndo(const uint256& hashBlock, SideDBBlockUndo& undo) const;
    /** The block's redo record. False if there is none; *pfPresent says whether a record exists that
     *  couldn't be read. */
    bool GetBlockRedo(const uint256& hashBlock, SideDBBlockRedo& redo, bool* pfPresent = nullptr) const;
    bool GetBestBlock(uint256& hashBlock);

    std::vector<CBill> GetBills();

    bool GetLastBillID(uint32_t& nID);
    /** As HouseDB::LastIdZeroRecord, for the bill last id. */
    static std::pair<std::string, std::string> LastIdZeroRecord();
    bool GetBill(const uint32_t nID, CBill& bill);
    bool GetBillIDByHash(const uint256& billID, uint32_t& nID);
    bool HaveBillHash(const uint256& billID);

private:
    friend struct SideDBTestAccess;
    /** Test-only (refactor 2: a side DB never commits by itself; SideDBTestAccess reaches these). A block's bill
     *  effects as a DB of its own wrote them before refactor 2 (with its marker and undo record; pRedo, if set, as the
     *  block's redo record and pHashRedoErase's erased); RestoreBlockUndo undoes one (its redo record erased too);
     *  EraseBlockRedo and EraseAllRedo erase redo records (refactor 2 writes none). */
    bool WriteBlockEffects(const std::vector<CBill>& vBill, const std::vector<uint32_t>& vRemove,
                           const uint32_t* pnLastID, const uint256& hashBestBlock, const uint256* pHashPrune = nullptr,
                           const SideDBBlockRedo* pRedo = nullptr, const uint256* pHashRedoErase = nullptr);
    bool RestoreBlockUndo(const uint256& hashBlock, const uint256& hashParent, std::string& strError);
    bool EraseBlockRedo(const uint256& hashBlock);
    bool EraseAllRedo(size_t& nErased);
    bool WriteBills(const std::vector<CBill>& vBill);
    bool WriteBestBlock(const uint256& hashBlock);
    bool WriteLastBillID(const uint32_t nID);
};


#endif // BITCOIN_TXDB_H
