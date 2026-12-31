// Copyright (c) 2012-2017 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_DBWRAPPER_H
#define BITCOIN_DBWRAPPER_H

#include <clientversion.h>
#include <damage.h>
#include <fs.h>
#include <serialize.h>
#include <streams.h>
#include <util.h>
#include <uint256.h>
#include <utilstrencodings.h>
#include <version.h>

#include <leveldb/db.h>
#include <leveldb/write_batch.h>

#include <atomic>
#include <memory>
#include <cassert>
#include <ios>
#include <map>
#include <set>
#include <string>
#include <utility>
#include <vector>

static const size_t DBWRAPPER_PREALLOC_KEY_SIZE = 64;
static const size_t DBWRAPPER_PREALLOC_VALUE_SIZE = 1024;

/** DAMAGED rule (readview_damaged.md §3a-2): a point read's answer. Absent is a real answer ("no such record");
 *  Unreadable is a record whose bytes don't decode, which on a side DB is damage. */
enum class ReadResult { Found, Absent, Unreadable };

class dbwrapper_error : public std::runtime_error
{
public:
    explicit dbwrapper_error(const std::string& msg) : std::runtime_error(msg) {}
};

class CDBWrapper;
struct SideDBIdleDue;
class CSHA256;

/** Feeds one record to a record hash (HashAllRecords, txdb.cpp HashRecordsByMeaning): the key's length, the key, the
 *  value's length and the value, each length as 8 bytes little-endian, so every host hashes the same bytes. */
void HashRecordBytes(CSHA256& hasher, const std::string& strKey, const std::string& strValue);

/** A kind of record stored in chunks (SideDBChunkKey): its key's first byte, and its key's length (the chunks'
 *  prefix), relative to its DB. */
struct SideDBChunkedKind {
    char chKind;
    size_t nPrefixBytes;
};

/** These should be considered an implementation detail of the specific database.
 */
namespace dbwrapper_private {

/** Handle database error by throwing dbwrapper_error exception.
 */
void HandleError(const leveldb::Status& status);

/** Work around circular dependency, as well as for testing in dbwrapper_tests.
 * Database obfuscation should be considered an implementation detail of the
 * specific database.
 */
const std::vector<unsigned char>& GetObfuscateKey(const CDBWrapper &w);

};

/** Batch of changes queued to be written to a CDBWrapper */
class CDBBatch
{
    friend class CDBWrapper;

private:
    const CDBWrapper &parent;
    //! Refactor 2: the namespace keys are written in (the parent's, or a view's after SetView), and the length of the
    //! parent's own, which touched keys leave out.
    std::string m_strBaseNS;
    std::string m_strNS;
    leveldb::WriteBatch batch;

    CDataStream ssKey;
    CDataStream ssValue;

    size_t size_estimate;
    size_t n_entries = 0;

public:
    //! Raw (serialized) key -> (present, raw serialized value before obfuscation; empty when erased).
    typedef std::map<std::string, std::pair<bool, std::string>> RawWrites;

protected:
    //! (WriteSetBatch) When set, every key this batch writes or erases goes in here with its final
    //! value (the last write or erase of the key wins, as in the LevelDB batch).
    RawWrites* pmapTouched = nullptr;
    //! False: note the keys only (each value left empty), for a batch that needs no write set (UndoRecordingBatch).
    bool fTouchedValues = true;

public:
    /**
     * @param[in] _parent   CDBWrapper that this batch is to be submitted to
     */
    explicit CDBBatch(const CDBWrapper &_parent);   // out of line: CDBWrapper is incomplete here

    /** Refactor 2: write the following keys into view's namespace (a view on the same LevelDB as this batch's DB,
     *  whose namespace starts with the batch's own). Keys noted as touched stay relative to the batch's own DB, so
     *  one batch on the shared DB can carry every view's block writes and one undo record of them all. */
    void SetView(const CDBWrapper& view);
    //! The namespace of the DB this batch was made for (WriteSerialized's keys are relative to it).
    const std::string& BaseNamespace() const { return m_strBaseNS; }

    void Clear()
    {
        batch.Clear();
        size_estimate = 0;
        n_entries = 0;
    }

    template <typename K, typename V>
    void Write(const K& key, const V& value)
    {
        ssKey.reserve(DBWRAPPER_PREALLOC_KEY_SIZE);
        ssKey.write(m_strNS.data(), m_strNS.size());
        ssKey << key;
        leveldb::Slice slKey(ssKey.data(), ssKey.size());

        ssValue.reserve(DBWRAPPER_PREALLOC_VALUE_SIZE);
        ssValue << value;
        if (pmapTouched)
            (*pmapTouched)[std::string(ssKey.data() + m_strBaseNS.size(), ssKey.size() - m_strBaseNS.size())] =
                std::make_pair(true, fTouchedValues ? std::string(ssValue.data(), ssValue.size()) : std::string());
        ssValue.Xor(dbwrapper_private::GetObfuscateKey(parent));
        leveldb::Slice slValue(ssValue.data(), ssValue.size());

        batch.Put(slKey, slValue);
        // LevelDB serializes writes as:
        // - byte: header
        // - varint: key length (1 byte up to 127B, 2 bytes up to 16383B, ...)
        // - byte[]: key
        // - varint: value length
        // - byte[]: value
        // The formula below assumes the key and value are both less than 16k.
        size_estimate += 3 + (slKey.size() > 127) + slKey.size() + (slValue.size() > 127) + slValue.size();
        n_entries++;
        ssKey.clear();
        ssValue.clear();
    }

    template <typename K>
    void Erase(const K& key)
    {
        ssKey.reserve(DBWRAPPER_PREALLOC_KEY_SIZE);
        ssKey.write(m_strNS.data(), m_strNS.size());
        ssKey << key;
        leveldb::Slice slKey(ssKey.data(), ssKey.size());

        batch.Delete(slKey);
        if (pmapTouched)
            (*pmapTouched)[std::string(ssKey.data() + m_strBaseNS.size(), ssKey.size() - m_strBaseNS.size())] = std::make_pair(false, std::string());
        // LevelDB serializes erases as:
        // - byte: header
        // - varint: key length
        // - byte[]: key
        // The formula below assumes the key is less than 16kB.
        size_estimate += 2 + (slKey.size() > 127) + slKey.size();
        n_entries++;
        ssKey.clear();
    }

    /** A write whose key and value are already serialized (SER_DISK, CLIENT_VERSION), as a side DB's undo record keeps
     *  them. The value is obfuscated here exactly as Write() does. */
    void WriteSerialized(const std::string& strKey, const std::string& strValue)
    {
        if (pmapTouched)
            (*pmapTouched)[strKey] = std::make_pair(true, fTouchedValues ? strValue : std::string());
        ssValue.write(strValue.data(), strValue.size());
        ssValue.Xor(dbwrapper_private::GetObfuscateKey(parent));
        const std::string strFull = m_strBaseNS + strKey;
        leveldb::Slice slKey(strFull.data(), strFull.size());
        leveldb::Slice slValue(ssValue.data(), ssValue.size());
        batch.Put(slKey, slValue);
        size_estimate += 3 + (slKey.size() > 127) + slKey.size() + (slValue.size() > 127) + slValue.size();
        n_entries++;
        ssValue.clear();
    }

    /** An erase whose key is already serialized. */
    void EraseSerialized(const std::string& strKey)
    {
        if (pmapTouched)
            (*pmapTouched)[strKey] = std::make_pair(false, std::string());
        const std::string strFull = m_strBaseNS + strKey;
        leveldb::Slice slKey(strFull.data(), strFull.size());
        batch.Delete(slKey);
        size_estimate += 2 + (slKey.size() > 127) + slKey.size();
        n_entries++;
    }

    size_t SizeEstimate() const { return size_estimate; }
    //! The writes and erases in the batch, each one entry in LevelDB's memtable.
    size_t Entries() const { return n_entries; }
    /** Each key this batch writes, raw (as LevelDB gets it: its DB's namespace first), with its value's size in bytes,
     *  in the order written; erases left out. */
    std::vector<std::pair<std::string, size_t>> Puts() const;
    /** Each key this batch writes or erases that starts with strPrefix, raw (its DB's namespace first), in the order
     *  written. */
    std::vector<std::string> KeysWithPrefix(const std::string& strPrefix) const;
};

class CDBIterator
{
private:
    const CDBWrapper &parent;
    leveldb::Iterator *piter;
    //! Refactor 2: the parent's namespace. The iterator sees only keys in it, without it.
    std::string m_strNS;

public:

    /**
     * @param[in] _parent          Parent CDBWrapper instance.
     * @param[in] _piter           The original leveldb iterator.
     */
    CDBIterator(const CDBWrapper &_parent, leveldb::Iterator *_piter);
    ~CDBIterator();

    bool Valid() const;

    void SeekToFirst();

    template<typename K> void Seek(const K& key) {
        CDataStream ssKey(SER_DISK, CLIENT_VERSION);
        ssKey.reserve(DBWRAPPER_PREALLOC_KEY_SIZE);
        ssKey.write(m_strNS.data(), m_strNS.size());
        ssKey << key;
        leveldb::Slice slKey(ssKey.data(), ssKey.size());
        piter->Seek(slKey);
    }

    void Next();

    template<typename K> bool GetKey(K& key) {
        leveldb::Slice slKey = piter->key();
        try {
            CDataStream ssKey(slKey.data() + m_strNS.size(), slKey.data() + slKey.size(), SER_DISK, CLIENT_VERSION);
            ssKey >> key;
        } catch (const std::exception&) {
            return false;
        }
        return true;
    }

    /** False if the value doesn't decode as V; on a side DB that is also recorded as damage in the reader's scope
     *  (damage.h), so a scan that skips the row still reaches its owner. Only a decoder error (std::ios_base::failure)
     *  is damage; anything else (an allocation failure) propagates. */
    template<typename V> bool GetValue(V& value) {
        leveldb::Slice slValue = piter->value();
        try {
            CDataStream ssValue(slValue.data(), slValue.data() + slValue.size(), SER_DISK, CLIENT_VERSION);
            ssValue.Xor(dbwrapper_private::GetObfuscateKey(parent));
            ssValue >> value;
        } catch (const std::ios_base::failure&) {
            RecordUndecodable();
            return false;
        }
        return true;
    }

    template<typename V> bool GetSidechainValue(V& value) { return GetValue(value); }

    unsigned int GetValueSize() {
        return piter->value().size();
    }

private:
    void RecordUndecodable() const;
public:

    /** (Regtest getsidedbhashes) The key's raw bytes and the value's de-obfuscated bytes, as every node agrees on
     *  them (the obfuscation key differs per node). */
    /** The key's raw bytes (relative to the namespace). */
    void GetRawKey(std::string& strKey) {
        leveldb::Slice slKey = piter->key();
        strKey.assign(slKey.data() + m_strNS.size(), slKey.size() - m_strNS.size());
    }

    void GetRawKeyValue(std::string& strKey, std::string& strValue) {
        leveldb::Slice slKey = piter->key(), slValue = piter->value();
        strKey.assign(slKey.data() + m_strNS.size(), slKey.size() - m_strNS.size());
        CDataStream ssValue(slValue.data(), slValue.data() + slValue.size(), SER_DISK, CLIENT_VERSION);
        ssValue.Xor(dbwrapper_private::GetObfuscateKey(parent));
        strValue.assign(ssValue.begin(), ssValue.end());
    }

};

class CDBWrapper
{
    friend const std::vector<unsigned char>& dbwrapper_private::GetObfuscateKey(const CDBWrapper &w);
    friend class CDBBatch;
    friend class CDBIterator;
private:
    //! custom environment this database is using (may be nullptr in case of default environment)
    leveldb::Env* penv;

    //! database options used
    leveldb::Options options;

    //! options used when reading from the database
    leveldb::ReadOptions readoptions;

    //! options used when iterating over values of the database
    leveldb::ReadOptions iteroptions;

    //! options used when writing to the database
    leveldb::WriteOptions writeoptions;

    //! options used when sync writing to the database
    leveldb::WriteOptions syncoptions;

    //! the database itself
    leveldb::DB* pdb;

    //! Refactor 2: this DB's namespace on pdb: empty for a DB of its own (or the shared side DB's root), one byte for
    //! a view. Every key is written and read with it in front; raw keys, iterators and record hashes leave it out.
    std::string m_strNS;
    //! False for a view: the root owns pdb and its options.
    bool m_fOwnsDB = true;
    //! Refactor 2: a view's root (null for a DB of its own). A side DB view's writes commit through it.
    CDBWrapper* m_pRoot = nullptr;
    //! Refactor 2 (security's change 2): set on a side DB view (CSideDBView): its own WriteBatch is refused, and its
    //! writes commit through the root by one of the two named paths below.
    bool m_fNoOwnCommit = false;
    //! DAMAGED rule: a side DB (every CSideDBView, and the shared side DB root, MarkSideDB): a value that doesn't decode
    //! is recorded as damage in the reader's scope (damage.h). Core's DBs (coins, block index) record nothing.
    bool m_fSideDB = false;
    //! Records an undecodable value as damage, on a side DB only.
    void RecordUndecodable() const;
    //! The memtable growth bound (SideDBMemtableGrowthBound) of the commits since the last idle switch, block commits
    //! and the others (SideDBIdleSwitchDue), when the last block commit ended and when the last idle switch was due
    //! (GetTimeMicros).
    std::atomic<size_t> m_nBlockBytesSinceSwitch{0};
    std::atomic<int64_t> m_nLastBlockCommitMicros{0};
    std::atomic<int64_t> m_nLastIdleSwitchMicros{0};
    friend bool CommitSideDBBlockWrites(CDBWrapper& db, CDBBatch& batch, bool fSync);
    friend bool SideDBIdleSwitchDue(CDBWrapper& db, size_t nMinBytes, int64_t nIdleMicros, int64_t nApartMicros,
                                    SideDBIdleDue* pDue);
    friend bool SideDBCommittedSince(const CDBWrapper& db, int64_t nCommitMicros);
    friend void SideDBIdleSwitchUndue(CDBWrapper& db, const SideDBIdleDue& due);
    friend int64_t SwitchAndCompactSideDBLevelZero(CDBWrapper& db, const std::string& strKey);
    friend bool CommitSideDBOutsideBlock(CDBWrapper& db, CDBBatch& batch, const char* pszName, bool fSync);

    //! a key used for optional XOR-obfuscation of the database
    std::vector<unsigned char> obfuscate_key;

    //! the key under which the obfuscation key is stored
    static const std::string OBFUSCATE_KEY_KEY;

    //! the length of the obfuscate key in number of bytes
    static const unsigned int OBFUSCATE_KEY_NUM_BYTES;

    std::vector<unsigned char> CreateObfuscateKey() const;

protected:
    //! Refactor 2: CSideDBView's view constructor (see m_fNoOwnCommit).
    void RefuseOwnCommits() { m_fNoOwnCommit = !m_fOwnsDB; }

public:
    /** DAMAGED rule: this DB holds side DB records (CSideDBView's constructors; init's shared side DB root), so a value
     *  that doesn't decode is damage (m_fSideDB). */
    void MarkSideDB() { m_fSideDB = true; }
    bool IsSideDB() const { return m_fSideDB; }

public:
    /** (Regtest getsidedbhashes) SHA256 over every (key, value) record in key order - the key raw, the value
     *  de-obfuscated - leaving out the obfuscation key's own record; nCount gets the number of records hashed. Two nodes
     *  holding the same state get the same hash. Reads LevelDB only. pSkipRecord, if set,
     *  is one more record to leave out, matched on its raw key and value both (getsidedbhashes lastid_by_meaning
     *  passes a last-id record holding 0). Records whose raw key starts with a byte in strSkipPrefixes are left
     *  out too, and counted in *pnSkipped. The records stored in chunks (SideDBChunkKey) of the kinds in *pChunked
     *  (null: ChunkedKinds()) are each hashed as one record, its key (the chunks' prefix) and its whole bytes, as a
     *  record stored whole would be, and left out and counted as one (a chunk 0 that doesn't read is hashed as its own
     *  bytes; the other chunks aren't hashed or counted). */
    uint256 HashAllRecords(size_t& nCount, const std::pair<std::string, std::string>* pSkipRecord = nullptr,
                           const std::string& strSkipPrefixes = std::string(), size_t* pnSkipped = nullptr,
                           const std::vector<SideDBChunkedKind>* pChunked = nullptr);
    /** The kinds of this DB's records stored in chunks (none; the house DB's partner records). */
    virtual std::vector<SideDBChunkedKind> ChunkedKinds() const { return {}; }

    /** The value LevelDB holds for a raw (serialized) key, de-obfuscated, as Write() serialized it.
     *  False if there is no record. Reads LevelDB only, never a cache. */
    bool ReadSerialized(const std::string& strKey, std::string& strValue) const;

    /**
     * @param[in] path        Location in the filesystem where leveldb data will be stored.
     * @param[in] nCacheSize  Configures various leveldb cache settings.
     * @param[in] fMemory     If true, use leveldb's memory environment.
     * @param[in] fWipe       If true, remove all existing data.
     * @param[in] obfuscate   If true, store data obfuscated via simple XOR. If false, XOR
     *                        with a zero'd byte array.
     * @param[in] nWriteBufferSize  LevelDB's write buffer: how large its memtable grows before it is written to a
     *                        level-0 table. 0: nCacheSize / 4.
     */
    CDBWrapper(const fs::path& path, size_t nCacheSize, bool fMemory = false, bool fWipe = false, bool obfuscate = false,
               size_t nWriteBufferSize = 0);
    /** Refactor 2: a view on root's LevelDB in namespace chNamespace (root must have no namespace of its own and must
     *  outlive the view). */
    CDBWrapper(CDBWrapper& root, char chNamespace);
    /** fbrules only: a root over a database the caller made (src/fbrules' replay database). No files, no env, and the
     *  no-op obfuscation key, read from nowhere. Views over it work as over any root. */
    explicit CDBWrapper(std::unique_ptr<leveldb::DB> pdbIn);
    virtual ~CDBWrapper();
    /** Refactor 2 (security's change 5): called on every view after a batch that may have written it commits
     *  (CommitSharedSideDBBatch), so each cache of decoded records is dropped in one place. */
    virtual void OnBatchCommitted() { }
    CDBWrapper(const CDBWrapper&) = delete;
    CDBWrapper& operator=(const CDBWrapper&) = delete;

    const std::string& Namespace() const { return m_strNS; }
    //! True if other writes to the same LevelDB (a view of this root, the root of this view, or this DB itself).
    bool SharesDB(const CDBWrapper& other) const { return pdb == other.pdb; }

    /** A point read's three answers (readview_damaged.md §3a-2): Absent (no such key: a real answer), Found, or
     *  Unreadable (the bytes pass LevelDB's checksum but don't decode as V). On a side DB an Unreadable is also recorded
     *  as damage in the reader's scope (damage.h). Only a decoder error (std::ios_base::failure) is Unreadable; anything
     *  else (an allocation failure) propagates, and a LevelDB error other than not-found throws, as before. */
    template <typename K, typename V>
    FB_NODISCARD ReadResult ReadRecord(const K& key, V& value) const
    {
        CDataStream ssKey(SER_DISK, CLIENT_VERSION);
        ssKey.reserve(DBWRAPPER_PREALLOC_KEY_SIZE);
        ssKey.write(m_strNS.data(), m_strNS.size());
        ssKey << key;
        leveldb::Slice slKey(ssKey.data(), ssKey.size());

        std::string strValue;
        leveldb::Status status = pdb->Get(readoptions, slKey, &strValue);
        if (!status.ok()) {
            if (status.IsNotFound())
                return ReadResult::Absent;
            LogPrintf("LevelDB read failure: %s\n", status.ToString());
            dbwrapper_private::HandleError(status);
        }
        try {
            CDataStream ssValue(strValue.data(), strValue.data() + strValue.size(), SER_DISK, CLIENT_VERSION);
            ssValue.Xor(obfuscate_key);
            ssValue >> value;
        } catch (const std::ios_base::failure&) {
            RecordUndecodable();
            return ReadResult::Unreadable;
        }
        return ReadResult::Found;
    }

    /** True only if Found (ReadRecord): an Unreadable value reads false here too, and is recorded on a side DB. */
    template <typename K, typename V>
    bool Read(const K& key, V& value) const
    {
        return ReadRecord(key, value) == ReadResult::Found;
    }

    template <typename K, typename V>
    FB_NODISCARD ReadResult ReadSidechainRecord(const K& key, V& value) const
    {
        return ReadRecord(key, value);
    }

    template <typename K, typename V>
    bool ReadSidechain(const K& key, V& value) const
    {
        return ReadRecord(key, value) == ReadResult::Found;
    }

    template <typename K, typename V>
    bool Write(const K& key, const V& value, bool fSync = false)
    {
        CDBBatch batch(*this);
        batch.Write(key, value);
        return WriteBatch(batch, fSync);
    }

    template <typename K>
    bool Exists(const K& key) const
    {
        CDataStream ssKey(SER_DISK, CLIENT_VERSION);
        ssKey.reserve(DBWRAPPER_PREALLOC_KEY_SIZE);
        ssKey.write(m_strNS.data(), m_strNS.size());
        ssKey << key;
        leveldb::Slice slKey(ssKey.data(), ssKey.size());

        std::string strValue;
        leveldb::Status status = pdb->Get(readoptions, slKey, &strValue);
        if (!status.ok()) {
            if (status.IsNotFound())
                return false;
            LogPrintf("LevelDB read failure: %s\n", status.ToString());
            dbwrapper_private::HandleError(status);
        }
        return true;
    }

    template <typename K>
    bool Erase(const K& key, bool fSync = false)
    {
        CDBBatch batch(*this);
        batch.Erase(key);
        return WriteBatch(batch, fSync);
    }

    /** Refactor 2: false, writing nothing, on a side DB view (CSideDBView): its writes commit through its root, in the
     *  block's batch or by name (CommitSideDBBlockWrites, CommitSideDBOutsideBlock). */
    bool WriteBatch(CDBBatch& batch, bool fSync = false);

    // not available for LevelDB; provide for compatibility with BDB
    bool Flush()
    {
        return true;
    }

    bool Sync()
    {
        CDBBatch batch(*this);
        return WriteBatch(batch, true);
    }

    CDBIterator *NewIterator() const
    {
        return new CDBIterator(*this, pdb->NewIterator(iteroptions));
    }

    /**
     * Return true if the database managed by this class contains no entries.
     */
    bool IsEmpty();

    /** LevelDB's estimate of the memory it holds (leveldb.approximate-memory-usage): its block cache in use and its
     *  memtables (the one taking writes and the one being written to a level-0 table). 0 if LevelDB doesn't give it. */
    size_t DynamicMemoryUsage() const;

    /** LevelDB's property strName (DB::GetProperty), false if LevelDB doesn't give it. */
    bool GetProperty(const std::string& strName, std::string& strValue) const;

    template<typename K>
    size_t EstimateSize(const K& key_begin, const K& key_end) const
    {
        CDataStream ssKey1(SER_DISK, CLIENT_VERSION), ssKey2(SER_DISK, CLIENT_VERSION);
        ssKey1.reserve(DBWRAPPER_PREALLOC_KEY_SIZE);
        ssKey2.reserve(DBWRAPPER_PREALLOC_KEY_SIZE);
        ssKey1.write(m_strNS.data(), m_strNS.size());
        ssKey2.write(m_strNS.data(), m_strNS.size());
        ssKey1 << key_begin;
        ssKey2 << key_end;
        leveldb::Slice slKey1(ssKey1.data(), ssKey1.size());
        leveldb::Slice slKey2(ssKey2.data(), ssKey2.size());
        uint64_t size = 0;
        leveldb::Range range(slKey1, slKey2);
        pdb->GetApproximateSizes(&range, 1, &size);
        return size;
    }

    /**
     * Compact a certain range of keys in the database.
     */
    template<typename K>
    void CompactRange(const K& key_begin, const K& key_end) const
    {
        CDataStream ssKey1(SER_DISK, CLIENT_VERSION), ssKey2(SER_DISK, CLIENT_VERSION);
        ssKey1.reserve(DBWRAPPER_PREALLOC_KEY_SIZE);
        ssKey2.reserve(DBWRAPPER_PREALLOC_KEY_SIZE);
        ssKey1.write(m_strNS.data(), m_strNS.size());
        ssKey2.write(m_strNS.data(), m_strNS.size());
        ssKey1 << key_begin;
        ssKey2 << key_end;
        leveldb::Slice slKey1(ssKey1.data(), ssKey1.size());
        leveldb::Slice slKey2(ssKey2.data(), ssKey2.size());
        pdb->CompactRange(&slKey1, &slKey2);
    }

};

/** The snapshot undo: one block's undo record in HouseDB, BillDB or PoolDB. For every key the block's
 *  batch wrote or erased, the key's raw (serialized) bytes and its value before the batch: present with its serialized
 *  bytes, or absent. Entries are in raw-key order, each key once. */
struct SideDBBlockUndo
{
    struct Before {
        std::string strKey;
        bool fPresent = false;
        std::string strValue;   //!< empty when absent
    };
    std::vector<Before> vBefore;

    template <typename Stream>
    void Serialize(Stream& s) const
    {
        WriteCompactSize(s, vBefore.size());
        for (const Before& b : vBefore) {
            ::Serialize(s, b.strKey);
            const uint8_t fPresent = b.fPresent ? 1 : 0;
            ::Serialize(s, fPresent);
            if (b.fPresent)
                ::Serialize(s, b.strValue);
        }
    }

    template <typename Stream>
    void Unserialize(Stream& s)
    {
        vBefore.clear();
        const uint64_t n = ReadCompactSize(s);
        for (uint64_t i = 0; i < n; i++) {
            Before b;
            ::Unserialize(s, b.strKey);
            uint8_t fPresent;
            ::Unserialize(s, fPresent);
            if (fPresent > 1)
                throw std::ios_base::failure("SideDBBlockUndo: bad presence byte");
            b.fPresent = fPresent;
            if (b.fPresent)
                ::Unserialize(s, b.strValue);
            vBefore.push_back(std::move(b));
        }
    }
};

/** A batch that notes every key written or erased through it with the key's final value (raw), so a
 *  block's write set can be kept (the redo record) and applied again. Bookkeeping records (undo 'u', redo 'r') are
 *  written and erased past the notes: they are the only writes that may be, and
 *  noting them would nest records (block X's batch erases undo(X-K); noted, that whole record would become a
 *  before-image inside undo(X)). */
class WriteSetBatch : public CDBBatch
{
public:
    explicit WriteSetBatch(const CDBWrapper& db) : CDBBatch(db) { pmapTouched = &m_mapTouched; }

    /** The keys written or erased so far (raw), each with its final value (left empty in an UndoRecordingBatch). */
    const RawWrites& Touched() const { return m_mapTouched; }
    /** The notes, moved out (the batch notes nothing more afterwards). */
    RawWrites TakeTouched()
    {
        RawWrites m;
        m.swap(m_mapTouched);
        pmapTouched = nullptr;
        return m;
    }

    template <typename K>
    void EraseBookkeeping(const K& key)
    {
        RawWrites* const pSaved = pmapTouched;
        pmapTouched = nullptr;
        Erase(key);
        pmapTouched = pSaved;
    }

    template <typename K, typename V>
    void WriteBookkeeping(const K& key, const V& value)
    {
        RawWrites* const pSaved = pmapTouched;
        pmapTouched = nullptr;
        Write(key, value);
        pmapTouched = pSaved;
    }

protected:
    RawWrites m_mapTouched;
};

/** The batch a side DB writes a connected block in (the snapshot is taken at the DB write layer, never per
 *  operation). It notes every key written or erased through it; then AddUndoRecord reads each
 *  one's value before the batch from LevelDB (never a cache), once per key, and adds the block's undo record to the same
 *  batch, so the effects and their undo commit atomically. The marker is left out (disconnect writes it as the parent's
 *  hash), and so is the undo record itself. */
class UndoRecordingBatch : public WriteSetBatch
{
public:
    explicit UndoRecordingBatch(const CDBWrapper& db) : WriteSetBatch(db), m_db(db) { fTouchedValues = false; }

    /** Call once, after the block's last write. Adds (chUndoPrefix, hashBlock) -> SideDBBlockUndo of every key written
     *  except those in setLeftOut (raw keys). False, writing nothing more, if the block wrote a key under the undo
     *  prefix (a reserved key) or the record was already added. */
    bool AddUndoRecord(char chUndoPrefix, const uint256& hashBlock, const std::set<std::string>& setLeftOut);

private:
    const CDBWrapper& m_db;
    bool m_fAdded = false;
};

/** Refactor 2 (security's change 2, design item 10): the base of the six side DBs (sidechain, asset, bill, house, pool,
 *  units), each a view on the shared side DB (or, in tests, a DB of its own). A side DB never commits by itself: a
 *  block's writes go into the block's batch (SideDBBlockBatch, passed to the Stage* functions) and commit once through
 *  the root (CommitSharedSideDBBatch); the restore commits the same way (RestoreSideDBBlockUndo); a write outside any
 *  block (a start-up index rebuild, the version record) is named, and refused while a block's batch is open
 *  (CommitSideDBOutsideBlock). Write, Erase, WriteBatch and Sync are private here, so a side DB, or a member of one,
 *  that commits by itself does not compile; a view's own commit reached through a CDBWrapper& is refused at run time. */
class CSideDBView : public CDBWrapper
{
public:
    CSideDBView(const fs::path& path, size_t nCacheSize, bool fMemory = false, bool fWipe = false, bool obfuscate = false)
        : CDBWrapper(path, nCacheSize, fMemory, fWipe, obfuscate) { MarkSideDB(); }
    CSideDBView(CDBWrapper& root, char chNamespace) : CDBWrapper(root, chNamespace) { RefuseOwnCommits(); MarkSideDB(); }

private:
    using CDBWrapper::Write;
    using CDBWrapper::Erase;
    using CDBWrapper::WriteBatch;
    using CDBWrapper::Sync;
};

/** Refactor 2: ConnectBlock's one batch on the shared side DB. While one exists, CommitSideDBOutsideBlock refuses, so
 *  no write lands in a block's window outside its batch (and so outside its undo record). */
class SideDBBlockBatch : public UndoRecordingBatch
{
public:
    explicit SideDBBlockBatch(const CDBWrapper& root);
    ~SideDBBlockBatch();
    SideDBBlockBatch(const SideDBBlockBatch&) = delete;
    SideDBBlockBatch& operator=(const SideDBBlockBatch&) = delete;
};

/** Refactor 2: the block's own commit (CommitSharedSideDBBatch, RestoreSideDBBlockUndo): batch, made on db or its root,
 *  through db's root (db itself for a DB of its own). txdb.cpp only (test/refactor/sidedb_writers_check.py). */
bool CommitSideDBBlockWrites(CDBWrapper& db, CDBBatch& batch, bool fSync);

/** A memtable entry's bytes past its batch bytes (CDBBatch::SizeEstimate's count): the 8-byte sequence and type tag
 *  with its length's varint, the skiplist node (16 bytes and 8 for each level past the first: 18.7 at the mean height,
 *  a level in four), and the aligned node's slop, about 3.5. */
static const uint64_t SIDEDB_MEMTABLE_ENTRY_BYTES = 31;
/** The most a batch of nBytes (CDBBatch::SizeEstimate) in nEntries entries (CDBBatch::Entries) grows LevelDB's
 *  memtable: its bytes and its entries' SIDEDB_MEMTABLE_ENTRY_BYTES, and a third more for the arena: an allocation of
 *  1 KiB or less that doesn't fit the arena's 4 KiB block takes a new block, the old one's rest unused (under 1 KiB of
 *  4), and a larger one gets a block of its own. */
inline uint64_t SideDBMemtableGrowthBound(uint64_t nBytes, uint64_t nEntries)
{
    return (nBytes + SIDEDB_MEMTABLE_ENTRY_BYTES * nEntries) * 4 / 3;
}

/** The last CommitSideDBBlockWrites: its batch's bytes (CDBBatch::SizeEstimate) and entries (CDBBatch::Entries), and
 *  LevelDB's memory estimate just before and just after its write (the difference is the memtable's growth). Written
 *  under cs_main; read by the block cost cases. */
struct SideDBBlockWritesStats {
    size_t nBatchBytes = 0;
    size_t nEntries = 0;
    size_t nMemBefore = 0;
    size_t nMemAfter = 0;
};
extern SideDBBlockWritesStats g_sideDBLastBlockWrites;

/** The side DB's idle switch, so a memtable's level-0 write and the compactions after it run between blocks, not inside
 *  a later block's commit or reads. Due once the commits through db's root since the last may have grown the memtable
 *  by nMinBytes (their SideDBMemtableGrowthBound), no block commit has ended for nIdleMicros (and, if they may have
 *  filled the whole write buffer, for nApartMicros, so a switch LevelDB made itself has been written out), and the last
 *  is nApartMicros old; a due switch is counted as made, the counts it reset in *pDue. The caller holds cs_main, so no
 *  block is connecting. */
struct SideDBIdleDue {
    size_t nBytes = 0;              //!< the commits' memtable growth bound since the last
    int64_t nLastCommitMicros = 0;  //!< when the last block commit ended
    int64_t nLastSwitchMicros = 0;  //!< when the last was due
};
bool SideDBIdleSwitchDue(CDBWrapper& db, size_t nMinBytes, int64_t nIdleMicros, int64_t nApartMicros,
                         SideDBIdleDue* pDue = nullptr);
/** Whether a block commit through db's root has ended since nCommitMicros (SideDBIdleDue::nLastCommitMicros). */
bool SideDBCommittedSince(const CDBWrapper& db, int64_t nCommitMicros);
/** A due switch not made after all: due's counts put back, so it is due again at once. */
void SideDBIdleSwitchUndue(CDBWrapper& db, const SideDBIdleDue& due);

/** The idle switch itself: LevelDB's CompactRange over the one raw key strKey (a key every block writes), which writes
 *  the memtable out, compacts every level-0 table into level 1, then at each level below the one table holding that key
 *  into the next; the size compactions that leaves follow in LevelDB's background. Without cs_main: it waits for that
 *  work. Returns its time in microseconds. */
int64_t SwitchAndCompactSideDBLevelZero(CDBWrapper& db, const std::string& strKey);

/** Refactor 2: a side DB write outside any block (a start-up index rebuild, the version record, a test's setup), named
 *  by pszName. Refused (false, logged) while a block's batch is open (SideDBBlockBatch). Commits through db's root, then
 *  calls db.OnBatchCommitted(). The DB layer and the tests only, each name on the writers check's list. */
bool CommitSideDBOutsideBlock(CDBWrapper& db, CDBBatch& batch, const char* pszName, bool fSync);

/** -checkstages (regtest, and the unit tests): when set, called with each batch CommitSideDBBlockWrites applies (a
 *  block's commit, a disconnect) and each start-up writer's (a CommitSideDBOutsideBlock name ending "(start-up)"),
 *  before it's written; db is the DB it's written to (the root), pszWhat names it. Null: no check. */
typedef void (*SideDBBatchCheckFn)(const CDBWrapper& db, const CDBBatch& batch, const char* pszWhat);
extern SideDBBatchCheckFn g_fnSideDBBatchCheck;

/** Each batch CommitSideDBBlockWrites or CommitSideDBOutsideBlock applies: g_fnSideDBCommitBefore just before its
 *  write, g_fnSideDBCommitted once the write has returned (fWritten: true) or failed (false: it returned false or threw;
 *  called before the throw goes on). Every Before has its After, on the same thread. The test hook
 *  g_fTestFailSideDBCommit calls both for the block batch it stops (false). db is the root. Null: none (the clock index
 *  sets both while attached, units.h). */
typedef void (*SideDBCommitBeforeFn)(const CDBWrapper& db);
typedef void (*SideDBCommittedFn)(const CDBWrapper& db, const CDBBatch& batch, bool fWritten);
extern SideDBCommitBeforeFn g_fnSideDBCommitBefore;
extern SideDBCommittedFn g_fnSideDBCommitted;

/** Some side DB records are stored in chunks: a block's undo record (under its prefix and the block hash) and a
 *  house's partner record (under 'P' and the house id). Each chunk is under the record's key (its prefix) and a 4-byte
 *  big-endian chunk index, each value at most SIDEDB_CHUNK_BYTES: no such value is larger than about one LevelDB block
 *  (4 KiB), so a read of a record keyed beside one checks at most about two blocks' bytes, in every table file,
 *  compacted or not. Chunk 0 starts with a head of SIDEDB_CHUNK_HEAD_BYTES: a version byte (1), the chunk count (4
 *  bytes) and the record's length (8 bytes), both little-endian. The record's serialized bytes follow, across the
 *  chunks in index order. A reader checks the count and the length, so a missing or an extra chunk is an error, never
 *  a shorter record. A record always has chunk 0 (an empty record is one chunk), and its chunk count follows from its
 *  length (SideDBChunkCount). */
static const size_t SIDEDB_CHUNK_BYTES = 4096;
static const size_t SIDEDB_CHUNK_HEAD_BYTES = 13;

/** One chunk of a chunked record as stored: its bytes (chunk 0's start with the head). The record kinds' type. */
struct SideDBChunk {
    std::string strBytes;
    template <typename Stream>
    void Serialize(Stream& s) const { s.write(strBytes.data(), strBytes.size()); }
    template <typename Stream>
    void Unserialize(Stream& s)
    {
        if (s.size() > SIDEDB_CHUNK_BYTES)
            throw std::ios_base::failure("SideDBChunk: over the chunk size");
        strBytes.resize(s.size());
        if (!strBytes.empty())
            s.read(&strBytes[0], strBytes.size());
    }
};

/** The chunks a record of nRecordBytes is stored in. */
uint32_t SideDBChunkCount(size_t nRecordBytes);
/** Chunk nChunk's raw key: the record's key strPrefix (raw, relative to its DB), then nChunk big-endian. */
std::string SideDBChunkKey(const std::string& strPrefix, uint32_t nChunk);
/** strRecord (a record's serialized bytes) as chunks under strPrefix, written into batch (raw keys relative to the
 *  batch's own DB). The caller erases any chunk of a record already there that this one doesn't overwrite. */
void StageSideDBChunks(CDBBatch& batch, const std::string& strPrefix, const std::string& strRecord);
/** The record's serialized bytes, put together from its chunks. Absent: no chunk 0 (no record). Unreadable (strWhy
 *  says why): a chunk 0 whose head doesn't parse, a chunk out of index order or of the wrong key length, a chunk value
 *  over SIDEDB_CHUNK_BYTES, fewer or more chunks than the head counts, or bytes summing to another length than it
 *  names, or a count other than its length's (SideDBChunkCount). pnChunks: the count read. */
ReadResult ReadSideDBChunks(const CDBWrapper& db, const std::string& strPrefix, std::string& strRecord,
                            std::string& strWhy, uint32_t* pnChunks = nullptr);
/** Does the record's chunk 0 exist (one point read)? False: no record (as ReadSideDBChunks' Absent). */
bool HaveSideDBChunks(const CDBWrapper& db, const std::string& strPrefix);
/** Every key under strPrefix (the record's chunks, the record stored whole from before chunks, and any other key under
 *  it, which a read finds unreadable) erased in batch, found by a scan of db; the number erased (0: no record). */
size_t StageEraseSideDBChunks(CDBBatch& batch, const CDBWrapper& db, const std::string& strPrefix);

/** The raw key every chunk of a block's undo record starts with (chPrefix, then the hash's 32 bytes), relative to its
 *  DB. */
std::string SideDBUndoRecordPrefix(char chPrefix, const uint256& hashBlock);
/** A block undo record's chunk nChunk's raw key (SideDBChunkKey of SideDBUndoRecordPrefix). */
std::string SideDBUndoChunkKey(char chPrefix, const uint256& hashBlock, uint32_t nChunk);
/** The chunk calls above for a block's undo record, keyed by its prefix and the block hash. */
void StageSideDBUndoChunks(CDBBatch& batch, char chPrefix, const uint256& hashBlock, const std::string& strRecord);
ReadResult ReadSideDBUndoChunks(const CDBWrapper& db, char chPrefix, const uint256& hashBlock, std::string& strRecord,
                                std::string& strWhy, uint32_t* pnChunks = nullptr);
bool HaveSideDBUndoChunks(const CDBWrapper& db, char chPrefix, const uint256& hashBlock);
size_t StageEraseSideDBUndoChunks(CDBBatch& batch, const CDBWrapper& db, char chPrefix, const uint256& hashBlock);

#endif // BITCOIN_DBWRAPPER_H
