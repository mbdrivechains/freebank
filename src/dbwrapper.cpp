// Copyright (c) 2012-2017 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <dbwrapper.h>
#include <crypto/common.h>
#include <crypto/sha256.h>

#include <random.h>

#include <leveldb/cache.h>
#include <leveldb/env.h>
#include <leveldb/filter_policy.h>
#include <memenv.h>
#include <stdint.h>
#include <algorithm>
#include <atomic>
#include <limits>
#include <memory>

class CBitcoinLevelDBLogger : public leveldb::Logger {
public:
    // This code is adapted from posix_logger.h, which is why it is using vsprintf.
    // Please do not do this in normal code
    void Logv(const char * format, va_list ap) override {
            if (!LogAcceptCategory(BCLog::LEVELDB)) {
                return;
            }
            char buffer[500];
            for (int iter = 0; iter < 2; iter++) {
                char* base;
                int bufsize;
                if (iter == 0) {
                    bufsize = sizeof(buffer);
                    base = buffer;
                }
                else {
                    bufsize = 30000;
                    base = new char[bufsize];
                }
                char* p = base;
                char* limit = base + bufsize;

                // Print the message
                if (p < limit) {
                    va_list backup_ap;
                    va_copy(backup_ap, ap);
                    // Do not use vsnprintf elsewhere in bitcoin source code, see above.
                    p += vsnprintf(p, limit - p, format, backup_ap);
                    va_end(backup_ap);
                }

                // Truncate to available space if necessary
                if (p >= limit) {
                    if (iter == 0) {
                        continue;       // Try again with larger buffer
                    }
                    else {
                        p = limit - 1;
                    }
                }

                // Add newline if necessary
                if (p == base || p[-1] != '\n') {
                    *p++ = '\n';
                }

                assert(p <= limit);
                base[std::min(bufsize - 1, (int)(p - base))] = '\0';
                LogPrintf("leveldb: %s", base);
                if (base != buffer) {
                    delete[] base;
                }
                break;
            }
    }
};

static leveldb::Options GetOptions(size_t nCacheSize, size_t nWriteBufferSize)
{
    leveldb::Options options;
    options.block_cache = leveldb::NewLRUCache(nCacheSize / 2);
    // up to two write buffers may be held in memory simultaneously
    options.write_buffer_size = nWriteBufferSize ? nWriteBufferSize : nCacheSize / 4;
    options.filter_policy = leveldb::NewBloomFilterPolicy(10);
    options.compression = leveldb::kNoCompression;
    options.max_open_files = 64;
    options.info_log = new CBitcoinLevelDBLogger();
    if (leveldb::kMajorVersion > 1 || (leveldb::kMajorVersion == 1 && leveldb::kMinorVersion >= 16)) {
        // LevelDB versions before 1.16 consider short writes to be corruption. Only trigger error
        // on corruption in later versions.
        options.paranoid_checks = true;
    }
    return options;
}

CDBWrapper::CDBWrapper(const fs::path& path, size_t nCacheSize, bool fMemory, bool fWipe, bool obfuscate,
                       size_t nWriteBufferSize)
{
    penv = nullptr;
    readoptions.verify_checksums = true;
    iteroptions.verify_checksums = true;
    iteroptions.fill_cache = false;
    syncoptions.sync = true;
    options = GetOptions(nCacheSize, nWriteBufferSize);
    options.create_if_missing = true;
    if (fMemory) {
        penv = leveldb::NewMemEnv(leveldb::Env::Default());
        options.env = penv;
    } else {
        if (fWipe) {
            LogPrintf("Wiping LevelDB in %s\n", path.string());
            leveldb::Status result = leveldb::DestroyDB(path.string(), options);
            dbwrapper_private::HandleError(result);
        }
        TryCreateDirectories(path);
        LogPrintf("Opening LevelDB in %s\n", path.string());
    }
    leveldb::Status status = leveldb::DB::Open(options, path.string(), &pdb);
    dbwrapper_private::HandleError(status);
    LogPrintf("Opened LevelDB successfully\n");

    if (gArgs.GetBoolArg("-forcecompactdb", false)) {
        LogPrintf("Starting database compaction of %s\n", path.string());
        pdb->CompactRange(nullptr, nullptr);
        LogPrintf("Finished database compaction of %s\n", path.string());
    }

    // The base-case obfuscation key, which is a noop.
    obfuscate_key = std::vector<unsigned char>(OBFUSCATE_KEY_NUM_BYTES, '\000');

    bool key_exists = Read(OBFUSCATE_KEY_KEY, obfuscate_key);

    if (!key_exists && obfuscate && IsEmpty()) {
        // Initialize non-degenerate obfuscation if it won't upset
        // existing, non-obfuscated data.
        std::vector<unsigned char> new_key = CreateObfuscateKey();

        // Write `new_key` so we don't obfuscate the key with itself
        Write(OBFUSCATE_KEY_KEY, new_key);
        obfuscate_key = new_key;

        LogPrintf("Wrote new obfuscate key for %s: %s\n", path.string(), HexStr(obfuscate_key));
    }

    LogPrintf("Using obfuscation key for %s: %s\n", path.string(), HexStr(obfuscate_key));
}

CDBWrapper::CDBWrapper(std::unique_ptr<leveldb::DB> pdbIn) : penv(nullptr), pdb(pdbIn.release())
{
    assert(pdb);
    readoptions.verify_checksums = true;
    iteroptions.verify_checksums = true;
    iteroptions.fill_cache = false;
    syncoptions.sync = true;
    obfuscate_key = std::vector<unsigned char>(OBFUSCATE_KEY_NUM_BYTES, '\000');   // the base case, a no-op
}

CDBWrapper::CDBWrapper(CDBWrapper& root, char chNamespace)
    : penv(nullptr), options(root.options), readoptions(root.readoptions), iteroptions(root.iteroptions),
      writeoptions(root.writeoptions), syncoptions(root.syncoptions), pdb(root.pdb), m_strNS(1, chNamespace),
      m_fOwnsDB(false), m_pRoot(&root), obfuscate_key(root.obfuscate_key)
{
    assert(root.m_strNS.empty() && root.m_fOwnsDB);
}

CDBWrapper::~CDBWrapper()
{
    if (!m_fOwnsDB)
        return;   // a view: the root owns pdb and the options' objects
    delete pdb;
    pdb = nullptr;
    delete options.filter_policy;
    options.filter_policy = nullptr;
    delete options.info_log;
    options.info_log = nullptr;
    delete options.block_cache;
    options.block_cache = nullptr;
    delete penv;
    options.env = nullptr;
}

bool CDBWrapper::WriteBatch(CDBBatch& batch, bool fSync)
{
    if (m_fNoOwnCommit) {
        LogPrintf("CDBWrapper::WriteBatch: refused: a side DB view (namespace 0x%02x) commits only through its root, in "
                  "the block's batch or by name (refactor 2)\n", m_strNS.empty() ? 0 : (unsigned char)m_strNS[0]);
        return false;
    }
    assert(batch.parent.pdb == pdb);   // a batch commits only to its own LevelDB
    leveldb::Status status = pdb->Write(fSync ? syncoptions : writeoptions, &batch.batch);
    dbwrapper_private::HandleError(status);
    return true;
}

// Refactor 2: how many block batches on the shared side DB are open (ConnectBlock holds cs_main, so 0 or 1).
static std::atomic<int> g_nSideDBBlockBatchesOpen{0};

SideDBBlockBatch::SideDBBlockBatch(const CDBWrapper& root) : UndoRecordingBatch(root) { ++g_nSideDBBlockBatchesOpen; }
SideDBBlockBatch::~SideDBBlockBatch() { --g_nSideDBBlockBatchesOpen; }

std::vector<std::pair<std::string, size_t>> CDBBatch::Puts() const
{
    struct Collect : public leveldb::WriteBatch::Handler {
        std::vector<std::pair<std::string, size_t>> v;
        void Put(const leveldb::Slice& key, const leveldb::Slice& value) override
        {
            v.emplace_back(key.ToString(), value.size());
        }
        void Delete(const leveldb::Slice&) override {}
    } collect;
    batch.Iterate(&collect);
    return collect.v;
}

std::vector<std::string> CDBBatch::KeysWithPrefix(const std::string& strPrefix) const
{
    struct Collect : public leveldb::WriteBatch::Handler {
        const leveldb::Slice prefix;
        std::vector<std::string> v;
        explicit Collect(const std::string& str) : prefix(str) {}
        void Key(const leveldb::Slice& key)
        {
            if (key.starts_with(prefix))
                v.push_back(key.ToString());
        }
        void Put(const leveldb::Slice& key, const leveldb::Slice&) override { Key(key); }
        void Delete(const leveldb::Slice& key) override { Key(key); }
    } collect(strPrefix);
    batch.Iterate(&collect);
    return collect.v;
}

SideDBBatchCheckFn g_fnSideDBBatchCheck = nullptr;
SideDBCommitBeforeFn g_fnSideDBCommitBefore = nullptr;
SideDBCommittedFn g_fnSideDBCommitted = nullptr;

namespace {
/** target.WriteBatch, between g_fnSideDBCommitBefore and g_fnSideDBCommitted (told how it went, before a throw goes on). */
bool WriteSideDBBatch(CDBWrapper& target, CDBBatch& batch, bool fSync)
{
    // Read once: both are set and cleared together under cs_main, which every commit holds
    const SideDBCommitBeforeFn fnBefore = g_fnSideDBCommitBefore;
    const SideDBCommittedFn fnAfter = fnBefore ? g_fnSideDBCommitted : nullptr;
    if (fnBefore)
        fnBefore(target);
    bool fWritten = false;
    try {
        fWritten = target.WriteBatch(batch, fSync);
    } catch (...) {
        if (fnAfter)
            fnAfter(target, batch, false);
        throw;
    }
    if (fnAfter)
        fnAfter(target, batch, fWritten);
    return fWritten;
}
} // namespace

SideDBBlockWritesStats g_sideDBLastBlockWrites;

bool CommitSideDBBlockWrites(CDBWrapper& db, CDBBatch& batch, bool fSync)
{
    CDBWrapper& target = db.m_pRoot ? *db.m_pRoot : db;
    if (g_fnSideDBBatchCheck)
        g_fnSideDBBatchCheck(target, batch, "a block's side DB writes");
    SideDBBlockWritesStats stats;
    stats.nBatchBytes = batch.SizeEstimate();
    stats.nEntries = batch.Entries();
    stats.nMemBefore = target.DynamicMemoryUsage();
    if (!WriteSideDBBatch(target, batch, fSync))
        return false;
    stats.nMemAfter = target.DynamicMemoryUsage();
    target.m_nBlockBytesSinceSwitch += SideDBMemtableGrowthBound(stats.nBatchBytes, stats.nEntries);
    target.m_nLastBlockCommitMicros = GetTimeMicros();
    g_sideDBLastBlockWrites = stats;
    return true;
}

bool SideDBIdleSwitchDue(CDBWrapper& db, size_t nMinBytes, int64_t nIdleMicros, int64_t nApartMicros,
                         SideDBIdleDue* pDue)
{
    CDBWrapper& target = db.m_pRoot ? *db.m_pRoot : db;
    const size_t nBytes = target.m_nBlockBytesSinceSwitch;
    if (nBytes < nMinBytes)
        return false;
    const int64_t nNow = GetTimeMicros();
    const int64_t nIdle = nBytes >= target.options.write_buffer_size ? std::max(nIdleMicros, nApartMicros) : nIdleMicros;
    if (nNow - target.m_nLastBlockCommitMicros < nIdle || nNow - target.m_nLastIdleSwitchMicros < nApartMicros)
        return false;
    if (pDue) {
        pDue->nBytes = nBytes;
        pDue->nLastCommitMicros = target.m_nLastBlockCommitMicros;
        pDue->nLastSwitchMicros = target.m_nLastIdleSwitchMicros;
    }
    target.m_nBlockBytesSinceSwitch = 0;
    target.m_nLastIdleSwitchMicros = nNow;
    return true;
}

bool SideDBCommittedSince(const CDBWrapper& db, int64_t nCommitMicros)
{
    const CDBWrapper& target = db.m_pRoot ? *db.m_pRoot : db;
    return target.m_nLastBlockCommitMicros != nCommitMicros;
}

void SideDBIdleSwitchUndue(CDBWrapper& db, const SideDBIdleDue& due)
{
    CDBWrapper& target = db.m_pRoot ? *db.m_pRoot : db;
    target.m_nBlockBytesSinceSwitch += due.nBytes;
    target.m_nLastIdleSwitchMicros = due.nLastSwitchMicros;
}

int64_t SwitchAndCompactSideDBLevelZero(CDBWrapper& db, const std::string& strKey)
{
    CDBWrapper& target = db.m_pRoot ? *db.m_pRoot : db;
    const int64_t nStart = GetTimeMicros();
    const leveldb::Slice key(strKey);
    target.pdb->CompactRange(&key, &key);
    return GetTimeMicros() - nStart;
}

bool CommitSideDBOutsideBlock(CDBWrapper& db, CDBBatch& batch, const char* pszName, bool fSync)
{
    if (g_nSideDBBlockBatchesOpen > 0) {
        LogPrintf("CommitSideDBOutsideBlock: %s refused: a block's side DB batch is open, and every side DB write in its "
                  "window goes in that batch\n", pszName);
        return false;
    }
    static const std::string strStartUp = "(start-up)";
    const std::string strName = pszName;
    CDBWrapper& target = db.m_pRoot ? *db.m_pRoot : db;
    if (g_fnSideDBBatchCheck && strName.size() >= strStartUp.size() &&
        strName.compare(strName.size() - strStartUp.size(), strStartUp.size(), strStartUp) == 0)
        g_fnSideDBBatchCheck(target, batch, pszName);
    if (!WriteSideDBBatch(target, batch, fSync))
        return false;
    // Counted for the idle switch as a block's are: a start-up rebuild's batches sit in the memtable too
    target.m_nBlockBytesSinceSwitch += SideDBMemtableGrowthBound(batch.SizeEstimate(), batch.Entries());
    db.OnBatchCommitted();
    return true;
}

// Prefixed with null character to avoid collisions with other keys
//
// We must use a string constructor which specifies length so that we copy
// past the null-terminator.
const std::string CDBWrapper::OBFUSCATE_KEY_KEY("\000obfuscate_key", 14);

const unsigned int CDBWrapper::OBFUSCATE_KEY_NUM_BYTES = 8;

/**
 * Returns a string (consisting of 8 random bytes) suitable for use as an
 * obfuscating XOR key.
 */
std::vector<unsigned char> CDBWrapper::CreateObfuscateKey() const
{
    unsigned char buff[OBFUSCATE_KEY_NUM_BYTES];
    GetRandBytes(buff, OBFUSCATE_KEY_NUM_BYTES);
    return std::vector<unsigned char>(&buff[0], &buff[OBFUSCATE_KEY_NUM_BYTES]);

}

bool CDBWrapper::GetProperty(const std::string& strName, std::string& strValue) const
{
    return pdb->GetProperty(strName, &strValue);
}

size_t CDBWrapper::DynamicMemoryUsage() const
{
    std::string strMemory;
    if (!pdb->GetProperty("leveldb.approximate-memory-usage", &strMemory))
        return 0;
    try {
        return std::stoul(strMemory);
    } catch (const std::exception&) {
        return 0;
    }
}

bool CDBWrapper::IsEmpty()
{
    std::unique_ptr<CDBIterator> it(NewIterator());
    it->SeekToFirst();
    return !(it->Valid());
}

CDBIterator::CDBIterator(const CDBWrapper &_parent, leveldb::Iterator *_piter) :
    parent(_parent), piter(_piter), m_strNS(_parent.m_strNS) { }
CDBIterator::~CDBIterator() { delete piter; }
void CDBIterator::RecordUndecodable() const { parent.RecordUndecodable(); }

void CDBWrapper::RecordUndecodable() const
{
    if (!m_fSideDB)
        return;
    // The namespace bytes are txdb.h's SIDEDB_NS_*; a static string per DB, for DamageAbort's text.
    switch (m_strNS.empty() ? 0 : m_strNS[0]) {
    case '\x01': DamageScope::Record("a sidechain DB record that doesn't decode"); break;
    case '\x02': DamageScope::Record("an asset DB record that doesn't decode"); break;
    case '\x03': DamageScope::Record("a bill DB record that doesn't decode"); break;
    case '\x04': DamageScope::Record("a house DB record that doesn't decode"); break;
    case '\x05': DamageScope::Record("a pool DB record that doesn't decode"); break;
    case '\x06': DamageScope::Record("a units DB record that doesn't decode"); break;
    default: DamageScope::Record("a side DB record that doesn't decode"); break;   // the root (markers, undo), or a test's own DB
    }
}

bool CDBIterator::Valid() const
{
    return piter->Valid() && (m_strNS.empty() || piter->key().starts_with(leveldb::Slice(m_strNS)));
}
void CDBIterator::SeekToFirst()
{
    if (m_strNS.empty())
        piter->SeekToFirst();
    else
        piter->Seek(leveldb::Slice(m_strNS));
}

CDBBatch::CDBBatch(const CDBWrapper &_parent) : parent(_parent), m_strBaseNS(_parent.m_strNS),
    m_strNS(_parent.m_strNS), ssKey(SER_DISK, CLIENT_VERSION), ssValue(SER_DISK, CLIENT_VERSION),
    size_estimate(0) { }

void CDBBatch::SetView(const CDBWrapper& view)
{
    assert(view.pdb == parent.pdb && view.m_strNS.compare(0, m_strBaseNS.size(), m_strBaseNS) == 0);
    assert(view.obfuscate_key == parent.obfuscate_key);
    m_strNS = view.m_strNS;
}
void CDBIterator::Next() { piter->Next(); }

namespace dbwrapper_private {

void HandleError(const leveldb::Status& status)
{
    if (status.ok())
        return;
    LogPrintf("%s\n", status.ToString());
    if (status.IsCorruption())
        throw dbwrapper_error("Database corrupted");
    if (status.IsIOError())
        throw dbwrapper_error("Database I/O error");
    if (status.IsNotFound())
        throw dbwrapper_error("Database entry missing");
    throw dbwrapper_error("Unknown database error");
}

const std::vector<unsigned char>& GetObfuscateKey(const CDBWrapper &w)
{
    return w.obfuscate_key;
}

} // namespace dbwrapper_private

bool CDBWrapper::ReadSerialized(const std::string& strKey, std::string& strValue) const
{
    const std::string strFull = m_strNS + strKey;
    leveldb::Slice slKey(strFull.data(), strFull.size());
    std::string strRaw;
    leveldb::Status status = pdb->Get(readoptions, slKey, &strRaw);
    if (!status.ok()) {
        if (status.IsNotFound())
            return false;
        LogPrintf("LevelDB read failure: %s\n", status.ToString());
        dbwrapper_private::HandleError(status);
    }
    CDataStream ssValue(strRaw.data(), strRaw.data() + strRaw.size(), SER_DISK, CLIENT_VERSION);
    ssValue.Xor(obfuscate_key);
    strValue.assign(ssValue.begin(), ssValue.end());
    return true;
}

bool UndoRecordingBatch::AddUndoRecord(char chUndoPrefix, const uint256& hashBlock, const std::set<std::string>& setLeftOut)
{
    if (m_fAdded)
        return false;
    SideDBBlockUndo undo;
    for (const auto& kv : m_mapTouched) {
        const std::string& strKey = kv.first;
        if (!strKey.empty() && strKey[0] == chUndoPrefix)
            return false;   // a block's effects may never write over an undo record
        if (setLeftOut.count(strKey))
            continue;
        SideDBBlockUndo::Before b;
        b.strKey = strKey;
        b.fPresent = m_db.ReadSerialized(strKey, b.strValue);
        undo.vBefore.push_back(std::move(b));
    }
    m_fAdded = true;
    pmapTouched = nullptr;   // nothing after the record is noted: the record itself, the prune erase
    CDataStream ssRecord(SER_DISK, CLIENT_VERSION);
    ssRecord << undo;
    StageSideDBUndoChunks(*this, chUndoPrefix, hashBlock, std::string(ssRecord.begin(), ssRecord.end()));
    return true;
}

namespace {
/** A key already serialized, written by Seek as its bytes alone. */
struct RawKeyBytes {
    const std::string& str;
    template <typename Stream>
    void Serialize(Stream& s) const { s.write(str.data(), str.size()); }
};
} // namespace

uint32_t SideDBChunkCount(size_t nRecordBytes)
{
    const size_t nFirst = SIDEDB_CHUNK_BYTES - SIDEDB_CHUNK_HEAD_BYTES;
    const uint64_t nRest = nRecordBytes > nFirst ? nRecordBytes - nFirst : 0;
    const uint64_t nChunks = 1 + (nRest + SIDEDB_CHUNK_BYTES - 1) / SIDEDB_CHUNK_BYTES;
    assert(nChunks <= std::numeric_limits<uint32_t>::max());
    return (uint32_t)nChunks;
}

std::string SideDBChunkKey(const std::string& strPrefix, uint32_t nChunk)
{
    std::string strKey = strPrefix;
    unsigned char vchIndex[4];
    WriteBE32(vchIndex, nChunk);
    strKey.append((const char*)vchIndex, sizeof(vchIndex));
    return strKey;
}

void StageSideDBChunks(CDBBatch& batch, const std::string& strPrefix, const std::string& strRecord)
{
    const size_t nFirst = SIDEDB_CHUNK_BYTES - SIDEDB_CHUNK_HEAD_BYTES;
    const uint32_t nChunks = SideDBChunkCount(strRecord.size());
    unsigned char vchHead[SIDEDB_CHUNK_HEAD_BYTES];
    vchHead[0] = 1;   // the version
    WriteLE32(vchHead + 1, nChunks);
    WriteLE64(vchHead + 5, strRecord.size());
    std::string strChunk((const char*)vchHead, sizeof(vchHead));
    strChunk.append(strRecord, 0, nFirst);
    batch.WriteSerialized(SideDBChunkKey(strPrefix, 0), strChunk);
    size_t nPos = std::min(nFirst, strRecord.size());
    for (uint32_t n = 1; n < nChunks; n++) {
        batch.WriteSerialized(SideDBChunkKey(strPrefix, n), strRecord.substr(nPos, SIDEDB_CHUNK_BYTES));
        nPos += SIDEDB_CHUNK_BYTES;
    }
}

ReadResult ReadSideDBChunks(const CDBWrapper& db, const std::string& strPrefix, std::string& strRecord,
                            std::string& strWhy, uint32_t* pnChunks)
{
    strRecord.clear();
    if (pnChunks)
        *pnChunks = 0;
    const std::string strFirst = SideDBChunkKey(strPrefix, 0);
    std::unique_ptr<CDBIterator> it(db.NewIterator());
    uint32_t nExpect = 0, nChunks = 0;
    uint64_t nBytes = 0;
    for (it->Seek(RawKeyBytes{strFirst}); it->Valid(); it->Next()) {
        std::string strKey, strValue;
        it->GetRawKeyValue(strKey, strValue);
        if (strKey.compare(0, strPrefix.size(), strPrefix) != 0)
            break;   // past the record
        if (strKey.size() != strPrefix.size() + 4 ||
                ReadBE32((const unsigned char*)strKey.data() + strPrefix.size()) != nExpect) {
            strWhy = strprintf("has a key out of chunk order after chunk %u", nExpect);
            return ReadResult::Unreadable;
        }
        if (strValue.size() > SIDEDB_CHUNK_BYTES) {
            strWhy = strprintf("has a chunk %u of %u bytes", nExpect, strValue.size());
            return ReadResult::Unreadable;
        }
        if (nExpect == 0) {
            const unsigned char* p = (const unsigned char*)strValue.data();
            if (strValue.size() < SIDEDB_CHUNK_HEAD_BYTES || p[0] != 1) {
                strWhy = "has a first chunk whose head doesn't parse";
                return ReadResult::Unreadable;
            }
            nChunks = ReadLE32(p + 1);
            nBytes = ReadLE64(p + 5);
            const uint64_t nFirst = SIDEDB_CHUNK_BYTES - SIDEDB_CHUNK_HEAD_BYTES;
            const uint64_t nMost = (uint64_t)nChunks * SIDEDB_CHUNK_BYTES;
            // The count its length is written in (SideDBChunkCount), so a rewrite's erase knows the chunks there
            const uint64_t nCount = nBytes > nMost ? 0 :
                                    1 + (nBytes > nFirst ? (nBytes - nFirst + SIDEDB_CHUNK_BYTES - 1) / SIDEDB_CHUNK_BYTES : 0);
            if (nChunks == 0 || nBytes > nMost || nCount != nChunks) {
                strWhy = "has a first chunk whose head doesn't parse";
                return ReadResult::Unreadable;
            }
            strRecord.reserve(nBytes);
            strRecord.append(strValue, SIDEDB_CHUNK_HEAD_BYTES, std::string::npos);
        } else {
            strRecord.append(strValue);
        }
        if (++nExpect > nChunks) {
            strWhy = strprintf("has more chunks than the %u its first one counts", nChunks);
            return ReadResult::Unreadable;
        }
    }
    if (nExpect == 0)
        return ReadResult::Absent;
    if (nExpect != nChunks || strRecord.size() != nBytes) {
        strWhy = strprintf("has %u chunks of %u bytes, its first one counting %u of %u", nExpect, strRecord.size(),
                           nChunks, nBytes);
        return ReadResult::Unreadable;
    }
    if (pnChunks)
        *pnChunks = nChunks;
    return ReadResult::Found;
}

bool HaveSideDBChunks(const CDBWrapper& db, const std::string& strPrefix)
{
    std::string strValue;
    return db.ReadSerialized(SideDBChunkKey(strPrefix, 0), strValue);
}

size_t StageEraseSideDBChunks(CDBBatch& batch, const CDBWrapper& db, const std::string& strPrefix)
{
    std::unique_ptr<CDBIterator> it(db.NewIterator());
    size_t n = 0;
    for (it->Seek(RawKeyBytes{strPrefix}); it->Valid(); it->Next()) {
        std::string strKey;
        it->GetRawKey(strKey);
        if (strKey.compare(0, strPrefix.size(), strPrefix) != 0)
            break;
        batch.EraseSerialized(strKey);
        n++;
    }
    return n;
}

std::string SideDBUndoRecordPrefix(char chPrefix, const uint256& hashBlock)
{
    CDataStream ss(SER_DISK, CLIENT_VERSION);
    ss << std::make_pair(chPrefix, hashBlock);
    return std::string(ss.begin(), ss.end());
}

std::string SideDBUndoChunkKey(char chPrefix, const uint256& hashBlock, uint32_t nChunk)
{
    return SideDBChunkKey(SideDBUndoRecordPrefix(chPrefix, hashBlock), nChunk);
}

void StageSideDBUndoChunks(CDBBatch& batch, char chPrefix, const uint256& hashBlock, const std::string& strRecord)
{
    StageSideDBChunks(batch, SideDBUndoRecordPrefix(chPrefix, hashBlock), strRecord);
}

ReadResult ReadSideDBUndoChunks(const CDBWrapper& db, char chPrefix, const uint256& hashBlock, std::string& strRecord,
                                std::string& strWhy, uint32_t* pnChunks)
{
    return ReadSideDBChunks(db, SideDBUndoRecordPrefix(chPrefix, hashBlock), strRecord, strWhy, pnChunks);
}

bool HaveSideDBUndoChunks(const CDBWrapper& db, char chPrefix, const uint256& hashBlock)
{
    return HaveSideDBChunks(db, SideDBUndoRecordPrefix(chPrefix, hashBlock));
}

size_t StageEraseSideDBUndoChunks(CDBBatch& batch, const CDBWrapper& db, char chPrefix, const uint256& hashBlock)
{
    return StageEraseSideDBChunks(batch, db, SideDBUndoRecordPrefix(chPrefix, hashBlock));
}

void HashRecordBytes(CSHA256& hasher, const std::string& strKey, const std::string& strValue)
{
    unsigned char len[8];
    WriteLE64(len, strKey.size());
    hasher.Write(len, sizeof(len));
    hasher.Write((const unsigned char*)strKey.data(), strKey.size());
    WriteLE64(len, strValue.size());
    hasher.Write(len, sizeof(len));
    hasher.Write((const unsigned char*)strValue.data(), strValue.size());
}

uint256 CDBWrapper::HashAllRecords(size_t& nCount, const std::pair<std::string, std::string>* pSkipRecord,
                                   const std::string& strSkipPrefixes, size_t* pnSkipped,
                                   const std::vector<SideDBChunkedKind>* pChunked)
{
    const std::vector<SideDBChunkedKind> vChunked = pChunked ? *pChunked : ChunkedKinds();
    nCount = 0;
    if (pnSkipped)
        *pnSkipped = 0;
    CDataStream ssObfuscateKey(SER_DISK, CLIENT_VERSION);
    ssObfuscateKey << OBFUSCATE_KEY_KEY;
    const std::string strSkip(ssObfuscateKey.begin(), ssObfuscateKey.end());
    CSHA256 hasher;
    std::unique_ptr<CDBIterator> pcursor(NewIterator());
    for (pcursor->SeekToFirst(); pcursor->Valid(); pcursor->Next()) {
        std::string strKey, strValue;
        pcursor->GetRawKeyValue(strKey, strValue);
        if (strKey == strSkip)
            continue;
        if (pSkipRecord && strKey == pSkipRecord->first && strValue == pSkipRecord->second)
            continue;
        bool fLaterChunk = false;
        for (const SideDBChunkedKind& k : vChunked) {
            if (strKey.size() != k.nPrefixBytes + 4 || strKey.empty() || strKey[0] != k.chKind)
                continue;
            fLaterChunk = ReadBE32((const unsigned char*)strKey.data() + k.nPrefixBytes) != 0;   // read with chunk 0
            std::string strRecord, strWhy;
            if (!fLaterChunk &&
                    ReadSideDBChunks(*this, strKey.substr(0, k.nPrefixBytes), strRecord, strWhy) == ReadResult::Found) {
                strKey.resize(k.nPrefixBytes);
                strValue.swap(strRecord);
            }
            break;
        }
        if (fLaterChunk)
            continue;
        if (!strKey.empty() && strSkipPrefixes.find(strKey[0]) != std::string::npos) {
            if (pnSkipped)
                ++*pnSkipped;
            continue;
        }
        HashRecordBytes(hasher, strKey, strValue);
        nCount++;
    }
    uint256 hash;
    hasher.Finalize(hash.begin());
    return hash;
}
