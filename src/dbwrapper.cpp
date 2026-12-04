// Copyright (c) 2012-2017 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <dbwrapper.h>
#include <crypto/sha256.h>

#include <random.h>

#include <leveldb/cache.h>
#include <leveldb/env.h>
#include <leveldb/filter_policy.h>
#include <memenv.h>
#include <stdint.h>
#include <algorithm>
#include <atomic>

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

static leveldb::Options GetOptions(size_t nCacheSize)
{
    leveldb::Options options;
    options.block_cache = leveldb::NewLRUCache(nCacheSize / 2);
    options.write_buffer_size = nCacheSize / 4; // up to two write buffers may be held in memory simultaneously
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

CDBWrapper::CDBWrapper(const fs::path& path, size_t nCacheSize, bool fMemory, bool fWipe, bool obfuscate)
{
    penv = nullptr;
    readoptions.verify_checksums = true;
    iteroptions.verify_checksums = true;
    iteroptions.fill_cache = false;
    syncoptions.sync = true;
    options = GetOptions(nCacheSize);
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

bool CommitSideDBBlockWrites(CDBWrapper& db, CDBBatch& batch, bool fSync)
{
    CDBWrapper& target = db.m_pRoot ? *db.m_pRoot : db;
    return target.WriteBatch(batch, fSync);
}

bool CommitSideDBOutsideBlock(CDBWrapper& db, CDBBatch& batch, const char* pszName, bool fSync)
{
    if (g_nSideDBBlockBatchesOpen > 0) {
        LogPrintf("CommitSideDBOutsideBlock: %s refused: a block's side DB batch is open, and every side DB write in its "
                  "window goes in that batch\n", pszName);
        return false;
    }
    CDBWrapper& target = db.m_pRoot ? *db.m_pRoot : db;
    if (!target.WriteBatch(batch, fSync))
        return false;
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

bool CDBWrapper::IsEmpty()
{
    std::unique_ptr<CDBIterator> it(NewIterator());
    it->SeekToFirst();
    return !(it->Valid());
}

CDBIterator::CDBIterator(const CDBWrapper &_parent, leveldb::Iterator *_piter) :
    parent(_parent), piter(_piter), m_strNS(_parent.m_strNS) { }
CDBIterator::~CDBIterator() { delete piter; }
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
    Write(std::make_pair(chUndoPrefix, hashBlock), undo);
    return true;
}

uint256 CDBWrapper::HashAllRecords(size_t& nCount, const std::pair<std::string, std::string>* pSkipRecord,
                                   const std::string& strSkipPrefixes, size_t* pnSkipped)
{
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
        if (!strKey.empty() && strSkipPrefixes.find(strKey[0]) != std::string::npos) {
            if (pnSkipped)
                ++*pnSkipped;
            continue;
        }
        const uint64_t nKey = strKey.size(), nValue = strValue.size();
        hasher.Write((const unsigned char*)&nKey, sizeof(nKey));
        hasher.Write((const unsigned char*)strKey.data(), strKey.size());
        hasher.Write((const unsigned char*)&nValue, sizeof(nValue));
        hasher.Write((const unsigned char*)strValue.data(), strValue.size());
        nCount++;
    }
    uint256 hash;
    hasher.Finalize(hash.begin());
    return hash;
}
