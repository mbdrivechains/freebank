// Copyright (c) 2026 The FreeBank developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <units.h>
#include <chainparams.h>
#include <crypto/common.h>
#include <damage.h>
#include <txdb.h>   // SIDEDB_NS_UNITS

#include <util.h>
#include <utilstrencodings.h>

#include <boost/thread.hpp>

#include <atomic>
#include <limits>
#include <memory>
#include <mutex>

CUnitsDB::CUnitsDB(size_t nCacheSize, bool fMemory, bool fWipe)
    : CSideDBView(GetDataDir() / "blocks" / "Units", nCacheSize, fMemory, fWipe) { }

CUnitsDB::CUnitsDB(CDBWrapper& root) : CSideDBView(root, SIDEDB_NS_UNITS) { }

namespace {
/** units.h: the clock index. Its lock (cs) is also held from just before each side DB write on its DB until the index
 *  has caught up with it, so a read never sees a height the write changed that the index doesn't have yet. */
struct ClockIndex {
    struct At {
        int64_t nActive;
        int64_t nMono;
    };
    std::mutex cs;
    const CUnitsDB* pdb = nullptr;
    std::string strPrefix;   // a clock record's raw key on the shared DB, less the height: the units namespace, 'H'
    std::vector<At> v;       // heights 1..v.size()
    bool fStopped = false;   // the last read on from the DB stopped early
    uint64_t nDamageSeen = 0;
    uint64_t nServed = 0;    // reads served since the attach
    uint64_t nChecked = 0;   // of them, read from the DB too (-checkclockindex)

    /** Log the attach's counts (under cs). */
    void LogCounts(const char* pszWhen) const
    {
        LogPrintf("Clock index: %s: %u reads served from the index since the attach, %u checked against the units DB\n",
                  pszWhen, nServed, nChecked);
    }

    /** Read on from the DB past v (under cs). Damage its own reads record (an undecodable value) doesn't count against
     *  it: it stops there. */
    void ReadOn()
    {
        const uint64_t nDamageBefore = DamageScope::RecordedCount();
        fStopped = false;
        const char* pszStop = nullptr;
        uint32_t nNext = (uint32_t)v.size() + 1;
        try {
            std::unique_ptr<CDBIterator> it(const_cast<CUnitsDB*>(pdb)->NewIterator());
            it->Seek(UnitsKey(UNITS_CLOCK_AT).U32(nNext));
            for (; it->Valid(); it->Next(), nNext++) {
                UnitsKey key;
                if (!it->GetKey(key) || key.v.empty() || key.v[0] != UNITS_CLOCK_AT)
                    break;   // past the clock records
                if (key.v.size() != 5 || ReadBE32(key.v.data() + 1) != nNext) {
                    pszStop = "a gap";
                    break;
                }
                UnitsValue value;
                if (!it->GetValue(value) || value.size() != 16) {
                    pszStop = "a record that doesn't decode";
                    break;
                }
                const At at{(int64_t)ReadLE64(value.data()), (int64_t)ReadLE64(value.data() + 8)};
                if (!v.empty() && at.nActive < v.back().nActive) {
                    pszStop = "an nActive below the one before";
                    break;
                }
                v.push_back(at);
            }
        } catch (const std::exception&) {
            pszStop = "a read that threw";
        }
        nDamageSeen += DamageScope::RecordedCount() - nDamageBefore;
        if (pszStop) {
            fStopped = true;
            LogPrintf("Clock index: stopped at height %u (%s); heights from there read the units DB\n", nNext, pszStop);
        }
    }
    /** Load from height 1 (under cs). */
    void Load()
    {
        v.clear();
        nDamageSeen = DamageScope::RecordedCount();
        ReadOn();
    }
    /** The record at key (db's), if held and served (under cs). */
    bool Serve(const CUnitsDB& db, const UnitsKey& key, UnitsValue& value) const
    {
        if (pdb != &db || DamageScope::RecordedCount() != nDamageSeen)
            return false;
        const uint32_t nHeight = ReadBE32(key.v.data() + 1);
        if (nHeight == 0 || nHeight > v.size())
            return false;
        const At& at = v[nHeight - 1];
        value.resize(16);
        WriteLE64(value.data(), (uint64_t)at.nActive);
        WriteLE64(value.data() + 8, (uint64_t)at.nMono);
        return true;
    }
};
ClockIndex g_clockIndex;
std::atomic<uint64_t> g_nClockIndexServed{0};
thread_local bool g_fClockIndexCommitLocked = false;   // this thread's Before took cs for its write

void ClockIndexCommitBefore(const CDBWrapper& db)
{
    ClockIndex& ci = g_clockIndex;
    ci.cs.lock();
    if (ci.pdb && ci.pdb->SharesDB(db)) {
        g_fClockIndexCommitLocked = true;   // held until the After
        return;
    }
    ci.cs.unlock();
}

void ClockIndexCommitted(const CDBWrapper& db, const CDBBatch& batch, bool fWritten)
{
    if (!g_fClockIndexCommitLocked)
        return;
    ClockIndex& ci = g_clockIndex;
    std::lock_guard<std::mutex> lock(ci.cs, std::adopt_lock);
    g_fClockIndexCommitLocked = false;
    if (!fWritten) {
        LogPrintf("Clock index: a side DB write failed; reloading\n");
        ci.LogCounts("before the reload");
        ci.Load();
        return;
    }
    if (DamageScope::RecordedCount() != ci.nDamageSeen) {
        LogPrintf("Clock index: damage was recorded; reloading\n");
        ci.LogCounts("before the reload");
        ci.Load();
        return;
    }
    uint32_t nLow = std::numeric_limits<uint32_t>::max();
    const size_t n = ci.strPrefix.size();
    for (const std::string& strKey : batch.KeysWithPrefix(ci.strPrefix))
        if (strKey.size() == n + 4)
            nLow = std::min(nLow, ReadBE32((const unsigned char*)strKey.data() + n));
    if (nLow == std::numeric_limits<uint32_t>::max())
        return;   // no clock record written or erased
    if (nLow <= ci.v.size())
        ci.v.resize(nLow == 0 ? 0 : nLow - 1);
    else if (ci.fStopped && nLow > ci.v.size() + 1)
        return;   // stopped early below what this batch wrote: still stopped there
    ci.ReadOn();
}

/** Detach (under cs). */
void DetachLocked()
{
    if (g_clockIndex.pdb)
        g_clockIndex.LogCounts("detached");
    g_clockIndex.pdb = nullptr;
    g_clockIndex.v.clear();
    g_fnSideDBCommitBefore = nullptr;
    g_fnSideDBCommitted = nullptr;
}
} // namespace

bool g_fCheckClockIndex = false;

CUnitsDB::~CUnitsDB()
{
    std::lock_guard<std::mutex> lock(g_clockIndex.cs);
    if (g_clockIndex.pdb == this)
        DetachLocked();
}

void ClockIndexAttach(const CUnitsDB& db)
{
    ClockIndex& ci = g_clockIndex;
    std::lock_guard<std::mutex> lock(ci.cs);
    if (ci.pdb)
        ci.LogCounts("attached to another units DB");
    ci.nServed = ci.nChecked = 0;
    ci.pdb = &db;
    ci.strPrefix = db.Namespace() + std::string(1, (char)UNITS_CLOCK_AT);
    ci.Load();
    g_fnSideDBCommitBefore = &ClockIndexCommitBefore;
    g_fnSideDBCommitted = &ClockIndexCommitted;
    LogPrintf("Clock index: %u heights loaded\n", (uint32_t)ci.v.size());
}

void ClockIndexDetach()
{
    std::lock_guard<std::mutex> lock(g_clockIndex.cs);
    DetachLocked();
}

bool ClockIndexAttached()
{
    std::lock_guard<std::mutex> lock(g_clockIndex.cs);
    return g_clockIndex.pdb != nullptr;
}

bool ClockIndexAttachedTo(const CUnitsDB& db)
{
    std::lock_guard<std::mutex> lock(g_clockIndex.cs);
    return g_clockIndex.pdb == &db;
}

uint32_t ClockIndexHeights()
{
    std::lock_guard<std::mutex> lock(g_clockIndex.cs);
    return g_clockIndex.pdb ? (uint32_t)g_clockIndex.v.size() : 0;
}

uint64_t ClockIndexServedForTest() { return g_nClockIndexServed; }

bool CUnitsDB::CheckOrWriteVersion(std::string& strError)
{
    uint256 hashBest;
    uint32_t nVersion = 0;
    const bool fVersion = Read(UnitsKey(UNITS_DB_VERSION), nVersion);
    if (!GetBestBlock(hashBest) || hashBest.IsNull()) {
        if (fVersion && nVersion == UNITS_DB_VERSION_CURRENT)
            return true;
        CDBBatch batch(*this);
        batch.Write(UnitsKey(UNITS_DB_VERSION), UNITS_DB_VERSION_CURRENT);
        if (!CommitSideDBOutsideBlock(*this, batch, "CUnitsDB::CheckOrWriteVersion (start-up)", true)) {
            strError = "Could not write the units database's version";
            return false;
        }
        return true;
    }
    if (fVersion && nVersion == UNITS_DB_VERSION_CURRENT)
        return true;
    // From layout 5 on, the transaction wire format is this build's, so -reindex rebuilds the units DB from the
    // blocks on disk (layout 6 only grew the house rate record).
    if (fVersion && nVersion >= 5) {
        strError = strprintf("The units database (blocks/Units) is layout %u, but this build reads and writes layout %u. "
                             "Restart with -reindex to rebuild it", nVersion, UNITS_DB_VERSION_CURRENT);
        return false;
    }
    // Below layout 5 the transaction wire format differs (it had a vault-move field), so -reindex can't re-read blocks
    // an older build wrote: the data directory's blocks/ and chainstate/ must be resynced from peers.
    strError = strprintf("The units database (blocks/Units) was written by an earlier build (layout %u, this build %u): "
                         "delete the data directory's blocks/ and chainstate/ folders and restart to resync from peers "
                         "(-reindex can't read blocks written before Gold B)", fVersion ? nVersion : 0,
                         UNITS_DB_VERSION_CURRENT);
    return false;
}

ReadResult CUnitsDB::ReadValueRecord(const UnitsKey& key, UnitsValue& value) const
{
    if (key.v.size() == 5 && key.v[0] == UNITS_CLOCK_AT) {   // a clock record: the index's, if it holds it
        std::lock_guard<std::mutex> lock(g_clockIndex.cs);
        if (g_clockIndex.Serve(*this, key, value)) {
            g_nClockIndexServed++;
            g_clockIndex.nServed++;
            if (g_fCheckClockIndex) {   // under the lock, so no write falls between the two reads
                g_clockIndex.nChecked++;
                UnitsValue fromDB;
                const ReadResult r = ReadRecord(key, fromDB);
                if (r != ReadResult::Found || fromDB != value) {
                    LogPrintf("Clock index: height %u reads %s from the index, %s from the DB (-checkclockindex)\n",
                              ReadBE32(key.v.data() + 1), HexStr(value), r == ReadResult::Found ? HexStr(fromDB) : "nothing");
                    assert(!"the clock index differs from the units DB (-checkclockindex)");
                }
            }
            return ReadResult::Found;
        }
    }
    return ReadRecord(key, value);
}

bool CUnitsDB::GetBestBlock(uint256& hashBlock) const
{
    return GetBestBlockRecord(hashBlock) == ReadResult::Found;
}

ReadResult CUnitsDB::GetBestBlockRecord(uint256& hashBlock) const
{
    return ReadRecord(UnitsKey(UNITS_BEST_BLOCK), hashBlock);
}

bool CUnitsDB::WriteBlock(const std::map<UnitsKey, UnitsSlot>& mapChange, const std::map<UnitsKey, UnitsSlot>& mapBefore,
                          const uint256& hashBlock, const uint256* pHashPrune)
{
    CDBBatch batch(*this);
    CUnitsBlockUndo undo;
    for (const std::pair<const UnitsKey, UnitsSlot>& p : mapChange) {
        // The undo record and the marker live in this DB too: a block's state may never write over them.
        if (p.first.v.empty() || p.first.v[0] == UNITS_BEST_BLOCK || p.first.v[0] == UNITS_BLOCK_UNDO)
            return error("%s: block %s writes a reserved units key", __func__, hashBlock.ToString());
        if (p.second)
            batch.Write(p.first, *p.second);
        else
            batch.Erase(p.first);
        std::map<UnitsKey, UnitsSlot>::const_iterator it = mapBefore.find(p.first);
        if (it == mapBefore.end())
            return error("%s: block %s: no before-image for a changed key", __func__, hashBlock.ToString());
        undo.vBefore.emplace_back(p.first, it->second);
    }
    // Every block writes its record, empty if it changed nothing, so a missing record always means damage. (A
    // connected block always changes the clock keys, so on a chain the record is never empty.)
    batch.Write(UnitsKey(UNITS_BLOCK_UNDO).Hash(hashBlock), undo);
    // The record -sidedbundodepth blocks down is erased with the other three DBs' records: kept for good, the units
    // undo would grow without bound, one record a block for the life of the chain.
    // A missing record inside that depth is damage, refused up front.
    if (pHashPrune)
        batch.Erase(UnitsKey(UNITS_BLOCK_UNDO).Hash(*pHashPrune));
    batch.Write(UnitsKey(UNITS_BEST_BLOCK), hashBlock);
    return CommitSideDBOutsideBlock(*this, batch, "CUnitsDB::WriteBlock (tests)", true);
}

bool CUnitsDB::WriteBlockChanges(const CUnitsBlockUndo& changes, const uint256& hashBlock, const uint256* pHashPrune)
{
    std::map<UnitsKey, UnitsSlot> mapChange, mapBefore;
    for (const std::pair<UnitsKey, UnitsSlot>& p : changes.vBefore) {
        mapChange[p.first] = p.second;
        UnitsValue value;
        mapBefore[p.first] = ReadValue(p.first, value) ? UnitsSlot(value) : UnitsSlot();
    }
    return WriteBlock(mapChange, mapBefore, hashBlock, pHashPrune);
}

bool CUnitsDB::StageBlockChanges(WriteSetBatch& batch, const CUnitsBlockUndo& changes, const uint256& hashBlock)
{
    batch.SetView(*this);
    for (const std::pair<UnitsKey, UnitsSlot>& p : changes.vBefore) {
        if (p.first.v.empty() || p.first.v[0] == UNITS_BEST_BLOCK || p.first.v[0] == UNITS_BLOCK_UNDO)
            return error("%s: block %s writes a reserved units key", __func__, hashBlock.ToString());
        if (p.second)
            batch.Write(p.first, *p.second);
        else
            batch.Erase(p.first);
    }
    return true;
}

bool CUnitsDB::HaveBlockUndo(const uint256& hashBlock) const
{
    return Exists(UnitsKey(UNITS_BLOCK_UNDO).Hash(hashBlock));
}

bool CUnitsDB::GetBlockUndo(const uint256& hashBlock, CUnitsBlockUndo& undo) const
{
    return Read(UnitsKey(UNITS_BLOCK_UNDO).Hash(hashBlock), undo);
}

bool CUnitsDB::UndoBlock(const uint256& hashBlock, const uint256& hashPrev)
{
    const UnitsKey keyUndo = UnitsKey(UNITS_BLOCK_UNDO).Hash(hashBlock);
    CUnitsBlockUndo undo;
    const bool fHaveUndo = Read(keyUndo, undo);
    if (!fHaveUndo && Exists(keyUndo))
        return error("%s: block %s: unreadable undo record", __func__, hashBlock.ToString());
    // Every connected block writes a units undo record (AdvanceChainClock changes the clock keys each block), so a
    // missing one is damage, never "this block changed nothing": read that way, the disconnect would diverge silently.
    if (!fHaveUndo)
        return error("%s: block %s: missing undo record", __func__, hashBlock.ToString());

    CDBBatch batch(*this);
    for (const std::pair<UnitsKey, UnitsSlot>& p : undo.vBefore) {
        if (p.second)
            batch.Write(p.first, *p.second);
        else
            batch.Erase(p.first);
    }
    if (fHaveUndo)
        batch.Erase(keyUndo);
    batch.Write(UnitsKey(UNITS_BEST_BLOCK), hashPrev);
    return CommitSideDBOutsideBlock(*this, batch, "CUnitsDB::UndoBlock (tests)", true);
}

std::vector<std::pair<UnitsKey, UnitsValue>> CUnitsDB::Scan(const UnitsKey& prefix, const UnitsKey& start, size_t nMax) const
{
    std::vector<std::pair<UnitsKey, UnitsValue>> vOut;
    std::unique_ptr<CDBIterator> pcursor(const_cast<CUnitsDB*>(this)->NewIterator());
    pcursor->Seek(start.v.empty() ? prefix : start);
    while (pcursor->Valid() && vOut.size() < nMax) {
        boost::this_thread::interruption_point();
        UnitsKey key;
        if (!pcursor->GetKey(key) || !key.HasPrefix(prefix))
            break;
        UnitsValue value;
        if (pcursor->GetValue(value))
            vOut.emplace_back(std::move(key), std::move(value));
        pcursor->Next();
    }
    return vOut;
}

ReadResult CUnitsView::ReadDBRecord(const UnitsKey& key, UnitsValue& value) const
{
    if (!pdb)
        return ReadResult::Absent;
    DamageScope::AssertOpen("units read");   // every units read has an owner for a damaged record (damage.h)
    return pdb->ReadValueRecord(key, value);
}

UnitsSlot CUnitsView::ReadDB(const UnitsKey& key) const
{
    UnitsValue value;
    if (ReadDBRecord(key, value) == ReadResult::Found)
        return value;
    return boost::none;   // absent, or unreadable (recorded: the block that reads it aborts before its commit)
}

bool CUnitsView::DBHasConnected() const
{
    uint256 hashBest;
    if (!pdb)
        return false;
    DamageScope::AssertOpen("units read");
    const ReadResult r = pdb->GetBestBlockRecord(hashBest);
    if (r == ReadResult::Unreadable)
        return true;   // recorded: a marker that doesn't decode is never "no block yet", so a missing clock is Unknown
    if (r == ReadResult::Absent || hashBest.IsNull())
        return false;
    // Disconnecting block 1 steps the marker back to genesis, and block 1's undo takes the chain clock away with it.
    // The genesis block itself, not the consensus field (a unit test's connect names its block as genesis there).
    return hashBest != Params().GenesisBlock().GetHash();
}

ReadResult CUnitsView::GetRawRecord(const UnitsKey& key, UnitsValue& value) const
{
    std::map<UnitsKey, UnitsSlot>::const_iterator it = mapChange.find(key);
    if (it != mapChange.end()) {
        if (!it->second)
            return ReadResult::Absent;
        value = *it->second;
        return ReadResult::Found;
    }
    return ReadDBRecord(key, value);
}

void CUnitsView::Set(const UnitsKey& key, const UnitsSlot& slot)
{
    if (fJournal) {
        const auto it = mapChange.find(key);
        vJournal.push_back(JournalEntry{key, it != mapChange.end(), it != mapChange.end() ? it->second : UnitsSlot(),
                                        mapBefore.count(key) != 0});
    }
    if (!mapBefore.count(key))
        mapBefore[key] = ReadDB(key);
    mapChange[key] = slot;
}

void CUnitsView::RollBackJournal()
{
    for (auto it = vJournal.rbegin(); it != vJournal.rend(); ++it) {
        if (it->fHadChange)
            mapChange[it->key] = it->change;
        else
            mapChange.erase(it->key);
        if (!it->fHadBefore)
            mapBefore.erase(it->key);
    }
    vJournal.clear();
    fJournal = false;
}

void CUnitsView::PutRaw(const UnitsKey& key, const UnitsValue& value)
{
    Set(key, UnitsSlot(value));
}

void CUnitsView::Erase(const UnitsKey& key)
{
    Set(key, boost::none);
}

std::vector<std::pair<UnitsKey, UnitsValue>> CUnitsView::Scan(const UnitsKey& prefix, const UnitsKey& start, size_t nMax) const
{
    const UnitsKey& from = start.v.empty() ? prefix : start;
    std::vector<std::pair<UnitsKey, UnitsValue>> vOut;
    std::map<UnitsKey, UnitsSlot>::const_iterator itChange = mapChange.lower_bound(from);

    // Walk the DB and this view's writes together, in key order; a key this view wrote is read from the view.
    std::unique_ptr<CDBIterator> pcursor;
    if (pdb) {
        DamageScope::AssertOpen("units scan");
        pcursor.reset(const_cast<CUnitsDB*>(pdb)->NewIterator());
        pcursor->Seek(from);
    }
    while (vOut.size() < nMax) {
        boost::this_thread::interruption_point();
        UnitsKey keyDB;
        bool fDB = pcursor && pcursor->Valid() && pcursor->GetKey(keyDB) && keyDB.HasPrefix(prefix);
        const bool fChange = itChange != mapChange.end() && itChange->first.HasPrefix(prefix);
        if (!fDB && !fChange)
            break;
        if (fChange && (!fDB || !(keyDB < itChange->first))) {
            if (fDB && keyDB == itChange->first)
                pcursor->Next();                  // the view's write replaces the stored value
            if (itChange->second)
                vOut.emplace_back(itChange->first, *itChange->second);
            ++itChange;
            continue;
        }
        UnitsValue value;
        if (pcursor->GetValue(value))
            vOut.emplace_back(std::move(keyDB), std::move(value));
        pcursor->Next();
    }
    return vOut;
}

void CUnitsView::GetChanges(std::map<UnitsKey, UnitsSlot>& mapChangeOut, std::map<UnitsKey, UnitsSlot>& mapBeforeOut) const
{
    mapChangeOut.clear();
    mapBeforeOut.clear();
    for (const std::pair<const UnitsKey, UnitsSlot>& p : mapChange) {
        const UnitsSlot& before = mapBefore.at(p.first);
        if (before == p.second)
            continue;
        mapChangeOut.insert(p);
        mapBeforeOut.emplace(p.first, before);
    }
}
