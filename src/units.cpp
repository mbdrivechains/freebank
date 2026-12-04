// Copyright (c) 2026 The FreeBank developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <units.h>
#include <txdb.h>   // SIDEDB_NS_UNITS

#include <util.h>

#include <boost/thread.hpp>

#include <memory>

CUnitsDB::CUnitsDB(size_t nCacheSize, bool fMemory, bool fWipe)
    : CSideDBView(GetDataDir() / "blocks" / "Units", nCacheSize, fMemory, fWipe) { }

CUnitsDB::CUnitsDB(CDBWrapper& root) : CSideDBView(root, SIDEDB_NS_UNITS) { }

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

bool CUnitsDB::ReadValue(const UnitsKey& key, UnitsValue& value) const
{
    return Read(key, value);
}

bool CUnitsDB::GetBestBlock(uint256& hashBlock) const
{
    return Read(UnitsKey(UNITS_BEST_BLOCK), hashBlock);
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

UnitsSlot CUnitsView::ReadDB(const UnitsKey& key) const
{
    UnitsValue value;
    if (pdb && pdb->ReadValue(key, value))
        return value;
    return boost::none;
}

bool CUnitsView::GetRaw(const UnitsKey& key, UnitsValue& value) const
{
    std::map<UnitsKey, UnitsSlot>::const_iterator it = mapChange.find(key);
    if (it != mapChange.end()) {
        if (!it->second)
            return false;
        value = *it->second;
        return true;
    }
    const UnitsSlot slot = ReadDB(key);
    if (!slot)
        return false;
    value = *slot;
    return true;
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
