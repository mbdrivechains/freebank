// Copyright (c) 2026 The FreeBank developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef FREEBANK_TEST_SIDEDB_TEST_ACCESS_H
#define FREEBANK_TEST_SIDEDB_TEST_ACCESS_H

#include <txdb.h>
#include <units.h>

/** Refactor step 3, writer guard 2 of 2 (txdb.h): the side DBs' named raw writers are private, and this friend reaches
 *  them for tests that set a DB's state up directly instead of through a block's effects. Defined only here, under
 *  src/test; test/refactor/sidedb_writers_check.py refuses the name anywhere else outside the DB layer.
 *  Refactor 2 (security's change 2): no side DB commits by itself, so the per-DB block writers left from before it
 *  (WriteBlockEffects, ApplyBlockWrites, RestoreBlockUndo, WriteBlock, UndoBlock, ...) are test-only and reached here
 *  too, and a test's raw write to a side DB (Write, Erase, WriteBatch) goes through CommitSideDBOutsideBlock, named
 *  "test". */
struct SideDBTestAccess {
    // A test's raw writes to a side DB (or the shared root): outside any block, named.
    template <typename K, typename V>
    static bool Write(CDBWrapper& db, const K& key, const V& value)
    {
        CDBBatch batch(db);
        batch.Write(key, value);
        return CommitSideDBOutsideBlock(db, batch, "test", true);
    }
    template <typename K>
    static bool Erase(CDBWrapper& db, const K& key)
    {
        CDBBatch batch(db);
        batch.Erase(key);
        return CommitSideDBOutsideBlock(db, batch, "test", true);
    }
    static bool WriteBatch(CDBWrapper& db, CDBBatch& batch, bool fSync = true)
    {
        return CommitSideDBOutsideBlock(db, batch, "test", fSync);
    }
    /** A block's undo record in db replaced by strRecord's bytes (in chunks, as a block's commit stores it). */
    static bool WriteUndoRecordBytes(CDBWrapper& db, const uint256& hashBlock, const std::string& strRecord)
    {
        CDBBatch batch(db);
        StageSideDBUndoRecordBytes(batch, db, hashBlock, strRecord);
        return CommitSideDBOutsideBlock(db, batch, "test", true);
    }
    static bool WriteUndoRecord(CDBWrapper& db, const uint256& hashBlock, const SideDBBlockUndo& undo)
    {
        CDataStream ss(SER_DISK, CLIENT_VERSION);
        ss << undo;
        return WriteUndoRecordBytes(db, hashBlock, std::string(ss.begin(), ss.end()));
    }
    /** Every chunk of a block's undo record in db erased. */
    static bool EraseUndoRecord(CDBWrapper& db, const uint256& hashBlock)
    {
        CDBBatch batch(db);
        StageEraseSideDBUndoRecord(batch, db, hashBlock);
        return CommitSideDBOutsideBlock(db, batch, "test", true);
    }

    /** House nHouseID's partner record replaced by strRecord's bytes (in chunks, as a block's commit stores it). */
    static bool WritePartnersBytes(HouseDB& db, uint32_t nHouseID, const std::string& strRecord)
    {
        CDBBatch batch(db);
        StageEraseSideDBChunks(batch, db, HouseDB::PartnersRecordKey(nHouseID));
        StageSideDBChunks(batch, HouseDB::PartnersRecordKey(nHouseID), strRecord);
        return CommitSideDBOutsideBlock(db, batch, "test", true);
    }
    /** Every chunk of house nHouseID's partner record erased. */
    static bool ErasePartners(HouseDB& db, uint32_t nHouseID)
    {
        CDBBatch batch(db);
        StageEraseSideDBChunks(batch, db, HouseDB::PartnersRecordKey(nHouseID));
        return CommitSideDBOutsideBlock(db, batch, "test", true);
    }

    // CSidechainTreeDB
    static bool WriteBlockEffects(CSidechainTreeDB& db, const std::vector<SidechainWithdrawal>& vWithdrawalUpdate,
                                  const std::vector<SidechainWithdrawalBundle>& vBundleMark,
                                  const std::vector<std::pair<uint256, const SidechainObj*>>& vObject,
                                  const uint256& hashBlock,
                                  const std::vector<CSidechainTreeDB::Shortfall>& vShortfall = std::vector<CSidechainTreeDB::Shortfall>(),
                                  const std::vector<std::pair<uint256, uint256>>& vPaidL1 = std::vector<std::pair<uint256, uint256>>(),
                                  const uint256* pHashPrune = nullptr)
    {
        return db.WriteBlockEffects(vWithdrawalUpdate, vBundleMark, vObject, hashBlock, vShortfall, vPaidL1, pHashPrune);
    }
    static bool WriteBestBlock(CSidechainTreeDB& db, const uint256& hashBlock) { return db.WriteBestBlock(hashBlock); }
    /** The highest recorded deposit's mark kept at hashBlock (false: none) */
    static bool HighMarkAt(const CSidechainTreeDB& db, const uint256& hashBlock, DepositHighMark& mark)
    {
        const DepositHighMark* p = db.HighMarkAt(hashBlock);
        if (p)
            mark = *p;
        return p != nullptr;
    }
    static size_t HighMarkEntries(const CSidechainTreeDB& db) { return db.m_mapHighMark.size(); }
    static size_t HighMarkBound() { return CSidechainTreeDB::HIGH_MARK_BLOCKS; }
    static uint64_t HighMarksEvicted(const CSidechainTreeDB& db) { return db.m_nHighMarksEvicted; }
    /** As a new process finds it: no marks kept */
    static void ForgetHighMarks(CSidechainTreeDB& db)
    {
        db.m_mapHighMark.clear();
        db.m_deqHighMark.clear();
    }
    static bool WriteWithdrawalUpdate(CSidechainTreeDB& db, const std::vector<SidechainWithdrawal>& v) { return db.WriteWithdrawalUpdate(v); }
    static bool WriteWithdrawalBundleUpdate(CSidechainTreeDB& db, const SidechainWithdrawalBundle& b) { return db.WriteWithdrawalBundleUpdate(b); }

    // HouseDB
    static bool WriteBlockEffects(HouseDB& db, const std::vector<CHouse>& vHouse, const uint32_t* pnLastID,
                                  const uint256& hashBestBlock, const HouseMemberEffects* pMembers = nullptr,
                                  const TokenEffects* pTokens = nullptr, const uint256* pHashPrune = nullptr)
    {
        return db.WriteBlockEffects(vHouse, pnLastID, hashBestBlock, pMembers, pTokens, pHashPrune);
    }
    static bool ApplyBlockWrites(HouseDB& db, const SideDBBlockUndo& writes, const uint256& hashBlock,
                                 const uint256* pHashPrune = nullptr)
    {
        return db.ApplyBlockWrites(writes, hashBlock, pHashPrune);
    }
    static bool RestoreBlockUndo(HouseDB& db, const uint256& hashBlock, const uint256& hashParent, std::string& strError)
    {
        return db.RestoreBlockUndo(hashBlock, hashParent, strError);
    }
    static bool WriteHouse(HouseDB& db, const CHouse& house) { return db.WriteHouse(house); }
    static bool WriteLastHouseID(HouseDB& db, uint32_t nID) { return db.WriteLastHouseID(nID); }
    static bool WriteBestBlock(HouseDB& db, const uint256& hashBlock) { return db.WriteBestBlock(hashBlock); }

    // PoolDB
    static bool WriteBlockEffects(PoolDB& db, const std::vector<CPool>& vPool, const std::vector<uint32_t>& vRemove,
                                  const uint256& hashBestBlock, const uint256* pHashPrune = nullptr)
    {
        return db.WriteBlockEffects(vPool, vRemove, hashBestBlock, pHashPrune);
    }
    static bool ApplyBlockWrites(PoolDB& db, const SideDBBlockUndo& writes, const uint256& hashBlock,
                                 const uint256* pHashPrune = nullptr)
    {
        return db.ApplyBlockWrites(writes, hashBlock, pHashPrune);
    }
    static bool WriteBestBlock(PoolDB& db, const uint256& hashBlock) { return db.WriteBestBlock(hashBlock); }

    // BillDB
    static bool WriteBlockEffects(BillDB& db, const std::vector<CBill>& vBill, const std::vector<uint32_t>& vRemove,
                                  const uint32_t* pnLastID, const uint256& hashBestBlock, const uint256* pHashPrune = nullptr,
                                  const SideDBBlockRedo* pRedo = nullptr, const uint256* pHashRedoErase = nullptr)
    {
        return db.WriteBlockEffects(vBill, vRemove, pnLastID, hashBestBlock, pHashPrune, pRedo, pHashRedoErase);
    }
    static bool RestoreBlockUndo(BillDB& db, const uint256& hashBlock, const uint256& hashParent, std::string& strError)
    {
        return db.RestoreBlockUndo(hashBlock, hashParent, strError);
    }
    static bool EraseBlockRedo(BillDB& db, const uint256& hashBlock) { return db.EraseBlockRedo(hashBlock); }
    static bool EraseAllRedo(BillDB& db, size_t& nErased) { return db.EraseAllRedo(nErased); }
    static bool WriteBills(BillDB& db, const std::vector<CBill>& vBill) { return db.WriteBills(vBill); }
    static bool WriteLastBillID(BillDB& db, uint32_t nID) { return db.WriteLastBillID(nID); }
    static bool WriteBestBlock(BillDB& db, const uint256& hashBlock) { return db.WriteBestBlock(hashBlock); }

    // CUnitsDB
    static bool WriteBlock(CUnitsDB& db, const std::map<UnitsKey, UnitsSlot>& mapChange,
                           const std::map<UnitsKey, UnitsSlot>& mapBefore, const uint256& hashBlock,
                           const uint256* pHashPrune = nullptr)
    {
        return db.WriteBlock(mapChange, mapBefore, hashBlock, pHashPrune);
    }
    static bool WriteBlockChanges(CUnitsDB& db, const CUnitsBlockUndo& changes, const uint256& hashBlock,
                                  const uint256* pHashPrune = nullptr)
    {
        return db.WriteBlockChanges(changes, hashBlock, pHashPrune);
    }
    static bool UndoBlock(CUnitsDB& db, const uint256& hashBlock, const uint256& hashPrev) { return db.UndoBlock(hashBlock, hashPrev); }
};

/** The writers the wallet's tests need (src/wallet/test is outside src/test, so the sidedb writers check keeps
 *  SideDBTestAccess out of it): set up a house record, bill records, and a units block's changes, before the code under
 *  test runs. */
namespace sidedb_test {
inline bool WriteHouseRecord(HouseDB& db, const CHouse& house) { return SideDBTestAccess::WriteHouse(db, house); }
/** Token and failed-house claim records (TokenEffects) as a connected block writes them, with no house record. */
inline bool WriteTokenRecords(HouseDB& db, const TokenEffects& tokens, const uint256& hashBlock)
{
    return SideDBTestAccess::WriteBlockEffects(db, std::vector<CHouse>(), nullptr, hashBlock, nullptr, &tokens);
}
inline bool WriteBillRecords(BillDB& db, const std::vector<CBill>& vBill) { return SideDBTestAccess::WriteBills(db, vBill); }
inline bool WriteUnitsChanges(CUnitsDB& db, const std::map<UnitsKey, UnitsSlot>& mapChange,
                              const std::map<UnitsKey, UnitsSlot>& mapBefore, const uint256& hashBlock)
{
    return SideDBTestAccess::WriteBlock(db, mapChange, mapBefore, hashBlock);
}
} // namespace sidedb_test

#endif // FREEBANK_TEST_SIDEDB_TEST_ACCESS_H
