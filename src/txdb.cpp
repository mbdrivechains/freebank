// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2017 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <txdb.h>

#include <set>
#include <clientversion.h>
#include <crypto/common.h>   // ReadBE32: chunk indexes
#include <crypto/sha256.h>   // HouseDB::HashRecordsByMeaning; the house cache sizes records
#include <consensus_ops.h>   // g_fCheckStages: the house record read guard
#include <damage.h>

#include <bill.h>
#include <house.h>
#include <pool.h>
#include <chainparams.h>
#include <consensus/params.h>
#include <hash.h>
#include <random.h>
#include <sidechain.h>
#include <uint256.h>
#include <util.h>
#include <ui_interface.h>
#include <init.h>
#include <sync.h>
#include <validation.h>   // cs_main, psidedbroot: the idle memtable switch
#include <bmmcache.h>     // bmmCache: the L1 height of the highest recorded deposit (LastRecordedDepositPos)
#include <l1client.h>     // g_fMainchainFamilyKnown: the unspent index's classes follow the L1 family

#include <stdint.h>
#include <condition_variable>
#include <mutex>
#include <thread>

#include <boost/thread.hpp>

static const char DB_COIN = 'C';
static const char DB_COINS = 'c';
static const char DB_BLOCK_FILES = 'f';
static const char DB_TXINDEX = 't';
static const char DB_BLOCK_INDEX = 'b';

static const char DB_BEST_BLOCK = 'B';
static const char DB_HEAD_BLOCKS = 'H';
static const char DB_FLAG = 'F';
static const char DB_REINDEX_FLAG = 'R';
static const char DB_LAST_BLOCK = 'l';

// Record-format marker. Used in BOTH the chainstate and the block index DB -
// they are separate LevelDB instances, so one char serves both.
// 'V' is safe in the chainstate: it sorts after DB_COIN ('C'), and
// CCoinsViewDBCursor stops the moment CDBIterator::GetKey fails to parse a key
// as a CoinEntry (it catches and returns false), which is already how the
// existing DB_HEAD_BLOCKS ('H') key terminates that cursor today. EstimateSize
// ranges over ['C','D') and is untouched.
static const char DB_DISK_FORMAT = 'V';

// Set once at startup from the regtest-only -diskformatversion override; the
// compiled-in value everywhere else.
int nDiskFormatVersion = FREEBANK_DISK_FORMAT_VERSION;

// The layout stamp, in the block index DB only (beside DB_DISK_FORMAT there; outside the 'b' entries LoadBlockIndexGuts
// reads). Set once at startup from the regtest-only -disklayoutstamp override; the compiled-in value everywhere else.
static const char DB_DISK_LAYOUT_STAMP = 'L';
uint64_t nDiskLayoutStamp = FREEBANK_DISK_LAYOUT_STAMP;

static const char DB_LAST_SIDECHAIN_DEPOSIT = 'x';
static const char DB_LAST_SIDECHAIN_WITHDRAWAL_BUNDLE = 'w';
// L1 treasury outpoint -> deposit record ID (DEPOSITS_664_SPEC R3),
// rebuilt from the rows at every startup (BuildDepositOutpointIndex)
static const char DB_SIDECHAIN_DEPOSIT_OUTPOINT = 'o';
static const char DB_SIDECHAIN_SHORTFALL = 'k';           // (m6id, L1 block) of a counted unexpected payout -> sats
static const char DB_SIDECHAIN_SHORTFALL_TOTAL = 'y';     // (sats, events) counted so far
static const char DB_SIDECHAIN_BUNDLE_PAID_L1 = 'p';      // bundle tx hash -> L1 block of the 'S' behind its paid mark

// Asset records keyed by genesis txid.
static const char DB_ASSET_GENESIS = 'G';

static const char DB_BILL = 'B';
static const char DB_BILL_HASH = 'H';
static const char DB_BILL_LAST_ID = 'J';
static const char DB_POOL = 'P';
static const char DB_HOUSE = 'D';
static const char DB_HOUSE_HASH = 'E';
static const char DB_HOUSE_CLASS = 'G';
static const char DB_HOUSE_LAST_ID = 'K';
// Members-only houses (HouseDB): (house id, keyid) -> CHouseMember, and house id -> record count
static const char DB_HOUSE_MEMBER = 'Y';
static const char DB_HOUSE_MEMBER_COUNT = 'U';
// Token holders' claim (HouseDB, token.h): (house, keyset id) -> CTokenKeyset; (house, B_) -> CTokenMark
// issued; (house, Y) -> CTokenMark spent; (house, Y) -> CTokenClaim
static const char DB_TOKEN_KEYSET = 'T';
static const char DB_TOKEN_ISSUED = 'I';
static const char DB_TOKEN_SPENT = 'S';
static const char DB_TOKEN_CLAIM = 'L';
// A failed house's two-step note and deposit claims (HouseDB, token.h CFailedClaim, D-2026-12-24-4):
// (house id, outpoint) -> CFailedClaim.
static const char DB_FAILED_CLAIM = 'Q';
// One key per listed escrow outpoint, (house id, list, outpoint) -> 1; the house record
// keeps each list's count, written in the same batch. Sorts after 'L' and before 'S', so the house and token scans'
// breaks hold.
static const char DB_HOUSE_ESCROW_LISTED = 'O';
// House id -> the house's partner and tranche part (SerializeHousePartners), written only when its
// bytes change, so a third party's touch of the house rewrites only the small 'D' record. Stored in chunks
// (SideDBChunkKey) under the record's key, 'P' and the id: a record past one LevelDB block never shares one with
// its neighbours.
static const char DB_HOUSE_PARTNERS = 'P';
bool g_fCheckHousePartnersSkip = false;
namespace {
/** Writes the bytes as they are (the 'P' record is serialized once, for the compare). */
struct RawValue {
    const std::string& str;
    template <typename Stream>
    void Serialize(Stream& s) const { s.write(str.data(), str.size()); }
};
std::string SerializedKey(const std::pair<char, uint32_t>& key)
{
    CDataStream ss(SER_DISK, CLIENT_VERSION);
    ss << key;
    return std::string(ss.begin(), ss.end());
}
} // namespace
static const uint8_t HOUSE_ESCROW_LISTED_VALUE = 1;
static std::pair<char, std::pair<std::pair<uint32_t, uint8_t>, COutPoint>> EscrowListedKey(uint32_t nHouseID, uint8_t nList,
                                                                                           const COutPoint& out)
{
    return std::make_pair(DB_HOUSE_ESCROW_LISTED, std::make_pair(std::make_pair(nHouseID, nList), out));
}
// Best-block marker for the side DBs (HouseDB + BillDB are separate LevelDB
// instances, so one char serves both): the last block whose effects are in
// the DB, written ATOMICALLY with those effects (this ties the side DBs to
// the chainstate lifecycle; see HouseDB::WriteBlockEffects).
static const char DB_SIDE_BEST_BLOCK = 'Z';
// HouseDB 'N' is a retired key (an episode-end undo record: block hash -> [(house id, pre-block end height)]); the
// house record's before-image restores nEpisodeEndHeight. Never reuse it.
// The snapshot undo: in HouseDB, BillDB and PoolDB, block hash -> SideDBBlockUndo, the value before the
// block of every key its WriteBlockEffects batch wrote. One per connected block in each of the three DBs (possibly
// empty), written in that batch and erased by the block's disconnect. Sorts after every record key and the marker.
static const char DB_SIDE_BLOCK_UNDO = 'u';
// The shared side DB root's storage format record: 1 = each block's undo record and each house partner record in
// chunks (SideDBChunkKey). Written by ConvertSideDBToChunks at start-up, after any record stored whole has been
// converted.
static const char DB_SIDE_CHUNK_FORMAT = 'V';
static const uint32_t SIDEDB_CHUNK_FORMAT = 1;
// In BillDB only, block hash -> SideDBBlockRedo, the newest connected block's final writes in house,
// units and pool (at most one record). Written and erased past the recording, like the undo records.
static const char DB_SIDE_BLOCK_REDO = 'r';

// A key no block's effects may write in house, bill or pool: the marker, and the undo and redo records.
static bool IsReservedSideKey(const std::string& strKey)
{
    return strKey.empty() || strKey == std::string(1, DB_SIDE_BEST_BLOCK) || strKey[0] == DB_SIDE_BLOCK_UNDO ||
           strKey[0] == DB_SIDE_BLOCK_REDO;
}

// The marker's raw key: left out of every undo record (disconnect writes it as the parent's hash).
static const std::set<std::string>& SideMarkerRawKey()
{
    static const std::set<std::string> setKey{std::string(1, DB_SIDE_BEST_BLOCK)};
    return setKey;
}

// HouseDB keys 'g', 'q', 'k' and 'j' held the retired gold oracle; never reuse them.

uint32_t g_nSideDBUndoDepth = DEFAULT_SIDEDB_UNDO_DEPTH;

std::string SideDBUndoRecordKey(const uint256& hashBlock)
{
    CDataStream ss(SER_DISK, CLIENT_VERSION);
    ss << std::make_pair(DB_SIDE_BLOCK_UNDO, hashBlock);
    return std::string(ss.begin(), ss.end());
}

std::string SideDBMarkerKey()
{
    return std::string(1, DB_SIDE_BEST_BLOCK);
}

ReadResult ReadSideDBUndoRecordBytes(const CDBWrapper& db, const uint256& hashBlock, std::string& strRecord,
                                     std::string& strWhy, uint32_t* pnChunks)
{
    return ReadSideDBUndoChunks(db, DB_SIDE_BLOCK_UNDO, hashBlock, strRecord, strWhy, pnChunks);
}

bool HaveSideDBUndoRecord(const CDBWrapper& db, const uint256& hashBlock)
{
    return HaveSideDBUndoChunks(db, DB_SIDE_BLOCK_UNDO, hashBlock);
}

void StageSideDBUndoRecordBytes(CDBBatch& batch, const CDBWrapper& db, const uint256& hashBlock,
                                const std::string& strRecord)
{
    StageEraseSideDBUndoChunks(batch, db, DB_SIDE_BLOCK_UNDO, hashBlock);
    StageSideDBUndoChunks(batch, DB_SIDE_BLOCK_UNDO, hashBlock, strRecord);
}

size_t StageEraseSideDBUndoRecord(CDBBatch& batch, const CDBWrapper& db, const uint256& hashBlock)
{
    return StageEraseSideDBUndoChunks(batch, db, DB_SIDE_BLOCK_UNDO, hashBlock);
}

bool ConvertSideDBToChunks(CDBWrapper& root, size_t& nUndo, size_t& nPartners, std::string& strError)
{
    nUndo = nPartners = 0;
    uint32_t nFormat = 0;
    const ReadResult r = root.ReadRecord(DB_SIDE_CHUNK_FORMAT, nFormat);
    if (r == ReadResult::Unreadable) {
        strError = "The side DB's format record doesn't read. Restart with -reindex.";
        return false;
    }
    if (r == ReadResult::Found) {
        if (nFormat == SIDEDB_CHUNK_FORMAT)
            return true;
        strError = strprintf("The side DB is in format %u, which this build doesn't know (a newer build wrote it). "
                             "Restart with -reindex, or run that build.", nFormat);
        return false;
    }
    // A record stored whole: the undo record's key, 'u' and the block hash, or the partner record's, the house
    // namespace, 'P' and the house id, alone (a chunk's key is 4 bytes longer). Listed first, then each converted in a
    // batch of its own (its key erased, its chunks written), so a run cut short leaves every record either whole or in
    // chunks, and the next start converts the rest. The format record goes last.
    struct Kind { std::string strStart; size_t nWholeKey; size_t* pn; };
    const std::string strPartners = std::string(1, SIDEDB_NS_HOUSE) + std::string(1, DB_HOUSE_PARTNERS);
    const std::vector<Kind> vKind = {
        {std::string(1, DB_SIDE_BLOCK_UNDO), SideDBUndoRecordPrefix(DB_SIDE_BLOCK_UNDO, uint256()).size(), &nUndo},
        {strPartners, strPartners.size() + 4, &nPartners},
    };
    for (const Kind& k : vKind) {
        std::vector<std::string> vWhole;
        {
            std::unique_ptr<CDBIterator> it(root.NewIterator());
            for (it->Seek(RawValue{k.strStart}); it->Valid(); it->Next()) {
                std::string strKey;
                it->GetRawKey(strKey);
                if (strKey.compare(0, k.strStart.size(), k.strStart) != 0)
                    break;
                if (strKey.size() == k.nWholeKey)
                    vWhole.push_back(strKey);
            }
        }
        for (const std::string& strKey : vWhole) {
            std::string strRecord;
            if (!root.ReadSerialized(strKey, strRecord)) {
                strError = "A side DB record vanished during its conversion to chunks. Restart with -reindex.";
                return false;
            }
            CDBBatch batch(root);
            batch.EraseSerialized(strKey);
            StageSideDBChunks(batch, strKey, strRecord);
            if (!CommitSideDBOutsideBlock(root, batch, "ConvertSideDBToChunks (start-up)", false)) {
                strError = "A side DB record couldn't be converted to chunks (write failed).";
                return false;
            }
            ++*k.pn;
        }
    }
    CDBBatch batch(root);
    batch.Write(DB_SIDE_CHUNK_FORMAT, SIDEDB_CHUNK_FORMAT);
    if (!CommitSideDBOutsideBlock(root, batch, "ConvertSideDBToChunks (start-up)", true)) {
        strError = "The side DB's format record couldn't be written.";
        return false;
    }
    return true;
}

uint256 HashSharedSideDBRecords(CDBWrapper& root, size_t& nCount, const std::string& strViews, size_t* pnViews)
{
    // The format record is left out, so a DB before and after ConvertSideDBToChunks hashes alike; each undo record
    // is hashed whole (its chunks put together), as it was stored before chunks.
    uint32_t nFormat = 0;
    std::pair<std::string, std::string> skipFormat;
    const bool fFormat = root.ReadRecord(DB_SIDE_CHUNK_FORMAT, nFormat) == ReadResult::Found;
    if (fFormat) {
        CDataStream ssKey(SER_DISK, CLIENT_VERSION), ssValue(SER_DISK, CLIENT_VERSION);
        ssKey << DB_SIDE_CHUNK_FORMAT;
        ssValue << nFormat;
        skipFormat = std::make_pair(std::string(ssKey.begin(), ssKey.end()), std::string(ssValue.begin(), ssValue.end()));
    }
    static const std::vector<SideDBChunkedKind> vChunked = {
        {DB_SIDE_BLOCK_UNDO, SideDBUndoRecordPrefix(DB_SIDE_BLOCK_UNDO, uint256()).size()}};
    return root.HashAllRecords(nCount, fFormat ? &skipFormat : nullptr, strViews, pnViews, &vChunked);
}

std::string SideDBWriteKinds(const std::vector<std::string>& vKeys)
{
    std::set<unsigned char> setKinds;
    for (const std::string& strKey : vKeys)
        if (!strKey.empty())
            setKinds.insert((unsigned char)strKey[0]);
    if (setKinds.empty())
        return "-";
    std::string str;
    for (const unsigned char ch : setKinds) {
        const bool fPlain = (ch >= '0' && ch <= '9') || (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z');
        str += fPlain ? std::string(1, (char)ch) : strprintf("\\x%02x", ch);
    }
    return str;
}

/** The bytes of a key of class nClass (relative to the sidechain DB), or 0 for no class. */
static size_t UnspentClassKeyBytes(unsigned char nClass)
{
    switch (nClass) {
    case UNSPENT_CLASS_REFUND: return 2 + DEPOSIT_REFUND_ORDER_BYTES + 32;
    case UNSPENT_CLASS_USER: return 2 + 8 + 32;
    case UNSPENT_CLASS_REFUSED: return 2 + 32;
    }
    return 0;
}

std::string UnspentWithdrawalKeyBytes(const SidechainWithdrawal& wt)
{
    const uint256 id = wt.GetID();
    std::string str(1, DB_SIDECHAIN_UNSPENT_WITHDRAWAL);
    if (WithdrawalPayoutRefused(wt)) {
        str.push_back((char)UNSPENT_CLASS_REFUSED);
    } else if (IsDepositRefund(wt)) {
        str.push_back((char)UNSPENT_CLASS_REFUND);
        str.append(wt.strRefundDestination, DEPOSIT_REFUND_TAG.size(), std::string::npos);
    } else {
        str.push_back((char)UNSPENT_CLASS_USER);
        unsigned char chFee[8];
        WriteBE64(chFee, ~(uint64_t)wt.mainchainFee);   // fee > 0 (else refused): fee descending
        str.append((const char*)chFee, sizeof(chFee));
    }
    str.append((const char*)id.begin(), id.size());
    return str;
}

bool RestoreSideDBBlockUndo(CDBWrapper& db, const uint256& hashBlock, const uint256& hashParent, std::string& strError,
                            const std::string* pstrAlsoErase, const std::vector<std::string>* pvAlsoMarkers)
{
    std::string strRecord, strWhy;
    uint32_t nChunks = 0;
    const ReadResult r = ReadSideDBUndoChunks(db, DB_SIDE_BLOCK_UNDO, hashBlock, strRecord, strWhy, &nChunks);
    if (r == ReadResult::Absent) {
        strError = "is missing";
        return false;
    }
    if (r == ReadResult::Unreadable) {
        strError = strprintf("is unreadable (%s)", strWhy);
        return false;
    }
    SideDBBlockUndo undo;
    try {
        CDataStream ss(strRecord.data(), strRecord.data() + strRecord.size(), SER_DISK, CLIENT_VERSION);
        ss >> undo;
        if (!ss.empty())
            throw std::ios_base::failure("trailing bytes");
    } catch (const std::exception& e) {
        strError = strprintf("is unreadable (%s)", e.what());
        return false;
    }
    CDBBatch batch(db);
    for (const SideDBBlockUndo::Before& b : undo.vBefore) {
        if (IsReservedSideKey(b.strKey)) {
            strError = "names a reserved key";
            return false;
        }
        if (b.fPresent)
            batch.WriteSerialized(b.strKey, b.strValue);
        else
            batch.EraseSerialized(b.strKey);
    }
    for (uint32_t n = 0; n < nChunks; n++)
        batch.EraseSerialized(SideDBUndoChunkKey(DB_SIDE_BLOCK_UNDO, hashBlock, n));
    if (pstrAlsoErase)
        batch.EraseSerialized(*pstrAlsoErase);
    CDataStream ssMarker(SER_DISK, CLIENT_VERSION);
    ssMarker << hashParent;
    batch.WriteSerialized(SideDBMarkerKey(), std::string(ssMarker.begin(), ssMarker.end()));
    if (pvAlsoMarkers)   // refactor 2: each view's marker (raw, relative to db), stepped back with the shared one
        for (const std::string& strMarker : *pvAlsoMarkers)
            batch.WriteSerialized(strMarker, std::string(ssMarker.begin(), ssMarker.end()));
    if (!CommitSideDBBlockWrites(db, batch, true)) {
        strError = "couldn't be applied (write failed)";
        return false;
    }
    return true;
}

/** Test-only since refactor 2 (HouseDB/PoolDB::ApplyBlockWrites, private). Write a block's final values (a write set)
 *  into HouseDB or PoolDB, a DB of its own, the way a connect did before refactor 2: through
 *  the recording batch (the undo record holds the same before-images as WriteBlockEffects' would), the marker at the
 *  block, the prune erase, in one synced batch. Nothing is written if a key is reserved. */
static bool ApplySideDBBlockWrites(CDBWrapper& db, const SideDBBlockUndo& writes, const uint256& hashBlock,
                                   const uint256* pHashPrune, const char* pszDB)
{
    UndoRecordingBatch batch(db);
    for (const SideDBBlockUndo::Before& w : writes.vBefore) {
        if (IsReservedSideKey(w.strKey))
            return error("%s: block %s: its %s write set names a reserved key", __func__, hashBlock.ToString(), pszDB);
        if (w.fPresent)
            batch.WriteSerialized(w.strKey, w.strValue);
        else
            batch.EraseSerialized(w.strKey);
    }
    batch.Write(DB_SIDE_BEST_BLOCK, hashBlock);
    if (!batch.AddUndoRecord(DB_SIDE_BLOCK_UNDO, hashBlock, SideMarkerRawKey()))
        return error("%s: block %s writes a reserved %s key", __func__, hashBlock.ToString(), pszDB);
    if (pHashPrune)
        StageEraseSideDBUndoChunks(batch, db, DB_SIDE_BLOCK_UNDO, *pHashPrune);   // past the record: not noted
    return CommitSideDBOutsideBlock(db, batch, "ApplySideDBBlockWrites (tests)", true);
}

bool StageSideDBWrites(WriteSetBatch& batch, const CDBWrapper& view, const SideDBBlockUndo& writes, const char* pszDB)
{
    batch.SetView(view);
    // WriteSerialized's keys are relative to the batch's own DB: the view's namespace past the batch's goes in front.
    const std::string strNS = view.Namespace().substr(batch.BaseNamespace().size());
    for (const SideDBBlockUndo::Before& w : writes.vBefore) {
        if (IsReservedSideKey(w.strKey))
            return error("%s: the block's %s write set names a reserved key", __func__, pszDB);
        if (w.fPresent)
            batch.WriteSerialized(strNS + w.strKey, w.strValue);
        else
            batch.EraseSerialized(strNS + w.strKey);
    }
    return true;
}

std::vector<std::string> SideDBViewMarkerKeys(const std::vector<const CDBWrapper*>& vViews, const CUnitsDB* pUnits)
{
    std::vector<std::string> v;
    for (const CDBWrapper* db : vViews)
        if (db)
            v.push_back(db->Namespace() + SideDBMarkerKey());
    if (pUnits) {
        CDataStream ss(SER_DISK, CLIENT_VERSION);
        ss << UnitsKey(UNITS_BEST_BLOCK);
        v.push_back(pUnits->Namespace() + std::string(ss.begin(), ss.end()));
    }
    return v;
}

std::atomic<bool> g_fTestFailSideDBCommit{false};

bool CommitSharedSideDBBatch(UndoRecordingBatch& batch, CDBWrapper& root, const std::vector<std::string>& vMarkers,
                             const std::vector<CDBWrapper*>& vViews, const uint256& hashBlock, const uint256* pHashPrune)
{
    batch.SetView(root);
    // No staged key may be a marker (they're written below, past the record): each Stage refuses its DB's reserved keys,
    // and this refuses a marker however it was staged (security's review 12-04, nit c).
    const CDBBatch::RawWrites& touched = batch.Touched();
    if (touched.count(SideDBMarkerKey()))
        return error("%s: block %s stages the shared side DB marker", __func__, hashBlock.ToString());
    for (const std::string& strKey : vMarkers)
        if (touched.count(strKey))
            return error("%s: block %s stages a side DB view's marker", __func__, hashBlock.ToString());
    if (!batch.AddUndoRecord(DB_SIDE_BLOCK_UNDO, hashBlock, std::set<std::string>()))
        return error("%s: block %s writes a reserved side DB key", __func__, hashBlock.ToString());
    // Past the record, so in no record (a disconnect sets them to the parent): the markers, the prune.
    CDataStream ssMarker(SER_DISK, CLIENT_VERSION);
    ssMarker << hashBlock;
    const std::string strMarker(ssMarker.begin(), ssMarker.end());
    for (const std::string& strKey : vMarkers)
        batch.WriteSerialized(strKey, strMarker);
    batch.WriteSerialized(SideDBMarkerKey(), strMarker);
    if (pHashPrune)   // every chunk of the record pHashPrune names (past the record: not noted)
        StageEraseSideDBUndoChunks(batch, root, DB_SIDE_BLOCK_UNDO, *pHashPrune);
    if (g_fTestFailSideDBCommit) {
        if (g_fnSideDBCommitBefore) {
            g_fnSideDBCommitBefore(root);
            g_fnSideDBCommitted(root, batch, false);
        }
        return error("%s: the test hook failed the commit of block %s", __func__, hashBlock.ToString());
    }
    if (!CommitSideDBBlockWrites(root, batch, true))
        return false;
    // -checkstages: a block batch of 1 MiB or more grows the memtable by at most its SideDBMemtableGrowthBound, 2% over
    // for the skiplist nodes' random heights (the write buffer's burst bound, txdb.h)
    const SideDBBlockWritesStats& w = g_sideDBLastBlockWrites;
    if (g_fCheckStages && w.nBatchBytes >= (1 << 20) && w.nMemAfter >= w.nMemBefore &&
        (uint64_t)(w.nMemAfter - w.nMemBefore) * 100 > SideDBMemtableGrowthBound(w.nBatchBytes, w.nEntries) * 102) {
        LogPrintf("%s: block %s's batch of %u bytes in %u entries grew the memtable by %u (-checkstages)\n", __func__,
                  hashBlock.ToString(), w.nBatchBytes, w.nEntries, w.nMemAfter - w.nMemBefore);
        assert(!"a block's side DB batch grew the memtable past its SideDBMemtableGrowthBound (-checkstages)");
    }
    for (CDBWrapper* db : vViews)
        if (db)
            db->OnBatchCommitted();
    return true;
}

bool CheckSideDBViewMarkers(const CDBWrapper& root, const std::vector<std::string>& vMarkers, std::string& strError)
{
    std::string strShared;
    const bool fShared = root.ReadSerialized(SideDBMarkerKey(), strShared);
    for (const std::string& strKey : vMarkers) {
        std::string strView;
        const bool fView = root.ReadSerialized(strKey, strView);
        if (fView == fShared && strView == strShared)
            continue;
        strError = strprintf("the marker of side DB namespace 0x%02x is %s, the shared marker %s",
                             strKey.empty() ? 0 : (unsigned)(unsigned char)strKey[0],
                             fView ? HexStr(strView) : std::string("missing"),
                             fShared ? HexStr(strShared) : std::string("missing"));
        return false;
    }
    return true;
}

bool GetSharedSideDBMarker(const CDBWrapper& root, uint256& hashBlock)
{
    return GetSharedSideDBMarkerRecord(root, hashBlock) == ReadResult::Found;
}

ReadResult GetSharedSideDBMarkerRecord(const CDBWrapper& root, uint256& hashBlock)
{
    return root.ReadRecord(DB_SIDE_BEST_BLOCK, hashBlock);
}

bool WriteSharedSideDBMarker(CDBWrapper& root, const uint256& hashBlock)
{
    return root.Write(DB_SIDE_BEST_BLOCK, hashBlock, true);
}

bool ReadSideDBBlockUndo(const CDBWrapper& db, const uint256& hashBlock, SideDBBlockUndo& undo)
{
    // As a point read of a side record: false when absent; false and recorded as damage when it doesn't read.
    std::string strRecord, strWhy;
    const ReadResult r = ReadSideDBUndoChunks(db, DB_SIDE_BLOCK_UNDO, hashBlock, strRecord, strWhy);
    if (r == ReadResult::Absent)
        return false;
    try {
        if (r != ReadResult::Found)
            throw std::ios_base::failure(strWhy);
        CDataStream ss(strRecord.data(), strRecord.data() + strRecord.size(), SER_DISK, CLIENT_VERSION);
        ss >> undo;
    } catch (const std::ios_base::failure&) {
        if (db.IsSideDB())
            DamageScope::Record("a side DB block undo record that doesn't read");
        return false;
    }
    return true;
}

/** A capturing batch's notes as a write set, in key order (moved out, not copied: a house record can
 *  be ~1 MB). */
static void WriteSetOf(WriteSetBatch& batch, SideDBBlockUndo& writes)
{
    WriteSetBatch::RawWrites mapTouched = batch.TakeTouched();
    writes.vBefore.clear();
    writes.vBefore.reserve(mapTouched.size());
    for (auto& kv : mapTouched) {
        SideDBBlockUndo::Before w;
        w.strKey = kv.first;
        w.fPresent = kv.second.first;
        w.strValue = std::move(kv.second.second);
        writes.vBefore.push_back(std::move(w));
    }
}

namespace {

struct CoinEntry {
    COutPoint* outpoint;
    char key;
    explicit CoinEntry(const COutPoint* ptr) : outpoint(const_cast<COutPoint*>(ptr)), key(DB_COIN)  {}

    template<typename Stream>
    void Serialize(Stream &s) const {
        s << key;
        s << outpoint->hash;
        s << VARINT(outpoint->n);
    }

    template<typename Stream>
    void Unserialize(Stream& s) {
        s >> key;
        s >> outpoint->hash;
        s >> VARINT(outpoint->n);
    }
};

}

CCoinsViewDB::CCoinsViewDB(size_t nCacheSize, bool fMemory, bool fWipe) : db(GetDataDir() / "chainstate", nCacheSize, fMemory, fWipe, true)
{
}

bool CCoinsViewDB::GetCoin(const COutPoint &outpoint, Coin &coin) const {
    // A coin that doesn't decode is never "spent" (that would refuse a valid block as spending a missing input, mark
    // it failed and ban its relayer): it throws, and CCoinsViewErrorCatcher stops the node.
    const ReadResult r = db.ReadRecord(CoinEntry(&outpoint), coin);
    if (r == ReadResult::Unreadable)
        throw dbwrapper_error("Database entry unreadable (coin)");
    return r == ReadResult::Found;
}

bool CCoinsViewDB::HaveCoin(const COutPoint &outpoint) const {
    return db.Exists(CoinEntry(&outpoint));
}

uint256 CCoinsViewDB::GetBestBlock() const {
    uint256 hashBestChain;
    if (!db.Read(DB_BEST_BLOCK, hashBestChain))
        return uint256();
    return hashBestChain;
}

std::vector<uint256> CCoinsViewDB::GetHeadBlocks() const {
    std::vector<uint256> vhashHeadBlocks;
    if (!db.Read(DB_HEAD_BLOCKS, vhashHeadBlocks)) {
        return std::vector<uint256>();
    }
    return vhashHeadBlocks;
}

bool CCoinsViewDB::BatchWrite(CCoinsMap &mapCoins, const uint256 &hashBlock) {
    CDBBatch batch(db);
    size_t count = 0;
    size_t changed = 0;
    size_t batch_size = (size_t)gArgs.GetArg("-dbbatchsize", nDefaultDbBatchSize);
    int crash_simulate = gArgs.GetArg("-dbcrashratio", 0);
    assert(!hashBlock.IsNull());

    uint256 old_tip = GetBestBlock();
    if (old_tip.IsNull()) {
        // We may be in the middle of replaying.
        std::vector<uint256> old_heads = GetHeadBlocks();
        if (old_heads.size() == 2) {
            assert(old_heads[0] == hashBlock);
            old_tip = old_heads[1];
        }
    }

    // In the first batch, mark the database as being in the middle of a
    // transition from old_tip to hashBlock.
    // A vector is used for future extensibility, as we may want to support
    // interrupting after partial writes from multiple independent reorgs.
    batch.Erase(DB_BEST_BLOCK);
    batch.Write(DB_HEAD_BLOCKS, std::vector<uint256>{hashBlock, old_tip});
    // Stamp the format in the FIRST batch, not the last: the marker must be
    // committed no later than the first record written in that format, or a
    // crash between the two leaves coins on disk that nothing describes.
    batch.Write(DB_DISK_FORMAT, nDiskFormatVersion);

    for (CCoinsMap::iterator it = mapCoins.begin(); it != mapCoins.end();) {
        if (it->second.flags & CCoinsCacheEntry::DIRTY) {
            CoinEntry entry(&it->first);
            if (it->second.coin.IsSpent())
                batch.Erase(entry);
            else
                batch.Write(entry, it->second.coin);
            changed++;
        }
        count++;
        CCoinsMap::iterator itOld = it++;
        mapCoins.erase(itOld);
        if (batch.SizeEstimate() > batch_size) {
            LogPrint(BCLog::COINDB, "Writing partial batch of %.2f MiB\n", batch.SizeEstimate() * (1.0 / 1048576.0));
            db.WriteBatch(batch);
            batch.Clear();
            if (crash_simulate) {
                static FastRandomContext rng;
                if (rng.randrange(crash_simulate) == 0) {
                    LogPrintf("Simulating a crash. Goodbye.\n");
                    _Exit(0);
                }
            }
        }
    }

    // In the last batch, mark the database as consistent with hashBlock again.
    batch.Erase(DB_HEAD_BLOCKS);
    batch.Write(DB_BEST_BLOCK, hashBlock);

    LogPrint(BCLog::COINDB, "Writing final batch of %.2f MiB\n", batch.SizeEstimate() * (1.0 / 1048576.0));
    bool ret = db.WriteBatch(batch);
    LogPrint(BCLog::COINDB, "Committed %u changed transaction outputs (out of %u) to coin database...\n", (unsigned int)changed, (unsigned int)count);
    return ret;
}

bool CCoinsViewDB::ReadDiskFormatVersion(int &nVersion) const
{
    return db.Read(DB_DISK_FORMAT, nVersion);
}

size_t CCoinsViewDB::EstimateSize() const
{
    return db.EstimateSize(DB_COIN, (char)(DB_COIN+1));
}

CBlockTreeDB::CBlockTreeDB(size_t nCacheSize, bool fMemory, bool fWipe) : CDBWrapper(GetDataDir() / "blocks" / "index", nCacheSize, fMemory, fWipe) {
}

bool CBlockTreeDB::ReadBlockFileInfo(int nFile, CBlockFileInfo &info) {
    return Read(std::make_pair(DB_BLOCK_FILES, nFile), info);
}

bool CBlockTreeDB::WriteReindexing(bool fReindexing) {
    if (fReindexing)
        return Write(DB_REINDEX_FLAG, '1');
    else
        return Erase(DB_REINDEX_FLAG);
}

bool CBlockTreeDB::ReadReindexing(bool &fReindexing) {
    fReindexing = Exists(DB_REINDEX_FLAG);
    return true;
}

bool CBlockTreeDB::ReadLastBlockFile(int &nFile) {
    return Read(DB_LAST_BLOCK, nFile);
}

CCoinsViewCursor *CCoinsViewDB::Cursor() const
{
    CCoinsViewDBCursor *i = new CCoinsViewDBCursor(const_cast<CDBWrapper&>(db).NewIterator(), GetBestBlock());
    /* It seems that there are no "const iterators" for LevelDB.  Since we
       only need read operations on it, use a const-cast to get around
       that restriction.  */
    i->pcursor->Seek(DB_COIN);
    // Cache key of first record
    if (i->pcursor->Valid()) {
        CoinEntry entry(&i->keyTmp.second);
        i->pcursor->GetKey(entry);
        i->keyTmp.first = entry.key;
    } else {
        i->keyTmp.first = 0; // Make sure Valid() and GetKey() return false
    }
    return i;
}

bool CCoinsViewDBCursor::GetKey(COutPoint &key) const
{
    // Return cached key
    if (keyTmp.first == DB_COIN) {
        key = keyTmp.second;
        return true;
    }
    return false;
}

bool CCoinsViewDBCursor::GetValue(Coin &coin) const
{
    return pcursor->GetValue(coin);
}

unsigned int CCoinsViewDBCursor::GetValueSize() const
{
    return pcursor->GetValueSize();
}

bool CCoinsViewDBCursor::Valid() const
{
    return keyTmp.first == DB_COIN;
}

void CCoinsViewDBCursor::Next()
{
    pcursor->Next();
    CoinEntry entry(&keyTmp.second);
    if (!pcursor->Valid() || !pcursor->GetKey(entry)) {
        keyTmp.first = 0; // Invalidate cached key after last record so that Valid() and GetKey() return false
    } else {
        keyTmp.first = entry.key;
    }
}

bool CBlockTreeDB::WriteBatchSync(const std::vector<std::pair<int, const CBlockFileInfo*> >& fileInfo, int nLastFile, const std::vector<const CBlockIndex*>& blockinfo) {
    CDBBatch batch(*this);
    for (std::vector<std::pair<int, const CBlockFileInfo*> >::const_iterator it=fileInfo.begin(); it != fileInfo.end(); it++) {
        batch.Write(std::make_pair(DB_BLOCK_FILES, it->first), *it->second);
    }
    batch.Write(DB_LAST_BLOCK, nLastFile);
    for (std::vector<const CBlockIndex*>::const_iterator it=blockinfo.begin(); it != blockinfo.end(); it++) {
        batch.Write(std::make_pair(DB_BLOCK_INDEX, (*it)->GetBlockHash()), CDiskBlockIndex(*it));
    }
    return WriteBatch(batch, true);
}

bool CBlockTreeDB::ReadTxIndex(const uint256 &txid, CDiskTxPos &pos) {
    return Read(std::make_pair(DB_TXINDEX, txid), pos);
}

bool CBlockTreeDB::WriteTxIndex(const std::vector<std::pair<uint256, CDiskTxPos> >&vect) {
    CDBBatch batch(*this);
    for (std::vector<std::pair<uint256,CDiskTxPos> >::const_iterator it=vect.begin(); it!=vect.end(); it++)
        batch.Write(std::make_pair(DB_TXINDEX, it->first), it->second);
    return WriteBatch(batch);
}

bool CBlockTreeDB::WriteFlag(const std::string &name, bool fValue) {
    return Write(std::make_pair(DB_FLAG, name), fValue ? '1' : '0');
}

bool CBlockTreeDB::ReadFlag(const std::string &name, bool &fValue) {
    char ch;
    if (!Read(std::make_pair(DB_FLAG, name), ch))
        return false;
    fValue = ch == '1';
    return true;
}

bool CBlockTreeDB::WriteDiskFormatVersion(int nVersion) {
    return Write(DB_DISK_FORMAT, nVersion);
}

bool CBlockTreeDB::ReadDiskFormatVersion(int &nVersion) {
    return Read(DB_DISK_FORMAT, nVersion);
}

bool CBlockTreeDB::WriteDiskLayoutStamp(uint64_t nStamp) {
    return Write(DB_DISK_LAYOUT_STAMP, nStamp);
}

bool CBlockTreeDB::ReadDiskLayoutStamp(uint64_t &nStamp) {
    return Read(DB_DISK_LAYOUT_STAMP, nStamp);
}

bool CBlockTreeDB::LoadBlockIndexGuts(const Consensus::Params& consensusParams, std::function<CBlockIndex*(const uint256&, const uint256&)> insertBlockIndex)
{
    std::unique_ptr<CDBIterator> pcursor(NewIterator());

    pcursor->Seek(std::make_pair(DB_BLOCK_INDEX, uint256()));

    // Load mapBlockIndex
    while (pcursor->Valid()) {
        boost::this_thread::interruption_point();
        std::pair<char, uint256> key;
        if (pcursor->GetKey(key) && key.first == DB_BLOCK_INDEX) {
            CDiskBlockIndex diskindex;
            if (pcursor->GetValue(diskindex)) {
                // The entry's header fields must hash to its key: one that doesn't is damage, never a block
                if (diskindex.GetBlockHash() != key.second)
                    return error("%s: entry %s hashes to %s", __func__, key.second.ToString(),
                                 diskindex.GetBlockHash().ToString());
                // Construct block index object
                CBlockIndex* pindexNew = insertBlockIndex(diskindex.GetBlockHash(), diskindex.hashMainBlock);
                pindexNew->pprev          = insertBlockIndex(diskindex.hashPrev, uint256());
                pindexNew->nHeight        = diskindex.nHeight;
                pindexNew->nFile          = diskindex.nFile;
                pindexNew->nDataPos       = diskindex.nDataPos;
                pindexNew->nUndoPos       = diskindex.nUndoPos;
                pindexNew->nVersion       = diskindex.nVersion;
                pindexNew->hashMerkleRoot = diskindex.hashMerkleRoot;
                pindexNew->nTime          = diskindex.nTime;
                pindexNew->hashMainBlock  = diskindex.hashMainBlock;
                pindexNew->hashWithdrawalBundle    = diskindex.hashWithdrawalBundle;
                pindexNew->hashLastDeposit = diskindex.hashLastDeposit;
                pindexNew->nStatus        = diskindex.nStatus;
                pindexNew->nTx            = diskindex.nTx;

                pcursor->Next();
            } else {
                return error("%s: failed to read value", __func__);
            }
        } else {
            break;
        }
    }

    return true;
}

CSidechainTreeDB::CSidechainTreeDB(size_t nCacheSize, bool fMemory, bool fWipe)
    : CSideDBView(GetDataDir() / "blocks" / "sidechain", nCacheSize, fMemory, fWipe) { }

CSidechainTreeDB::CSidechainTreeDB(CDBWrapper& root) : CSideDBView(root, SIDEDB_NS_SIDECHAIN) { }

bool CSidechainTreeDB::WriteBlockEffects(const std::vector<SidechainWithdrawal>& vWithdrawalUpdate,
                                         const std::vector<SidechainWithdrawalBundle>& vBundleMark,
                                         const std::vector<std::pair<uint256, const SidechainObj *> >& vObject,
                                         const uint256& hashBlock,
                                         const std::vector<Shortfall>& vShortfall,
                                         const std::vector<std::pair<uint256, uint256>>& vPaidL1,
                                         const uint256* pHashPrune)
{
    UndoRecordingBatch batch(*this);   // the block's undo record rides the same batch (refactor 1)
    uint256 hashParent;
    GetBestBlock(hashParent);
    if (!StageBlockEffects(batch, hashBlock, hashParent, vWithdrawalUpdate, vBundleMark, vObject, vShortfall, vPaidL1))
        return false;
    batch.Write(DB_SIDE_BEST_BLOCK, hashBlock);
    if (!batch.AddUndoRecord(DB_SIDE_BLOCK_UNDO, hashBlock, SideMarkerRawKey()))
        return error("%s: block %s writes a reserved sidechain DB key", __func__, hashBlock.ToString());
    if (pHashPrune)
        StageEraseSideDBUndoChunks(batch, *this, DB_SIDE_BLOCK_UNDO, *pHashPrune);   // past the record: not noted
    return CommitSideDBOutsideBlock(*this, batch, "CSidechainTreeDB::WriteBlockEffects (tests)", true);
}

/** The unspent-index key of a withdrawal row written into batch (the same batch, beside the row): written if the row is
 *  unspent, else erased. The key is the row's own (its fields fix it), so the erase names the key its write made. */
template <typename Batch>
static void StageUnspentWithdrawalIndex(Batch& batch, const SidechainWithdrawal& wt)
{
    const RawSideKey key{UnspentWithdrawalKeyBytes(wt)};
    if (wt.status == WITHDRAWAL_UNSPENT)
        batch.Write(key, (uint8_t)1);
    else
        batch.Erase(key);
}

bool CSidechainTreeDB::StageBlockEffects(WriteSetBatch& batch, const uint256& hashBlock, const uint256& hashParent,
                                         const std::vector<SidechainWithdrawal>& vWithdrawalUpdate,
                                         const std::vector<SidechainWithdrawalBundle>& vBundleMark,
                                         const std::vector<std::pair<uint256, const SidechainObj *> >& vObject,
                                         const std::vector<Shortfall>& vShortfall,
                                         const std::vector<std::pair<uint256, uint256>>& vPaidL1)
{
    batch.SetView(*this);
    for (const auto& paid : vPaidL1)   // where each newly paid bundle was paid
        batch.Write(std::make_pair(DB_SIDECHAIN_BUNDLE_PAID_L1, paid.first), paid.second);

    // The block's counted unexpected payouts, and the running total
    if (!vShortfall.empty()) {
        const Readout<std::pair<CAmount, int64_t>> rTotal = GetShortfallTotal();
        if (!rTotal.IsKnown())
            return false;   // the total doesn't decode: never restart it at 0 (the block path aborts)
        CAmount total = rTotal.Value().first;
        int64_t nEvents = rTotal.Value().second;
        for (const Shortfall& sf : vShortfall) {
            batch.Write(std::make_pair(DB_SIDECHAIN_SHORTFALL, std::make_pair(sf.m6id, sf.hashL1Block)), sf.amount);
            total += sf.amount;   // each amount is in MoneyRange; the sum is exact so the undo is too
            nEvents++;
        }
        batch.Write(DB_SIDECHAIN_SHORTFALL_TOTAL, std::make_pair((int64_t)total, nEvents));
    }

    for (const SidechainWithdrawal& wt : vWithdrawalUpdate) {
        batch.Write(std::make_pair(wt.sidechainop, wt.GetID()), wt);
        StageUnspentWithdrawalIndex(batch, wt);
    }

    // As WriteWithdrawalBundleUpdate, into this batch
    for (const SidechainWithdrawalBundle& bundle : vBundleMark) {
        batch.Write(std::make_pair(bundle.sidechainop, bundle.GetID()), bundle);
        batch.Write(std::make_pair(DB_SIDECHAIN_WITHDRAWAL_BUNDLE_OP, bundle.tx.GetHash()), bundle);
        for (const uint256& id : bundle.vWithdrawalID) {
            SidechainWithdrawal withdrawal;
            const ReadResult r = ReadSidechainRecord(std::make_pair(DB_SIDECHAIN_WITHDRAWAL_OP, id), withdrawal);
            if (r != ReadResult::Found) {
                // The pending bundle was built from this DB's rows, and no code erases a withdrawal row outside the
                // undo that restores the bundle too: absent is damage, as unreadable is (recorded by the read)
                if (r == ReadResult::Absent)
                    DamageScope::Record("a withdrawal row the pending bundle lists, missing");
                LogPrintf("%s: Failed to read withdrawal of WithdrawalBundle from LDB!\n", __func__);
                return false;
            }
            if (bundle.status == WITHDRAWAL_BUNDLE_FAILED)
                withdrawal.status = WITHDRAWAL_UNSPENT;
            else if (bundle.status == WITHDRAWAL_BUNDLE_SPENT)
                withdrawal.status = WITHDRAWAL_SPENT;
            else if (bundle.status == WITHDRAWAL_BUNDLE_CREATED)
                withdrawal.status = WITHDRAWAL_IN_BUNDLE;
            batch.Write(std::make_pair(withdrawal.sidechainop, withdrawal.GetID()), withdrawal);
            StageUnspentWithdrawalIndex(batch, withdrawal);
        }
    }

    // The block's objects (withdrawals, bundles with their tx-hash index and the last-bundle pointer, deposits with
    // their non-amount index, the last-deposit pointer and the outpoint index), into this batch
    for (const auto& item : vObject) {
        const uint256& objid = item.first;
        const SidechainObj* obj = item.second;
        const std::pair<char, uint256> key = std::make_pair(obj->sidechainop, objid);
        if (obj->sidechainop == DB_SIDECHAIN_WITHDRAWAL_OP) {
            batch.Write(key, *(const SidechainWithdrawal*)obj);
            StageUnspentWithdrawalIndex(batch, *(const SidechainWithdrawal*)obj);
        } else if (obj->sidechainop == DB_SIDECHAIN_WITHDRAWAL_BUNDLE_OP) {
            const SidechainWithdrawalBundle* ptr = (const SidechainWithdrawalBundle*)obj;
            batch.Write(key, *ptr);
            batch.Write(std::make_pair(DB_SIDECHAIN_WITHDRAWAL_BUNDLE_OP, ptr->tx.GetHash()), *ptr);
            batch.Write(DB_LAST_SIDECHAIN_WITHDRAWAL_BUNDLE, ptr->tx.GetHash());
            LogPrintf("%s: Writing new WithdrawalBundle and updating DB_LAST_SIDECHAIN_WITHDRAWAL_BUNDLE to: %s\n",
                      __func__, ptr->tx.GetHash().ToString());
        } else if (obj->sidechainop == DB_SIDECHAIN_DEPOSIT_OP) {
            const SidechainDeposit* ptr = (const SidechainDeposit*)obj;
            batch.Write(key, *ptr);
            batch.Write(std::make_pair(DB_SIDECHAIN_DEPOSIT_OP, ptr->GetID()), *ptr);
            batch.Write(DB_LAST_SIDECHAIN_DEPOSIT, ptr->GetID());
            batch.Write(std::make_pair(DB_SIDECHAIN_DEPOSIT_OUTPOINT, COutPoint(ptr->dtx.GetHash(), ptr->nBurnIndex)), ptr->GetID());
        }
    }
    StageDepositHighMark(hashBlock, hashParent, vObject);
    return true;
}

static std::atomic<uint64_t> g_nDepositHighMarksDropped{0};
static std::atomic<uint64_t> g_nDepositHighMarkRemakesSkipped{0};

uint64_t DepositHighMarksDropped()
{
    return g_nDepositHighMarksDropped.load();
}

uint64_t DepositHighMarkRemakesSkipped()
{
    return g_nDepositHighMarkRemakesSkipped.load();
}

const DepositHighMark* CSidechainTreeDB::HighMarkAt(const uint256& hashBlock) const
{
    const auto it = m_mapHighMark.find(hashBlock);
    return it != m_mapHighMark.end() ? &it->second.mark : nullptr;
}

void CSidechainTreeDB::SetHighMark(const uint256& hashBlock, const DepositHighMark& mark)
{
    const uint64_t nSeq = ++m_nHighMarkSeq;
    m_mapHighMark[hashBlock] = HighMarkEntry{mark, nSeq};
    m_deqHighMark.emplace_back(hashBlock, nSeq);
    while (m_deqHighMark.size() > HIGH_MARK_BLOCKS) {
        const auto it = m_mapHighMark.find(m_deqHighMark.front().first);
        if (it != m_mapHighMark.end() && it->second.nSeq == m_deqHighMark.front().second) {
            m_mapHighMark.erase(it);   // the oldest still set as then (one set again since stays)
            m_nHighMarksEvicted++;
        }
        m_deqHighMark.pop_front();
    }
}

void CSidechainTreeDB::EraseHighMark(const uint256& hashBlock)
{
    m_mapHighMark.erase(hashBlock);   // its order entry, if any, no longer matches and goes in its turn
}

bool CSidechainTreeDB::DepositHighMarkHolds(const DepositHighMark& mark)
{
    // The walk's own lookups: the row under its ID, the BMM cache's height of its L1 block
    return Exists(std::make_pair(DB_SIDECHAIN_DEPOSIT_OP, mark.id)) &&
           bmmCache.GetMainchainBlockHeight(mark.hashL1) == mark.nHeight;
}

void CSidechainTreeDB::StageDepositHighMark(const uint256& hashBlock, const uint256& hashParent,
                                            const std::vector<std::pair<uint256, const SidechainObj *> >& vObject)
{
    // The parent's mark, raised to the highest deposit the block records, when it holds and the cache knows each
    // one's L1 block; a block that records none keeps it as it is (the rows are the parent's). Otherwise the block
    // has none: a mark that doesn't hold may be below a recorded row (the cache moved), and a deposit whose L1 block
    // the cache doesn't know may sit higher. LastRecordedDepositPos makes one again, from every row. The rows are read
    // from this DB as the block found it, at the parent.
    std::vector<const SidechainDeposit*> vDeposit;
    for (const auto& item : vObject)
        if (item.second->sidechainop == DB_SIDECHAIN_DEPOSIT_OP)
            vDeposit.push_back((const SidechainDeposit*)item.second);
    const DepositHighMark* pParent = HighMarkAt(hashParent);
    uint256 hashAt;
    if (!pParent || !GetBestBlock(hashAt) || hashAt != hashParent) {
        EraseHighMark(hashBlock);
        return;
    }
    DepositHighMark markNew = *pParent;
    bool fKeep = vDeposit.empty() || DepositHighMarkHolds(markNew);
    for (const SidechainDeposit* d : vDeposit) {
        if (!fKeep)
            break;
        const int nHeight = bmmCache.GetMainchainBlockHeight(d->hashMainchainBlock);
        if (nHeight < 0) {
            fKeep = false;
        } else if (nHeight > markNew.nHeight) {
            markNew.id = d->GetID();
            markNew.nHeight = nHeight;
            markNew.hashL1 = d->hashMainchainBlock;
        }
    }
    if (!fKeep) {
        EraseHighMark(hashBlock);
        g_nDepositHighMarksDropped++;
    } else {
        SetHighMark(hashBlock, markNew);
    }
}

int CSidechainTreeDB::LastRecordedDepositPos(const uint256& hashTip, uint64_t* pnRowsRead)
{
    AssertLockHeld(cs_main);
    uint256 hashAt;
    const bool fAtTip = GetBestBlock(hashAt) && hashAt == hashTip;
    const DepositHighMark* pMark = fAtTip ? HighMarkAt(hashTip) : nullptr;
    if (pMark && DepositHighMarkHolds(*pMark))
        return pMark->nHeight;
    // The rows one at a time, none held: the highest L1 position is all the walk keeps
    int nPos = -1;
    uint64_t nUnplaced = 0;
    DepositHighMark markNew;
    const uint64_t nRows = ForEachDeposit([&](const SidechainDeposit& d) {
        const int nHeight = bmmCache.GetMainchainBlockHeight(d.hashMainchainBlock);
        if (nHeight < 0)
            nUnplaced++;
        if (nHeight > nPos) {
            nPos = nHeight;
            markNew.id = d.GetID();
            markNew.nHeight = nHeight;
            markNew.hashL1 = d.hashMainchainBlock;
        }
        return true;
    });
    if (pnRowsRead)
        *pnRowsRead += nRows;
    // Made again only from a read where the cache knew every row's L1 block (one it doesn't know may sit higher). On
    // the live networks a recorded deposit's L1 block is outside the cache only for a while: before a sync, through a
    // refill, or between an L1 reorg and the disconnect of the FreeBank blocks anchored above it.
    if (nUnplaced > 0) {
        g_nDepositHighMarkRemakesSkipped++;
        LogPrintf("%s: %u deposit rows at L1 blocks the BMM cache doesn't place; the highest recorded deposit's mark "
                  "is made once it does\n", __func__, nUnplaced);
    }
    if (!fAtTip) {
        LogPrintf("%s: the sidechain DB stands at %s, not at %s; the highest recorded deposit's mark not kept\n",
                  __func__, hashAt.ToString(), hashTip.ToString());
        return nPos;
    }
    if (nUnplaced == 0 && nPos >= 0)
        SetHighMark(hashTip, markNew);
    else
        EraseHighMark(hashTip);
    return nPos;
}

bool CSidechainTreeDB::GetBestBlock(uint256& hashBlock)
{
    return Read(DB_SIDE_BEST_BLOCK, hashBlock);
}

bool CSidechainTreeDB::WriteBestBlock(const uint256& hashBlock)
{
    CDBBatch batch(*this);
    batch.Write(DB_SIDE_BEST_BLOCK, hashBlock);
    return CommitSideDBOutsideBlock(*this, batch, "CSidechainTreeDB::WriteBestBlock (tests)", true);
}

bool CSidechainTreeDB::WriteWithdrawalUpdate(const std::vector<SidechainWithdrawal>& vWithdrawal)
{
    CDBBatch batch(*this);

    for (const SidechainWithdrawal& wt : vWithdrawal)
    {
        std::pair<char, uint256> key = std::make_pair(wt.sidechainop, wt.GetID());
        batch.Write(key, wt);
        StageUnspentWithdrawalIndex(batch, wt);
    }

    return CommitSideDBOutsideBlock(*this, batch, "CSidechainTreeDB::WriteWithdrawalUpdate (tests)", true);
}

bool CSidechainTreeDB::WriteWithdrawalBundleUpdate(const SidechainWithdrawalBundle& withdrawalBundle)
{
    CDBBatch batch(*this);

    std::pair<char, uint256> key = std::make_pair(withdrawalBundle.sidechainop, withdrawalBundle.GetID());
    batch.Write(key, withdrawalBundle);

    // Also index the WithdrawalBundle by the WithdrawalBundle transaction hash
    uint256 hashWithdrawalBundle = withdrawalBundle.tx.GetHash();
    std::pair<char, uint256> keyTx = std::make_pair(DB_SIDECHAIN_WITHDRAWAL_BUNDLE_OP, hashWithdrawalBundle);
    batch.Write(keyTx, withdrawalBundle);

    // Also write withdrawal status updates if WithdrawalBundle status changes
    std::vector<SidechainWithdrawal> vUpdate;
    for (const uint256& id: withdrawalBundle.vWithdrawalID) {
        SidechainWithdrawal withdrawal;
        if (!GetWithdrawal(id, withdrawal)) {
            LogPrintf("%s: Failed to read withdrawal of WithdrawalBundle from LDB!\n", __func__);
            return false;
        }
        if (withdrawalBundle.status == WITHDRAWAL_BUNDLE_FAILED) {
            withdrawal.status = WITHDRAWAL_UNSPENT;
            vUpdate.push_back(withdrawal);
        }
        else
        if (withdrawalBundle.status == WITHDRAWAL_BUNDLE_SPENT) {
            withdrawal.status = WITHDRAWAL_SPENT;
            vUpdate.push_back(withdrawal);
        }
        else
        if (withdrawalBundle.status == WITHDRAWAL_BUNDLE_CREATED) {
            withdrawal.status = WITHDRAWAL_IN_BUNDLE;
            vUpdate.push_back(withdrawal);
        }
    }

    if (!WriteWithdrawalUpdate(vUpdate)) {
        LogPrintf("%s: Failed to write withdrawal update!\n", __func__);
        return false;
    }

    return CommitSideDBOutsideBlock(*this, batch, "CSidechainTreeDB::WriteWithdrawalBundleUpdate (tests)", true);
}

bool CSidechainTreeDB::GetWithdrawal(const uint256& objid, SidechainWithdrawal& withdrawal)
{
    if (ReadSidechain(std::make_pair(DB_SIDECHAIN_WITHDRAWAL_OP, objid), withdrawal))
        return true;

    return false;
}

bool CSidechainTreeDB::GetWithdrawalBundle(const uint256& objid, SidechainWithdrawalBundle& withdrawalBundle)
{
    if (ReadSidechain(std::make_pair(DB_SIDECHAIN_WITHDRAWAL_BUNDLE_OP, objid), withdrawalBundle))
        return true;

    return false;
}

bool CSidechainTreeDB::GetDeposit(const uint256& objid, SidechainDeposit& deposit)
{
    if (ReadSidechain(std::make_pair(DB_SIDECHAIN_DEPOSIT_OP, objid), deposit))
        return true;

    return false;
}

std::vector<SidechainWithdrawal> CSidechainTreeDB::GetWithdrawals(const uint8_t& nSidechain)
{
    const char sidechainop = DB_SIDECHAIN_WITHDRAWAL_OP;

    std::vector<SidechainWithdrawal> vWT;

    std::unique_ptr<CDBIterator> pcursor(NewIterator());
    // Seek to this op's first row, keyed as the rows are ((prefix, uint256): a string key would sit behind its
    // length byte, before every letter prefix), and stop at the first key past its last, so a call reads only this
    // op's rows, never the whole sidechain DB.
    pcursor->Seek(std::make_pair(sidechainop, uint256()));
    while (pcursor->Valid()) {
        boost::this_thread::interruption_point();
        char chPrefix;
        if (!pcursor->GetKey(chPrefix) || chPrefix != sidechainop)
            break;

        std::pair<char, uint256> key;
        SidechainWithdrawal wt;
        if (pcursor->GetKey(key) && key.first == sidechainop) {
            if (pcursor->GetSidechainValue(wt))
                vWT.push_back(wt);
        }

        pcursor->Next();
    }

    return vWT;
}

static std::atomic<uint64_t> g_nUnspentWithdrawalRowsRead{0};

uint64_t UnspentWithdrawalRowsRead()
{
    return g_nUnspentWithdrawalRowsRead.load();
}

void CSidechainTreeDB::ForEachUnspentWithdrawal(unsigned char nClass,
                                                 const std::function<bool(const SidechainWithdrawal&)>& fn, size_t nSkip)
{
    const size_t nKeyBytes = UnspentClassKeyBytes(nClass);
    if (!nKeyBytes)
        return;
    std::unique_ptr<CDBIterator> pcursor(NewIterator());
    pcursor->Seek(RawSideKey{std::string{DB_SIDECHAIN_UNSPENT_WITHDRAWAL, (char)nClass}});
    for (; pcursor->Valid(); pcursor->Next()) {
        boost::this_thread::interruption_point();
        std::string strKey;
        pcursor->GetRawKey(strKey);
        if (strKey.size() < 2 || strKey[0] != DB_SIDECHAIN_UNSPENT_WITHDRAWAL || (unsigned char)strKey[1] != nClass)
            break;
        // security's R2: a key of another length, a missing row, a row that isn't unspent or doesn't key to this key
        // is damage: the index and the rows are written in one batch, and a datadir of another layout is refused
        if (strKey.size() != nKeyBytes) {
            DamageScope::Record("an unspent-withdrawal index key of the wrong length for its class");
            LogPrintf("%s: index key %s has %u bytes, not %u\n", __func__, HexStr(strKey), strKey.size(), nKeyBytes);
            return;
        }
        if (nSkip) {   // a key passed over: its row isn't read
            nSkip--;
            continue;
        }
        uint256 id;
        memcpy(id.begin(), strKey.data() + strKey.size() - 32, 32);
        SidechainWithdrawal wt;
        const ReadResult r = ReadSidechainRecord(std::make_pair(DB_SIDECHAIN_WITHDRAWAL_OP, id), wt);
        g_nUnspentWithdrawalRowsRead++;
        if (r != ReadResult::Found) {
            if (r == ReadResult::Absent)   // an unreadable row is recorded by the read
                DamageScope::Record("a withdrawal row the unspent-withdrawal index names, missing");
            LogPrintf("%s: unspent-index key %s has no withdrawal row\n", __func__, HexStr(strKey));
            return;
        }
        if (wt.status != WITHDRAWAL_UNSPENT || UnspentWithdrawalKeyBytes(wt) != strKey) {
            DamageScope::Record("a withdrawal row that doesn't match its unspent-withdrawal index key");
            LogPrintf("%s: unspent-index key %s names a row with status %c and key %s\n", __func__, HexStr(strKey),
                      wt.status, HexStr(UnspentWithdrawalKeyBytes(wt)));
            return;
        }
        if (!fn(wt))
            return;
    }
}

uint64_t CSidechainTreeDB::CountUnspentWithdrawalKeys(unsigned char nClass, uint64_t nMax)
{
    uint64_t n = 0;
    const size_t nKeyBytes = UnspentClassKeyBytes(nClass);
    if (!nKeyBytes)
        return 0;
    std::unique_ptr<CDBIterator> pcursor(NewIterator());
    pcursor->Seek(RawSideKey{std::string{DB_SIDECHAIN_UNSPENT_WITHDRAWAL, (char)nClass}});
    for (; n < nMax && pcursor->Valid(); pcursor->Next()) {
        std::string strKey;
        pcursor->GetRawKey(strKey);
        if (strKey.size() < 2 || strKey[0] != DB_SIDECHAIN_UNSPENT_WITHDRAWAL || (unsigned char)strKey[1] != nClass)
            break;
        if (strKey.size() != nKeyBytes) {   // as ForEachUnspentWithdrawal
            DamageScope::Record("an unspent-withdrawal index key of the wrong length for its class");
            LogPrintf("%s: index key %s has %u bytes, not %u\n", __func__, HexStr(strKey), strKey.size(), nKeyBytes);
            break;
        }
        n++;
    }
    return n;
}

uint64_t CSidechainTreeDB::CountWaitingRefunds(uint64_t nMax)
{
    return CountUnspentWithdrawalKeys(UNSPENT_CLASS_REFUND, nMax);
}

std::vector<SidechainWithdrawal> CSidechainTreeDB::GetUnspentWithdrawals()
{
    std::vector<SidechainWithdrawal> vWT;
    for (unsigned char nClass : {UNSPENT_CLASS_REFUND, UNSPENT_CLASS_USER, UNSPENT_CLASS_REFUSED})
        ForEachUnspentWithdrawal(nClass, [&](const SidechainWithdrawal& wt) {
            vWT.push_back(wt);
            return true;
        });
    return vWT;
}

bool CSidechainTreeDB::CheckUnspentWithdrawalIndex()
{
    // Streamed, with point reads, the writes in batches of SIDEDB_STARTUP_BATCH_BYTES, so memory
    // doesn't grow with the rows ever made; a check cut short is finished by the next start (every start runs it
    // before anything reads the index: init, before the replay, the block checks and the bundle builder)
    // security's R4: a row's class (a bundle would pay it, or refuse it) depends on the L1 family's address decode
    if (Params().NetworkIDString() != CBaseChainParams::REGTEST && !g_fMainchainFamilyKnown)
        return error("%s: the L1 family isn't known yet: the index's classes depend on it", __func__);
    size_t nRows = 0, nKeys = 0, nWritten = 0, nErased = 0;
    CDBBatch batch(*this);
    size_t nInBatch = 0;
    const auto fnCommit = [&](bool fAll) {
        if (nInBatch == 0 || (!fAll && batch.SizeEstimate() < SIDEDB_STARTUP_BATCH_BYTES))
            return true;
        if (DamageScope::PeekDamaged())   // never rebuild around an unreadable row (the start is refused)
            return false;
        if (!CommitSideDBOutsideBlock(*this, batch, "CSidechainTreeDB::CheckUnspentWithdrawalIndex (start-up)", fAll))
            return false;
        batch.Clear();
        nInBatch = 0;
        return true;
    };
    // 1. Each unspent row's key, written where it is missing
    {
        std::unique_ptr<CDBIterator> pcursor(NewIterator());
        for (pcursor->Seek(std::make_pair(DB_SIDECHAIN_WITHDRAWAL_OP, uint256())); pcursor->Valid(); pcursor->Next()) {
            std::pair<char, uint256> key;
            if (!pcursor->GetKey(key) || key.first != DB_SIDECHAIN_WITHDRAWAL_OP)
                break;
            SidechainWithdrawal wt;
            if (!pcursor->GetSidechainValue(wt))
                continue;   // recorded: nothing more is committed
            if (wt.status != WITHDRAWAL_UNSPENT)
                continue;
            nRows++;
            const RawSideKey keyIndex{UnspentWithdrawalKeyBytes(wt)};
            if (!Exists(keyIndex)) {
                batch.Write(keyIndex, (uint8_t)1);
                nInBatch++;
                nWritten++;
                if (!fnCommit(false))
                    return false;
            }
        }
    }
    if (DamageScope::PeekDamaged() || !fnCommit(true))   // an unreadable row: nothing more is written
        return false;
    // 2. Each key that doesn't name, by its id, an unspent row keying to it, erased
    {
        std::unique_ptr<CDBIterator> pcursor(NewIterator());
        for (pcursor->Seek(RawSideKey{std::string(1, DB_SIDECHAIN_UNSPENT_WITHDRAWAL)}); pcursor->Valid();
             pcursor->Next()) {
            std::string strKey;
            pcursor->GetRawKey(strKey);
            if (strKey.empty() || strKey[0] != DB_SIDECHAIN_UNSPENT_WITHDRAWAL)
                break;
            nKeys++;
            bool fGiven = false;
            if (strKey.size() >= 2 && strKey.size() == UnspentClassKeyBytes((unsigned char)strKey[1])) {
                uint256 id;
                memcpy(id.begin(), strKey.data() + strKey.size() - 32, 32);
                SidechainWithdrawal wt;
                fGiven = ReadSidechainRecord(std::make_pair(DB_SIDECHAIN_WITHDRAWAL_OP, id), wt) == ReadResult::Found &&
                         wt.status == WITHDRAWAL_UNSPENT && UnspentWithdrawalKeyBytes(wt) == strKey;
            }
            if (!fGiven) {
                batch.Erase(RawSideKey{strKey});
                nInBatch++;
                nErased++;
                if (!fnCommit(false))
                    return false;
            }
        }
    }
    if (!fnCommit(true) || DamageScope::PeekDamaged())
        return false;
    if (nWritten || nErased)
        LogPrintf("WARNING: %s: the unspent-withdrawal index differed from the withdrawal rows (%u unspent rows; %u keys "
                  "written, %u erased of %u read); it matches now\n", __func__, nRows, nWritten, nErased, nKeys);
    return true;
}

std::vector<SidechainWithdrawalBundle> CSidechainTreeDB::GetWithdrawalBundles(const uint8_t& nSidechain)
{
    const char sidechainop = DB_SIDECHAIN_WITHDRAWAL_BUNDLE_OP;

    std::vector<SidechainWithdrawalBundle> vWithdrawalBundle;

    std::unique_ptr<CDBIterator> pcursor(NewIterator());
    // Seek to this op's first row, keyed as the rows are ((prefix, uint256): a string key would sit behind its
    // length byte, before every letter prefix), and stop at the first key past its last, so a call reads only this
    // op's rows, never the whole sidechain DB.
    pcursor->Seek(std::make_pair(sidechainop, uint256()));
    while (pcursor->Valid()) {
        boost::this_thread::interruption_point();
        char chPrefix;
        if (!pcursor->GetKey(chPrefix) || chPrefix != sidechainop)
            break;

        std::pair<char, uint256> key;
        SidechainWithdrawalBundle withdrawalBundle;
        if (pcursor->GetKey(key) && key.first == sidechainop) {
            if (pcursor->GetSidechainValue(withdrawalBundle)) {
                // Only return the WithdrawalBundle(s) indexed by ID
                if (key.second == withdrawalBundle.GetID())
                    vWithdrawalBundle.push_back(withdrawalBundle);
            }
        }

        pcursor->Next();
    }
    return vWithdrawalBundle;
}

std::vector<SidechainDeposit> CSidechainTreeDB::GetDeposits(const uint8_t& nSidechain)
{
    std::vector<SidechainDeposit> vDeposit;
    ForEachDeposit([&](const SidechainDeposit& deposit) { vDeposit.push_back(deposit); return true; });
    return vDeposit;
}

uint64_t CSidechainTreeDB::ForEachDeposit(const std::function<bool(const SidechainDeposit&)>& fn)
{
    const char sidechainop = DB_SIDECHAIN_DEPOSIT_OP;
    uint64_t nRows = 0;

    std::unique_ptr<CDBIterator> pcursor(NewIterator());
    // Seek to this op's first row, keyed as the rows are ((prefix, uint256): a string key would sit behind its
    // length byte, before every letter prefix), and stop at the first key past its last, so a call reads only this
    // op's rows, never the whole sidechain DB.
    pcursor->Seek(std::make_pair(sidechainop, uint256()));
    while (pcursor->Valid()) {
        boost::this_thread::interruption_point();
        char chPrefix;
        if (!pcursor->GetKey(chPrefix) || chPrefix != sidechainop)
            break;

        std::pair<char, uint256> key;
        SidechainDeposit deposit;
        nRows++;
        if (pcursor->GetKey(key) && key.first == sidechainop) {
            if (pcursor->GetSidechainValue(deposit))
                // Only the deposits(s) indexed by ID
                if (key.second == deposit.GetID() && !fn(deposit))
                    break;
        }

        pcursor->Next();
    }
    return nRows;
}

bool CSidechainTreeDB::HaveDeposits()
{
    const char sidechainop = DB_SIDECHAIN_DEPOSIT_OP;

    boost::scoped_ptr<CDBIterator> pcursor(NewIterator());
    pcursor->Seek(std::make_pair(sidechainop, uint256()));   // the deposit rows' first key
    if (pcursor->Valid()) {
        boost::this_thread::interruption_point();
        std::pair<char, uint256> key;
        SidechainDeposit d;
        if (pcursor->GetKey(key) && key.first == sidechainop) {
            if (pcursor->GetSidechainValue(d))
                return true;
        }
    }
    return false;
}

bool CSidechainTreeDB::HaveDepositNonAmount(const uint256& hashNonAmount)
{
    SidechainDeposit deposit;
    if (ReadSidechain(std::make_pair(DB_SIDECHAIN_DEPOSIT_OP, hashNonAmount),
                deposit))
        return true;

    return false;
}

bool CSidechainTreeDB::HaveDepositOutpoint(const COutPoint& outpoint)
{
    return Exists(std::make_pair(DB_SIDECHAIN_DEPOSIT_OUTPOINT, outpoint));
}

bool CSidechainTreeDB::BuildDepositOutpointIndex(size_t nChunkBytes, size_t nStopAfterChunks,
                                                 DepositIndexRebuild* pStats)
{
    // Rebuilt from the rows every time, not once: an older build run on this
    // DB in between writes and erases rows without index entries, and a stale
    // or missing entry would refuse a valid block or let a deposit be credited
    // twice. The index the rows give: each row stored under its own ID (the
    // only key deposits are written under) has the entry of its L1 outpoint,
    // naming it (two rows of one outpoint: the later ID's); no other entry.
    // In three passes, the writes committed in batches of nChunkBytes, so the
    // memory and the table they take don't grow with the count of rows; only
    // the entries that differ are written. A rebuild cut short leaves an index
    // the next start puts right: every start rebuilds it before anything reads
    // it (init, before the replay, the block checks and the L1 sync).
    // Refactor 2: a start-up rebuild, outside any block (the rows' index, the same on every node with the same rows).
    const int64_t nStart = GetTimeMicros();
    DepositIndexRebuild stats;
    const auto fnOutpoint = [](const SidechainDeposit& d) { return COutPoint(d.dtx.GetHash(), d.nBurnIndex); };
    // 1. Every row read, nothing written: never rebuild around an unreadable row (the start is refused)
    {
        std::unique_ptr<CDBIterator> pcursor(NewIterator());
        for (pcursor->Seek(std::make_pair(DB_SIDECHAIN_DEPOSIT_OP, uint256())); pcursor->Valid(); pcursor->Next()) {
            std::pair<char, uint256> key;
            if (!pcursor->GetKey(key) || key.first != DB_SIDECHAIN_DEPOSIT_OP)
                break;
            SidechainDeposit deposit;
            if (pcursor->GetSidechainValue(deposit) && key.second == deposit.GetID())
                stats.nRows++;
        }
    }
    if (DamageScope::PeekDamaged())
        return false;
    CDBBatch batch(*this);
    size_t nInBatch = 0;
    std::map<COutPoint, uint256> mapBatch;   // the entries the batch writes, read before the DB's
    bool fStopped = false;
    const auto fnCommit = [&](bool fAll) {
        if (fStopped || nInBatch == 0 || (!fAll && batch.SizeEstimate() < nChunkBytes))
            return true;
        stats.nBytes += batch.SizeEstimate();
        if (!CommitSideDBOutsideBlock(*this, batch, "CSidechainTreeDB::BuildDepositOutpointIndex (start-up)", fAll))
            return false;
        batch.Clear();
        nInBatch = 0;
        mapBatch.clear();
        stats.nChunks++;
        fStopped = nStopAfterChunks > 0 && stats.nChunks >= nStopAfterChunks;
        return true;
    };
    // 2. Each entry no row gives erased (a value that isn't a row ID, a row that is gone or stored under another
    // key, or another outpoint's row); all committed before the writes, so no erase meets an entry just written
    {
        std::unique_ptr<CDBIterator> pcursor(NewIterator());
        for (pcursor->Seek(std::make_pair(DB_SIDECHAIN_DEPOSIT_OUTPOINT, COutPoint(uint256(), 0)));
             pcursor->Valid() && !fStopped; pcursor->Next()) {
            std::pair<char, COutPoint> key;
            if (!pcursor->GetKey(key) || key.first != DB_SIDECHAIN_DEPOSIT_OUTPOINT)
                break;
            stats.nEntriesBefore++;
            uint256 id;
            SidechainDeposit deposit;
            const bool fGiven = pcursor->GetValueSize() == 32 && pcursor->GetValue(id) &&
                                Read(std::make_pair(DB_SIDECHAIN_DEPOSIT_OP, id), deposit) &&
                                deposit.GetID() == id && fnOutpoint(deposit) == key.second;
            if (!fGiven) {
                batch.Erase(key);
                nInBatch++;
                stats.nErased++;
                if (!fnCommit(false))
                    return false;
            }
        }
    }
    if (!fnCommit(true))
        return false;
    // 3. Each row's entry written where it is missing or names an earlier row (rows go in ID order: a later ID of the
    // outpoint is a row of it, after pass 2, and its entry stands)
    {
        std::unique_ptr<CDBIterator> pcursor(NewIterator());
        for (pcursor->Seek(std::make_pair(DB_SIDECHAIN_DEPOSIT_OP, uint256())); pcursor->Valid() && !fStopped;
             pcursor->Next()) {
            std::pair<char, uint256> key;
            if (!pcursor->GetKey(key) || key.first != DB_SIDECHAIN_DEPOSIT_OP)
                break;
            SidechainDeposit deposit;
            if (!pcursor->GetSidechainValue(deposit) || key.second != deposit.GetID())
                continue;
            const COutPoint out = fnOutpoint(deposit);
            const auto it = mapBatch.find(out);
            uint256 idNow;
            const bool fHas = it != mapBatch.end() ? (idNow = it->second, true)
                                                   : Read(std::make_pair(DB_SIDECHAIN_DEPOSIT_OUTPOINT, out), idNow);
            if (fHas && !(idNow < key.second))
                continue;
            batch.Write(std::make_pair(DB_SIDECHAIN_DEPOSIT_OUTPOINT, out), key.second);
            mapBatch[out] = key.second;
            nInBatch++;
            stats.nWritten++;
            if (!fnCommit(false))
                return false;
        }
    }
    if (!fnCommit(true))
        return false;
    stats.nMicros = GetTimeMicros() - nStart;
    LogPrintf("%s: the L1 outpoints of %u deposit records: %u entries before, %u erased, %u written, in %u batches of "
              "%u bytes, %.2f ms%s\n", __func__, stats.nRows, stats.nEntriesBefore, stats.nErased, stats.nWritten,
              stats.nChunks, stats.nBytes, stats.nMicros * 0.001, fStopped ? " (stopped, a test)" : "");
    if (pStats)
        *pStats = stats;
    return true;
}

bool CSidechainTreeDB::GetLastDeposit(SidechainDeposit& deposit, bool* pfPointerSet)
{
    if (pfPointerSet) *pfPointerSet = false;

    // Look up the last deposit non amount hash
    uint256 objid;
    if (!Read(DB_LAST_SIDECHAIN_DEPOSIT, objid))
        return false;

    if (pfPointerSet) *pfPointerSet = true;

    // Read the last deposit
    if (ReadSidechain(std::make_pair(DB_SIDECHAIN_DEPOSIT_OP, objid), deposit))
        return true;

    // Pointer set but row missing: a DANGLING baseline. Still false, but
    // *pfPointerSet distinguishes it from "no deposits yet" - see the header.
    return false;
}

bool CSidechainTreeDB::GetLastDepositID(uint256& hashID)
{
    return Read(DB_LAST_SIDECHAIN_DEPOSIT, hashID);
}

bool CSidechainTreeDB::GetBundlePaidL1(const uint256& hashBundle, uint256& hashL1Block) const
{
    return Read(std::make_pair(DB_SIDECHAIN_BUNDLE_PAID_L1, hashBundle), hashL1Block);
}

bool CSidechainTreeDB::HaveShortfall(const uint256& m6id, const uint256& hashL1Block) const
{
    return Exists(std::make_pair(DB_SIDECHAIN_SHORTFALL, std::make_pair(m6id, hashL1Block)));
}

Readout<std::pair<CAmount, int64_t>> CSidechainTreeDB::GetShortfallTotal() const
{
    std::pair<int64_t, int64_t> v(0, 0);
    switch (ReadRecord(DB_SIDECHAIN_SHORTFALL_TOTAL, v)) {
    case ReadResult::Absent: return Readout<std::pair<CAmount, int64_t>>::Known(std::make_pair((CAmount)0, (int64_t)0));
    case ReadResult::Found: return Readout<std::pair<CAmount, int64_t>>::Known(std::make_pair((CAmount)v.first, v.second));
    case ReadResult::Unreadable: break;   // recorded by ReadRecord
    }
    return Readout<std::pair<CAmount, int64_t>>::Unknown();
}

bool CSidechainTreeDB::GetLastWithdrawalBundleHash(uint256& hash)
{
    // Look up the last deposit non amount hash
    if (!Read(DB_LAST_SIDECHAIN_WITHDRAWAL_BUNDLE, hash))
        return false;

    return true;
}

bool CSidechainTreeDB::HaveWithdrawalBundle(const uint256& hashWithdrawalBundle) const
{
    SidechainWithdrawalBundle withdrawalBundle;
    if (ReadSidechain(std::make_pair(DB_SIDECHAIN_WITHDRAWAL_BUNDLE_OP, hashWithdrawalBundle), withdrawalBundle))
        return true;

    return false;
}

BitAssetDB::BitAssetDB(size_t nCacheSize, bool fMemory, bool fWipe)
    : CSideDBView(GetDataDir() / "blocks" / "BitAssets", nCacheSize, fMemory, fWipe) { }

BitAssetDB::BitAssetDB(CDBWrapper& root) : CSideDBView(root, SIDEDB_NS_ASSET) { }

void BitAssetDB::StageBitAssets(WriteSetBatch& batch, const std::vector<BitAsset>& vAsset)
{
    batch.SetView(*this);
    for (const BitAsset& asset : vAsset)
        batch.Write(std::make_pair(DB_ASSET_GENESIS, asset.txid), asset);
}

std::vector<BitAsset> BitAssetDB::GetAssets(const uint256& start, size_t nMax)
{
    std::vector<BitAsset> vAsset;
    std::unique_ptr<CDBIterator> pcursor(NewIterator());
    pcursor->Seek(std::make_pair(DB_ASSET_GENESIS, start));
    while (pcursor->Valid() && vAsset.size() < nMax) {
        boost::this_thread::interruption_point();
        std::pair<char, uint256> key;
        if (!pcursor->GetKey(key) || key.first != DB_ASSET_GENESIS)
            break;
        BitAsset asset;
        if (pcursor->GetValue(asset))
            vAsset.push_back(asset);
        pcursor->Next();
    }
    return vAsset;
}

bool BitAssetDB::GetAsset(const uint256& txid, BitAsset& asset)
{
    return Read(std::make_pair(DB_ASSET_GENESIS, txid), asset);
}


HouseDB::HouseDB(size_t nCacheSize, bool fMemory, bool fWipe)
    : CSideDBView(GetDataDir() / "blocks" / "Houses", nCacheSize, fMemory, fWipe) { }

HouseDB::HouseDB(CDBWrapper& root) : CSideDBView(root, SIDEDB_NS_HOUSE) { }

void HouseDB::WriteHouseHeaderRecords(CDBBatch& batch, const CHouseHeader& header) const
{
    batch.Write(std::make_pair(DB_HOUSE, header.nHouseID), header);
    batch.Write(std::make_pair(DB_HOUSE_HASH, header.houseID), header.nHouseID);
    batch.Write(std::make_pair(DB_HOUSE_CLASS, header.strClassID), header.nHouseID);
    // The lists' staged changes, one key each, in the record's batch (the counts with them).
    for (uint8_t nList = HOUSE_ESCROW_LIST_CHANGE; nList <= HOUSE_ESCROW_LIST_RESERVE; nList++) {
        for (const COutPoint& out : header.escrowList[nList].setAdded)
            batch.Write(EscrowListedKey(header.nHouseID, nList, out), HOUSE_ESCROW_LISTED_VALUE);
        for (const COutPoint& out : header.escrowList[nList].setRemoved)
            batch.Erase(EscrowListedKey(header.nHouseID, nList, out));
    }
}

bool HouseDB::WriteHouseRecords(CDBBatch& batch, const CHouse& house) const
{
    // The partner part only when its bytes differ from the bytes it was read with (those come only from this
    // database's decode; any other CHouse has none and writes it). A record whose lists nothing has changed since that
    // read (Changed()) is those bytes, so it isn't serialized again; a changed one is serialized and compared.
    const bool fUnchanged = house.pPartnersRead && !house.vPartner.Changed() && !house.vEscrowTranche.Changed();
    const std::string strPrefix = PartnersRecordKey(house.nHouseID);
    if (g_fCheckHousePartnersSkip && house.pPartnersRead) {
        // Regtest: the kept bytes (a skipped write's, and the chunk count a rewrite erases from) are LevelDB's.
        std::string strStored, strWhy;
        if (ReadSideDBChunks(*this, strPrefix, strStored, strWhy) != ReadResult::Found ||
                strStored != *house.pPartnersRead) {
            LogPrintf("ERROR: %s: house %u: the partner record's kept bytes differ from the database's\n", __func__,
                      house.nHouseID);
            return false;
        }
        // Regtest: an unchanged record serializes to its kept bytes
        if (fUnchanged && SerializeHousePartners(house) != *house.pPartnersRead) {
            LogPrintf("ERROR: %s: house %u: an unchanged partner record's bytes differ from its kept bytes\n", __func__,
                      house.nHouseID);
            return false;
        }
    }
    const std::string strPartners = fUnchanged ? std::string() : SerializeHousePartners(house);
    if (!fUnchanged && (!house.pPartnersRead || *house.pPartnersRead != strPartners)) {
        // The chunks the record had and this one doesn't overwrite: from the kept bytes' length (this database's
        // read: its chunk count follows from it), or every key under the record's when there are none
        if (house.pPartnersRead) {
            for (uint32_t n = SideDBChunkCount(strPartners.size()); n < SideDBChunkCount(house.pPartnersRead->size()); n++)
                batch.EraseSerialized(SideDBChunkKey(strPrefix, n));
        } else {
            StageEraseSideDBChunks(batch, *this, strPrefix);
        }
        StageSideDBChunks(batch, strPrefix, strPartners);
    }
    WriteHouseHeaderRecords(batch, house);
    return true;
}

std::string HouseDB::PartnersRecordKey(uint32_t nHouseID)
{
    return SerializedKey(std::make_pair(DB_HOUSE_PARTNERS, nHouseID));
}

std::vector<SideDBChunkedKind> HouseDB::ChunkedKinds() const
{
    return {{DB_HOUSE_PARTNERS, PartnersRecordKey(0).size()}};
}

bool HouseDB::ReadHousePartners(CHouse& house) const
{
    std::string strBytes, strWhy;
    const ReadResult r = ReadSideDBChunks(*this, PartnersRecordKey(house.nHouseID), strBytes, strWhy);
    if (r != ReadResult::Found || !DeserializeHousePartners(strBytes, house)) {
        // Every house record is written with its partner record: missing (no chunk 0), unreadable chunks or a record
        // that doesn't decode are each damage, never "no such house"
        DamageScope::Record("a house partner record, missing or not decoding");
        LogPrintf("ERROR: %s: house %u: its partner record is %s\n", __func__, house.nHouseID,
                  r == ReadResult::Absent ? "missing" : r == ReadResult::Unreadable ? "unreadable (" + strWhy + ")"
                                                                                    : "not decoding");
        return false;
    }
    house.pPartnersRead = std::make_shared<const std::string>(std::move(strBytes));
    house.vPartner.MarkDecoded();   // the lists are those bytes until something changes them
    house.vEscrowTranche.MarkDecoded();
    house.pEscrowSource = this;   // the lists are this database's keys
    return true;
}

bool HouseDB::IsEscrowListed(uint32_t nHouseID, uint8_t nList, const COutPoint& out) const
{
    return Exists(EscrowListedKey(nHouseID, nList, out));
}

bool HouseDB::ForEachEscrowListed(uint32_t nHouseID, uint8_t nList,
                                  const std::function<bool(const COutPoint&)>& fn) const
{
    std::unique_ptr<CDBIterator> pcursor(const_cast<HouseDB*>(this)->NewIterator());
    pcursor->Seek(std::make_pair(DB_HOUSE_ESCROW_LISTED, std::make_pair(nHouseID, nList)));
    for (; pcursor->Valid(); pcursor->Next()) {
        std::pair<char, std::pair<std::pair<uint32_t, uint8_t>, COutPoint>> key;
        // The list's keys are contiguous: stop at the first other key.
        if (!pcursor->GetKey(key) || key.first != DB_HOUSE_ESCROW_LISTED || key.second.first.first != nHouseID ||
                key.second.first.second != nList)
            break;
        if (!fn(key.second.second))
            return false;
    }
    return true;
}

std::vector<COutPoint> HouseDB::GetEscrowList(uint32_t nHouseID, uint8_t nList) const
{
    std::vector<COutPoint> vOut;
    ForEachEscrowListed(nHouseID, nList, [&vOut](const COutPoint& out) { vOut.push_back(out); return true; });
    std::sort(vOut.begin(), vOut.end());
    return vOut;
}

bool HouseDB::CheckEscrowListCounts(std::string& strError)
{
    std::map<std::pair<uint32_t, uint8_t>, uint64_t> mapKeys;
    {
        std::unique_ptr<CDBIterator> pcursor(NewIterator());
        pcursor->Seek(DB_HOUSE_ESCROW_LISTED);
        for (; pcursor->Valid(); pcursor->Next()) {
            std::pair<char, std::pair<std::pair<uint32_t, uint8_t>, COutPoint>> key;
            if (!pcursor->GetKey(key) || key.first != DB_HOUSE_ESCROW_LISTED)
                break;
            mapKeys[key.second.first]++;
        }
    }
    for (const CHouse& house : GetHouses()) {
        for (uint8_t nList = HOUSE_ESCROW_LIST_CHANGE; nList <= HOUSE_ESCROW_LIST_RESERVE; nList++) {
            const auto it = mapKeys.find(std::make_pair(house.nHouseID, nList));
            const uint64_t nKeys = it == mapKeys.end() ? 0 : it->second;
            if (nKeys != house.EscrowListCount(nList)) {
                strError = strprintf("house %u list %u: the record counts %u, the database holds %u keys", house.nHouseID,
                                     nList, house.EscrowListCount(nList), nKeys);
                return false;
            }
            if (it != mapKeys.end())
                mapKeys.erase(it);
        }
    }
    if (!mapKeys.empty()) {
        strError = strprintf("%u listed key(s) of house %u list %u, which has no record", mapKeys.begin()->second,
                             mapKeys.begin()->first.first, mapKeys.begin()->first.second);
        return false;
    }
    return true;
}

bool HouseDB::WriteHouse(const CHouse& house)
{
    ClearHouseCache();   // the house cache holds decoded records
    CDBBatch batch(*this);
    const bool fOk = WriteHouseRecords(batch, house) &&
                     CommitSideDBOutsideBlock(*this, batch, "HouseDB::WriteHouse (tests)", true);
    ClearHouseCache();
    return fOk;
}

bool HouseDB::WriteBlockEffects(const std::vector<CHouse>& vHouse, const uint32_t* pnLastID, const uint256& hashBestBlock,
                                const HouseMemberEffects* pMembers,
                                const TokenEffects* pTokens,
                                const uint256* pHashPrune)
{
    SideDBBlockUndo writes;
    return BlockEffectsWrites(vHouse, pnLastID, pMembers, pTokens, writes) &&
           ApplyBlockWrites(writes, hashBestBlock, pHashPrune);
}

bool HouseDB::BlockEffectsWrites(const std::vector<CHouse>& vHouse, const std::vector<CHouseHeader>& vHeader,
                                 const uint32_t* pnLastID, const HouseMemberEffects* pMembers,
                                 const TokenEffects* pTokens, SideDBBlockUndo& writes)
{
    WriteSetBatch batch(*this);   // never written: it only notes each key's final value
    for (const CHouse& house : vHouse)
        if (!WriteHouseRecords(batch, house))
            return false;
    for (const CHouseHeader& header : vHeader)   // houses the block changed only in their header: 'D' alone
        WriteHouseHeaderRecords(batch, header);
    if (pnLastID)
        batch.Write(DB_HOUSE_LAST_ID, *pnLastID);
    if (pMembers) {
        for (const auto& kv : pMembers->mapRecord) {
            const auto key = std::make_pair(DB_HOUSE_MEMBER, kv.first);
            if (kv.second.fPresent)
                batch.Write(key, kv.second.rec);
            else
                batch.Erase(key);
        }
        for (const auto& kv : pMembers->mapCount) {
            if (kv.second)
                batch.Write(std::make_pair(DB_HOUSE_MEMBER_COUNT, kv.first), kv.second);
            else
                batch.Erase(std::make_pair(DB_HOUSE_MEMBER_COUNT, kv.first));
        }
    }
    if (pTokens) {
        for (const auto& kv : pTokens->mapKeyset)
            batch.Write(std::make_pair(DB_TOKEN_KEYSET, kv.first), kv.second);
        for (const auto& kv : pTokens->mapIssued)
            batch.Write(std::make_pair(DB_TOKEN_ISSUED, kv.first), kv.second);
        for (const auto& kv : pTokens->mapSpent)
            batch.Write(std::make_pair(DB_TOKEN_SPENT, kv.first), kv.second);
        for (const auto& kv : pTokens->mapClaim)
            batch.Write(std::make_pair(DB_TOKEN_CLAIM, kv.first), kv.second);
        for (const auto& kv : pTokens->mapFailedClaim)
            batch.Write(std::make_pair(DB_FAILED_CLAIM, kv.first), kv.second);
    }
    WriteSetOf(batch, writes);
    return true;
}

bool HouseDB::ApplyBlockWrites(const SideDBBlockUndo& writes, const uint256& hashBlock, const uint256* pHashPrune)
{
    ClearHouseCache();   // the house cache holds decoded records
    const bool fOk = ApplySideDBBlockWrites(*this, writes, hashBlock, pHashPrune, "house");
    ClearHouseCache();   // after the write too
    return fOk;
}

bool HouseDB::RestoreBlockUndo(const uint256& hashBlock, const uint256& hashParent, std::string& strError)
{
    ClearHouseCache();   // the house cache holds decoded records
    const bool fOk = RestoreSideDBBlockUndo(*this, hashBlock, hashParent, strError);
    ClearHouseCache();   // after the write too
    return fOk;
}

bool HouseDB::GetBlockUndo(const uint256& hashBlock, SideDBBlockUndo& undo) const
{
    return ReadSideDBBlockUndo(*this, hashBlock, undo);
}

bool HouseDB::GetTokenKeyset(uint32_t nHouseID, uint64_t nKeysetID, CTokenKeyset& rec)
{
    return Read(std::make_pair(DB_TOKEN_KEYSET, std::make_pair(nHouseID, nKeysetID)), rec);
}

bool HouseDB::GetTokenIssued(uint32_t nHouseID, const std::vector<unsigned char>& vchB, CTokenMark& rec)
{
    return Read(std::make_pair(DB_TOKEN_ISSUED, std::make_pair(nHouseID, vchB)), rec);
}

bool HouseDB::GetTokenSpent(uint32_t nHouseID, const uint256& y, CTokenMark& rec)
{
    return Read(std::make_pair(DB_TOKEN_SPENT, std::make_pair(nHouseID, y)), rec);
}

bool HouseDB::GetTokenClaim(uint32_t nHouseID, const uint256& y, CTokenClaim& rec)
{
    return Read(std::make_pair(DB_TOKEN_CLAIM, std::make_pair(nHouseID, y)), rec);
}

bool HouseDB::GetFailedClaim(uint32_t nHouseID, const COutPoint& out, CFailedClaim& rec)
{
    return Read(std::make_pair(DB_FAILED_CLAIM, std::make_pair(nHouseID, out)), rec);
}

std::vector<std::pair<uint64_t, CTokenKeyset>> HouseDB::ListTokenKeysets(uint32_t nHouseID)
{
    std::vector<std::pair<uint64_t, CTokenKeyset>> v;
    std::unique_ptr<CDBIterator> pcursor(NewIterator());
    pcursor->Seek(std::make_pair(DB_TOKEN_KEYSET, std::make_pair(nHouseID, (uint64_t)0)));
    while (pcursor->Valid()) {
        std::pair<char, std::pair<uint32_t, uint64_t>> key;
        if (!pcursor->GetKey(key) || key.first != DB_TOKEN_KEYSET || key.second.first != nHouseID)
            break;
        CTokenKeyset rec;
        if (pcursor->GetValue(rec))
            v.emplace_back(key.second.second, rec);
        pcursor->Next();
    }
    return v;
}

std::vector<std::pair<uint256, CTokenClaim>> HouseDB::ListTokenClaims(uint32_t nHouseID, const uint256& start, size_t nMax)
{
    std::vector<std::pair<uint256, CTokenClaim>> v;
    std::unique_ptr<CDBIterator> pcursor(NewIterator());
    pcursor->Seek(std::make_pair(DB_TOKEN_CLAIM, std::make_pair(nHouseID, start)));
    while (pcursor->Valid() && v.size() < nMax) {
        std::pair<char, std::pair<uint32_t, uint256>> key;
        if (!pcursor->GetKey(key) || key.first != DB_TOKEN_CLAIM || key.second.first != nHouseID)
            break;
        CTokenClaim rec;
        if (pcursor->GetValue(rec))
            v.emplace_back(key.second.second, rec);
        pcursor->Next();
    }
    return v;
}

std::vector<std::pair<COutPoint, CFailedClaim>> HouseDB::ListFailedClaims(uint32_t nHouseID, const COutPoint& start,
                                                                         size_t nMax)
{
    std::vector<std::pair<COutPoint, CFailedClaim>> v;
    std::unique_ptr<CDBIterator> pcursor(NewIterator());
    pcursor->Seek(std::make_pair(DB_FAILED_CLAIM, std::make_pair(nHouseID, start)));
    while (pcursor->Valid() && v.size() < nMax) {
        std::pair<char, std::pair<uint32_t, COutPoint>> key;
        if (!pcursor->GetKey(key) || key.first != DB_FAILED_CLAIM || key.second.first != nHouseID)
            break;
        CFailedClaim rec;
        if (pcursor->GetValue(rec))
            v.emplace_back(key.second.second, rec);
        pcursor->Next();
    }
    return v;
}

bool HouseDB::GetHouseMember(uint32_t nHouseID, const uint160& keyid, CHouseMember& rec)
{
    return Read(std::make_pair(DB_HOUSE_MEMBER, std::make_pair(nHouseID, keyid)), rec);
}

uint32_t HouseDB::GetHouseMemberCount(uint32_t nHouseID)
{
    uint32_t n = 0;
    Read(std::make_pair(DB_HOUSE_MEMBER_COUNT, nHouseID), n);
    return n;
}

std::vector<std::pair<uint160, CHouseMember>> HouseDB::ListHouseMembers(uint32_t nHouseID, const uint160& start, size_t nMax)
{
    std::vector<std::pair<uint160, CHouseMember>> v;
    std::unique_ptr<CDBIterator> pcursor(NewIterator());
    pcursor->Seek(std::make_pair(DB_HOUSE_MEMBER, std::make_pair(nHouseID, start)));
    while (pcursor->Valid() && v.size() < nMax) {
        std::pair<char, std::pair<uint32_t, uint160>> key;
        if (!pcursor->GetKey(key) || key.first != DB_HOUSE_MEMBER || key.second.first != nHouseID)
            break;
        CHouseMember rec;
        if (pcursor->GetValue(rec))
            v.emplace_back(key.second.second, rec);
        pcursor->Next();
    }
    return v;
}

bool HouseDB::GetBestBlock(uint256& hashBlock)
{
    return Read(DB_SIDE_BEST_BLOCK, hashBlock);
}

bool HouseDB::WriteBestBlock(const uint256& hashBlock)
{
    CDBBatch batch(*this);
    batch.Write(DB_SIDE_BEST_BLOCK, hashBlock);
    return CommitSideDBOutsideBlock(*this, batch, "HouseDB::WriteBestBlock (tests)", true);
}

std::vector<CHouse> HouseDB::GetHouses()
{
    std::ostringstream ss;
    ::Serialize(ss, std::make_pair(DB_HOUSE, 0));

    std::vector<CHouse> vHouse;

    std::unique_ptr<CDBIterator> pcursor(NewIterator());
    pcursor->Seek(ss.str());
    while (pcursor->Valid()) {
        boost::this_thread::interruption_point();

        std::pair<char, uint32_t> key;
        CHouse house;
        // The house records are contiguous: stop at the first other key (member records would otherwise
        // be walked too, up to MAX_HOUSE_MEMBERS per house)
        if (!pcursor->GetKey(key) || key.first != DB_HOUSE)
            break;
        if (pcursor->GetValue(house) && ReadHousePartners(house))   // the partner part is its own record
            vHouse.push_back(house);

        pcursor->Next();
    }
    return vHouse;
}

bool HouseDB::GetLastHouseID(uint32_t& nID)
{
    const ReadResult r = ReadRecord(DB_HOUSE_LAST_ID, nID);
    // Absent is a real answer only before house 1 exists; after it, the IDs would restart at 1 and overwrite house 1
    if (r == ReadResult::Absent && Exists(std::make_pair(DB_HOUSE, (uint32_t)1)))
        DamageScope::Record("the last house id, missing while house 1 exists");
    return r == ReadResult::Found;
}

bool HouseDB::WriteLastHouseID(const uint32_t nID)
{
    CDBBatch batch(*this);
    batch.Write(DB_HOUSE_LAST_ID, nID);
    return CommitSideDBOutsideBlock(*this, batch, "HouseDB::WriteLastHouseID (tests)", false);
}

/** A record's raw bytes as a batch serializes them (before obfuscation), for HashAllRecords' pSkipRecord. */
template <typename K, typename V>
static std::pair<std::string, std::string> RawRecord(const K& key, const V& value)
{
    CDataStream ssKey(SER_DISK, CLIENT_VERSION), ssValue(SER_DISK, CLIENT_VERSION);
    ssKey << key;
    ssValue << value;
    return std::make_pair(std::string(ssKey.begin(), ssKey.end()), std::string(ssValue.begin(), ssValue.end()));
}

uint256 HouseDB::HashRecordsByMeaning(size_t& nCount, const std::pair<std::string, std::string>* pSkipRecord,
                                     const std::string& strSkipPrefixes, size_t* pnSkipped)
{
    // As CDBWrapper::HashAllRecords, but a house is stored apart ('D' without its lists and partners, 'O' per listed
    // outpoint, 'P' the partners): each 'D' record is hashed as the whole house's single-record v15 bytes
    // (SerializeHouseMasterV15), and 'O' and 'P' are among the prefixes left out (getsidedbhashes 4).
    // 'O' and 'P' show only through the rebuilt 'D', so this fails loudly (throws: the RPC
    // errors and the replay log stops) on an unreadable house record, a list count that isn't its keys, an 'O' key of no
    // house or list, or a 'P' record with no 'D'. The replay hashes through here, not getsidedbhashes' own count check.
    std::string strCountError;
    if (!CheckEscrowListCounts(strCountError))
        throw std::runtime_error("RF-7 form 4: " + strCountError);
    std::set<uint32_t> setRecordID, setPartnerID;
    nCount = 0;
    if (pnSkipped)
        *pnSkipped = 0;
    CDataStream ssObfuscateKey(SER_DISK, CLIENT_VERSION);
    ssObfuscateKey << std::string("\000obfuscate_key", 14);   // CDBWrapper::OBFUSCATE_KEY_KEY (private there)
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
        if (!strKey.empty() && strKey[0] == DB_HOUSE_PARTNERS) {
            // A partner record's chunk: its key and a 4-byte index; the record counts once, at chunk 0
            const size_t nRecordKey = PartnersRecordKey(0).size();
            if (strKey.size() != nRecordKey + 4)
                throw std::runtime_error("RF-7 form 4: a house DB key with prefix 'P' isn't a partner record chunk's");
            if (ReadBE32((const unsigned char*)strKey.data() + nRecordKey) != 0)
                continue;
            strKey.resize(nRecordKey);
            std::string strRecord, strWhy;
            if (ReadSideDBChunks(*this, strKey, strRecord, strWhy) == ReadResult::Found)
                strValue.swap(strRecord);
        }
        if (!strKey.empty() && (strKey[0] == DB_HOUSE || strKey[0] == DB_HOUSE_PARTNERS)) {
            std::pair<char, uint32_t> key;
            try {
                CDataStream ssKey(strKey.data(), strKey.data() + strKey.size(), SER_DISK, CLIENT_VERSION);
                ssKey >> key;
                if (!ssKey.empty())
                    throw std::ios_base::failure("trailing key bytes");
            } catch (const std::exception&) {
                throw std::runtime_error(strprintf("RF-7 form 4: a house DB key with prefix '%c' doesn't decode", strKey[0]));
            }
            if (strKey[0] == DB_HOUSE_PARTNERS) {
                setPartnerID.insert(key.second);
            } else {
                setRecordID.insert(key.second);
                CHouse house;
                if (!GetHouse(key.second, house))
                    throw std::runtime_error(strprintf("RF-7 form 4: house %u's record or partner record is unreadable",
                                                       key.second));
                strValue = SerializeHouseMasterV15(house);
            }
        }
        if (!strKey.empty() && strSkipPrefixes.find(strKey[0]) != std::string::npos) {
            if (pnSkipped)
                ++*pnSkipped;
            continue;
        }
        HashRecordBytes(hasher, strKey, strValue);
        nCount++;
    }
    for (const uint32_t nID : setPartnerID)
        if (!setRecordID.count(nID))
            throw std::runtime_error(strprintf("RF-7 form 4: a partner record of house %u, which has no record", nID));
    uint256 hash;
    hasher.Finalize(hash.begin());
    return hash;
}

std::pair<std::string, std::string> HouseDB::LastIdZeroRecord()
{
    return RawRecord(DB_HOUSE_LAST_ID, uint32_t(0));
}

namespace {
thread_local const std::set<uint32_t>* g_pHousePartnersCharged = nullptr;
thread_local const char* g_pszHouseReadGuardContext = nullptr;
std::atomic<uint64_t> g_nHousePartnersChargeMisses{0};
std::mutex g_csHousePartnersMisses;
std::set<uint32_t> g_setHousePartnersMissLogged;   // under g_csHousePartnersMisses, as the two below
std::vector<std::string> g_vHousePartnersMissKept;
uint64_t g_nHousePartnersMissKept = 0;

void HousePartnersChargeCheck(uint32_t nID)
{
    const std::set<uint32_t>* const pCharged = g_pHousePartnersCharged;
    if (!pCharged || pCharged->count(nID))
        return;
    g_nHousePartnersChargeMisses++;
    const std::string strMsg = strprintf("block cost: a house record read of house %u, which the block's walk units "
                                         "didn't charge (%s)", nID,
                                         g_pszHouseReadGuardContext ? g_pszHouseReadGuardContext : "?");
    std::lock_guard<std::mutex> lock(g_csHousePartnersMisses);
    if (g_fCheckStages && g_fHousePartnersChargeMissesKept) {
        if (g_vHousePartnersMissKept.size() < 20)
            g_vHousePartnersMissKept.push_back(strMsg);
        g_nHousePartnersMissKept++;
    } else if (g_fCheckStages) {
        LogPrintf("%s\n", strMsg);
        fprintf(stderr, "%s\n", strMsg.c_str());
        assert(!"a house record read outside the block's charged houses (-checkstages)");
    }
    if (g_setHousePartnersMissLogged.size() < 4096 && g_setHousePartnersMissLogged.insert(nID).second)
        LogPrintf("%s (logged once a house)\n", strMsg);
}
} // namespace

std::atomic<bool> g_fHousePartnersChargeMissesKept{false};

namespace {
thread_local const std::set<uint32_t>* g_pBillsCharged = nullptr;
std::atomic<uint64_t> g_nBillChargeMisses{0};
std::mutex g_csBillMisses;
std::set<uint32_t> g_setBillMissLogged;   // under g_csBillMisses, as the two below
std::vector<std::string> g_vBillMissKept;
uint64_t g_nBillMissKept = 0;

void BillChargeCheck(uint32_t nID)
{
    const std::set<uint32_t>* const pCharged = g_pBillsCharged;
    if (!pCharged || pCharged->count(nID))
        return;
    g_nBillChargeMisses++;
    const std::string strMsg = strprintf("block cost: a bill record read of bill %u, which the block's walk units "
                                         "didn't charge (%s)", nID,
                                         g_pszHouseReadGuardContext ? g_pszHouseReadGuardContext : "?");
    std::lock_guard<std::mutex> lock(g_csBillMisses);
    if (g_fCheckStages && g_fHousePartnersChargeMissesKept) {
        if (g_vBillMissKept.size() < 20)
            g_vBillMissKept.push_back(strMsg);
        g_nBillMissKept++;
    } else if (g_fCheckStages) {
        LogPrintf("%s\n", strMsg);
        fprintf(stderr, "%s\n", strMsg.c_str());
        assert(!"a bill record read outside the block's charged bills (-checkstages)");
    }
    if (g_setBillMissLogged.size() < 4096 && g_setBillMissLogged.insert(nID).second)
        LogPrintf("%s (logged once a bill)\n", strMsg);
}
} // namespace

BillsChargedScope::BillsChargedScope(const std::set<uint32_t>* pCharged) : pPrev(g_pBillsCharged)
{
    g_pBillsCharged = pCharged;
}
BillsChargedScope::~BillsChargedScope()
{
    g_pBillsCharged = pPrev;
}
uint64_t BillChargeMisses()
{
    return g_nBillChargeMisses;
}
uint64_t BillChargeMissesTake(std::vector<std::string>& vOut)
{
    std::lock_guard<std::mutex> lock(g_csBillMisses);
    vOut.swap(g_vBillMissKept);
    g_vBillMissKept.clear();
    const uint64_t n = g_nBillMissKept;
    g_nBillMissKept = 0;
    return n;
}

HousePartnersChargedScope::HousePartnersChargedScope(const std::set<uint32_t>* pCharged) : pPrev(g_pHousePartnersCharged)
{
    g_pHousePartnersCharged = pCharged;
}
HousePartnersChargedScope::~HousePartnersChargedScope()
{
    g_pHousePartnersCharged = pPrev;
}
void SetHouseReadGuardContext(const char* pszContext)
{
    g_pszHouseReadGuardContext = pszContext;
}
uint64_t HousePartnersChargeMisses()
{
    return g_nHousePartnersChargeMisses;
}
uint64_t HousePartnersChargeMissesTake(std::vector<std::string>& vOut)
{
    std::lock_guard<std::mutex> lock(g_csHousePartnersMisses);
    vOut.swap(g_vHousePartnersMissKept);
    g_vHousePartnersMissKept.clear();
    const uint64_t n = g_nHousePartnersMissKept;
    g_nHousePartnersMissKept = 0;
    return n;
}

std::atomic<bool> g_fCheckHouseHeaderReads{false};

void CheckHouseHeaderRead(uint32_t nID, bool fFound, const CHouseHeader& header,
                          const std::function<bool(CHouse&)>& fnWhole, const char* pszWhere)
{
    if (!g_fCheckHouseHeaderReads)
        return;
    CHouse whole;
    bool fWhole;
    {
        HousePartnersChargedScope noGuard(nullptr);   // the check's own read
        fWhole = fnWhole(whole);
    }
    bool fSame = fWhole == fFound;
    if (fSame && fFound) {
        CDataStream ssHeader(SER_DISK, CLIENT_VERSION), ssWhole(SER_DISK, CLIENT_VERSION);
        ssHeader << header;
        ssWhole << static_cast<const CHouseHeader&>(whole);
        fSame = ssHeader.str() == ssWhole.str();
    }
    if (!fSame) {
        const std::string strMsg = strprintf("house %u: the header read (%s) differs from the whole record's (%s), %s",
                                             nID, fFound ? "found" : "none", fWhole ? "found" : "none", pszWhere);
        LogPrintf("ERROR: %s\n", strMsg);
        fprintf(stderr, "%s\n", strMsg.c_str());
        assert(!"a house header read differs from the whole record's (-checkstages)");
    }
}

bool HouseDB::GetHouseHeader(const uint32_t nID, CHouseHeader& header) const
{
    {
        std::lock_guard<std::mutex> lock(m_cacheMutex);
        const auto it = m_cache.find(nID);
        if (it != m_cache.end()) {
            header = it->second.house;   // its header part
            header.pEscrowSource = this;
            header.nStageBase = 0;
            return true;
        }
    }
    if (!Read(std::make_pair(DB_HOUSE, nID), header))
        return false;
    header.pEscrowSource = this;   // the lists are this database's keys
    return true;
}

bool HouseDB::GetHouse(const uint32_t nID, CHouse& house)
{
    HousePartnersChargeCheck(nID);
    // The cache of decoded records.
    {
        std::lock_guard<std::mutex> lock(m_cacheMutex);
        const auto it = m_cache.find(nID);
        if (it != m_cache.end()) {
            m_lru.splice(m_lru.begin(), m_lru, it->second.itLru);
            house = it->second.house;
            house.pEscrowSource = this;   // the lists are this database's keys
            house.nStageBase = 0;         // a database read is the block-start record (HR1-1's class guard)
            return true;
        }
    }
    uint64_t nGen = 0;
    {
        std::lock_guard<std::mutex> lock(m_cacheMutex);
        nGen = m_nCacheGen;
    }
    if (!Read(std::make_pair(DB_HOUSE, nID), house) || !ReadHousePartners(house))
        return false;
    const size_t nBytes = ::GetSerializeSize(house, SER_DISK, CLIENT_VERSION) + house.pPartnersRead->size();
    if (nBytes <= HOUSE_CACHE_MAX_BYTES / 4) {
        std::lock_guard<std::mutex> lock(m_cacheMutex);
        // A clear (a write) between our read and here means the record may be stale.
        if (nGen == m_nCacheGen && !m_cache.count(nID)) {
            while (!m_lru.empty() && m_nCacheBytes + nBytes > HOUSE_CACHE_MAX_BYTES) {
                const auto itOld = m_cache.find(m_lru.back());
                m_nCacheBytes -= itOld->second.nBytes;
                m_cache.erase(itOld);
                m_lru.pop_back();
            }
            m_lru.push_front(nID);
            m_cache.emplace(nID, CacheEntry{house, nBytes, m_lru.begin()});
            m_nCacheBytes += nBytes;
        }
    }
    return true;
}

void HouseDB::ClearHouseCache()
{
    std::lock_guard<std::mutex> lock(m_cacheMutex);
    m_nCacheGen++;
    m_cache.clear();
    m_lru.clear();
    m_nCacheBytes = 0;
}

uint64_t HouseDB::WriteGeneration() const
{
    std::lock_guard<std::mutex> lock(m_cacheMutex);
    return m_nCacheGen;
}

size_t HouseDB::HouseCacheBytes() const
{
    std::lock_guard<std::mutex> lock(m_cacheMutex);
    return m_nCacheBytes;
}

size_t HouseDB::HouseCacheEntries() const
{
    std::lock_guard<std::mutex> lock(m_cacheMutex);
    return m_cache.size();
}

bool HouseDB::GetHouseIDByHash(const uint256& houseID, uint32_t& nID)
{
    return Read(std::make_pair(DB_HOUSE_HASH, houseID), nID);
}

bool HouseDB::HaveHouseHash(const uint256& houseID)
{
    return Exists(std::make_pair(DB_HOUSE_HASH, houseID));
}

bool HouseDB::HaveClassID(const std::string& strClassID)
{
    return Exists(std::make_pair(DB_HOUSE_CLASS, strClassID));
}

bool HouseDB::GetHouseIDByClassID(const std::string& strClassID, uint32_t& nID)
{
    return Read(std::make_pair(DB_HOUSE_CLASS, strClassID), nID);
}

BillDB::BillDB(size_t nCacheSize, bool fMemory, bool fWipe)
    : CSideDBView(GetDataDir() / "blocks" / "Bills", nCacheSize, fMemory, fWipe) { }

BillDB::BillDB(CDBWrapper& root) : CSideDBView(root, SIDEDB_NS_BILL) { }

bool BillDB::WriteBills(const std::vector<CBill>& vBill)
{
    CDBBatch batch(*this);
    for (const CBill& bill : vBill) {
        batch.Write(std::make_pair(DB_BILL, bill.nBillID), bill);
        batch.Write(std::make_pair(DB_BILL_HASH, bill.billID), bill.nBillID);
    }
    return CommitSideDBOutsideBlock(*this, batch, "BillDB::WriteBills (tests)", true);
}

bool BillDB::WriteBlockEffects(const std::vector<CBill>& vBill, const std::vector<uint32_t>& vRemove,
                               const uint32_t* pnLastID, const uint256& hashBestBlock, const uint256* pHashPrune,
                               const SideDBBlockRedo* pRedo, const uint256* pHashRedoErase)
{
    UndoRecordingBatch batch(*this);
    StageBlockEffects(batch, vBill, vRemove, pnLastID);
    batch.Write(DB_SIDE_BEST_BLOCK, hashBestBlock);
    if (!batch.AddUndoRecord(DB_SIDE_BLOCK_UNDO, hashBestBlock, SideMarkerRawKey()))
        return error("%s: block %s writes a reserved bill key", __func__, hashBestBlock.ToString());
    if (pHashPrune)
        StageEraseSideDBUndoChunks(batch, *this, DB_SIDE_BLOCK_UNDO, *pHashPrune);   // past the record: not noted
    if (pHashRedoErase)
        batch.EraseBookkeeping(std::make_pair(DB_SIDE_BLOCK_REDO, *pHashRedoErase));
    if (pRedo)
        batch.WriteBookkeeping(std::make_pair(DB_SIDE_BLOCK_REDO, hashBestBlock), *pRedo);
    return CommitSideDBOutsideBlock(*this, batch, "BillDB::WriteBlockEffects (tests)", true);
}

void BillDB::StageBlockEffects(WriteSetBatch& batch, const std::vector<CBill>& vBill, const std::vector<uint32_t>& vRemove,
                               const uint32_t* pnLastID)
{
    batch.SetView(*this);
    for (const CBill& bill : vBill) {
        batch.Write(std::make_pair(DB_BILL, bill.nBillID), bill);
        batch.Write(std::make_pair(DB_BILL_HASH, bill.billID), bill.nBillID);
    }
    // Removals need the record's hash to erase the index row too, so each one
    // is read BEFORE the batch is applied; a row that is already gone is
    // skipped. (ConnectBlock passes none: a disconnect restores the bill DB
    // from the block's undo record.)
    for (const uint32_t nID : vRemove) {
        CBill bill;
        if (!GetBill(nID, bill))
            continue;
        batch.Erase(std::make_pair(DB_BILL, nID));
        batch.Erase(std::make_pair(DB_BILL_HASH, bill.billID));
    }
    if (pnLastID)
        batch.Write(DB_BILL_LAST_ID, *pnLastID);
}

bool BillDB::GetBlockUndo(const uint256& hashBlock, SideDBBlockUndo& undo) const
{
    return ReadSideDBBlockUndo(*this, hashBlock, undo);
}

bool BillDB::RestoreBlockUndo(const uint256& hashBlock, const uint256& hashParent, std::string& strError)
{
    CDataStream ss(SER_DISK, CLIENT_VERSION);
    ss << std::make_pair(DB_SIDE_BLOCK_REDO, hashBlock);
    const std::string strRedoKey(ss.begin(), ss.end());
    return RestoreSideDBBlockUndo(*this, hashBlock, hashParent, strError, &strRedoKey);
}

bool BillDB::EraseBlockRedo(const uint256& hashBlock)
{
    CDBBatch batch(*this);
    batch.Erase(std::make_pair(DB_SIDE_BLOCK_REDO, hashBlock));
    return CommitSideDBOutsideBlock(*this, batch, "BillDB::EraseBlockRedo (tests)", false);
}

bool BillDB::EraseAllRedo(size_t& nErased)
{
    nErased = 0;
    CDBBatch batch(*this);
    std::unique_ptr<CDBIterator> pcursor(NewIterator());
    for (pcursor->Seek(std::make_pair(DB_SIDE_BLOCK_REDO, uint256())); pcursor->Valid(); pcursor->Next()) {
        std::pair<char, uint256> key;
        char chPrefix;
        if (!pcursor->GetKey(chPrefix) || chPrefix != DB_SIDE_BLOCK_REDO)
            break;
        if (pcursor->GetKey(key)) {
            batch.Erase(key);
            nErased++;
        }
    }
    return nErased == 0 || CommitSideDBOutsideBlock(*this, batch, "BillDB::EraseAllRedo (tests)", true);
}

bool BillDB::GetBlockRedo(const uint256& hashBlock, SideDBBlockRedo& redo, bool* pfPresent) const
{
    const auto key = std::make_pair(DB_SIDE_BLOCK_REDO, hashBlock);
    if (pfPresent)
        *pfPresent = Exists(key);
    return Read(key, redo);
}

bool BillDB::GetBestBlock(uint256& hashBlock)
{
    return Read(DB_SIDE_BEST_BLOCK, hashBlock);
}

bool BillDB::WriteBestBlock(const uint256& hashBlock)
{
    CDBBatch batch(*this);
    batch.Write(DB_SIDE_BEST_BLOCK, hashBlock);
    return CommitSideDBOutsideBlock(*this, batch, "BillDB::WriteBestBlock (tests)", true);
}

std::vector<CBill> BillDB::GetBills()
{
    std::ostringstream ss;
    ::Serialize(ss, std::make_pair(DB_BILL, 0));

    std::vector<CBill> vBill;

    std::unique_ptr<CDBIterator> pcursor(NewIterator());
    pcursor->Seek(ss.str());
    while (pcursor->Valid()) {
        boost::this_thread::interruption_point();

        std::pair<char, uint32_t> key;
        CBill bill;
        // The bill records are one key range; the walk ends at the first key past it,
        // so the hash index, the marker and the undo records never lengthen a listing.
        if (!pcursor->GetKey(key) || key.first != DB_BILL)
            break;
        if (pcursor->GetValue(bill))
            vBill.push_back(bill);

        pcursor->Next();
    }
    return vBill;
}

bool BillDB::GetLastBillID(uint32_t& nID)
{
    const ReadResult r = ReadRecord(DB_BILL_LAST_ID, nID);
    // Absent is a real answer only before bill 1 exists; after it, the IDs would restart at 1 and overwrite bill 1
    if (r == ReadResult::Absent && Exists(std::make_pair(DB_BILL, (uint32_t)1)))
        DamageScope::Record("the last bill id, missing while bill 1 exists");
    return r == ReadResult::Found;
}

bool BillDB::WriteLastBillID(const uint32_t nID)
{
    CDBBatch batch(*this);
    batch.Write(DB_BILL_LAST_ID, nID);
    return CommitSideDBOutsideBlock(*this, batch, "BillDB::WriteLastBillID (tests)", false);
}

std::pair<std::string, std::string> BillDB::LastIdZeroRecord()
{
    return RawRecord(DB_BILL_LAST_ID, uint32_t(0));
}

bool BillDB::GetBill(const uint32_t nID, CBill& bill)
{
    BillChargeCheck(nID);
    return Read(std::make_pair(DB_BILL, nID), bill);
}

bool BillDB::GetBillIDByHash(const uint256& billID, uint32_t& nID)
{
    return Read(std::make_pair(DB_BILL_HASH, billID), nID);
}

bool BillDB::HaveBillHash(const uint256& billID)
{
    return Exists(std::make_pair(DB_BILL_HASH, billID));
}

PoolDB::PoolDB(size_t nCacheSize, bool fMemory, bool fWipe)
    : CSideDBView(GetDataDir() / "blocks" / "Pools", nCacheSize, fMemory, fWipe) { }

PoolDB::PoolDB(CDBWrapper& root) : CSideDBView(root, SIDEDB_NS_POOL) { }

bool PoolDB::WriteBlockEffects(const std::vector<CPool>& vPool, const std::vector<uint32_t>& vRemove, const uint256& hashBestBlock,
                               const uint256* pHashPrune)
{
    SideDBBlockUndo writes;
    BlockEffectsWrites(vPool, vRemove, writes);
    return ApplyBlockWrites(writes, hashBestBlock, pHashPrune);
}

void PoolDB::BlockEffectsWrites(const std::vector<CPool>& vPool, const std::vector<uint32_t>& vRemove, SideDBBlockUndo& writes)
{
    WriteSetBatch batch(*this);   // never written: it only notes each key's final value
    for (const CPool& pool : vPool)
        batch.Write(std::make_pair(DB_POOL, pool.nPoolID), pool);
    for (const uint32_t nID : vRemove)
        batch.Erase(std::make_pair(DB_POOL, nID));
    WriteSetOf(batch, writes);
}

bool PoolDB::ApplyBlockWrites(const SideDBBlockUndo& writes, const uint256& hashBlock, const uint256* pHashPrune)
{
    return ApplySideDBBlockWrites(*this, writes, hashBlock, pHashPrune, "pool");
}

bool PoolDB::GetBlockUndo(const uint256& hashBlock, SideDBBlockUndo& undo) const
{
    return ReadSideDBBlockUndo(*this, hashBlock, undo);
}

bool PoolDB::GetBestBlock(uint256& hashBlock)
{
    return Read(DB_SIDE_BEST_BLOCK, hashBlock);
}

bool PoolDB::WriteBestBlock(const uint256& hashBlock)
{
    CDBBatch batch(*this);
    batch.Write(DB_SIDE_BEST_BLOCK, hashBlock);
    return CommitSideDBOutsideBlock(*this, batch, "PoolDB::WriteBestBlock (tests)", true);
}

std::vector<CPool> PoolDB::GetPools()
{
    std::ostringstream ss;
    ::Serialize(ss, std::make_pair(DB_POOL, 0));

    std::vector<CPool> vPool;

    std::unique_ptr<CDBIterator> pcursor(NewIterator());
    pcursor->Seek(ss.str());
    while (pcursor->Valid()) {
        boost::this_thread::interruption_point();

        std::pair<char, uint32_t> key;
        CPool pool;
        // As BillDB::GetBills, the walk ends at the first key past the pool records.
        if (!pcursor->GetKey(key) || key.first != DB_POOL)
            break;
        if (pcursor->GetValue(pool))
            vPool.push_back(pool);

        pcursor->Next();
    }
    return vPool;
}

bool PoolDB::GetPool(const uint32_t nID, CPool& pool)
{
    return Read(std::make_pair(DB_POOL, nID), pool);
}

bool PoolDB::HavePool(const uint32_t nID)
{
    return Exists(std::make_pair(DB_POOL, nID));
}

namespace {

//! Legacy class to deserialize pre-pertxout database entries without reindex.
class CCoins
{
public:
    //! whether transaction is a coinbase
    bool fCoinBase;

    //! unspent transaction outputs; spent outputs are .IsNull(); spent outputs at the end of the array are dropped
    std::vector<CTxOut> vout;

    //! at which height this transaction was included in the active block chain
    int nHeight;

    //! empty constructor
    CCoins() : fCoinBase(false), vout(0), nHeight(0) { }

    template<typename Stream>
    void Unserialize(Stream &s) {
        unsigned int nCode = 0;
        // version
        int nVersionDummy;
        ::Unserialize(s, VARINT(nVersionDummy));
        // header code
        ::Unserialize(s, VARINT(nCode));
        fCoinBase = nCode & 1;
        std::vector<bool> vAvail(2, false);
        vAvail[0] = (nCode & 2) != 0;
        vAvail[1] = (nCode & 4) != 0;
        unsigned int nMaskCode = (nCode / 8) + ((nCode & 6) != 0 ? 0 : 1);
        // spentness bitmask
        while (nMaskCode > 0) {
            unsigned char chAvail = 0;
            ::Unserialize(s, chAvail);
            for (unsigned int p = 0; p < 8; p++) {
                bool f = (chAvail & (1 << p)) != 0;
                vAvail.push_back(f);
            }
            if (chAvail != 0)
                nMaskCode--;
        }
        // txouts themself
        vout.assign(vAvail.size(), CTxOut());
        for (unsigned int i = 0; i < vAvail.size(); i++) {
            if (vAvail[i])
                ::Unserialize(s, REF(CTxOutCompressor(vout[i])));
        }
        // coinbase height
        ::Unserialize(s, VARINT(nHeight));
    }
};

}

/** Upgrade the database from older formats.
 *
 * Currently implemented: from the per-tx utxo model (0.8..0.14.x) to per-txout.
 */
bool CCoinsViewDB::Upgrade() {
    std::unique_ptr<CDBIterator> pcursor(db.NewIterator());
    pcursor->Seek(std::make_pair(DB_COINS, uint256()));
    if (!pcursor->Valid()) {
        return true;
    }

    int64_t count = 0;
    LogPrintf("Upgrading utxo-set database...\n");
    LogPrintf("[0%%]...");
    uiInterface.ShowProgress(_("Upgrading UTXO database"), 0, true);
    size_t batch_size = 1 << 24;
    CDBBatch batch(db);
    int reportDone = 0;
    std::pair<unsigned char, uint256> key;
    std::pair<unsigned char, uint256> prev_key = {DB_COINS, uint256()};
    while (pcursor->Valid()) {
        boost::this_thread::interruption_point();
        if (ShutdownRequested()) {
            break;
        }
        if (pcursor->GetKey(key) && key.first == DB_COINS) {
            if (count++ % 256 == 0) {
                uint32_t high = 0x100 * *key.second.begin() + *(key.second.begin() + 1);
                int percentageDone = (int)(high * 100.0 / 65536.0 + 0.5);
                uiInterface.ShowProgress(_("Upgrading UTXO database"), percentageDone, true);
                if (reportDone < percentageDone/10) {
                    // report max. every 10% step
                    LogPrintf("[%d%%]...", percentageDone);
                    reportDone = percentageDone/10;
                }
            }
            CCoins old_coins;
            if (!pcursor->GetValue(old_coins)) {
                return error("%s: cannot parse CCoins record", __func__);
            }
            COutPoint outpoint(key.second, 0);
            for (size_t i = 0; i < old_coins.vout.size(); ++i) {
                if (!old_coins.vout[i].IsNull() && !old_coins.vout[i].scriptPubKey.IsUnspendable()) {
                    Coin newcoin(std::move(old_coins.vout[i]), old_coins.nHeight, old_coins.fCoinBase, false, false, uint256());
                    outpoint.n = i;
                    CoinEntry entry(&outpoint);
                    batch.Write(entry, newcoin);
                }
            }
            batch.Erase(key);
            if (batch.SizeEstimate() > batch_size) {
                db.WriteBatch(batch);
                batch.Clear();
                db.CompactRange(prev_key, key);
                prev_key = key;
            }
            pcursor->Next();
        } else {
            break;
        }
    }
    db.WriteBatch(batch);
    db.CompactRange({DB_COINS, uint256()}, key);
    uiInterface.ShowProgress("", 100, false);
    LogPrintf("[%s].\n", ShutdownRequested() ? "CANCELLED" : "DONE");
    return !ShutdownRequested();
}

namespace {
/** The idle switch's thread and what it is handed (all under m). */
struct SideDBIdleThread {
    std::mutex m;
    std::condition_variable cv;
    std::thread thread;
    bool fRunning = false;
    bool fStop = false;
    CDBWrapper* pdb = nullptr;   // the switch handed over, until it ends or is dropped
    SideDBIdleDue due;           // its counts, put back if it is dropped
    SideDBIdleSwitchTimes times;
};
SideDBIdleThread g_sideDBIdle;

void ThreadSideDBIdle()
{
    RenameThread("freebank-sidedbidle");
    std::unique_lock<std::mutex> lock(g_sideDBIdle.m);
    while (true) {
        g_sideDBIdle.cv.wait(lock, [] { return g_sideDBIdle.fStop || g_sideDBIdle.pdb; });
        if (g_sideDBIdle.fStop)
            return;
        CDBWrapper* pdb = g_sideDBIdle.pdb;
        const SideDBIdleDue due = g_sideDBIdle.due;
        lock.unlock();
        // Checked again as it begins: dropped (and due again at the scheduler's next call) if a block has committed
        // since it was handed over, or cs_main is held (a block may be connecting)
        bool fBegin = false;
        {
            TRY_LOCK(cs_main, lockMain);
            fBegin = lockMain && !SideDBCommittedSince(*pdb, due.nLastCommitMicros);
            if (!fBegin)
                SideDBIdleSwitchUndue(*pdb, due);
        }
        lock.lock();
        if (!fBegin) {
            g_sideDBIdle.times.nDropped++;
            g_sideDBIdle.pdb = nullptr;
            continue;
        }
        g_sideDBIdle.times.nBegin = GetTimeMicros();
        g_sideDBIdle.times.nEnd = 0;
        lock.unlock();
        const int64_t nMicros = SwitchAndCompactSideDBLevelZero(*pdb, SideDBMarkerKey());
        LogPrint(BCLog::BENCH, "Side DB idle switch (the memtable written out, level 0 compacted): %.2fms\n",
                 nMicros * 0.001);
        lock.lock();
        g_sideDBIdle.times.nEnd = GetTimeMicros();
        g_sideDBIdle.times.nEnded++;
        g_sideDBIdle.pdb = nullptr;
    }
}
} // namespace

void StartSideDBIdleThread()
{
    std::lock_guard<std::mutex> lock(g_sideDBIdle.m);
    if (g_sideDBIdle.fRunning)
        return;
    g_sideDBIdle.fStop = false;
    g_sideDBIdle.pdb = nullptr;
    g_sideDBIdle.thread = std::thread(&ThreadSideDBIdle);
    g_sideDBIdle.fRunning = true;
}

void StopSideDBIdleThread()
{
    {
        std::lock_guard<std::mutex> lock(g_sideDBIdle.m);
        if (!g_sideDBIdle.fRunning)
            return;
        g_sideDBIdle.fStop = true;
    }
    g_sideDBIdle.cv.notify_all();
    g_sideDBIdle.thread.join();   // a switch under way ends first
    std::lock_guard<std::mutex> lock(g_sideDBIdle.m);
    g_sideDBIdle.fRunning = false;
    g_sideDBIdle.pdb = nullptr;
}

bool HandSideDBIdleSwitch(CDBWrapper& db, size_t nMinBytes, int64_t nIdleMicros, int64_t nApartMicros)
{
    {
        std::lock_guard<std::mutex> lock(g_sideDBIdle.m);
        if (!g_sideDBIdle.fRunning || g_sideDBIdle.fStop || g_sideDBIdle.pdb)
            return false;
        if (!SideDBIdleSwitchDue(db, nMinBytes, nIdleMicros, nApartMicros, &g_sideDBIdle.due))
            return false;
        g_sideDBIdle.pdb = &db;
    }
    g_sideDBIdle.cv.notify_all();
    return true;
}

SideDBIdleSwitchTimes SideDBIdleSwitchLast()
{
    std::lock_guard<std::mutex> lock(g_sideDBIdle.m);
    SideDBIdleSwitchTimes times = g_sideDBIdle.times;
    times.fBusy = g_sideDBIdle.pdb != nullptr;
    return times;
}

bool SideDBIdleSwitch()
{
    // psidedbroot outlives the thread's switch: Shutdown stops the thread before it closes the side DB
    TRY_LOCK(cs_main, lockMain);
    if (!lockMain || !psidedbroot)
        return false;
    return HandSideDBIdleSwitch(*psidedbroot, SIDEDB_IDLE_SWITCH_MIN_BYTES, SIDEDB_IDLE_SWITCH_IDLE_MICROS,
                                SIDEDB_IDLE_SWITCH_APART_MICROS);
}
