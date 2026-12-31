// Copyright (c) 2026 The FreeBank developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// Refactor step 3 (snapshot undo; gateway docs/freebank/REFACTOR_STEP3_DESIGN.md, draft 2). Every block's
// WriteBlockEffects in HouseDB, BillDB and PoolDB adds an undo record, the value before the block of every key the
// batch wrote, in the same atomic batch; the block's disconnect restores it (RestoreSideDBBlockUndo) and erases it.
// These tests show the record holds exactly the before-images (absent included, read from LevelDB, each key once, the
// marker left out), that restoring from it gives the state before the block byte for byte, that pruning erases past the
// recording, and that a missing or damaged record is refused with nothing written.

#include <arith_uint256.h>
#include <bill.h>
#include <crypto/sha256.h>
#include <dbwrapper.h>
#include <house.h>
#include <pool.h>
#include <streams.h>
#include <test/test_bitcoin.h>
#include <test/sidedb_test_access.h>
#include <token.h>
#include <txdb.h>
#include <utiltime.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <functional>
#include <map>
#include <memory>

namespace {

const char UNDO = 'u';
const char MARKER = 'Z';

template <typename K>
std::string RawKey(const K& key)
{
    CDataStream ss(SER_DISK, CLIENT_VERSION);
    ss << key;
    return std::string(ss.begin(), ss.end());
}

template <typename V>
std::string RawValue(const V& value)
{
    CDataStream ss(SER_DISK, CLIENT_VERSION);
    ss << value;
    return std::string(ss.begin(), ss.end());
}

/** The full byte form of a DB: every record, nothing left out, each chunk a record of its own. */
const std::vector<SideDBChunkedKind> NO_CHUNKED_KINDS;
uint256 Bytes(CDBWrapper& db)
{
    size_t n;
    return db.HashAllRecords(n, nullptr, std::string(), nullptr, &NO_CHUNKED_KINDS);
}

size_t Records(CDBWrapper& db)
{
    size_t n;
    db.HashAllRecords(n, nullptr, std::string(), nullptr, &NO_CHUNKED_KINDS);
    return n;
}

/** A model of the restore, independent of RestoreSideDBBlockUndo: every before-image back, raw, the record erased, the
 *  marker stepped back to the parent, in one batch. */
void RestoreFromRecord(CDBWrapper& db, const uint256& hashBlock, const uint256& hashParent)
{
    SideDBBlockUndo undo;
    BOOST_REQUIRE(ReadSideDBBlockUndo(db, hashBlock, undo));
    CDBBatch batch(db);
    for (const SideDBBlockUndo::Before& b : undo.vBefore) {
        if (b.fPresent)
            batch.WriteSerialized(b.strKey, b.strValue);
        else
            batch.EraseSerialized(b.strKey);
    }
    BOOST_REQUIRE(StageEraseSideDBUndoRecord(batch, db, hashBlock) > 0);
    batch.Write(MARKER, hashParent);
    BOOST_REQUIRE(db.WriteBatch(batch, true));
}

const SideDBBlockUndo::Before* Find(const SideDBBlockUndo& undo, const std::string& strKey)
{
    for (const SideDBBlockUndo::Before& b : undo.vBefore)
        if (b.strKey == strKey)
            return &b;
    return nullptr;
}

bool KeysInOrder(const SideDBBlockUndo& undo)
{
    for (size_t i = 1; i < undo.vBefore.size(); i++)
        if (!(undo.vBefore[i - 1].strKey < undo.vBefore[i].strKey))
            return false;
    return true;
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(sidedb_undo_tests, BasicTestingSetup)

/** The recording batch on its own: each key written or erased once, its value before the batch from LevelDB (not the
 *  batch's own writes), absent included, de-obfuscated; the left-out keys and the record itself not in it. */
BOOST_AUTO_TEST_CASE(recording_batch_before_images)
{
    for (bool obfuscate : {false, true}) {
        fs::path ph = fs::temp_directory_path() / fs::unique_path();
        CDBWrapper db(ph, (1 << 20), true, false, obfuscate);
        const auto B = [](uint32_t n) { return std::make_pair('B', n); };
        const uint256 h0 = uint256S("a0"), h1 = uint256S("a1");

        BOOST_REQUIRE(db.Write(B(1), uint32_t(111)));
        BOOST_REQUIRE(db.Write(B(2), uint32_t(222)));
        BOOST_REQUIRE(db.Write(MARKER, h0));
        const uint256 hBefore = Bytes(db);

        UndoRecordingBatch batch(db);
        batch.Write(B(1), uint32_t(999));
        batch.Write(B(1), uint32_t(998));                       // twice in one block: recorded once, as before both
        batch.Erase(B(2));
        batch.Erase(B(9));                                      // an erase of a key that isn't there: absent
        batch.Write(std::make_pair('H', uint32_t(7)), std::string("new"));
        batch.Write(MARKER, h1);
        BOOST_CHECK_EQUAL(batch.Touched().size(), 5u);
        // The recording batch notes keys only; a WriteSetBatch (step 3b) notes each key's final value, the last write
        // winning.
        BOOST_CHECK(batch.Touched().at(RawKey(B(1))) == std::make_pair(true, std::string()));
        WriteSetBatch ws(db);
        ws.Write(B(1), uint32_t(999));
        ws.Write(B(1), uint32_t(998));
        ws.Erase(B(2));
        BOOST_CHECK(ws.Touched().at(RawKey(B(1))) == std::make_pair(true, RawValue(uint32_t(998))));
        BOOST_CHECK(ws.Touched().at(RawKey(B(2))) == std::make_pair(false, std::string()));
        BOOST_REQUIRE(batch.AddUndoRecord(UNDO, h1, {RawKey(MARKER)}));
        BOOST_CHECK(!batch.AddUndoRecord(UNDO, h1, {RawKey(MARKER)}));   // once per batch
        BOOST_CHECK_EQUAL(batch.Touched().size(), 5u);                    // the record isn't recorded
        BOOST_REQUIRE(db.WriteBatch(batch, true));

        SideDBBlockUndo undo;
        BOOST_REQUIRE(ReadSideDBBlockUndo(db, h1, undo));
        BOOST_CHECK_EQUAL(undo.vBefore.size(), 4u);
        BOOST_CHECK(KeysInOrder(undo));
        const SideDBBlockUndo::Before* p1 = Find(undo, RawKey(B(1)));
        const SideDBBlockUndo::Before* p2 = Find(undo, RawKey(B(2)));
        const SideDBBlockUndo::Before* p9 = Find(undo, RawKey(B(9)));
        const SideDBBlockUndo::Before* pH = Find(undo, RawKey(std::make_pair('H', uint32_t(7))));
        BOOST_REQUIRE(p1 && p2 && p9 && pH);
        BOOST_CHECK(p1->fPresent && p1->strValue == RawValue(uint32_t(111)));
        BOOST_CHECK(p2->fPresent && p2->strValue == RawValue(uint32_t(222)));
        BOOST_CHECK(!p9->fPresent && p9->strValue.empty());
        BOOST_CHECK(!pH->fPresent);
        BOOST_CHECK(!Find(undo, RawKey(MARKER)));

        // The record round-trips through its serialization.
        SideDBBlockUndo copy;
        CDataStream ss(SER_DISK, CLIENT_VERSION);
        ss << undo;
        ss >> copy;
        BOOST_CHECK(RawValue(copy) == RawValue(undo));

        RestoreFromRecord(db, h1, h0);
        BOOST_CHECK_MESSAGE(Bytes(db) == hBefore, "restoring from the record isn't the state before, byte for byte");

        // A block may never write a key under the undo prefix.
        UndoRecordingBatch bad(db);
        bad.Write(std::make_pair(UNDO, uint256S("a2")), uint32_t(1));
        BOOST_CHECK(!bad.AddUndoRecord(UNDO, uint256S("a2"), {RawKey(MARKER)}));
    }
}

BOOST_AUTO_TEST_CASE(sidedb_undo_record_bad_presence_byte)
{
    CDataStream ss(SER_DISK, CLIENT_VERSION);
    WriteCompactSize(ss, 1);
    ss << std::string("k") << uint8_t(2);
    SideDBBlockUndo undo;
    BOOST_CHECK_THROW(ss >> undo, std::ios_base::failure);
}

/** HouseDB: block 1 registers a house, block 2 changes it, registers another and lands a member and token records. */
BOOST_AUTO_TEST_CASE(house_undo_record)
{
    const uint256 b0 = uint256S("b0"), b1 = uint256S("b1"), b2 = uint256S("b2");
    CHouse h1;
    h1.nHouseID = 1;
    h1.houseID = uint256S("31a1");
    h1.strClassID = "s3-a";
    CHouse h1b = h1;
    h1b.nLastAttestHeight = 1500;
    h1b.EscrowListAdd(HOUSE_ESCROW_LIST_CHANGE, COutPoint(uint256S("ec"), 1));
    h1b.nEpisodeEndHeight = 1490;   // an episode ended in block 2: the record restores it (the 'N' record's old job)
    CHouse h2 = h1;
    h2.nHouseID = 2;
    h2.houseID = uint256S("31a2");
    h2.strClassID = "s3-b";
    const uint160 keyMember(std::vector<unsigned char>(20, 0x31));
    const std::vector<unsigned char> vchB(33, 0x02);
    const uint256 y = uint256S("31e7");
    HouseMemberEffects mem;
    HouseMemberPrior added;
    added.fPresent = 1;
    added.rec = CHouseMember(1500, 0);
    mem.mapRecord[std::make_pair(h1.nHouseID, keyMember)] = added;
    mem.mapCount[h1.nHouseID] = 1;
    TokenEffects tok;
    CTokenMark mark;
    mark.nHeight = 1500;
    mark.txid = uint256S("70");
    tok.mapIssued[std::make_pair(h1.nHouseID, vchB)] = mark;
    tok.mapSpent[std::make_pair(h1.nHouseID, y)] = mark;
    CTokenClaim claim;
    claim.nAmount = 5;
    claim.nHeight = 1500;
    tok.mapClaim[std::make_pair(h1.nHouseID, y)] = claim;
    const uint32_t nLast1 = 1, nLast2 = 2;

    HouseDB snap(1 << 20, true, true);
    BOOST_REQUIRE(SideDBTestAccess::WriteBestBlock(snap, b0));
    const uint256 hB0 = Bytes(snap);
    BOOST_REQUIRE(SideDBTestAccess::WriteBlockEffects(snap, {h1}, &nLast1, b1));
    const uint256 hB1 = Bytes(snap);
    BOOST_REQUIRE(SideDBTestAccess::WriteBlockEffects(snap, {h1b, h2}, &nLast2, b2, &mem, &tok));
    const uint256 hB2 = Bytes(snap);

    // Block 1's record: every key it wrote was absent (the last id included); no marker.
    SideDBBlockUndo u1;
    BOOST_REQUIRE(snap.GetBlockUndo(b1, u1));
    BOOST_CHECK_EQUAL(u1.vBefore.size(), 5u);   // D, E, G, P of house 1, K (RF-6: P, the partner record)
    BOOST_CHECK(KeysInOrder(u1));
    for (const SideDBBlockUndo::Before& b : u1.vBefore)
        BOOST_CHECK(!b.fPresent);
    BOOST_CHECK(Find(u1, RawKey('K')));
    BOOST_CHECK(!Find(u1, RawKey(std::make_pair('N', b1))));   // no episode-end record any more
    BOOST_CHECK(!Find(u1, RawKey(MARKER)));

    // Block 2's: house 1's three rows and the last id present as block 1 left them; the rest absent.
    SideDBBlockUndo u2;
    BOOST_REQUIRE(snap.GetBlockUndo(b2, u2));
    BOOST_CHECK_EQUAL(u2.vBefore.size(), 15u);   // D E G P x2, K, Y, U, I, S, L, and house 1's listed O (RF-6)
    BOOST_CHECK(Find(u2, SideDBChunkKey(HouseDB::PartnersRecordKey(h1.nHouseID), 0)));   // house 1's partner record: built, not read, so written
    const SideDBBlockUndo::Before* pD1 = Find(u2, RawKey(std::make_pair('D', h1.nHouseID)));
    const SideDBBlockUndo::Before* pK = Find(u2, RawKey('K'));
    const SideDBBlockUndo::Before* pD2 = Find(u2, RawKey(std::make_pair('D', h2.nHouseID)));
    BOOST_REQUIRE(pD1 && pK && pD2);
    BOOST_CHECK(pD1->fPresent && pD1->strValue == RawValue(h1));
    BOOST_CHECK(pK->fPresent && pK->strValue == RawValue(nLast1));
    BOOST_CHECK(!pD2->fPresent);

    // Block 2 undone from its record: the state after block 1, byte for byte.
    RestoreFromRecord(snap, b2, b1);
    snap.ClearHouseCache();
    BOOST_CHECK_MESSAGE(Bytes(snap) == hB1, "HouseDB: block 2 restored from its record isn't block 1's state");
    // Connected again, the same record and the same state.
    BOOST_REQUIRE(SideDBTestAccess::WriteBlockEffects(snap, {h1b, h2}, &nLast2, b2, &mem, &tok));
    BOOST_CHECK(Bytes(snap) == hB2);
    CHouse cached;
    BOOST_REQUIRE(snap.GetHouse(h1.nHouseID, cached));   // into the R5-13 cache, as block 2 left it
    std::string strError;
    BOOST_REQUIRE(SideDBTestAccess::RestoreBlockUndo(snap, b2, b1, strError));   // what DisconnectBlock runs
    BOOST_CHECK(Bytes(snap) == hB1);
    CHouse back;
    BOOST_REQUIRE(snap.GetHouse(h1.nHouseID, back));
    BOOST_CHECK_MESSAGE(RawValue(back) == RawValue(h1) && back.nEpisodeEndHeight == 0,
                        "HouseDB::RestoreBlockUndo left the cache on block 2's record");

    // Block 1: the record gives back no last id (absent, not 0), and the DB is empty again but for the marker.
    BOOST_REQUIRE(SideDBTestAccess::RestoreBlockUndo(snap, b1, b0, strError));
    BOOST_CHECK_MESSAGE(Bytes(snap) == hB0, "HouseDB: block 1 restored from its record isn't the empty DB");
    uint32_t nLastBack = 0;
    BOOST_CHECK(!snap.GetLastHouseID(nLastBack));
    BOOST_CHECK(!snap.GetHouse(h1.nHouseID, back));
    BOOST_CHECK_EQUAL(Records(snap), 1u);   // the marker alone
}

/** BillDB: block 1 issues a bill, block 2 changes it. */
/** S4X-N3 (lifecycle.md §4, step L1b): the protest decrement's clamp now sits in HouseProtestPaid. A block that pays
 *  two protests at a house with one open (the clamp engaging, as a counter bug would make it) is undone byte for byte
 *  by the block's record: the count, the episode end the last payment writes and every other field come back. */
BOOST_AUTO_TEST_CASE(s4x_n3_forced_clamp_undone_by_the_record)
{
    const uint256 b0 = uint256S("c0"), b1 = uint256S("c1"), b2 = uint256S("c2");
    CHouse h;
    h.nHouseID = 7;
    h.houseID = uint256S("5a43");
    h.strClassID = "s4x-n3";
    h.nProtestOpen = 1;
    h.nProtestHeight = 1400;
    h.nProtestDemandHeight = 1390;
    h.nEpisodeAnchor = 1400;
    h.nEpisodeEndHeight = 900;   // an earlier episode's end
    CHouse paid = h;
    HouseProtestPaid(paid, 2, 1500);   // two paid, one open: the clamp
    BOOST_REQUIRE_EQUAL(paid.nProtestOpen, 0U);
    BOOST_REQUIRE_EQUAL(paid.nEpisodeEndHeight, 1500U);
    BOOST_REQUIRE_EQUAL(paid.nProtestHeight, 1400U);   // the heights stay
    const uint32_t nLast = 7;

    HouseDB snap(1 << 20, true, true);
    BOOST_REQUIRE(SideDBTestAccess::WriteBestBlock(snap, b0));
    BOOST_REQUIRE(SideDBTestAccess::WriteBlockEffects(snap, {h}, &nLast, b1));
    const uint256 hB1 = Bytes(snap);
    BOOST_REQUIRE(SideDBTestAccess::WriteBlockEffects(snap, {paid}, &nLast, b2));
    CHouse after;
    BOOST_REQUIRE(snap.GetHouse(h.nHouseID, after));
    BOOST_CHECK(RawValue(after) == RawValue(paid));
    std::string strError;
    BOOST_REQUIRE(SideDBTestAccess::RestoreBlockUndo(snap, b2, b1, strError));
    BOOST_CHECK_MESSAGE(Bytes(snap) == hB1, "HouseDB: the clamped block restored from its record isn't the state before");
    CHouse back;
    BOOST_REQUIRE(snap.GetHouse(h.nHouseID, back));
    BOOST_CHECK_MESSAGE(RawValue(back) == RawValue(h), "the house isn't restored byte for byte");
    BOOST_CHECK_EQUAL(back.nProtestOpen, 1U);
    BOOST_CHECK_EQUAL(back.nEpisodeEndHeight, 900U);
}

BOOST_AUTO_TEST_CASE(bill_undo_record)
{
    const uint256 b0 = uint256S("c0"), b1 = uint256S("c1"), b2 = uint256S("c2");
    CBill bill;
    bill.nBillID = 1;
    bill.billID = uint256S("b111");
    CBill bill2 = bill;
    bill2.vchHolderPubKey = std::vector<unsigned char>(33, 0x07);   // endorsed on
    const uint32_t nLast1 = 1;

    BillDB snap(1 << 20, true, true);
    BOOST_REQUIRE(SideDBTestAccess::WriteBestBlock(snap, b0));
    const uint256 hB0 = Bytes(snap);
    BOOST_REQUIRE(SideDBTestAccess::WriteBlockEffects(snap, {bill}, {}, &nLast1, b1));
    const uint256 hB1 = Bytes(snap);
    BOOST_REQUIRE(SideDBTestAccess::WriteBlockEffects(snap, {bill2}, {}, nullptr, b2));
    SideDBBlockUndo u1, u2;
    BOOST_REQUIRE(snap.GetBlockUndo(b1, u1));
    BOOST_CHECK_EQUAL(u1.vBefore.size(), 3u);   // B, H, J: all absent
    for (const SideDBBlockUndo::Before& b : u1.vBefore)
        BOOST_CHECK(!b.fPresent);
    BOOST_REQUIRE(snap.GetBlockUndo(b2, u2));
    BOOST_CHECK_EQUAL(u2.vBefore.size(), 2u);   // B, H: as block 1 left them
    const SideDBBlockUndo::Before* pB = Find(u2, RawKey(std::make_pair('B', bill.nBillID)));
    BOOST_REQUIRE(pB);
    BOOST_CHECK(pB->fPresent && pB->strValue == RawValue(bill));
    BOOST_CHECK_EQUAL(snap.GetBills().size(), 1u);   // the walk ends at the bill records' range

    std::string strError;
    BOOST_REQUIRE(RestoreSideDBBlockUndo(snap, b2, b1, strError));
    BOOST_CHECK_MESSAGE(Bytes(snap) == hB1, "BillDB: block 2 restored from its record isn't block 1's state");
    BOOST_REQUIRE(RestoreSideDBBlockUndo(snap, b1, b0, strError));
    BOOST_CHECK(Bytes(snap) == hB0);
    SideDBBlockUndo gone;
    BOOST_CHECK(!snap.GetBlockUndo(b1, gone) && !snap.GetBlockUndo(b2, gone));
}

/** PoolDB: block 1 creates a pool, block 2 changes it; an empty block's record holds no entry. */
BOOST_AUTO_TEST_CASE(pool_undo_record)
{
    const uint256 b0 = uint256S("d0"), b1 = uint256S("d1"), b2 = uint256S("d2"), b3 = uint256S("d3");
    CPool pool;
    pool.nPoolID = 3;
    pool.nNoteReserve = 5000;
    pool.amountBtxReserve = 9000;
    pool.nLpSupply = 6000;
    CPool pool2 = pool;
    pool2.nNoteReserve = 4000;

    PoolDB snap(1 << 20, true, true);
    BOOST_REQUIRE(SideDBTestAccess::WriteBestBlock(snap, b0));
    BOOST_REQUIRE(SideDBTestAccess::WriteBlockEffects(snap, {pool}, {}, b1));
    const uint256 hB1 = Bytes(snap);
    BOOST_REQUIRE(SideDBTestAccess::WriteBlockEffects(snap, {pool2}, {}, b2));
    SideDBBlockUndo u2;
    BOOST_REQUIRE(snap.GetBlockUndo(b2, u2));
    BOOST_REQUIRE_EQUAL(u2.vBefore.size(), 1u);
    BOOST_CHECK(u2.vBefore[0].fPresent && u2.vBefore[0].strValue == RawValue(pool));
    BOOST_CHECK_EQUAL(snap.GetPools().size(), 1u);

    RestoreFromRecord(snap, b2, b1);
    BOOST_CHECK_MESSAGE(Bytes(snap) == hB1, "PoolDB: block 2 restored from its record isn't block 1's state");

    // A block with no pool effects still leaves a record (the marker moved), holding no entry.
    BOOST_REQUIRE(SideDBTestAccess::WriteBlockEffects(snap, {}, {}, b3));
    SideDBBlockUndo u3;
    BOOST_REQUIRE(snap.GetBlockUndo(b3, u3));
    BOOST_CHECK(u3.vBefore.empty());
}

/** Pruning (security 12-01, option 1 and its condition 1): block X's batch erases undo(X-K) past the recording, so
 *  undo(X) never holds an older record as a before-image (no nesting), and the pruned record is gone in each DB. */
BOOST_AUTO_TEST_CASE(prune_erases_past_the_recording)
{
    const uint256 b1 = uint256S("71"), b2 = uint256S("72"), b3 = uint256S("73");
    HouseDB house(1 << 20, true, true);
    BillDB bill(1 << 20, true, true);
    PoolDB pool(1 << 20, true, true);
    BOOST_REQUIRE(SideDBTestAccess::WriteBlockEffects(house, {}, nullptr, b1));
    BOOST_REQUIRE(SideDBTestAccess::WriteBlockEffects(bill, {}, {}, nullptr, b1));
    BOOST_REQUIRE(SideDBTestAccess::WriteBlockEffects(pool, {}, {}, b1));
    BOOST_REQUIRE(SideDBTestAccess::WriteBlockEffects(house, {}, nullptr, b2));
    BOOST_REQUIRE(SideDBTestAccess::WriteBlockEffects(bill, {}, {}, nullptr, b2));
    BOOST_REQUIRE(SideDBTestAccess::WriteBlockEffects(pool, {}, {}, b2));
    // b3 with K = 2: its batch prunes b1's record.
    BOOST_REQUIRE(SideDBTestAccess::WriteBlockEffects(house, {}, nullptr, b3, nullptr, nullptr, &b1));
    BOOST_REQUIRE(SideDBTestAccess::WriteBlockEffects(bill, {}, {}, nullptr, b3, &b1));
    BOOST_REQUIRE(SideDBTestAccess::WriteBlockEffects(pool, {}, {}, b3, &b1));

    SideDBBlockUndo u;
    BOOST_CHECK(!house.GetBlockUndo(b1, u) && !bill.GetBlockUndo(b1, u) && !pool.GetBlockUndo(b1, u));
    BOOST_CHECK(house.GetBlockUndo(b2, u) && bill.GetBlockUndo(b2, u) && pool.GetBlockUndo(b2, u));
    for (CDBWrapper* db : std::vector<CDBWrapper*>{&house, &bill, &pool}) {
        SideDBBlockUndo u3;
        BOOST_REQUIRE(ReadSideDBBlockUndo(*db, b3, u3));
        BOOST_CHECK_MESSAGE(!Find(u3, RawKey(std::make_pair(UNDO, b1))), "a pruned record nested in the next one");
        for (const SideDBBlockUndo::Before& b : u3.vBefore)
            BOOST_CHECK(b.strKey.empty() || b.strKey[0] != UNDO);
    }
    BOOST_CHECK_EQUAL(u.vBefore.size(), 0u);
    BOOST_CHECK_EQUAL(DEFAULT_SIDEDB_UNDO_DEPTH, 2016u);
}

/** The reads (pool first): RestoreSideDBBlockUndo undoes a block from its record byte for byte, and refuses, writing
 *  nothing, when the record is missing (a second undo) or unreadable. */
BOOST_AUTO_TEST_CASE(restore_from_record)
{
    const uint256 b0 = uint256S("90"), b1 = uint256S("91"), b2 = uint256S("92");
    CPool pool;
    pool.nPoolID = 4;
    pool.nNoteReserve = 7000;
    CPool pool2 = pool;
    pool2.nNoteReserve = 6000;
    PoolDB db(1 << 20, true, true);
    BOOST_REQUIRE(SideDBTestAccess::WriteBestBlock(db, b0));
    const uint256 hB0 = Bytes(db);
    BOOST_REQUIRE(SideDBTestAccess::WriteBlockEffects(db, {pool}, {}, b1));
    const uint256 hB1 = Bytes(db);
    BOOST_REQUIRE(SideDBTestAccess::WriteBlockEffects(db, {pool2}, {}, b2));
    const uint256 hB2 = Bytes(db);

    std::string strError;
    BOOST_REQUIRE(RestoreSideDBBlockUndo(db, b2, b1, strError));
    BOOST_CHECK_MESSAGE(Bytes(db) == hB1, "restoring block 2 isn't block 1's state byte for byte");
    BOOST_CHECK(!RestoreSideDBBlockUndo(db, b2, b1, strError));   // the record went with the undo
    BOOST_CHECK_EQUAL(strError, "is missing");
    BOOST_CHECK(Bytes(db) == hB1);                                // nothing written
    BOOST_REQUIRE(RestoreSideDBBlockUndo(db, b1, b0, strError));
    BOOST_CHECK(Bytes(db) == hB0);

    // Connected again: the same bytes. A damaged record is refused, nothing written.
    BOOST_REQUIRE(SideDBTestAccess::WriteBlockEffects(db, {pool}, {}, b1));
    BOOST_REQUIRE(SideDBTestAccess::WriteBlockEffects(db, {pool2}, {}, b2));
    BOOST_CHECK(Bytes(db) == hB2);
    BOOST_REQUIRE(SideDBTestAccess::WriteUndoRecordBytes(db, b2, std::string("junk")));
    const uint256 hDamaged = Bytes(db);
    BOOST_CHECK(!RestoreSideDBBlockUndo(db, b2, b1, strError));
    BOOST_CHECK(strError.find("unreadable") != std::string::npos);
    BOOST_CHECK(Bytes(db) == hDamaged);

    // A record naming a reserved key (the marker, an undo record, a redo record) is refused, nothing written (security
    // 12-02, nit 3).
    for (const std::string& strReserved : {RawKey(MARKER), RawKey(std::make_pair(UNDO, b0)), RawKey(std::make_pair('r', b1))}) {
        SideDBBlockUndo bad;
        SideDBBlockUndo::Before b;
        b.strKey = strReserved;
        b.fPresent = true;
        b.strValue = RawValue(uint32_t(1));
        bad.vBefore.push_back(b);
        BOOST_REQUIRE(SideDBTestAccess::WriteUndoRecord(db, b2, bad));
        const uint256 hBad = Bytes(db);
        strError.clear();
        BOOST_CHECK(!RestoreSideDBBlockUndo(db, b2, b1, strError));
        BOOST_CHECK_EQUAL(strError, "names a reserved key");
        BOOST_CHECK(Bytes(db) == hBad);
    }
}

/** Step 3b: WriteBlockEffects is BlockEffectsWrites (writes nothing) then ApplyBlockWrites. The write set holds each
 *  key's final value with no marker, and applied to a second DB at the same state it gives the same bytes, undo record
 *  included: what the redo record and the startup roll-forward rely on. A reserved key in a write set is refused with
 *  nothing written. */
BOOST_AUTO_TEST_CASE(write_set_applies_to_the_same_bytes)
{
    const uint256 b0 = uint256S("e0"), b1 = uint256S("e1"), b2 = uint256S("e2");
    CPool pool;
    pool.nPoolID = 5;
    pool.nNoteReserve = 100;
    CPool pool6 = pool;
    pool6.nPoolID = 6;
    PoolDB pa(1 << 20, true, true), pb(1 << 20, true, true);
    for (PoolDB* db : {&pa, &pb})
        BOOST_REQUIRE(SideDBTestAccess::WriteBestBlock(*db, b0));
    BOOST_REQUIRE(SideDBTestAccess::WriteBlockEffects(pa, {pool, pool6}, {6}, b1));   // pool 6 written, then removed: erased
    SideDBBlockUndo writes;
    const uint256 hBefore = Bytes(pb);
    pb.BlockEffectsWrites({pool, pool6}, {6}, writes);
    BOOST_CHECK(Bytes(pb) == hBefore);                             // nothing written
    BOOST_CHECK_EQUAL(writes.vBefore.size(), 2u);
    BOOST_CHECK(!Find(writes, RawKey(MARKER)));
    const SideDBBlockUndo::Before* p5 = Find(writes, RawKey(std::make_pair('P', uint32_t(5))));
    const SideDBBlockUndo::Before* p6 = Find(writes, RawKey(std::make_pair('P', uint32_t(6))));
    BOOST_REQUIRE(p5 && p6);
    BOOST_CHECK(p5->fPresent && p5->strValue == RawValue(pool));
    BOOST_CHECK(!p6->fPresent);
    BOOST_REQUIRE(SideDBTestAccess::ApplyBlockWrites(pb, writes, b1));
    BOOST_CHECK_MESSAGE(Bytes(pa) == Bytes(pb), "PoolDB: a write set applied isn't the block's effects byte for byte");

    SideDBBlockUndo bad = writes;
    SideDBBlockUndo::Before w;
    w.strKey = RawKey(std::make_pair(UNDO, b0));
    w.fPresent = true;
    w.strValue = "x";
    bad.vBefore.push_back(w);
    const uint256 hNow = Bytes(pb);
    BOOST_CHECK(!SideDBTestAccess::ApplyBlockWrites(pb, bad, b2));
    BOOST_CHECK(Bytes(pb) == hNow);

    // HouseDB, with members and token records: the same.
    CHouse h1;
    h1.nHouseID = 1;
    h1.houseID = uint256S("e1a1");
    h1.strClassID = "s3b-a";
    HouseMemberEffects mem;
    HouseMemberPrior added;
    added.fPresent = 1;
    added.rec = CHouseMember(1500, 0);
    mem.mapRecord[std::make_pair(h1.nHouseID, uint160(std::vector<unsigned char>(20, 0x3b)))] = added;
    mem.mapCount[h1.nHouseID] = 1;
    const uint32_t nLast = 1;
    HouseDB ha(1 << 20, true, true), hb(1 << 20, true, true);
    for (HouseDB* db : {&ha, &hb})
        BOOST_REQUIRE(SideDBTestAccess::WriteBestBlock(*db, b0));
    BOOST_REQUIRE(SideDBTestAccess::WriteBlockEffects(ha, {h1}, &nLast, b1, &mem));
    SideDBBlockUndo hw;
    BOOST_REQUIRE(hb.BlockEffectsWrites({h1}, &nLast, &mem, nullptr, hw));
    BOOST_CHECK_EQUAL(hw.vBefore.size(), 7u);   // D E G P (RF-6), K, the member and its count
    BOOST_REQUIRE(SideDBTestAccess::ApplyBlockWrites(hb, hw, b1));
    BOOST_CHECK_MESSAGE(Bytes(ha) == Bytes(hb), "HouseDB: a write set applied isn't the block's effects byte for byte");
}

/** Step 3b: the redo record lives in BillDB's batch, past the recording (never in an undo record). The next block's
 *  batch erases it, so at most one exists; the block's disconnect erases it in the restore's batch. */
BOOST_AUTO_TEST_CASE(redo_record_in_the_bill_batch)
{
    const uint256 b0 = uint256S("f0"), b1 = uint256S("f1"), b2 = uint256S("f2");
    BillDB db(1 << 20, true, true);
    BOOST_REQUIRE(SideDBTestAccess::WriteBestBlock(db, b0));
    SideDBBlockRedo redo1;
    CPool pool;
    pool.nPoolID = 7;
    PoolDB pdb(1 << 20, true, true);
    pdb.BlockEffectsWrites({pool}, {}, redo1.pool);
    redo1.units.vBefore.emplace_back(DemandedKey(1, 2), UnitsSlot(UnitsValue{1, 2, 3}));
    redo1.units.vBefore.emplace_back(DemandedKey(1, 3), UnitsSlot());
    CBill bill;
    bill.nBillID = 1;
    bill.billID = uint256S("b1b1");
    const uint32_t nLast = 1;
    BOOST_REQUIRE(SideDBTestAccess::WriteBlockEffects(db, {bill}, {}, &nLast, b1, nullptr, &redo1, &b0));
    SideDBBlockRedo back;
    bool fPresent = false;
    BOOST_REQUIRE(db.GetBlockRedo(b1, back, &fPresent));
    BOOST_CHECK(fPresent);
    BOOST_CHECK(RawValue(back) == RawValue(redo1));
    const auto NoRedoKey = [](const SideDBBlockUndo& u) {
        for (const SideDBBlockUndo::Before& b : u.vBefore)
            if (!b.strKey.empty() && b.strKey[0] == 'r')
                return false;
        return true;
    };
    SideDBBlockUndo u1;
    BOOST_REQUIRE(db.GetBlockUndo(b1, u1));
    BOOST_CHECK(NoRedoKey(u1));
    BOOST_CHECK_EQUAL(u1.vBefore.size(), 3u);   // B, H, J

    // Block 2's batch erases redo(1) and writes redo(2).
    SideDBBlockRedo redo2;
    BOOST_REQUIRE(SideDBTestAccess::WriteBlockEffects(db, {}, {}, nullptr, b2, nullptr, &redo2, &b1));
    BOOST_CHECK(!db.GetBlockRedo(b1, back, &fPresent) && !fPresent);
    BOOST_CHECK(db.GetBlockRedo(b2, back, &fPresent) && fPresent);
    SideDBBlockUndo u2;
    BOOST_REQUIRE(db.GetBlockUndo(b2, u2));
    BOOST_CHECK(NoRedoKey(u2));
    BOOST_CHECK(u2.vBefore.empty());

    // Block 2 undone: its undo and redo records go in the restore's batch; no redo record is left.
    std::string strError;
    BOOST_REQUIRE(SideDBTestAccess::RestoreBlockUndo(db, b2, b1, strError));
    BOOST_CHECK(!db.GetBlockRedo(b2, back, &fPresent) && !fPresent);
    BOOST_CHECK(!db.GetBlockRedo(b1, back, &fPresent) && !fPresent);
    uint256 hashBest;
    BOOST_CHECK(db.GetBestBlock(hashBest) && hashBest == b1);

    // Security 12-02: once all four DBs hold a block its redo record is erased in its own batch (no redo at rest).
    BOOST_REQUIRE(SideDBTestAccess::WriteBlockEffects(db, {}, {}, nullptr, b2, nullptr, &redo2, &b1));
    BOOST_REQUIRE(db.GetBlockRedo(b2, back, &fPresent) && fPresent);
    const uint256 hWithRedo = Bytes(db);
    BOOST_REQUIRE(SideDBTestAccess::EraseBlockRedo(db, b2));
    BOOST_CHECK(!db.GetBlockRedo(b2, back, &fPresent) && !fPresent);
    BOOST_CHECK(Bytes(db) != hWithRedo);
    // ...and the startup sweep (condition 2) erases any left, stale ones included.
    BOOST_REQUIRE(SideDBTestAccess::WriteBlockEffects(db, {}, {}, nullptr, uint256S("f3"), nullptr, &redo2, &b2));
    BOOST_REQUIRE(SideDBTestAccess::Write(db, std::make_pair('r', uint256S("0bad")), redo2));   // a stale record of another block
    size_t nErased = 0;
    BOOST_REQUIRE(SideDBTestAccess::EraseAllRedo(db, nErased));
    BOOST_CHECK_EQUAL(nErased, 2u);
    BOOST_CHECK(!db.GetBlockRedo(uint256S("f3"), back, &fPresent) && !fPresent);
    BOOST_CHECK(!db.GetBlockRedo(uint256S("0bad"), back, &fPresent) && !fPresent);
    BOOST_REQUIRE(SideDBTestAccess::EraseAllRedo(db, nErased));
    BOOST_CHECK_EQUAL(nErased, 0u);
    BOOST_REQUIRE(RestoreSideDBBlockUndo(db, uint256S("f3"), b2, strError));   // back to b2 for the rest of the test

    // A damaged redo record reads as present but unreadable.
    BOOST_REQUIRE(SideDBTestAccess::Write(db, std::make_pair('r', b1), std::string("junk")));
    BOOST_CHECK(!db.GetBlockRedo(b1, back, &fPresent) && fPresent);
}

/** Step 3b: the units DB takes a block from its final values alone (the redo record's units part), reading each
 *  before-image from the DB at the parent, and gives what WriteBlock with ConnectBlock's view gives. */
BOOST_AUTO_TEST_CASE(units_write_block_changes)
{
    const uint256 x1 = uint256S("a1"), x2 = uint256S("a2");
    const UnitsKey k1 = DemandedKey(4, 1), k2 = DemandedKey(4, 2);
    CUnitsDB ua(1 << 20, true, true), ub(1 << 20, true, true);
    // Block 1 creates k1 and k2.
    std::map<UnitsKey, UnitsSlot> c1{{k1, UnitsSlot(UnitsValue{5})}, {k2, UnitsSlot(UnitsValue{7})}};
    std::map<UnitsKey, UnitsSlot> before1{{k1, UnitsSlot()}, {k2, UnitsSlot()}};
    BOOST_REQUIRE(SideDBTestAccess::WriteBlock(ua, c1, before1, x1));
    CUnitsBlockUndo w1;
    for (const auto& p : c1)
        w1.vBefore.emplace_back(p.first, p.second);
    BOOST_REQUIRE(SideDBTestAccess::WriteBlockChanges(ub, w1, x1));
    BOOST_CHECK(Bytes(ua) == Bytes(ub));
    // Block 2 changes k1 and erases k2.
    std::map<UnitsKey, UnitsSlot> c2{{k1, UnitsSlot(UnitsValue{6})}, {k2, UnitsSlot()}};
    std::map<UnitsKey, UnitsSlot> before2{{k1, UnitsSlot(UnitsValue{5})}, {k2, UnitsSlot(UnitsValue{7})}};
    BOOST_REQUIRE(SideDBTestAccess::WriteBlock(ua, c2, before2, x2));
    CUnitsBlockUndo w2;
    for (const auto& p : c2)
        w2.vBefore.emplace_back(p.first, p.second);
    BOOST_REQUIRE(SideDBTestAccess::WriteBlockChanges(ub, w2, x2));
    BOOST_CHECK_MESSAGE(Bytes(ua) == Bytes(ub), "units: WriteBlockChanges isn't WriteBlock byte for byte");
    // And it undoes the same way.
    BOOST_REQUIRE(SideDBTestAccess::UndoBlock(ub, x2, x1));
    BOOST_REQUIRE(SideDBTestAccess::UndoBlock(ua, x2, x1));
    BOOST_CHECK(Bytes(ua) == Bytes(ub));
    // RS3-3: a block with no undo record is refused, nothing written (it was read as "no change").
    BOOST_CHECK(ub.HaveBlockUndo(x1) && !ub.HaveBlockUndo(x2));
    const uint256 hBefore = Bytes(ub);
    BOOST_CHECK(!SideDBTestAccess::UndoBlock(ub, x2, x1));
    BOOST_CHECK(Bytes(ub) == hBefore);
}

/** Security's condition 5 (12-02): step 3's and 3b's costs, as numbers in the test log (run with
 *  --run_test=sidedb_undo_tests/sidedb_undo_cost_probes --log_level=message). In-memory LevelDB, as R5-13's probe: the
 *  synced write's fsync is the same for both paths and left out. Each figure is the median of 9. "master" is master's
 *  connect write: the same effects in a plain batch with the marker (HouseDB::WriteBlockEffects before step 3).
 *  1. One house record of N listed outpoints changed, N = 1,000 .. 25,000: connect (master), connect (step 3/3b: the
 *     write set, a before-image read per key, the undo record, the apply), and the restore; slopes per 1,000 outpoints.
 *  2. A TOKEN_POST at its cap (2,000 issue marks), the op that writes the most side-DB keys in one tx: the same three.
 *  3. 3b's redo record for a block changing 10 houses of 25,000 outpoints: its bytes, BillDB's batch with and without
 *     it, and the roll-forward (ApplyBlockWrites) of those houses.
 *  4. The depth check's walk at K = 2,016: 3 x 2,016 record reads (small records), and one read of a 25,000-outpoint
 *     house's undo record (ms per MB, to scale the walk by record size).
 *  Nothing here asserts a time (machines differ); it fails only if a write fails. */
namespace {
int64_t Median(std::vector<int64_t> v)
{
    std::sort(v.begin(), v.end());
    return v[v.size() / 2];
}
CHouse ProbeHouse(uint32_t nID, uint32_t nOutpoints)
{
    CHouse h;
    h.nHouseID = nID;
    h.houseID = ArithToUint256(arith_uint256(0x5e3000 + nID));
    h.strClassID = "s3-probe-" + std::to_string(nID);
    for (uint32_t i = 0; i < nOutpoints; i++)
        h.EscrowListAdd(HOUSE_ESCROW_LIST_CHANGE, COutPoint(ArithToUint256(arith_uint256(((uint64_t)nID << 32) + i + 1)), i % 4));
    return h;
}
/** Master's house record before RF-6, by size: the record, the partner part and the listed outpoints in one value. */
std::pair<CHouse, std::pair<std::string, std::vector<COutPoint>>> MasterRecord(const CHouse& h, uint32_t nOutpoints)
{
    std::vector<COutPoint> vOut(nOutpoints, COutPoint(uint256S("abcd"), 1));
    return std::make_pair(h, std::make_pair(SerializeHousePartners(h), vOut));
}
size_t SerializedSize(const SideDBBlockUndo& u)
{
    CDataStream ss(SER_DISK, CLIENT_VERSION);
    ss << u;
    return ss.size();
}
uint256 ProbeHash(uint32_t n) { return ArithToUint256(arith_uint256(0xb10c0000 + n)); }
} // namespace

BOOST_AUTO_TEST_CASE(sidedb_undo_cost_probes)
{
    const int R = 9;
    std::string strError;
    // 1. RF-6 condition 1 (security 12-02): one house of N listed outpoints (keys), read back from the database, gains
    //    one: connect against master's whole-record write, the undo and redo bytes (flat in N: asserted), the restore.
    std::vector<std::pair<double, double>> vExtra, vRestore;   // (N / 1000, ms)
    size_t nUndoBytesFirst = 0, nRedoBytesFirst = 0;
    for (const uint32_t N : {1000u, 5000u, 25000u, 100000u}) {
        HouseDB dbMaster(64 << 20, true, true), db3(256 << 20, true, true);
        const CHouse h0 = ProbeHouse(1, N);
        BOOST_REQUIRE(SideDBTestAccess::WriteBlockEffects(db3, {h0}, nullptr, ProbeHash(0)));
        CHouse hBase;
        BOOST_REQUIRE(db3.GetHouse(1, hBase));
        BOOST_REQUIRE_EQUAL(hBase.EscrowListCount(HOUSE_ESCROW_LIST_CHANGE), N);
        {
            CDBBatch b(dbMaster);
            b.Write(std::make_pair('D', h0.nHouseID), MasterRecord(h0, N));
            b.Write('Z', ProbeHash(0));
            BOOST_REQUIRE(SideDBTestAccess::WriteBatch(dbMaster, b, true));
        }
        std::vector<int64_t> vM, v3, vR, vW, vA;
        size_t nUndoBytes = 0, nRedoBytes = 0;
        for (int i = 1; i <= R; i++) {
            CHouse h = hBase;
            h.EscrowListAdd(HOUSE_ESCROW_LIST_CHANGE, COutPoint(uint256S("c0ffee"), i));   // the block lists one more
            int64_t t0 = GetTimeMicros();
            {
                CDBBatch b(dbMaster);
                b.Write(std::make_pair('D', h.nHouseID), MasterRecord(h, N + 1));
                b.Write(std::make_pair('E', h.houseID), h.nHouseID);
                b.Write(std::make_pair('G', h.strClassID), h.nHouseID);
                b.Write('Z', ProbeHash(i));
                BOOST_REQUIRE(SideDBTestAccess::WriteBatch(dbMaster, b, true));
            }
            vM.push_back(GetTimeMicros() - t0);
            t0 = GetTimeMicros();
            SideDBBlockUndo writes;
            BOOST_REQUIRE(db3.BlockEffectsWrites({h}, nullptr, nullptr, nullptr, writes));
            vW.push_back(GetTimeMicros() - t0);
            const int64_t t1 = GetTimeMicros();
            BOOST_REQUIRE(SideDBTestAccess::ApplyBlockWrites(db3, writes, ProbeHash(i)));
            vA.push_back(GetTimeMicros() - t1);
            v3.push_back(GetTimeMicros() - t0);
            SideDBBlockUndo undo;
            BOOST_REQUIRE(db3.GetBlockUndo(ProbeHash(i), undo));
            nUndoBytes = SerializedSize(undo);
            nRedoBytes = SerializedSize(writes);
            t0 = GetTimeMicros();
            BOOST_REQUIRE(SideDBTestAccess::RestoreBlockUndo(db3, ProbeHash(i), ProbeHash(0), strError));
            vR.push_back(GetTimeMicros() - t0);
        }
        const double m = Median(vM) / 1000.0, c = Median(v3) / 1000.0, r = Median(vR) / 1000.0;
        BOOST_TEST_MESSAGE("PROBE house N=" << N << ": connect master " << m << " ms, RF-6 " << c << " ms (extra "
                           << (c - m) << " ms; write set " << Median(vW) / 1000.0 << ", apply " << Median(vA) / 1000.0
                           << "); undo " << nUndoBytes << " bytes, redo " << nRedoBytes << " bytes; restore " << r << " ms");
        if (!nUndoBytesFirst) {
            nUndoBytesFirst = nUndoBytes;
            nRedoBytesFirst = nRedoBytes;
        }
        BOOST_CHECK_EQUAL(nUndoBytes, nUndoBytesFirst);   // RF-6 condition 1: flat in the list's size
        BOOST_CHECK_EQUAL(nRedoBytes, nRedoBytesFirst);
        vExtra.emplace_back(N / 1000.0, c - m);
        vRestore.emplace_back(N / 1000.0, r);
    }
    const auto Slope = [](const std::vector<std::pair<double, double>>& v) {
        double sx = 0, sy = 0, sxx = 0, sxy = 0;
        for (const auto& p : v) { sx += p.first; sy += p.second; sxx += p.first * p.first; sxy += p.first * p.second; }
        const double n = v.size();
        return (n * sxy - sx * sy) / (n * sxx - sx * sx);
    };
    BOOST_TEST_MESSAGE("PROBE house slope: extra connect " << Slope(vExtra) << " ms per 1,000 outpoints; restore "
                       << Slope(vRestore) << " ms per 1,000 outpoints");

    // 2. A TOKEN_POST at its cap: 2,000 issue marks in one block.
    {
        HouseDB dbMaster(64 << 20, true, true), db3(64 << 20, true, true);
        BOOST_REQUIRE(SideDBTestAccess::WriteBlockEffects(db3, {}, nullptr, ProbeHash(100)));
        std::vector<int64_t> vM, v3, vR;
        for (int i = 1; i <= R; i++) {
            TokenEffects tok;
            for (size_t k = 0; k < MAX_TOKEN_POST_ENTRIES; k++) {
                std::vector<unsigned char> vchB(33, 0x02);
                vchB[1] = i;
                vchB[2] = k & 0xff;
                vchB[3] = k >> 8;
                CTokenMark mark;
                mark.nHeight = 100 + i;
                mark.txid = ProbeHash(1000 + k);
                mark.nAmount = 1;
                tok.mapIssued[std::make_pair(uint32_t(1), vchB)] = mark;
            }
            int64_t t0 = GetTimeMicros();
            {
                CDBBatch b(dbMaster);
                for (const auto& kv : tok.mapIssued)
                    b.Write(std::make_pair('I', kv.first), kv.second);
                b.Write('Z', ProbeHash(100 + i));
                BOOST_REQUIRE(SideDBTestAccess::WriteBatch(dbMaster, b, true));
            }
            vM.push_back(GetTimeMicros() - t0);
            t0 = GetTimeMicros();
            BOOST_REQUIRE(SideDBTestAccess::WriteBlockEffects(db3, {}, nullptr, ProbeHash(100 + i), nullptr, &tok));
            v3.push_back(GetTimeMicros() - t0);
            t0 = GetTimeMicros();
            BOOST_REQUIRE(SideDBTestAccess::RestoreBlockUndo(db3, ProbeHash(100 + i), ProbeHash(100), strError));
            vR.push_back(GetTimeMicros() - t0);
        }
        const double m = Median(vM) / 1000.0, c = Median(v3) / 1000.0, r = Median(vR) / 1000.0;
        BOOST_TEST_MESSAGE("PROBE token post 2,000 marks: connect master " << m << " ms, step 3/3b " << c << " ms (extra "
                           << (c - m) << " ms, " << (c - m) / MAX_TOKEN_POST_ENTRIES * 1000.0 << " us a key); restore "
                           << r << " ms");
    }

    // 3. 3b's redo record for a block changing 10 houses of 25,000 outpoints.
    {
        HouseDB dbH(256 << 20, true, true), dbRoll(256 << 20, true, true);
        BillDB dbBill(64 << 20, true, true);
        std::vector<CHouse> vBase, vNew;
        for (uint32_t id = 1; id <= 10; id++)
            vBase.push_back(ProbeHouse(id, 25000));
        BOOST_REQUIRE(SideDBTestAccess::WriteBlockEffects(dbH, vBase, nullptr, ProbeHash(200)));
        BOOST_REQUIRE(SideDBTestAccess::WriteBlockEffects(dbRoll, vBase, nullptr, ProbeHash(200)));
        for (uint32_t id = 1; id <= 10; id++) {   // RF-6: as a block sees them, read back
            CHouse h;
            BOOST_REQUIRE(dbH.GetHouse(id, h));
            h.EscrowListAdd(HOUSE_ESCROW_LIST_CHANGE, COutPoint(uint256S("beef"), id));
            vNew.push_back(h);
        }
        SideDBBlockRedo redo;
        BOOST_REQUIRE(dbH.BlockEffectsWrites(vNew, nullptr, nullptr, nullptr, redo.house));
        CDataStream ss(SER_DISK, CLIENT_VERSION);
        ss << redo;
        BOOST_TEST_MESSAGE("PROBE redo record, a block changing 10 houses of 25,000 outpoints: " << ss.size()
                           << " bytes (" << ss.size() / 10 << " a house; the house batch writes the same records)");
        std::vector<int64_t> vPlain, vRedo, vRoll;
        for (int i = 1; i <= R; i++) {
            int64_t t0 = GetTimeMicros();
            BOOST_REQUIRE(SideDBTestAccess::WriteBlockEffects(dbBill, {}, {}, nullptr, ProbeHash(300 + 2 * i), nullptr));
            vPlain.push_back(GetTimeMicros() - t0);
            const uint256 hPrev = ProbeHash(300 + 2 * i);
            t0 = GetTimeMicros();
            BOOST_REQUIRE(SideDBTestAccess::WriteBlockEffects(dbBill, {}, {}, nullptr, ProbeHash(301 + 2 * i), nullptr, &redo, &hPrev));
            vRedo.push_back(GetTimeMicros() - t0);
            t0 = GetTimeMicros();
            BOOST_REQUIRE(SideDBTestAccess::ApplyBlockWrites(dbRoll, redo.house, ProbeHash(400 + i)));
            vRoll.push_back(GetTimeMicros() - t0);
            BOOST_REQUIRE(SideDBTestAccess::RestoreBlockUndo(dbRoll, ProbeHash(400 + i), ProbeHash(200), strError));
        }
        BOOST_TEST_MESSAGE("PROBE bill batch: without the redo record " << Median(vPlain) / 1000.0 << " ms, with it "
                           << Median(vRedo) / 1000.0 << " ms; roll-forward of the 10 houses " << Median(vRoll) / 1000.0
                           << " ms");
    }

    // 4. The depth check's walk at K = 2,016.
    {
        HouseDB dbH(64 << 20, true, true);
        BillDB dbB(64 << 20, true, true);
        PoolDB dbP(64 << 20, true, true);
        const uint32_t K = DEFAULT_SIDEDB_UNDO_DEPTH;
        for (uint32_t i = 1; i <= K; i++) {
            const uint32_t nLast = i;
            BOOST_REQUIRE(SideDBTestAccess::WriteBlockEffects(dbH, {}, &nLast, ProbeHash(10000 + i)));
            BOOST_REQUIRE(SideDBTestAccess::WriteBlockEffects(dbB, {}, {}, &nLast, ProbeHash(10000 + i)));
            BOOST_REQUIRE(SideDBTestAccess::WriteBlockEffects(dbP, {}, {}, ProbeHash(10000 + i)));
        }
        int64_t t0 = GetTimeMicros();
        for (uint32_t i = 1; i <= K; i++)
            for (CDBWrapper* db : std::vector<CDBWrapper*>{&dbH, &dbB, &dbP}) {
                std::string strRecord, strWhy;
                BOOST_REQUIRE(ReadSideDBUndoRecordBytes(*db, ProbeHash(10000 + i), strRecord, strWhy) == ReadResult::Found);
            }
        const double msWalk = (GetTimeMicros() - t0) / 1000.0;
        HouseDB dbBig(64 << 20, true, true);
        const CHouse hBig = ProbeHouse(1, 25000);
        BOOST_REQUIRE(SideDBTestAccess::WriteBlockEffects(dbBig, {hBig}, nullptr, ProbeHash(20000)));
        CHouse hBig2 = hBig;
        hBig2.EscrowListAdd(HOUSE_ESCROW_LIST_CHANGE, COutPoint(uint256S("f00d"), 1));   // all 25,001 keys again
        BOOST_REQUIRE(SideDBTestAccess::WriteBlockEffects(dbBig, {hBig2}, nullptr, ProbeHash(20001)));
        std::vector<int64_t> vRead;
        size_t nBytes = 0;
        for (int i = 0; i < R; i++) {
            std::string strRecord, strWhy;
            t0 = GetTimeMicros();
            BOOST_REQUIRE(ReadSideDBUndoRecordBytes(dbBig, ProbeHash(20001), strRecord, strWhy) == ReadResult::Found);
            vRead.push_back(GetTimeMicros() - t0);
            nBytes = strRecord.size();
        }
        const double msRead = Median(vRead) / 1000.0;
        BOOST_TEST_MESSAGE("PROBE depth walk at K=" << K << ": " << 3 * K << " small record reads " << msWalk
                           << " ms; one " << nBytes << "-byte house undo record read " << msRead << " ms ("
                           << msRead / (nBytes / 1048576.0) << " ms per MB)");
    }

    // 5. RF-6 condition 5 (security 12-02, and their rerun condition 1): a house with every bounded field at its cap
    //    (MAX_HOUSE_PARTNERS partners, MAX_HOUSE_PLEDGE_OUTPOINTS pledge outpoints and one tranche each) and 25,000 listed
    //    outpoints, read back from the database. (a) A third party's touch (a REDEEM's nMintedUnits): only the small
    //    record is written, the partner part serialized for the compare and skipped. (b) A signed op at the cap (a
    //    partner's pledge amount): the partner part is written too. Each against master's whole-record write.
    {
        CHouse h0 = ProbeHouse(7, 25000);
        for (size_t p = 0; p < MAX_HOUSE_PARTNERS; p++) {
            HousePartner partner;
            partner.vchPubKey.assign(33, 0x02);
            partner.vchPubKey[1] = p;
            partner.amountPledge = HOUSE_MIN_PLEDGE;
            for (size_t k = 0; k < MAX_HOUSE_PLEDGE_OUTPOINTS; k++) {
                partner.vOutPledge.push_back(COutPoint(ProbeHash(40000 + p * 64 + k), k % 3));
                h0.vEscrowTranche.Edit().emplace_back((uint32_t)p, HOUSE_MIN_PLEDGE, (uint32_t)(100 + k));
            }
            h0.vPartner.Add(partner);
        }
        CDataStream ssRec(SER_DISK, CLIENT_VERSION);
        ssRec << h0;
        const size_t nPartnerBytes = SerializeHousePartners(h0).size();
        HouseDB dbMaster(64 << 20, true, true), db3(256 << 20, true, true);
        BOOST_REQUIRE(SideDBTestAccess::WriteBlockEffects(db3, {h0}, nullptr, ProbeHash(500)));
        CHouse hBase;
        BOOST_REQUIRE(db3.GetHouse(7, hBase));
        {
            CDBBatch b(dbMaster);
            b.Write(std::make_pair('D', h0.nHouseID), MasterRecord(h0, 25000));
            b.Write('Z', ProbeHash(500));
            BOOST_REQUIRE(SideDBTestAccess::WriteBatch(dbMaster, b, true));
        }
        for (const bool fSigned : {false, true}) {
            std::vector<int64_t> vM, v3, vR;
            size_t nUndoBytes = 0;
            for (int i = 1; i <= R; i++) {
                CHouse h = hBase;
                if (fSigned)
                    h.vPartner.Edit(0).amountPledge += i;
                else
                    h.nMintedUnits += i;
                int64_t t0 = GetTimeMicros();
                {
                    CDBBatch b(dbMaster);
                    b.Write(std::make_pair('D', h.nHouseID), MasterRecord(h, 25000));
                    b.Write(std::make_pair('E', h.houseID), h.nHouseID);
                    b.Write(std::make_pair('G', h.strClassID), h.nHouseID);
                    b.Write('Z', ProbeHash(500 + i));
                    BOOST_REQUIRE(SideDBTestAccess::WriteBatch(dbMaster, b, true));
                }
                vM.push_back(GetTimeMicros() - t0);
                t0 = GetTimeMicros();
                SideDBBlockUndo writes;
                BOOST_REQUIRE(db3.BlockEffectsWrites({h}, nullptr, nullptr, nullptr, writes));
                BOOST_REQUIRE(SideDBTestAccess::ApplyBlockWrites(db3, writes, ProbeHash(500 + i)));
                v3.push_back(GetTimeMicros() - t0);
                SideDBBlockUndo undo;
                BOOST_REQUIRE(db3.GetBlockUndo(ProbeHash(500 + i), undo));
                nUndoBytes = SerializedSize(undo);
                t0 = GetTimeMicros();
                BOOST_REQUIRE(SideDBTestAccess::RestoreBlockUndo(db3, ProbeHash(500 + i), ProbeHash(500), strError));
                vR.push_back(GetTimeMicros() - t0);
            }
            const double m = Median(vM) / 1000.0, c = Median(v3) / 1000.0, r = Median(vR) / 1000.0;
            BOOST_TEST_MESSAGE("PROBE capped house (" << MAX_HOUSE_PARTNERS << " partners x " << MAX_HOUSE_PLEDGE_OUTPOINTS
                               << " pledges + tranches, 25,000 listed; record " << ssRec.size() << " bytes, partner part "
                               << nPartnerBytes << " bytes), " << (fSigned ? "a signed op (partner part changed)" :
                               "a third party's touch (record only)") << ": connect master " << m << " ms, RF-6 " << c
                               << " ms (extra " << (c - m) << " ms); undo " << nUndoBytes << " bytes; restore " << r << " ms");
        }
    }
}

// RF-6 (security RS3-2 / R5-13; RF6_DESIGN.md draft 2): one key per listed escrow outpoint, the counts in the record, and
// the partner part in its own record, written only when its bytes changed.
namespace {
size_t WritesWithPrefix(const SideDBBlockUndo& writes, char ch)
{
    size_t n = 0;
    for (const SideDBBlockUndo::Before& b : writes.vBefore)
        if (!b.strKey.empty() && b.strKey[0] == ch)
            n++;
    return n;
}
CHouse Rf6House()
{
    CHouse h;
    h.nHouseID = 3;
    h.houseID = uint256S("6f03");
    h.strClassID = "rf6";
    HousePartner partner;
    partner.vchPubKey.assign(33, 0x02);
    partner.amountPledge = HOUSE_MIN_PLEDGE;
    partner.vOutPledge.push_back(COutPoint(uint256S("6f0a"), 0));
    h.vPartner.Add(partner);
    h.vEscrowTranche.Edit().emplace_back(0, HOUSE_MIN_PLEDGE, 10);
    return h;
}
} // namespace

BOOST_AUTO_TEST_CASE(rf6_listed_keys_written_read_and_undone)
{
    std::string strError;
    HouseDB db(1 << 20, true, true);
    const COutPoint A(uint256S("a1"), 1), B(uint256S("b2"), 0), C(uint256S("c3"), 1), R(uint256S("d4"), 0);
    CHouse h = Rf6House();
    for (const COutPoint& o : {C, A, B})
        h.EscrowListAdd(HOUSE_ESCROW_LIST_CHANGE, o);
    h.EscrowListAdd(HOUSE_ESCROW_LIST_RESERVE, R);
    h.EscrowListAdd(HOUSE_ESCROW_LIST_CHANGE, A);   // a set: never counted twice
    BOOST_CHECK_EQUAL(h.EscrowListCount(HOUSE_ESCROW_LIST_CHANGE), 3U);
    const uint32_t nLast = 3;
    BOOST_REQUIRE(SideDBTestAccess::WriteBlockEffects(db, {h}, &nLast, ProbeHash(601)));
    BOOST_CHECK(db.CheckEscrowListCounts(strError));

    CHouse r;
    BOOST_REQUIRE(db.GetHouse(3, r));
    BOOST_CHECK_EQUAL(r.EscrowListCount(HOUSE_ESCROW_LIST_CHANGE), 3U);
    BOOST_CHECK_EQUAL(r.EscrowListCount(HOUSE_ESCROW_LIST_RESERVE), 1U);
    std::vector<COutPoint> vWant = {A, B, C};
    std::sort(vWant.begin(), vWant.end());
    BOOST_CHECK(r.EscrowListLoad(HOUSE_ESCROW_LIST_CHANGE) == vWant);
    BOOST_CHECK(r.EscrowListLoad(HOUSE_ESCROW_LIST_RESERVE) == std::vector<COutPoint>{R});
    BOOST_CHECK(r.EscrowListed(HOUSE_ESCROW_LIST_CHANGE, B));
    BOOST_CHECK(!r.EscrowListed(HOUSE_ESCROW_LIST_RESERVE, B));   // each list its own
    BOOST_CHECK(!r.EscrowListed(HOUSE_ESCROW_LIST_CHANGE, R));
    BOOST_REQUIRE_EQUAL(r.vPartner.size(), 1U);                      // the partner part read back
    BOOST_CHECK(r.vPartner[0].vOutPledge[0] == COutPoint(uint256S("6f0a"), 0));

    // Block 2: a claim spends A and a plain coin and lists its change N; a coin listed and spent in the same block (M)
    // never reaches the database.
    const COutPoint N(uint256S("e5"), 1), M(uint256S("f6"), 1);
    CMutableTransaction mtx;
    mtx.vin.push_back(CTxIn(A));
    mtx.vin.push_back(CTxIn(COutPoint(uint256S("fee"), 0)));
    CHouse h2 = r;
    h2.EscrowListRemoveSpent(HOUSE_ESCROW_LIST_CHANGE, CTransaction(mtx));
    h2.EscrowListAdd(HOUSE_ESCROW_LIST_CHANGE, N);
    h2.EscrowListAdd(HOUSE_ESCROW_LIST_CHANGE, M);
    BOOST_CHECK(h2.EscrowListRemove(HOUSE_ESCROW_LIST_CHANGE, M));
    BOOST_CHECK(!h2.EscrowListRemove(HOUSE_ESCROW_LIST_CHANGE, M));
    BOOST_CHECK_EQUAL(h2.EscrowListCount(HOUSE_ESCROW_LIST_CHANGE), 3U);
    SideDBBlockUndo writes;
    BOOST_REQUIRE(db.BlockEffectsWrites({h2}, nullptr, nullptr, nullptr, writes));
    BOOST_CHECK_EQUAL(WritesWithPrefix(writes, 'O'), 2U);   // A erased, N written: only the changed keys
    BOOST_CHECK_EQUAL(WritesWithPrefix(writes, 'P'), 0U);   // the partner part unchanged: not written
    BOOST_REQUIRE(SideDBTestAccess::ApplyBlockWrites(db, writes, ProbeHash(602)));
    BOOST_CHECK(db.CheckEscrowListCounts(strError));
    BOOST_REQUIRE(db.GetHouse(3, r));
    vWant = {B, C, N};
    std::sort(vWant.begin(), vWant.end());
    BOOST_CHECK(r.EscrowListLoad(HOUSE_ESCROW_LIST_CHANGE) == vWant);

    // The disconnect restores block 1's keys from the undo record.
    BOOST_REQUIRE(SideDBTestAccess::RestoreBlockUndo(db, ProbeHash(602), ProbeHash(601), strError));
    BOOST_REQUIRE(db.GetHouse(3, r));
    vWant = {A, B, C};
    std::sort(vWant.begin(), vWant.end());
    BOOST_CHECK(r.EscrowListLoad(HOUSE_ESCROW_LIST_CHANGE) == vWant);
    BOOST_CHECK(db.CheckEscrowListCounts(strError));

    // Condition 7's check has teeth: a record whose count disagrees with its keys.
    CHouse hBad = r;
    hBad.escrowList[HOUSE_ESCROW_LIST_RESERVE].nCount = 2;
    BOOST_REQUIRE(SideDBTestAccess::WriteBlockEffects(db, {hBad}, nullptr, ProbeHash(603)));
    BOOST_CHECK(!db.CheckEscrowListCounts(strError));
    BOOST_CHECK(strError.find("house 3 list 1") != std::string::npos);
}

BOOST_AUTO_TEST_CASE(rf6_partner_record_written_only_when_changed)
{
    HouseDB db(1 << 20, true, true);
    CHouse h = Rf6House();
    {   // a new house (built, not read) always writes its partner part
        SideDBBlockUndo writes;
        BOOST_REQUIRE(db.BlockEffectsWrites({h}, nullptr, nullptr, nullptr, writes));
        BOOST_CHECK_EQUAL(WritesWithPrefix(writes, 'P'), 1U);
        BOOST_REQUIRE(SideDBTestAccess::ApplyBlockWrites(db, writes, ProbeHash(611)));
    }
    CHouse r;
    BOOST_REQUIRE(db.GetHouse(3, r));
    BOOST_REQUIRE(r.pPartnersRead);
    BOOST_CHECK(!r.vPartner.Changed() && !r.vEscrowTranche.Changed());   // as read: the kept bytes, not serialized again
    BOOST_CHECK(h.vPartner.Changed() && h.vEscrowTranche.Changed());     // built, never read
    {   // a third party's touch: the record only
        CHouse t = r;
        t.nMintedUnits += 5;
        BOOST_CHECK(!t.vPartner.Changed() && !t.vEscrowTranche.Changed());   // a copy of a record as read
        SideDBBlockUndo writes;
        BOOST_REQUIRE(db.BlockEffectsWrites({t}, nullptr, nullptr, nullptr, writes));
        BOOST_CHECK_EQUAL(WritesWithPrefix(writes, 'P'), 0U);
        BOOST_CHECK_EQUAL(WritesWithPrefix(writes, 'D'), 1U);
    }
    {   // lists handed out to change but left as they were: serialized, equal to the kept bytes, not written
        CHouse t = r;
        t.vPartner.Edit(0);
        t.vEscrowTranche.Edit();
        CHouse u = t;   // a copy keeps the marks
        BOOST_CHECK(u.vPartner.Changed() && u.vEscrowTranche.Changed());
        u = r;
        BOOST_CHECK(!u.vPartner.Changed() && !u.vEscrowTranche.Changed());
        u = t;
        BOOST_CHECK(u.vPartner.Changed() && u.vEscrowTranche.Changed());
        SideDBBlockUndo writes;
        BOOST_REQUIRE(db.BlockEffectsWrites({t}, nullptr, nullptr, nullptr, writes));
        BOOST_CHECK_EQUAL(WritesWithPrefix(writes, 'P'), 0U);
        BOOST_CHECK_EQUAL(WritesWithPrefix(writes, 'D'), 1U);
    }
    {   // each change marks its list alone; a partner added or the list cut marks it too
        CHouse t = r;
        t.vPartner.Edit(0).amountPledge += 1;
        BOOST_CHECK(t.vPartner.Changed() && !t.vEscrowTranche.Changed());
        CHouse t2 = r;
        t2.vEscrowTranche.Edit()[0].nStartHeight += 1;
        BOOST_CHECK(!t2.vPartner.Changed() && t2.vEscrowTranche.Changed());
        CHouse t3 = r;
        t3.vPartner.Truncate(t3.vPartner.size());
        BOOST_CHECK(t3.vPartner.Changed());
        CHouse t4 = r;
        t4.vPartner.Add(r.vPartner[0]);
        BOOST_CHECK(t4.vPartner.Changed());
    }
    {   // a partner field changed: written
        CHouse t = r;
        t.vPartner.Edit(0).amountPledge += 1;
        SideDBBlockUndo writes;
        BOOST_REQUIRE(db.BlockEffectsWrites({t}, nullptr, nullptr, nullptr, writes));
        BOOST_CHECK_EQUAL(WritesWithPrefix(writes, 'P'), 1U);
    }
    {   // a tranche changed: written
        CHouse t = r;
        t.vEscrowTranche.Edit()[0].nStartHeight += 1;
        SideDBBlockUndo writes;
        BOOST_REQUIRE(db.BlockEffectsWrites({t}, nullptr, nullptr, nullptr, writes));
        BOOST_CHECK_EQUAL(WritesWithPrefix(writes, 'P'), 1U);
    }

    // Security's condition 3: on regtest a skipped partner record is checked against the database. A stale copy (read
    // before another write changed the partners) would skip a write it must not: the check refuses it.
    CHouse stale = r;
    CHouse changed = r;
    changed.vPartner.Edit(0).amountPledge += 7;
    BOOST_REQUIRE(SideDBTestAccess::WriteBlockEffects(db, {changed}, nullptr, ProbeHash(612)));
    stale.nMintedUnits += 1;   // the partner part as the stale copy read it: equal to its kept bytes
    {
        SideDBBlockUndo writes;
        BOOST_CHECK(db.BlockEffectsWrites({stale}, nullptr, nullptr, nullptr, writes));   // check off: skipped
        BOOST_CHECK_EQUAL(WritesWithPrefix(writes, 'P'), 0U);
    }
    g_fCheckHousePartnersSkip = true;
    {
        SideDBBlockUndo writes;
        BOOST_CHECK(!db.BlockEffectsWrites({stale}, nullptr, nullptr, nullptr, writes));
        BOOST_CHECK(!SideDBTestAccess::WriteBlockEffects(db, {stale}, nullptr, ProbeHash(613)));
    }
    CHouse fresh;
    BOOST_REQUIRE(db.GetHouse(3, fresh));
    fresh.nMintedUnits += 1;
    {   // a record read after the last write passes the check
        SideDBBlockUndo writes;
        BOOST_CHECK(db.BlockEffectsWrites({fresh}, nullptr, nullptr, nullptr, writes));
        BOOST_CHECK_EQUAL(WritesWithPrefix(writes, 'P'), 0U);
    }
    g_fCheckHousePartnersSkip = false;
}

BOOST_AUTO_TEST_CASE(rf6_record_from_before_is_refused)
{
    CHouse h = Rf6House();
    CDataStream ss(SER_DISK, CLIENT_VERSION);
    ss << h;
    std::vector<char> v(ss.begin(), ss.end());
    BOOST_REQUIRE_EQUAL((uint8_t)v[0], HOUSE_SER_VERSION);
    BOOST_CHECK_EQUAL(HOUSE_SER_VERSION, 20);   // GU-1: v17 adds vAttestTokens, v18 the token-choice counts; R5-9: v19 the
                                                // claim counts; v20 the protest's lapse; the floor stays 16
    v[0] = 15;   // a 3+3b dev datadir's record (its lists inline)
    CDataStream ssOld(v, SER_DISK, CLIENT_VERSION);
    CHouse r;
    BOOST_CHECK_EXCEPTION(ssOld >> r, std::ios_base::failure, [](const std::ios_base::failure& e) {
        return std::string(e.what()).find("-reindex") != std::string::npos;
    });
    // The partner record: a bad version byte or trailing bytes don't decode.
    std::string strP = SerializeHousePartners(h);
    CHouse back;
    BOOST_CHECK(DeserializeHousePartners(strP, back) && back.vPartner.size() == 1 && back.vEscrowTranche.size() == 1);
    BOOST_CHECK(!DeserializeHousePartners(strP + "x", back));
    strP[0] = 2;
    BOOST_CHECK(!DeserializeHousePartners(strP, back));
}

// RF-7 (getsidedbhashes 4, RF-6's proof): the golden vector both trees pin. Master hashes a house record ('D') as stored,
// master's CHouse v15 bytes; RF-6 rebuilds those bytes from its split records. This house, built the same way in both
// trees, must give the same SHA256 there, so the replay's form 4 compares houses by meaning.
BOOST_AUTO_TEST_CASE(rf7_house_v15_golden_vector)
{
    CHouse h;
    h.nHouseID = 7;
    h.houseID = uint256S("70f4");
    h.nTier = HOUSE_TIER_MULTI_PARTNER;
    h.nThresholdM = 2;
    h.strClassID = "golden";
    h.nDenomMgGold = 1000;
    h.vchRedemptionDestPK.assign(33, 0x03);
    h.status = HOUSE_STATUS_STRESSED;
    h.nRegisteredHeight = 11;
    h.txidRegister = uint256S("71f4");
    h.nMintedUnits = 123456789;
    h.nLastAttestHeight = 21;
    h.amountLastAttestReserves = 98765;
    h.nStressSinceHeight = 31;
    h.nDeferInvokedHeight = 41;
    h.nDeferCumBlocks = 5;
    h.nDeferActivations = 2;
    h.nDeferLastActivation = 41;
    h.nDepositUnits = 777;
    h.nLoanBookFace = 888;
    h.nProtestOpen = 1;
    h.nProtestHeight = 51;
    h.nTokenUnits = 999;
    h.nNoCureHeight = 61;
    h.nCureLeft = 7;
    h.nEpisodeAnchor = 51;
    h.nEpisodeEndHeight = 71;
    for (int p = 0; p < 2; p++) {
        HousePartner partner;
        partner.vchPubKey.assign(33, 0x02);
        partner.vchPubKey[1] = p;
        partner.amountPledge = HOUSE_MIN_PLEDGE + p;
        partner.vOutPledge.push_back(COutPoint(uint256S(p ? "a2" : "a1"), 0));
        partner.vOutPledge.push_back(COutPoint(uint256S(p ? "b2" : "b1"), 1));
        partner.status = p ? HOUSE_PARTNER_TAIL : HOUSE_PARTNER_ACTIVE;
        partner.nTailUnlockHeight = p ? 99 : 0;
        h.vPartner.Add(partner);
        h.vEscrowTranche.Edit().emplace_back((uint32_t)p, HOUSE_MIN_PLEDGE, (uint32_t)(10 + p));
    }
    std::vector<COutPoint> vChange = {COutPoint(uint256S("c3"), 1), COutPoint(uint256S("c1"), 1), COutPoint(uint256S("c2"), 0)};
    std::vector<COutPoint> vReserve = {COutPoint(uint256S("d2"), 0), COutPoint(uint256S("d1"), 0)};
    // RF-6: the lists are listed (staged here), in any order; the rebuilt bytes keep them sorted, as master did.
    for (const COutPoint& o : vChange)
        h.EscrowListAdd(HOUSE_ESCROW_LIST_CHANGE, o);
    for (const COutPoint& o : vReserve)
        h.EscrowListAdd(HOUSE_ESCROW_LIST_RESERVE, o);
    const auto fnDigest = [](const std::string& str) {
        uint256 hash;
        CSHA256().Write((const unsigned char*)str.data(), str.size()).Finalize(hash.begin());
        return hash.GetHex();
    };
    const std::string strBuilt = SerializeHouseMasterV15(h);
    BOOST_REQUIRE_EQUAL((uint8_t)strBuilt[0], 15);
    BOOST_TEST_MESSAGE("RF-7 golden v15 house (RF-6, rebuilt): " << strBuilt.size() << " bytes, sha256 " << fnDigest(strBuilt));
    BOOST_CHECK_EQUAL(fnDigest(strBuilt), "c9ed4928ccadaf9aa9e779cd37fc9399529bb882e50dea5e2d7e3125858ec1b7");
    // And from the database: written apart ('D', 'O', 'P'), read back, rebuilt: the same bytes.
    HouseDB db(1 << 20, true, true);
    BOOST_REQUIRE(SideDBTestAccess::WriteBlockEffects(db, {h}, nullptr, ProbeHash(700)));
    CHouse r;
    BOOST_REQUIRE(db.GetHouse(7, r));
    BOOST_CHECK_EQUAL(fnDigest(SerializeHouseMasterV15(r)), "c9ed4928ccadaf9aa9e779cd37fc9399529bb882e50dea5e2d7e3125858ec1b7");
    // HashRecordsByMeaning hashes that rebuilt record for 'D' and leaves 'O' and 'P' out.
    size_t nRecords = 0, nLeftOut = 0;
    db.HashRecordsByMeaning(nRecords, nullptr, "NuOP", &nLeftOut);
    BOOST_CHECK_EQUAL(nLeftOut, 5U + 1U + 1U);   // five 'O' keys, the 'P' record and block 700's undo record ('u')
    // Security's conditions: it fails loudly on an orphan 'P', an orphan 'O' key and a count that isn't its keys.
    {
        HouseDB dbP(1 << 20, true, true);
        BOOST_REQUIRE(SideDBTestAccess::WriteBlockEffects(dbP, {h}, nullptr, ProbeHash(701)));
        BOOST_REQUIRE(SideDBTestAccess::WritePartnersBytes(dbP, 99, std::string("orphan")));
        BOOST_CHECK_THROW(dbP.HashRecordsByMeaning(nRecords, nullptr, "NuOP", &nLeftOut), std::runtime_error);
    }
    {
        HouseDB dbW(1 << 20, true, true);   // a partner record key that isn't a chunk's
        BOOST_REQUIRE(SideDBTestAccess::WriteBlockEffects(dbW, {h}, nullptr, ProbeHash(704)));
        BOOST_REQUIRE(SideDBTestAccess::Write(dbW, std::make_pair('P', uint32_t(7)), std::string("whole")));
        BOOST_CHECK_THROW(dbW.HashRecordsByMeaning(nRecords, nullptr, "NuOP", &nLeftOut), std::runtime_error);
    }
    {
        HouseDB dbO(1 << 20, true, true);
        BOOST_REQUIRE(SideDBTestAccess::WriteBlockEffects(dbO, {h}, nullptr, ProbeHash(702)));
        BOOST_REQUIRE(SideDBTestAccess::Write(dbO, std::make_pair('O', std::make_pair(std::make_pair(uint32_t(7), uint8_t(2)),
                                                                   COutPoint(uint256S("e9"), 0))), uint8_t(1)));
        BOOST_CHECK_THROW(dbO.HashRecordsByMeaning(nRecords, nullptr, "NuOP", &nLeftOut), std::runtime_error);
    }
    {
        HouseDB dbC(1 << 20, true, true);
        CHouse hBad = h;
        hBad.escrowList[HOUSE_ESCROW_LIST_CHANGE].nCount++;
        BOOST_REQUIRE(SideDBTestAccess::WriteBlockEffects(dbC, {hBad}, nullptr, ProbeHash(703)));
        BOOST_CHECK_THROW(dbC.HashRecordsByMeaning(nRecords, nullptr, "NuOP", &nLeftOut), std::runtime_error);
    }
}

BOOST_AUTO_TEST_CASE(sidedb_write_kinds_names_each_key_kind_once)
{
    // The FBWRITES coverage line (refactor step 3c (d)): first bytes, sorted, once each; letters and digits plain.
    BOOST_CHECK_EQUAL(SideDBWriteKinds({}), "-");
    BOOST_CHECK_EQUAL(SideDBWriteKinds({std::string()}), "-");
    BOOST_CHECK_EQUAL(SideDBWriteKinds({"h\x01\x02", "K", "h\x03", std::string("\x00x", 2), "\xffz", "7"}),
                      "\\x007Kh\\xff");
}

/** GU-1 (draft 4 B): the token-choice counts are part of the house record, so a disconnect restores them from its
 *  before-image. */
BOOST_AUTO_TEST_CASE(gu_choice_counts_undone_on_disconnect)
{
    const uint256 b1 = uint256S("6a1"), b2 = uint256S("6a2");
    HouseDB db(1 << 20, true, true);
    CHouse h;
    h.nHouseID = 1;
    h.houseID = uint256S("6a01");
    h.strClassID = "gu";
    const uint32_t nLast = 1;
    BOOST_REQUIRE(SideDBTestAccess::WriteBlockEffects(db, {h}, &nLast, b1));
    CHouse h2;
    BOOST_REQUIRE(db.GetHouse(1, h2));
    h2.CountChoicePaidShort(false);
    h2.CountChoicePaidShort(true);
    BOOST_REQUIRE(SideDBTestAccess::WriteBlockEffects(db, {h2}, nullptr, b2));
    CHouse r;
    BOOST_REQUIRE(db.GetHouse(1, r));
    BOOST_CHECK_EQUAL(r.nGoldChoicePaidShort, 1U);
    BOOST_CHECK_EQUAL(r.nUsdChoicePaidShort, 1U);
    std::string strError;
    BOOST_REQUIRE(SideDBTestAccess::RestoreBlockUndo(db, b2, b1, strError));
    BOOST_REQUIRE(db.GetHouse(1, r));
    BOOST_CHECK_EQUAL(r.nGoldChoicePaidShort, 0U);
    BOOST_CHECK_EQUAL(r.nUsdChoicePaidShort, 0U);
}

/** R5-9 step R1 (D-2026-12-24-4): a failed house's two-step claim records ('Q') and its claim counts ride the block's
 *  token effects and house record. The block's undo record restores both byte for byte; its write set (what the redo
 *  record keeps for HouseDB) holds the records at their final values, and applied to a second DB at the same state it
 *  gives the same bytes. */
BOOST_AUTO_TEST_CASE(r59_failed_claims_undone_and_redone)
{
    const uint256 b0 = uint256S("590"), b1 = uint256S("591"), b2 = uint256S("592"), b3 = uint256S("593");
    CHouse h;
    h.nHouseID = 1;
    h.houseID = uint256S("59a1");
    h.strClassID = "r59";
    const uint32_t nLast = 1;
    const COutPoint oNote(uint256S("59b1"), 0), oDep(uint256S("59b2"), 3);
    CFailedClaim note;
    note.nKind = FAILED_CLAIM_NOTE;
    note.nAmount = 40;
    note.vchPayoutScript = std::vector<unsigned char>(25, 0x76);
    note.nFeeBps = 25;
    note.vchRelayerScript = std::vector<unsigned char>(22, 0x00);
    note.nHeight = 2;
    CFailedClaim dep;
    dep.nKind = FAILED_CLAIM_DEPOSIT;
    dep.nAmount = 5000;
    dep.nWeight = 123456789;
    dep.vchPayoutScript = std::vector<unsigned char>(22, 0x51);
    dep.nHeight = 2;
    // Block 2: both registered; the count is in the house record, as ConnectBlock's block-end flush leaves it.
    TokenEffects reg;
    BOOST_CHECK(reg.empty());
    reg.mapFailedClaim[std::make_pair(h.nHouseID, oNote)] = note;
    reg.mapFailedClaim[std::make_pair(h.nHouseID, oDep)] = dep;
    reg.mapFailedClaimTotals[h.nHouseID] = 2;
    BOOST_CHECK(!reg.empty());
    CHouse h2 = h;
    h2.nFailedClaimRegs = 2;
    // Block 3: a COLLECT pays the note claim.
    TokenEffects col;
    CFailedClaim notePaid = note;
    notePaid.nCollectHeight = 3;
    col.mapFailedClaim[std::make_pair(h.nHouseID, oNote)] = notePaid;
    CHouse h3 = h2;
    h3.nFailedClaimPaid = 1;

    HouseDB db(1 << 20, true, true), twin(1 << 20, true, true);
    for (HouseDB* p : {&db, &twin}) {
        BOOST_REQUIRE(SideDBTestAccess::WriteBestBlock(*p, b0));
        BOOST_REQUIRE(SideDBTestAccess::WriteBlockEffects(*p, {h}, &nLast, b1));
    }
    const uint256 hB1 = Bytes(db);
    BOOST_REQUIRE(hB1 == Bytes(twin));
    BOOST_REQUIRE(SideDBTestAccess::WriteBlockEffects(db, {h2}, nullptr, b2, nullptr, &reg));
    const uint256 hB2 = Bytes(db);
    CFailedClaim r;
    BOOST_REQUIRE(db.GetFailedClaim(h.nHouseID, oNote, r));
    BOOST_CHECK(r == note);
    BOOST_REQUIRE(db.GetFailedClaim(h.nHouseID, oDep, r));
    BOOST_CHECK(r == dep);
    BOOST_CHECK(!db.GetFailedClaim(h.nHouseID + 1, oNote, r));   // keyed by the house too
    const std::string kNote = RawKey(std::make_pair('Q', std::make_pair(h.nHouseID, oNote)));
    const std::string kDep = RawKey(std::make_pair('Q', std::make_pair(h.nHouseID, oDep)));
    SideDBBlockUndo u2;
    BOOST_REQUIRE(db.GetBlockUndo(b2, u2));
    BOOST_CHECK(KeysInOrder(u2));
    const SideDBBlockUndo::Before* pN = Find(u2, kNote);
    const SideDBBlockUndo::Before* pDp = Find(u2, kDep);
    const SideDBBlockUndo::Before* pH = Find(u2, RawKey(std::make_pair('D', h.nHouseID)));
    BOOST_REQUIRE(pN && pDp && pH);
    BOOST_CHECK(!pN->fPresent && !pDp->fPresent);               // new records: absent before the block
    BOOST_CHECK(pH->fPresent && pH->strValue == RawValue(h));   // the house before its count

    BOOST_REQUIRE(SideDBTestAccess::WriteBlockEffects(db, {h3}, nullptr, b3, nullptr, &col));
    BOOST_REQUIRE(db.GetFailedClaim(h.nHouseID, oNote, r));
    BOOST_CHECK(r == notePaid);
    SideDBBlockUndo u3;
    BOOST_REQUIRE(db.GetBlockUndo(b3, u3));
    pN = Find(u3, kNote);
    BOOST_REQUIRE(pN);
    BOOST_CHECK(pN->fPresent && pN->strValue == RawValue(note));   // the record as registered
    BOOST_CHECK(!Find(u3, kDep));                                   // not written in block 3

    // Undone, block 3 then block 2, each to its parent's bytes.
    std::string strError;
    BOOST_REQUIRE(SideDBTestAccess::RestoreBlockUndo(db, b3, b2, strError));
    BOOST_CHECK_MESSAGE(Bytes(db) == hB2, "HouseDB: the COLLECT's block undone isn't the registrations' state");
    CHouse back;
    BOOST_REQUIRE(db.GetHouse(h.nHouseID, back));
    BOOST_CHECK_EQUAL(back.nFailedClaimRegs, 2U);
    BOOST_CHECK_EQUAL(back.nFailedClaimPaid, 0U);
    BOOST_REQUIRE(db.GetFailedClaim(h.nHouseID, oNote, r));
    BOOST_CHECK(r == note);
    BOOST_REQUIRE(SideDBTestAccess::RestoreBlockUndo(db, b2, b1, strError));
    BOOST_CHECK_MESSAGE(Bytes(db) == hB1, "HouseDB: the registrations' block undone isn't block 1's state");
    BOOST_CHECK(!db.GetFailedClaim(h.nHouseID, oNote, r));
    BOOST_CHECK(!db.GetFailedClaim(h.nHouseID, oDep, r));
    BOOST_REQUIRE(db.GetHouse(h.nHouseID, back));
    BOOST_CHECK_EQUAL(back.nFailedClaimRegs, 0U);

    // Redo: block 2's write set holds both records at their final values, and the twin, given it, has the same bytes
    // as the block connected again.
    SideDBBlockUndo w2;
    const uint256 hTwin = Bytes(twin);
    BOOST_REQUIRE(twin.BlockEffectsWrites({h2}, nullptr, nullptr, &reg, w2));
    BOOST_CHECK(Bytes(twin) == hTwin);   // nothing written
    pN = Find(w2, kNote);
    pDp = Find(w2, kDep);
    BOOST_REQUIRE(pN && pDp);
    BOOST_CHECK(pN->fPresent && pN->strValue == RawValue(note));
    BOOST_CHECK(pDp->fPresent && pDp->strValue == RawValue(dep));
    BOOST_REQUIRE(SideDBTestAccess::ApplyBlockWrites(twin, w2, b2));
    BOOST_REQUIRE(SideDBTestAccess::WriteBlockEffects(db, {h2}, nullptr, b2, nullptr, &reg));
    BOOST_CHECK(Bytes(db) == hB2);
    BOOST_CHECK_MESSAGE(Bytes(twin) == hB2, "HouseDB: the registrations' write set applied isn't the block's effects");
}

/** A block's undo record in chunks (dbwrapper.h): each value at most SIDEDB_CHUNK_BYTES under the record's prefix
 *  and a 4-byte big-endian index, chunk 0 heading the count and the length; read back whole at each size around a chunk's
 *  edge. A chunk missing, extra, out of order, of another key length or oversized, or a head that doesn't match, reads
 *  Unreadable, never a shorter record; no chunk at all reads Absent. The erase takes every chunk and a key of the prefix
 *  alone, and nothing of the next record. */
BOOST_AUTO_TEST_CASE(undo_record_in_chunks)
{
    CDBWrapper db(GetDataDir() / "undo_chunks", 1 << 22, true /* fMemory */);
    const uint256 h = uint256S("c1"), hNext = uint256S("c2");
    const size_t C = SIDEDB_CHUNK_BYTES, nFirst = C - SIDEDB_CHUNK_HEAD_BYTES;
    auto fnBytes = [](size_t n, int nSeed) {
        std::string str(n, '\0');
        for (size_t i = 0; i < n; i++)
            str[i] = (char)(i * 7 + nSeed);
        return str;
    };
    auto fnWrite = [&](const uint256& hash, const std::string& str) {
        CDBBatch batch(db);
        StageSideDBUndoRecordBytes(batch, db, hash, str);
        BOOST_REQUIRE(db.WriteBatch(batch, true));
    };
    auto fnRaw = [&](const std::string& strKey, const std::string* pValue) {
        CDBBatch batch(db);
        if (pValue)
            batch.WriteSerialized(strKey, *pValue);
        else
            batch.EraseSerialized(strKey);
        BOOST_REQUIRE(db.WriteBatch(batch, true));
    };
    auto fnKeys = [&](const uint256& hash) {   // the record's keys, each with its value's size
        const std::string strPrefix = SideDBUndoRecordPrefix('u', hash);
        std::vector<std::pair<std::string, size_t>> v;
        std::unique_ptr<CDBIterator> it(db.NewIterator());
        for (it->SeekToFirst(); it->Valid(); it->Next()) {
            std::string strKey, strValue;
            it->GetRawKeyValue(strKey, strValue);
            if (strKey.compare(0, strPrefix.size(), strPrefix) == 0)
                v.emplace_back(strKey, strValue.size());
        }
        return v;
    };
    auto fnRead = [&](const uint256& hash, std::string& str, uint32_t* pn = nullptr) {
        std::string strWhy;
        return ReadSideDBUndoChunks(db, 'u', hash, str, strWhy, pn);
    };
    const std::string strNext = fnBytes(10, 5);
    fnWrite(hNext, strNext);   // the next record: a read or an erase past the record meets it
    for (const size_t n : {(size_t)0, (size_t)1, nFirst - 1, nFirst, nFirst + 1, nFirst + C, nFirst + C + 1,
                           (size_t)1 << 20}) {
        const std::string str = fnBytes(n, 3);
        fnWrite(h, str);
        const uint32_t nWant = n <= nFirst ? 1 : 1 + (uint32_t)((n - nFirst + C - 1) / C);
        std::string strGot;
        uint32_t nChunks = 0;
        BOOST_CHECK(fnRead(h, strGot, &nChunks) == ReadResult::Found);
        BOOST_CHECK_MESSAGE(strGot == str, strprintf("a record of %u bytes read back otherwise", n));
        BOOST_CHECK_EQUAL(nChunks, nWant);
        BOOST_CHECK(HaveSideDBUndoChunks(db, 'u', h));
        const auto vKeys = fnKeys(h);
        BOOST_REQUIRE_EQUAL(vKeys.size(), nWant);
        for (uint32_t i = 0; i < nWant; i++) {
            BOOST_CHECK(vKeys[i].first == SideDBUndoChunkKey('u', h, i));
            BOOST_CHECK(vKeys[i].second <= C);
        }
        BOOST_CHECK_EQUAL(SideDBUndoChunkKey('u', h, 0x01020304).substr(33), std::string("\x01\x02\x03\x04"));
    }
    std::string strGot;
    BOOST_CHECK(fnRead(hNext, strGot) == ReadResult::Found && strGot == strNext);

    // Three chunks, each case on a fresh copy
    const std::string str3 = fnBytes(nFirst + C + 1, 9);
    const std::string strBig(C + 1, 'x'), strSmall("y");
    struct Case {
        const char* pszWhat;
        std::function<void()> fn;
    };
    const std::vector<Case> vCase{
        {"chunk 1 missing", [&] { fnRaw(SideDBUndoChunkKey('u', h, 1), nullptr); }},
        {"the last chunk missing", [&] { fnRaw(SideDBUndoChunkKey('u', h, 2), nullptr); }},
        {"chunk 0 missing", [&] { fnRaw(SideDBUndoChunkKey('u', h, 0), nullptr); }},
        {"a chunk more", [&] { fnRaw(SideDBUndoChunkKey('u', h, 3), &strSmall); }},
        {"a chunk over the size", [&] { fnRaw(SideDBUndoChunkKey('u', h, 1), &strBig); }},
        {"a chunk one byte short", [&] { const std::string s(C - 1, 'z'); fnRaw(SideDBUndoChunkKey('u', h, 1), &s); }},
        {"a key of another length among the chunks",
         [&] { fnRaw(SideDBUndoChunkKey('u', h, 0) + std::string(1, '\0'), &strSmall); }},
        {"a head counting fewer chunks", [&] {
             std::string strHead;
             BOOST_REQUIRE(db.ReadSerialized(SideDBUndoChunkKey('u', h, 0), strHead));
             strHead[1] = 2;
             fnRaw(SideDBUndoChunkKey('u', h, 0), &strHead);
         }},
        {"a head naming another length", [&] {
             std::string strHead;
             BOOST_REQUIRE(db.ReadSerialized(SideDBUndoChunkKey('u', h, 0), strHead));
             strHead[5] ^= 1;
             fnRaw(SideDBUndoChunkKey('u', h, 0), &strHead);
         }},
        {"the same bytes in a chunk more, the head counting it", [&] {
             std::string strHead, str1, str2;
             BOOST_REQUIRE(db.ReadSerialized(SideDBUndoChunkKey('u', h, 0), strHead));
             BOOST_REQUIRE(db.ReadSerialized(SideDBUndoChunkKey('u', h, 1), str1));
             BOOST_REQUIRE(db.ReadSerialized(SideDBUndoChunkKey('u', h, 2), str2));
             strHead[1] = 4;
             const std::string str1a = str1.substr(0, str1.size() - 1), str1b = str1.substr(str1.size() - 1);
             fnRaw(SideDBUndoChunkKey('u', h, 0), &strHead);
             fnRaw(SideDBUndoChunkKey('u', h, 1), &str1a);
             fnRaw(SideDBUndoChunkKey('u', h, 2), &str1b);
             fnRaw(SideDBUndoChunkKey('u', h, 3), &str2);
         }},
        {"a head of another version", [&] {
             std::string strHead;
             BOOST_REQUIRE(db.ReadSerialized(SideDBUndoChunkKey('u', h, 0), strHead));
             strHead[0] = 2;
             fnRaw(SideDBUndoChunkKey('u', h, 0), &strHead);
         }},
        {"a head cut short", [&] { const std::string s(SIDEDB_CHUNK_HEAD_BYTES - 1, '\x01');
             fnRaw(SideDBUndoChunkKey('u', h, 0), &s); }},
    };
    for (const Case& c : vCase) {
        fnWrite(h, str3);
        BOOST_REQUIRE(fnRead(h, strGot) == ReadResult::Found && strGot == str3);
        c.fn();
        const ReadResult r = fnRead(h, strGot);
        BOOST_CHECK_MESSAGE(r == ReadResult::Unreadable, std::string(c.pszWhat) + ": not read as unreadable");
        BOOST_CHECK_MESSAGE(r != ReadResult::Found || strGot == str3, std::string(c.pszWhat) + ": a shorter record");
        BOOST_CHECK(fnRead(hNext, strGot) == ReadResult::Found && strGot == strNext);
    }
    // Only chunk 0's presence answers "is there a record"
    fnWrite(h, str3);
    fnRaw(SideDBUndoChunkKey('u', h, 0), nullptr);
    BOOST_CHECK(!HaveSideDBUndoChunks(db, 'u', h));

    // The erase: every chunk and a key of the record's prefix alone (from before chunks), nothing of the next record
    fnWrite(h, str3);
    fnRaw(SideDBUndoRecordPrefix('u', h), &strSmall);
    {
        CDBBatch batch(db);
        BOOST_CHECK_EQUAL(StageEraseSideDBUndoChunks(batch, db, 'u', h), 4u);
        BOOST_REQUIRE(db.WriteBatch(batch, true));
    }
    BOOST_CHECK(fnKeys(h).empty());
    BOOST_CHECK(fnRead(h, strGot) == ReadResult::Absent && strGot.empty());
    BOOST_CHECK(!HaveSideDBUndoChunks(db, 'u', h));
    BOOST_CHECK(fnRead(hNext, strGot) == ReadResult::Found && strGot == strNext);
    {
        CDBBatch batch(db);
        BOOST_CHECK_EQUAL(StageEraseSideDBUndoChunks(batch, db, 'u', h), 0u);   // none: nothing to erase
    }
}

/** Start-up (ConvertSideDBToChunks): undo records stored whole, as a build from before chunks wrote them, are
 *  rewritten in chunks, a batch a record, the format record last; a run cut short goes on at the next start; once the
 *  format record is there nothing more is done; a format record this build doesn't know, or one that doesn't decode, is
 *  refused. getsidedbhashes 3's root line (HashSharedSideDBRecords) is the old line's hash and count before, during and
 *  after, and the restore reads a converted record. */
BOOST_AUTO_TEST_CASE(undo_records_converted_at_start)
{
    CDBWrapper root(GetDataDir() / "undo_convert", 1 << 22, true /* fMemory */);
    CDBWrapper pool(root, '\x05');
    const std::string strViews("\x01\x02\x03\x04\x05\x06", 6);
    BOOST_REQUIRE(pool.Write(std::make_pair('P', uint32_t(1)), std::string("pool one, now")));
    const std::vector<uint256> vHash{uint256S("d1"), uint256S("d2"), uint256S("d3")};
    BOOST_REQUIRE(root.Write(MARKER, vHash.back()));
    std::map<uint256, std::string> mapRecord;
    for (size_t i = 0; i < vHash.size(); i++) {
        SideDBBlockUndo undo;
        SideDBBlockUndo::Before b;
        b.strKey = std::string(1, '\x05') + RawKey(std::make_pair('P', uint32_t(1)));
        b.fPresent = true;
        b.strValue = RawValue(std::string(i == 0 ? 5 : i == 1 ? 4040 : 300000, (char)('a' + i)));
        undo.vBefore.push_back(b);
        mapRecord[vHash[i]] = RawValue(undo);
        CDBBatch batch(root);
        batch.WriteSerialized(SideDBUndoRecordKey(vHash[i]), mapRecord[vHash[i]]);
        BOOST_REQUIRE(root.WriteBatch(batch, true));
    }
    size_t nOld = 0, nOldViews = 0, n = 0, nViews = 0;
    const uint256 hashOld = root.HashAllRecords(nOld, nullptr, strViews, &nOldViews);   // the line before chunks
    BOOST_CHECK(HashSharedSideDBRecords(root, n, strViews, &nViews) == hashOld && n == nOld && nViews == nOldViews);
    // A run cut short: the first record converted, no format record yet
    {
        CDBBatch batch(root);
        batch.EraseSerialized(SideDBUndoRecordKey(vHash[0]));
        StageSideDBUndoChunks(batch, 'u', vHash[0], mapRecord[vHash[0]]);
        BOOST_REQUIRE(root.WriteBatch(batch, true));
    }
    BOOST_CHECK(HashSharedSideDBRecords(root, n, strViews, &nViews) == hashOld && n == nOld);
    size_t nConverted = 0, nPartners = 0;
    std::string strError;
    BOOST_REQUIRE_MESSAGE(ConvertSideDBToChunks(root, nConverted, nPartners, strError), strError);
    BOOST_CHECK_EQUAL(nConverted, 2u);
    BOOST_CHECK_EQUAL(nPartners, 0u);
    for (const uint256& hash : vHash) {
        std::string str, strWhy;
        uint32_t nChunks = 0;
        BOOST_CHECK(ReadSideDBUndoRecordBytes(root, hash, str, strWhy, &nChunks) == ReadResult::Found);
        BOOST_CHECK(str == mapRecord[hash]);
        BOOST_CHECK_EQUAL(nChunks, str.size() <= SIDEDB_CHUNK_BYTES - SIDEDB_CHUNK_HEAD_BYTES ? 1u :
                          1u + (uint32_t)((str.size() - (SIDEDB_CHUNK_BYTES - SIDEDB_CHUNK_HEAD_BYTES) +
                                           SIDEDB_CHUNK_BYTES - 1) / SIDEDB_CHUNK_BYTES));
    }
    {
        std::unique_ptr<CDBIterator> it(root.NewIterator());
        size_t nWhole = 0, nChunkKeys = 0, nFormat = 0;
        for (it->SeekToFirst(); it->Valid(); it->Next()) {
            std::string strKey, strValue;
            it->GetRawKeyValue(strKey, strValue);
            if (!strKey.empty() && strKey[0] == UNDO)
                (strKey.size() == 33 ? nWhole : nChunkKeys)++;
            if (strKey == std::string(1, 'V'))
                nFormat++;
        }
        BOOST_CHECK_EQUAL(nWhole, 0u);
        BOOST_CHECK(nChunkKeys > vHash.size());
        BOOST_CHECK_EQUAL(nFormat, 1u);
    }
    BOOST_CHECK(HashSharedSideDBRecords(root, n, strViews, &nViews) == hashOld && n == nOld && nViews == nOldViews);
    BOOST_REQUIRE(ConvertSideDBToChunks(root, nConverted, nPartners, strError));   // once: nothing more
    BOOST_CHECK_EQUAL(nConverted, 0u);
    // The restore reads a converted record: the newest block's before-image back, its chunks gone
    std::string strBefore;
    BOOST_REQUIRE(RestoreSideDBBlockUndo(root, vHash[2], vHash[1], strError));
    BOOST_CHECK(pool.Read(std::make_pair('P', uint32_t(1)), strBefore) && strBefore == std::string(300000, 'c'));
    BOOST_CHECK(!HaveSideDBUndoRecord(root, vHash[2]));
    // A format this build doesn't know, and one that doesn't decode: refused
    BOOST_REQUIRE(root.Write('V', uint32_t(2)));
    BOOST_CHECK(!ConvertSideDBToChunks(root, nConverted, nPartners, strError));
    BOOST_CHECK(strError.find("format 2") != std::string::npos);
    {
        CDBBatch batch(root);
        batch.WriteSerialized(std::string(1, 'V'), std::string(1, '\x01'));
        BOOST_REQUIRE(root.WriteBatch(batch, true));
    }
    BOOST_CHECK(!ConvertSideDBToChunks(root, nConverted, nPartners, strError));
    BOOST_CHECK(strError.find("doesn't read") != std::string::npos);
}

/** House partner records in chunks (HouseDB::PartnersRecordKey, SideDBChunkKey): a record past one chunk is written as
 *  its count of chunk keys and read back whole; rewritten smaller from a house read (the chunks it no longer has erased
 *  by count), then from one built afresh (every key under its key erased), then larger again; each block's undo record
 *  restores the bytes before it; HashAllRecords hashes each record once, under its key, as the record stored whole. */
BOOST_AUTO_TEST_CASE(partner_records_in_chunks)
{
    std::string strError;
    HouseDB db(1 << 20, true, true);
    const std::string strPrefix = HouseDB::PartnersRecordKey(3);
    auto fnKeys = [&](CDBWrapper& d) {
        size_t n = 0;
        std::unique_ptr<CDBIterator> it(d.NewIterator());
        for (it->SeekToFirst(); it->Valid(); it->Next()) {
            std::string strKey, strValue;
            it->GetRawKeyValue(strKey, strValue);
            if (strKey.compare(0, strPrefix.size(), strPrefix) == 0) {
                BOOST_CHECK_EQUAL(strKey.size(), strPrefix.size() + 4);
                BOOST_CHECK(strValue.size() <= SIDEDB_CHUNK_BYTES);
                n++;
            }
        }
        return n;
    };
    auto fnWithTranches = [](CHouse h, size_t n) {
        std::vector<CEscrowTranche>& v = h.vEscrowTranche.Edit();
        while (v.size() < n)
            v.emplace_back(0, HOUSE_MIN_PLEDGE, 1u + (uint32_t)(v.size() % 50));
        v.resize(n);
        return h;
    };
    auto fnStored = [&](std::string& str) {
        std::string strWhy;
        return ReadSideDBChunks(db, strPrefix, str, strWhy);
    };
    const uint256 b0 = uint256S("f0"), b1 = uint256S("f1"), b2 = uint256S("f2"), b3 = uint256S("f3"), b4 = uint256S("f4");
    BOOST_REQUIRE(SideDBTestAccess::WriteBestBlock(db, b0));
    std::vector<uint256> vHash{Bytes(db)};
    std::vector<std::string> vRecord{std::string()};
    // Block 1: 1,000 tranches (about 16 KB)
    const CHouse hBig = fnWithTranches(Rf6House(), 1000);
    BOOST_REQUIRE(SideDBTestAccess::WriteBlockEffects(db, {hBig}, nullptr, b1));
    vRecord.push_back(SerializeHousePartners(hBig));
    BOOST_CHECK(SideDBChunkCount(vRecord[1].size()) >= 4);
    BOOST_CHECK_EQUAL(fnKeys(db), SideDBChunkCount(vRecord[1].size()));
    CHouse r;
    BOOST_REQUIRE(db.GetHouse(3, r));
    BOOST_CHECK(SerializeHousePartners(r) == vRecord[1]);
    vHash.push_back(Bytes(db));
    // Block 2: the house read, cut to 300 tranches: its count of chunks, the rest erased
    const CHouse hMid = fnWithTranches(r, 300);
    BOOST_REQUIRE(r.pPartnersRead && *r.pPartnersRead == vRecord[1]);
    BOOST_REQUIRE(SideDBTestAccess::WriteBlockEffects(db, {hMid}, nullptr, b2));
    vRecord.push_back(SerializeHousePartners(hMid));
    BOOST_CHECK(SideDBChunkCount(vRecord[2].size()) < SideDBChunkCount(vRecord[1].size()));
    BOOST_CHECK_EQUAL(fnKeys(db), SideDBChunkCount(vRecord[2].size()));
    BOOST_REQUIRE(db.GetHouse(3, r));
    BOOST_CHECK(SerializeHousePartners(r) == vRecord[2]);
    vHash.push_back(Bytes(db));
    // Block 3: built afresh (no bytes kept), one tranche: every key under the record's erased, one chunk written
    const CHouse hSmall = Rf6House();
    BOOST_REQUIRE(!hSmall.pPartnersRead);
    BOOST_REQUIRE(SideDBTestAccess::WriteBlockEffects(db, {hSmall}, nullptr, b3));
    vRecord.push_back(SerializeHousePartners(hSmall));
    BOOST_CHECK_EQUAL(fnKeys(db), 1u);
    BOOST_REQUIRE(db.GetHouse(3, r));
    BOOST_CHECK(SerializeHousePartners(r) == vRecord[3]);
    vHash.push_back(Bytes(db));
    // Block 4: read, grown to 2,000 tranches
    const CHouse hGrown = fnWithTranches(r, 2000);
    BOOST_REQUIRE(SideDBTestAccess::WriteBlockEffects(db, {hGrown}, nullptr, b4));
    vRecord.push_back(SerializeHousePartners(hGrown));
    BOOST_CHECK_EQUAL(fnKeys(db), SideDBChunkCount(vRecord[4].size()));
    BOOST_REQUIRE(db.GetHouse(3, r));
    BOOST_CHECK(SerializeHousePartners(r) == vRecord[4]);

    // HashAllRecords: the same hash and count as a DB holding the record whole under its key (the undo records, which
    // hold chunk keys, left out)
    {
        HouseDB whole(1 << 20, true, true);
        CDBBatch batch(whole);
        std::unique_ptr<CDBIterator> it(db.NewIterator());
        for (it->SeekToFirst(); it->Valid(); it->Next()) {
            std::string strKey, strValue;
            it->GetRawKeyValue(strKey, strValue);
            if (strKey.compare(0, strPrefix.size(), strPrefix) != 0)
                batch.WriteSerialized(strKey, strValue);
        }
        batch.WriteSerialized(strPrefix, vRecord[4]);
        BOOST_REQUIRE(SideDBTestAccess::WriteBatch(whole, batch));
        size_t nChunked = 0, nWhole = 0, nSkipChunked = 0, nSkipWhole = 0;
        const uint256 hashChunked = db.HashAllRecords(nChunked, nullptr, "u", &nSkipChunked);
        const uint256 hashWhole = whole.HashAllRecords(nWhole, nullptr, "u", &nSkipWhole);
        BOOST_CHECK(hashChunked == hashWhole);
        BOOST_CHECK_EQUAL(nChunked, nWhole);
        BOOST_CHECK_EQUAL(nSkipChunked, nSkipWhole);
        BOOST_CHECK(Bytes(db) != Bytes(whole));   // stored otherwise
        // A chunk left over past the record's count: chunk 0 doesn't read, and is hashed as its own bytes
        CDBBatch extra(db);
        extra.WriteSerialized(SideDBChunkKey(strPrefix, SideDBChunkCount(vRecord[4].size())), "x");
        BOOST_REQUIRE(SideDBTestAccess::WriteBatch(db, extra));
        BOOST_CHECK(db.HashAllRecords(nChunked, nullptr, "u") != hashWhole);
        std::string str;
        BOOST_CHECK(fnStored(str) == ReadResult::Unreadable);
        CDBBatch undo(db);
        undo.EraseSerialized(SideDBChunkKey(strPrefix, SideDBChunkCount(vRecord[4].size())));
        BOOST_REQUIRE(SideDBTestAccess::WriteBatch(db, undo));
        BOOST_CHECK(db.HashAllRecords(nChunked, nullptr, "u") == hashWhole);
    }

    // Each block undone: the bytes before it, the record's chunks as they were
    const std::vector<uint256> vBlock{b0, b1, b2, b3, b4};
    for (size_t k = 4; k >= 1; k--) {
        BOOST_REQUIRE_MESSAGE(SideDBTestAccess::RestoreBlockUndo(db, vBlock[k], vBlock[k - 1], strError), strError);
        BOOST_CHECK_MESSAGE(Bytes(db) == vHash[k - 1], strprintf("block %u undone: not the bytes before it", k));
        std::string str;
        if (k == 1) {
            BOOST_CHECK(fnStored(str) == ReadResult::Absent);
            BOOST_CHECK_EQUAL(fnKeys(db), 0u);
        } else {
            BOOST_CHECK(fnStored(str) == ReadResult::Found && str == vRecord[k - 1]);
            BOOST_CHECK_EQUAL(fnKeys(db), SideDBChunkCount(vRecord[k - 1].size()));
        }
    }
}

/** Start-up (ConvertSideDBToChunks): house partner records stored whole (the house namespace, 'P' and the id), as a build
 *  from before chunks wrote them, are rewritten in chunks, a batch a record, the format record last; a run cut short
 *  goes on at the next start. The house view's getsidedbhashes line (HashAllRecords) and its count, and the root's, are
 *  the same before, during and after; GetHouse reads each converted record; once converted, nothing more is done. */
BOOST_AUTO_TEST_CASE(partner_records_converted_at_start)
{
    CDBWrapper root(GetDataDir() / "partners_convert", 1 << 22, true /* fMemory */);
    HouseDB house(root);
    const std::string strViews("\x01\x02\x03\x04\x05\x06", 6);
    std::map<uint32_t, std::string> mapRecord;
    for (const uint32_t n : {3u, 4u, 5u}) {
        CHouse h = Rf6House();
        h.nHouseID = n;
        h.houseID = uint256S(strprintf("6f%02x", n));
        h.strClassID = strprintf("rf6-%u", n);
        std::vector<CEscrowTranche>& v = h.vEscrowTranche.Edit();
        while (v.size() < (n == 4 ? 1000u : 1u))
            v.emplace_back(0, HOUSE_MIN_PLEDGE, 1u + (uint32_t)(v.size() % 50));
        BOOST_REQUIRE(SideDBTestAccess::WriteHouse(house, h));
        mapRecord[n] = SerializeHousePartners(h);
    }
    BOOST_REQUIRE(SideDBChunkCount(mapRecord[4].size()) > 1);
    size_t nView = 0, nRoot = 0, nRootViews = 0;
    const uint256 hashView = house.HashAllRecords(nView);
    const uint256 hashRoot = HashSharedSideDBRecords(root, nRoot, strViews, &nRootViews);
    BOOST_CHECK(nRootViews > nView);   // the house view's records, each chunk one
    auto fnSame = [&](const std::string& strWhen) {   // each line's hash and count (the root line's count of view
                                                      // records left out, which getsidedbhashes doesn't show, changes)
        size_t n = 0, nR = 0, nRV = 0;
        BOOST_CHECK_MESSAGE(house.HashAllRecords(n) == hashView && n == nView, strWhen + ": the house line differs");
        BOOST_CHECK_MESSAGE(HashSharedSideDBRecords(root, nR, strViews, &nRV) == hashRoot && nR == nRoot,
                            strWhen + ": the root line differs");
    };
    // As a build from before chunks left them: each record whole under its key, no format record
    for (const auto& kv : mapRecord) {
        CDBBatch batch(house);
        StageEraseSideDBChunks(batch, house, HouseDB::PartnersRecordKey(kv.first));
        batch.WriteSerialized(HouseDB::PartnersRecordKey(kv.first), kv.second);
        BOOST_REQUIRE(SideDBTestAccess::WriteBatch(house, batch));
    }
    fnSame("stored whole");
    // A run cut short: house 3's converted, no format record yet
    {
        CDBBatch batch(house);
        batch.EraseSerialized(HouseDB::PartnersRecordKey(3));
        StageSideDBChunks(batch, HouseDB::PartnersRecordKey(3), mapRecord[3]);
        BOOST_REQUIRE(SideDBTestAccess::WriteBatch(house, batch));
    }
    fnSame("one converted");
    size_t nUndo = 0, nPartners = 0;
    std::string strError;
    BOOST_REQUIRE_MESSAGE(ConvertSideDBToChunks(root, nUndo, nPartners, strError), strError);
    BOOST_CHECK_EQUAL(nUndo, 0u);
    BOOST_CHECK_EQUAL(nPartners, 2u);
    fnSame("converted");
    house.ClearHouseCache();
    for (const auto& kv : mapRecord) {
        CHouse r;
        BOOST_REQUIRE(house.GetHouse(kv.first, r));
        BOOST_CHECK(SerializeHousePartners(r) == kv.second);
        std::string str, strWhy;
        uint32_t nChunks = 0;
        BOOST_CHECK(ReadSideDBChunks(house, HouseDB::PartnersRecordKey(kv.first), str, strWhy, &nChunks) ==
                    ReadResult::Found);
        BOOST_CHECK_EQUAL(nChunks, SideDBChunkCount(kv.second.size()));
        std::string strWhole;
        BOOST_CHECK(!house.ReadSerialized(HouseDB::PartnersRecordKey(kv.first), strWhole));
    }
    BOOST_REQUIRE(ConvertSideDBToChunks(root, nUndo, nPartners, strError));   // once: nothing more
    BOOST_CHECK_EQUAL(nPartners, 0u);
    fnSame("again");
}

BOOST_AUTO_TEST_SUITE_END()
