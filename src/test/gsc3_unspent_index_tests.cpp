// Copyright (c) 2026 The FreeBank developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// GS-C3 part 2: the unspent-withdrawal index (DB_SIDECHAIN_UNSPENT_WITHDRAWAL). An entry exists exactly when the
// withdrawal row has status WITHDRAWAL_UNSPENT; the bundle builder reads the index, not every row ever written.
// Security's conditions (12-04): every writer in the same batch (1), absent vs present explicit and both directions of
// a disconnect (2), an entry with no row skipped (3), a restore of a record from before the index re-derives the
// entries in the same batch (4), the start-up check rebuilds on any difference (6).

#include <arith_uint256.h>
#include <sidechain.h>
#include <test/sidedb_test_access.h>
#include <test/test_bitcoin.h>
#include <tinyformat.h>
#include <txdb.h>

#include <set>

#include <boost/test/unit_test.hpp>

BOOST_FIXTURE_TEST_SUITE(gsc3_unspent_index_tests, BasicTestingSetup)

namespace {
SidechainWithdrawal Row(int n)
{
    SidechainWithdrawal w;
    w.nSidechain = THIS_SIDECHAIN;
    w.strDestination = strprintf("dest%d", n);
    w.amount = COIN * n;
    w.mainchainFee = 1000;
    w.status = WITHDRAWAL_UNSPENT;
    w.hashBlindTx = ArithToUint256(arith_uint256(0x9000 + n));
    return w;
}

bool HasEntry(CSidechainTreeDB& db, const uint256& id)
{
    return db.Exists(std::make_pair(DB_SIDECHAIN_UNSPENT_WITHDRAWAL, id));
}

std::set<uint256> UnspentByRows(CSidechainTreeDB& db)
{
    std::set<uint256> set;
    for (const SidechainWithdrawal& w : db.GetWithdrawals(THIS_SIDECHAIN))
        if (w.status == WITHDRAWAL_UNSPENT)
            set.insert(w.GetID());
    return set;
}

std::set<uint256> UnspentByIndex(CSidechainTreeDB& db)
{
    std::set<uint256> set;
    for (const SidechainWithdrawal& w : db.GetUnspentWithdrawals())
        set.insert(w.GetID());
    return set;
}

/** The block's objects (vObject) for new rows */
std::vector<std::pair<uint256, const SidechainObj*>> Objects(const std::vector<const SidechainWithdrawal*>& v)
{
    std::vector<std::pair<uint256, const SidechainObj*>> vObject;
    for (const SidechainWithdrawal* p : v)
        vObject.emplace_back(p->GetID(), p);
    return vObject;
}

const char UNDO_RECORD_PREFIX = 'u';   // DB_SIDE_BLOCK_UNDO (txdb.cpp)
} // namespace

BOOST_AUTO_TEST_CASE(index_follows_every_writer_and_both_directions_of_a_disconnect)
{
    CSidechainTreeDB db(1 << 20, true /* fMemory */, true /* fWipe */);
    const uint256 b0 = uint256S("b0"), b1 = uint256S("b1"), b2 = uint256S("b2"), b3 = uint256S("b3");
    const std::string strNS;   // a sidechain DB of its own: its keys carry no namespace
    BOOST_REQUIRE(SideDBTestAccess::WriteBestBlock(db, b0));

    // Block 1 creates two rows: both entries appear (new rows, StageBlockEffects' object loop)
    const SidechainWithdrawal w1 = Row(1), w2 = Row(2);
    BOOST_REQUIRE(SideDBTestAccess::WriteBlockEffects(db, {}, {}, Objects({&w1, &w2}), b1));
    BOOST_CHECK(HasEntry(db, w1.GetID()) && HasEntry(db, w2.GetID()));
    BOOST_CHECK(UnspentByIndex(db) == UnspentByRows(db));
    BOOST_CHECK_EQUAL(UnspentByIndex(db).size(), 2u);

    // Block 2 spends w1 (a status update, vWithdrawalUpdate): its entry goes
    SidechainWithdrawal w1Spent = w1;
    w1Spent.status = WITHDRAWAL_SPENT;
    BOOST_REQUIRE(SideDBTestAccess::WriteBlockEffects(db, {w1Spent}, {}, {}, b2));
    BOOST_CHECK(!HasEntry(db, w1.GetID()) && HasEntry(db, w2.GetID()));
    BOOST_CHECK(UnspentByIndex(db) == UnspentByRows(db));

    // Block 3 puts w2 in a bundle (a bundle mark, vBundleMark): its entry goes
    SidechainWithdrawalBundle bundle;
    bundle.nSidechain = THIS_SIDECHAIN;
    bundle.vWithdrawalID = {w2.GetID()};
    bundle.status = WITHDRAWAL_BUNDLE_CREATED;
    BOOST_REQUIRE(SideDBTestAccess::WriteBlockEffects(db, {}, {bundle}, {}, b3));
    BOOST_CHECK(!HasEntry(db, w2.GetID()));
    BOOST_CHECK(UnspentByIndex(db).empty() && UnspentByRows(db).empty());

    // Disconnects: block 3's restore brings w2's entry back, block 2's brings w1's back, block 1's removes both
    // (the rows go, so the entries go)
    std::string strError;
    BOOST_REQUIRE(RestoreSideDBBlockUndo(db, b3, b2, strError, nullptr, nullptr, &strNS));
    BOOST_CHECK(HasEntry(db, w2.GetID()) && !HasEntry(db, w1.GetID()));
    BOOST_REQUIRE(RestoreSideDBBlockUndo(db, b2, b1, strError, nullptr, nullptr, &strNS));
    BOOST_CHECK(HasEntry(db, w1.GetID()) && HasEntry(db, w2.GetID()));
    BOOST_CHECK(UnspentByIndex(db) == UnspentByRows(db));
    BOOST_REQUIRE(RestoreSideDBBlockUndo(db, b1, b0, strError, nullptr, nullptr, &strNS));
    BOOST_CHECK(!HasEntry(db, w1.GetID()) && !HasEntry(db, w2.GetID()));
    BOOST_CHECK(UnspentByRows(db).empty() && UnspentByIndex(db).empty());
}

BOOST_AUTO_TEST_CASE(a_failed_bundle_puts_the_entries_back)
{
    CSidechainTreeDB db(1 << 20, true, true);
    const uint256 b0 = uint256S("c0"), b1 = uint256S("c1"), b2 = uint256S("c2"), b3 = uint256S("c3");
    BOOST_REQUIRE(SideDBTestAccess::WriteBestBlock(db, b0));
    const SidechainWithdrawal w1 = Row(1);
    BOOST_REQUIRE(SideDBTestAccess::WriteBlockEffects(db, {}, {}, Objects({&w1}), b1));
    SidechainWithdrawalBundle bundle;
    bundle.nSidechain = THIS_SIDECHAIN;
    bundle.vWithdrawalID = {w1.GetID()};
    bundle.status = WITHDRAWAL_BUNDLE_CREATED;
    BOOST_REQUIRE(SideDBTestAccess::WriteBlockEffects(db, {}, {bundle}, {}, b2));
    BOOST_CHECK(!HasEntry(db, w1.GetID()));
    bundle.status = WITHDRAWAL_BUNDLE_FAILED;
    BOOST_REQUIRE(SideDBTestAccess::WriteBlockEffects(db, {}, {bundle}, {}, b3));
    BOOST_CHECK(HasEntry(db, w1.GetID()));
    BOOST_CHECK(UnspentByIndex(db) == UnspentByRows(db));
    // Paid: gone again (the paid mark's status)
    bundle.status = WITHDRAWAL_BUNDLE_SPENT;
    BOOST_REQUIRE(SideDBTestAccess::WriteBlockEffects(db, {}, {bundle}, {}, uint256S("c4")));
    BOOST_CHECK(!HasEntry(db, w1.GetID()));
    BOOST_CHECK(UnspentByIndex(db).empty() && UnspentByRows(db).empty());
}

BOOST_AUTO_TEST_CASE(restoring_a_record_from_before_the_index_rederives_the_entries)
{
    // Security's condition 4: an undo record written by an older build holds the rows' before-images but no index
    // keys. The restore re-derives each restored row's entry in the same batch; without the fix-up the entry would be
    // missing and the builder would leave an unspent withdrawal out.
    for (const bool fFixup : {false, true}) {
        CSidechainTreeDB db(1 << 20, true, true);
        const uint256 b0 = uint256S("d0"), b1 = uint256S("d1"), b2 = uint256S("d2");
        const std::string strNS;
        BOOST_REQUIRE(SideDBTestAccess::WriteBestBlock(db, b0));
        const SidechainWithdrawal w1 = Row(1);
        BOOST_REQUIRE(SideDBTestAccess::WriteBlockEffects(db, {}, {}, Objects({&w1}), b1));
        SidechainWithdrawal w1Spent = w1;
        w1Spent.status = WITHDRAWAL_SPENT;
        BOOST_REQUIRE(SideDBTestAccess::WriteBlockEffects(db, {w1Spent}, {}, {}, b2));
        BOOST_REQUIRE(!HasEntry(db, w1.GetID()));

        // Make block 2's record an old build's: drop its index keys
        SideDBBlockUndo undo;
        BOOST_REQUIRE(db.Read(std::make_pair(UNDO_RECORD_PREFIX, b2), undo));
        SideDBBlockUndo undoOld;
        for (const SideDBBlockUndo::Before& b : undo.vBefore)
            if (b.strKey.empty() || b.strKey[0] != DB_SIDECHAIN_UNSPENT_WITHDRAWAL)
                undoOld.vBefore.push_back(b);
        BOOST_REQUIRE_EQUAL(undoOld.vBefore.size() + 1, undo.vBefore.size());
        BOOST_REQUIRE(SideDBTestAccess::Write(db, std::make_pair(UNDO_RECORD_PREFIX, b2), undoOld));

        std::string strError;
        BOOST_REQUIRE(RestoreSideDBBlockUndo(db, b2, b1, strError, nullptr, nullptr, fFixup ? &strNS : nullptr));
        BOOST_CHECK_EQUAL(HasEntry(db, w1.GetID()), fFixup);
        BOOST_CHECK_EQUAL(UnspentByIndex(db) == UnspentByRows(db), fFixup);
    }
}

BOOST_AUTO_TEST_CASE(an_entry_with_no_row_or_a_spent_row_is_skipped)
{
    // Security's condition 3: never read as a default row
    CSidechainTreeDB db(1 << 20, true, true);
    const SidechainWithdrawal w1 = Row(1);
    SidechainWithdrawal w2 = Row(2);
    w2.status = WITHDRAWAL_SPENT;
    BOOST_REQUIRE(SideDBTestAccess::Write(db, std::make_pair(DB_SIDECHAIN_WITHDRAWAL_OP, w1.GetID()), w1));
    BOOST_REQUIRE(SideDBTestAccess::Write(db, std::make_pair(DB_SIDECHAIN_WITHDRAWAL_OP, w2.GetID()), w2));
    BOOST_REQUIRE(SideDBTestAccess::Write(db, std::make_pair(DB_SIDECHAIN_UNSPENT_WITHDRAWAL, w1.GetID()), (uint8_t)1));
    BOOST_REQUIRE(SideDBTestAccess::Write(db, std::make_pair(DB_SIDECHAIN_UNSPENT_WITHDRAWAL, w2.GetID()), (uint8_t)1));
    const uint256 idNoRow = Row(3).GetID();
    BOOST_REQUIRE(SideDBTestAccess::Write(db, std::make_pair(DB_SIDECHAIN_UNSPENT_WITHDRAWAL, idNoRow), (uint8_t)1));
    const std::vector<SidechainWithdrawal> v = db.GetUnspentWithdrawals();
    BOOST_REQUIRE_EQUAL(v.size(), 1u);
    BOOST_CHECK(v[0].GetID() == w1.GetID() && v[0].strDestination == w1.strDestination);
}

BOOST_AUTO_TEST_CASE(startup_check_builds_and_repairs_the_index)
{
    // Security's condition 6, and a datadir from before the index: rows with no entries
    CSidechainTreeDB db(1 << 20, true, true);
    std::vector<SidechainWithdrawal> vRow;
    for (int n = 1; n <= 5; n++) {
        SidechainWithdrawal w = Row(n);
        if (n == 4)
            w.status = WITHDRAWAL_IN_BUNDLE;
        if (n == 5)
            w.status = WITHDRAWAL_SPENT;
        vRow.push_back(w);
        BOOST_REQUIRE(SideDBTestAccess::Write(db, std::make_pair(DB_SIDECHAIN_WITHDRAWAL_OP, w.GetID()), w));
    }
    BOOST_CHECK(UnspentByIndex(db).empty());
    BOOST_REQUIRE(db.CheckUnspentWithdrawalIndex());
    BOOST_CHECK(UnspentByIndex(db) == UnspentByRows(db));
    BOOST_CHECK_EQUAL(UnspentByIndex(db).size(), 3u);

    // Drift both ways (an entry lost, one left for a spent row): the next start puts it right
    BOOST_REQUIRE(SideDBTestAccess::Erase(db, std::make_pair(DB_SIDECHAIN_UNSPENT_WITHDRAWAL, vRow[0].GetID())));
    BOOST_REQUIRE(SideDBTestAccess::Write(db, std::make_pair(DB_SIDECHAIN_UNSPENT_WITHDRAWAL, vRow[4].GetID()), (uint8_t)1));
    BOOST_CHECK(!HasEntry(db, vRow[0].GetID()) && HasEntry(db, vRow[4].GetID()));
    BOOST_REQUIRE(db.CheckUnspentWithdrawalIndex());
    BOOST_CHECK(HasEntry(db, vRow[0].GetID()) && !HasEntry(db, vRow[4].GetID()));
    BOOST_CHECK(UnspentByIndex(db) == UnspentByRows(db));

    // Same order as the rows' walk (the builder's input order)
    std::vector<uint256> vByRows, vByIndex;
    for (const SidechainWithdrawal& w : db.GetWithdrawals(THIS_SIDECHAIN))
        if (w.status == WITHDRAWAL_UNSPENT)
            vByRows.push_back(w.GetID());
    for (const SidechainWithdrawal& w : db.GetUnspentWithdrawals())
        vByIndex.push_back(w.GetID());
    BOOST_CHECK(vByRows == vByIndex);
}

BOOST_AUTO_TEST_SUITE_END()
