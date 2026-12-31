// Copyright (c) 2026 The FreeBank developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// GS-C3 part 2: the unspent-withdrawal index (DB_SIDECHAIN_UNSPENT_WITHDRAWAL). A key exists exactly when the
// withdrawal row has status WITHDRAWAL_UNSPENT; the bundle builder reads the index, not every row ever written. The key
// carries the row's class (a refund, a user withdrawal, a row a bundle would refuse), its place in the class, and its id.
// Security's conditions (12-04): every writer in the same batch (1), absent vs present explicit and both directions of
// a disconnect (2), a key whose row is missing or doesn't match is damage (3), the start-up check rebuilds on any
// difference (6); a key of another layout is damage (12-30).

#include <arith_uint256.h>
#include <damage.h>
#include <sidechain.h>
#include <test/sidechain_test_util.h>
#include <test/sidedb_test_access.h>
#include <test/test_bitcoin.h>
#include <tinyformat.h>
#include <txdb.h>
#include <validation.h>

#include <set>

#include <boost/test/unit_test.hpp>

BOOST_FIXTURE_TEST_SUITE(gsc3_unspent_index_tests, BasicTestingSetup)

namespace {
/** A row a bundle would refuse (its destination doesn't decode) */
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

/** A user withdrawal a bundle would pay (RegtestFamilyScope in force) */
SidechainWithdrawal UserRow(int n, CAmount nFee)
{
    SidechainWithdrawal w = Row(n);
    w.strDestination = sidechain_test::L1_P2PKH_REGTEST;
    w.mainchainFee = nFee;
    return w;
}

/** A deposit refund, queued nth */
SidechainWithdrawal RefundRow(int n)
{
    SidechainWithdrawal w = UserRow(n, DEPOSIT_REFUND_MAINCHAIN_FEE);
    w.strRefundDestination = strprintf("%s%010d:%06u", DEPOSIT_REFUND_TAG, 1, n);
    return w;
}

bool HasEntry(CSidechainTreeDB& db, const SidechainWithdrawal& w)
{
    return db.Exists(RawSideKey{UnspentWithdrawalKeyBytes(w)});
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

/** Every key under the index's prefix */
size_t IndexKeys(CSidechainTreeDB& db)
{
    size_t n = 0;
    std::unique_ptr<CDBIterator> pcursor(db.NewIterator());
    for (pcursor->Seek(RawSideKey{std::string(1, DB_SIDECHAIN_UNSPENT_WITHDRAWAL)}); pcursor->Valid(); pcursor->Next()) {
        std::string strKey;
        pcursor->GetRawKey(strKey);
        if (strKey.empty() || strKey[0] != DB_SIDECHAIN_UNSPENT_WITHDRAWAL)
            break;
        n++;
    }
    return n;
}

/** The block's objects (vObject) for new rows */
std::vector<std::pair<uint256, const SidechainObj*>> Objects(const std::vector<const SidechainWithdrawal*>& v)
{
    std::vector<std::pair<uint256, const SidechainObj*>> vObject;
    for (const SidechainWithdrawal* p : v)
        vObject.emplace_back(p->GetID(), p);
    return vObject;
}

template <typename Fn>
bool DamagedIn(Fn fn)
{
    DamageScope scope(DamagePath::Block);
    fn();
    return scope.Damaged();
}

std::vector<uint256> IDs(const std::vector<SidechainWithdrawal>& vw)
{
    std::vector<uint256> v;
    for (const SidechainWithdrawal& w : vw)
        v.push_back(w.GetID());
    return v;
}

} // namespace

BOOST_AUTO_TEST_CASE(index_follows_every_writer_and_both_directions_of_a_disconnect)
{
    sidechain_test::RegtestFamilyScope family;
    CSidechainTreeDB db(1 << 20, true /* fMemory */, true /* fWipe */);
    const uint256 b0 = uint256S("b0"), b1 = uint256S("b1"), b2 = uint256S("b2"), b3 = uint256S("b3");
    BOOST_REQUIRE(SideDBTestAccess::WriteBestBlock(db, b0));

    // Block 1 creates three rows, one of each class: all entries appear (new rows, StageBlockEffects' object loop)
    const SidechainWithdrawal w1 = Row(1), w2 = UserRow(2, 5000), w3 = RefundRow(3);
    BOOST_REQUIRE(SideDBTestAccess::WriteBlockEffects(db, {}, {}, Objects({&w1, &w2, &w3}), b1));
    BOOST_CHECK(HasEntry(db, w1) && HasEntry(db, w2) && HasEntry(db, w3));
    BOOST_CHECK(UnspentByIndex(db) == UnspentByRows(db));
    BOOST_CHECK_EQUAL(UnspentByIndex(db).size(), 3u);

    // Block 2 spends w1 (a status update, vWithdrawalUpdate): its entry goes
    SidechainWithdrawal w1Spent = w1;
    w1Spent.status = WITHDRAWAL_SPENT;
    BOOST_REQUIRE(SideDBTestAccess::WriteBlockEffects(db, {w1Spent}, {}, {}, b2));
    BOOST_CHECK(!HasEntry(db, w1) && HasEntry(db, w2));
    BOOST_CHECK(UnspentByIndex(db) == UnspentByRows(db));

    // Block 3 puts w2 and w3 in a bundle (a bundle mark, vBundleMark): their entries go
    SidechainWithdrawalBundle bundle;
    bundle.nSidechain = THIS_SIDECHAIN;
    bundle.vWithdrawalID = {w3.GetID(), w2.GetID()};
    bundle.status = WITHDRAWAL_BUNDLE_CREATED;
    BOOST_REQUIRE(SideDBTestAccess::WriteBlockEffects(db, {}, {bundle}, {}, b3));
    BOOST_CHECK(!HasEntry(db, w2) && !HasEntry(db, w3));
    BOOST_CHECK(UnspentByIndex(db).empty() && UnspentByRows(db).empty());
    BOOST_CHECK_EQUAL(IndexKeys(db), 0u);

    // Disconnects: block 3's restore brings w2's and w3's entries back, block 2's brings w1's back, block 1's removes
    // all (the rows go, so the entries go)
    std::string strError;
    BOOST_REQUIRE(RestoreSideDBBlockUndo(db, b3, b2, strError));
    BOOST_CHECK(HasEntry(db, w2) && HasEntry(db, w3) && !HasEntry(db, w1));
    BOOST_REQUIRE(RestoreSideDBBlockUndo(db, b2, b1, strError));
    BOOST_CHECK(HasEntry(db, w1) && HasEntry(db, w2) && HasEntry(db, w3));
    BOOST_CHECK(UnspentByIndex(db) == UnspentByRows(db));
    BOOST_REQUIRE(RestoreSideDBBlockUndo(db, b1, b0, strError));
    BOOST_CHECK(UnspentByRows(db).empty() && UnspentByIndex(db).empty());
    BOOST_CHECK_EQUAL(IndexKeys(db), 0u);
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
    BOOST_CHECK(!HasEntry(db, w1));
    bundle.status = WITHDRAWAL_BUNDLE_FAILED;
    BOOST_REQUIRE(SideDBTestAccess::WriteBlockEffects(db, {}, {bundle}, {}, b3));
    BOOST_CHECK(HasEntry(db, w1));
    BOOST_CHECK(UnspentByIndex(db) == UnspentByRows(db));
    // Paid: gone again (the paid mark's status)
    bundle.status = WITHDRAWAL_BUNDLE_SPENT;
    BOOST_REQUIRE(SideDBTestAccess::WriteBlockEffects(db, {}, {bundle}, {}, uint256S("c4")));
    BOOST_CHECK(!HasEntry(db, w1));
    BOOST_CHECK(UnspentByIndex(db).empty() && UnspentByRows(db).empty());
}

BOOST_AUTO_TEST_CASE(each_class_reads_in_its_order)
{
    // Refunds first in, first out; user withdrawals by fee (highest first), then id; refused rows by id
    sidechain_test::RegtestFamilyScope family;
    CSidechainTreeDB db(1 << 20, true, true);
    std::vector<SidechainWithdrawal> vRow;
    for (int n = 1; n <= 30; n++)
        vRow.push_back(n % 3 == 0 ? RefundRow(31 - n) : n % 3 == 1 ? UserRow(n, 1000 + (n % 4) * 700) : Row(n));
    BOOST_REQUIRE(SideDBTestAccess::WriteWithdrawalUpdate(db, vRow));
    std::vector<SidechainWithdrawal> vRefund, vUser, vRefused;
    for (const SidechainWithdrawal& w : vRow)
        (IsDepositRefund(w) ? vRefund : WithdrawalPayoutRefused(w) ? vRefused : vUser).push_back(w);
    std::sort(vRefund.begin(), vRefund.end(), [](const SidechainWithdrawal& a, const SidechainWithdrawal& b) {
        return a.strRefundDestination < b.strRefundDestination;
    });
    SortWithdrawalByFee(vUser);
    SortWithdrawalByFee(vRefused);   // one fee: id order
    const auto fnClass = [&](unsigned char nClass) {
        std::vector<uint256> v;
        db.ForEachUnspentWithdrawal(nClass, [&](const SidechainWithdrawal& w) {
            v.push_back(w.GetID());
            return true;
        });
        return v;
    };
    BOOST_CHECK(fnClass(UNSPENT_CLASS_REFUND) == IDs(vRefund));
    BOOST_CHECK(fnClass(UNSPENT_CLASS_USER) == IDs(vUser));
    BOOST_CHECK(fnClass(UNSPENT_CLASS_REFUSED) == IDs(vRefused));
    BOOST_CHECK_EQUAL(db.CountWaitingRefunds(1000), vRefund.size());
    BOOST_CHECK_EQUAL(db.CountWaitingRefunds(4), 4u);
    // Passed-over keys aren't read
    const uint64_t nBefore = UnspentWithdrawalRowsRead();
    std::vector<uint256> vTail;
    db.ForEachUnspentWithdrawal(UNSPENT_CLASS_REFUND, [&](const SidechainWithdrawal& w) {
        vTail.push_back(w.GetID());
        return true;
    }, 7);
    BOOST_CHECK_EQUAL(UnspentWithdrawalRowsRead() - nBefore, vRefund.size() - 7);
    const std::vector<uint256> vAll = IDs(vRefund);
    BOOST_CHECK(vTail == std::vector<uint256>(vAll.begin() + 7, vAll.end()));
}

BOOST_AUTO_TEST_CASE(a_key_whose_row_is_missing_or_differs_is_damage)
{
    // Security's condition 3, and R2 (12-30): never read as a default row, never skipped
    sidechain_test::RegtestFamilyScope family;
    const SidechainWithdrawal w1 = UserRow(1, 2000);
    {   // no row
        CSidechainTreeDB db(1 << 20, true, true);
        BOOST_REQUIRE(SideDBTestAccess::Write(db, RawSideKey{UnspentWithdrawalKeyBytes(w1)}, (uint8_t)1));
        BOOST_CHECK(DamagedIn([&] { BOOST_CHECK(db.GetUnspentWithdrawals().empty()); }));
    }
    {   // a spent row
        CSidechainTreeDB db(1 << 20, true, true);
        SidechainWithdrawal w = w1;
        w.status = WITHDRAWAL_SPENT;
        BOOST_REQUIRE(SideDBTestAccess::Write(db, std::make_pair(DB_SIDECHAIN_WITHDRAWAL_OP, w.GetID()), w));
        BOOST_REQUIRE(SideDBTestAccess::Write(db, RawSideKey{UnspentWithdrawalKeyBytes(w1)}, (uint8_t)1));
        BOOST_CHECK(DamagedIn([&] { BOOST_CHECK(db.GetUnspentWithdrawals().empty()); }));
    }
    {   // the row keys elsewhere (its fee's place isn't this key's)
        CSidechainTreeDB db(1 << 20, true, true);
        BOOST_REQUIRE(SideDBTestAccess::Write(db, std::make_pair(DB_SIDECHAIN_WITHDRAWAL_OP, w1.GetID()), w1));
        std::string strKey = UnspentWithdrawalKeyBytes(w1);
        strKey[9] ^= 1;   // the fee's last byte
        BOOST_REQUIRE(SideDBTestAccess::Write(db, RawSideKey{strKey}, (uint8_t)1));
        BOOST_CHECK(DamagedIn([&] { BOOST_CHECK(db.GetUnspentWithdrawals().empty()); }));
    }
    {   // a key of the layout before the classes ('X' and the id), whose id's first byte puts it among the user keys
        CSidechainTreeDB db(1 << 20, true, true);
        BOOST_REQUIRE(SideDBTestAccess::Write(db, std::make_pair(DB_SIDECHAIN_WITHDRAWAL_OP, w1.GetID()), w1));
        uint256 id = w1.GetID();
        *id.begin() = UNSPENT_CLASS_USER;
        BOOST_REQUIRE(SideDBTestAccess::Write(db, std::make_pair(DB_SIDECHAIN_UNSPENT_WITHDRAWAL, id), (uint8_t)1));
        BOOST_CHECK(DamagedIn([&] { BOOST_CHECK(db.GetUnspentWithdrawals().empty()); }));
        BOOST_CHECK(DamagedIn([&] { BOOST_CHECK_EQUAL(db.CountUnspentWithdrawalKeys(UNSPENT_CLASS_USER, 10), 0u); }));
    }
    {   // a well-formed key of a row that is there and unspent: no damage
        CSidechainTreeDB db(1 << 20, true, true);
        BOOST_REQUIRE(SideDBTestAccess::WriteWithdrawalUpdate(db, {w1}));
        BOOST_CHECK(!DamagedIn([&] { BOOST_CHECK_EQUAL(db.GetUnspentWithdrawals().size(), 1u); }));
    }
}

BOOST_AUTO_TEST_CASE(startup_check_builds_and_repairs_the_index)
{
    // Security's condition 6: rows with no entries, drift both ways, keys of no class or of another layout
    sidechain_test::RegtestFamilyScope family;
    CSidechainTreeDB db(1 << 20, true, true);
    std::vector<SidechainWithdrawal> vRow;
    for (int n = 1; n <= 9; n++) {
        SidechainWithdrawal w = n <= 3 ? Row(n) : n <= 6 ? UserRow(n, 1000 * n) : RefundRow(n);
        if (n == 4 || n == 7)
            w.status = WITHDRAWAL_IN_BUNDLE;
        if (n == 5)
            w.status = WITHDRAWAL_SPENT;
        vRow.push_back(w);
        BOOST_REQUIRE(SideDBTestAccess::Write(db, std::make_pair(DB_SIDECHAIN_WITHDRAWAL_OP, w.GetID()), w));
    }
    BOOST_CHECK(UnspentByIndex(db).empty());
    BOOST_REQUIRE(db.CheckUnspentWithdrawalIndex());
    BOOST_CHECK(UnspentByIndex(db) == UnspentByRows(db));
    BOOST_CHECK_EQUAL(UnspentByIndex(db).size(), 6u);
    BOOST_CHECK_EQUAL(IndexKeys(db), 6u);

    // Drift both ways (an entry lost, one left for a spent row), a key of the old layout, one of no class: the next
    // start puts it right
    BOOST_REQUIRE(SideDBTestAccess::Erase(db, RawSideKey{UnspentWithdrawalKeyBytes(vRow[0])}));
    BOOST_REQUIRE(SideDBTestAccess::Write(db, RawSideKey{UnspentWithdrawalKeyBytes(vRow[4])}, (uint8_t)1));
    BOOST_REQUIRE(SideDBTestAccess::Write(db, std::make_pair(DB_SIDECHAIN_UNSPENT_WITHDRAWAL, vRow[1].GetID()), (uint8_t)1));
    BOOST_REQUIRE(SideDBTestAccess::Write(db, RawSideKey{std::string{DB_SIDECHAIN_UNSPENT_WITHDRAWAL, 0x07}}, (uint8_t)1));
    BOOST_CHECK(!HasEntry(db, vRow[0]) && IndexKeys(db) == 8u);
    BOOST_REQUIRE(db.CheckUnspentWithdrawalIndex());
    BOOST_CHECK(HasEntry(db, vRow[0]) && !HasEntry(db, vRow[4]));
    BOOST_CHECK_EQUAL(IndexKeys(db), 6u);
    BOOST_CHECK(UnspentByIndex(db) == UnspentByRows(db));
    // A clean index: nothing changes
    BOOST_REQUIRE(db.CheckUnspentWithdrawalIndex());
    BOOST_CHECK_EQUAL(IndexKeys(db), 6u);
}

BOOST_AUTO_TEST_SUITE_END()
