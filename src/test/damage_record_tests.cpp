// Copyright (c) 2026 The FreeBank developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// FR-1 package 1, DAMAGED-RECORD step 3 (readview_damaged.md §3a-2): on a side DB, absent is an answer and a record that
// doesn't decode is damage. The two read primitives (CDBWrapper::ReadRecord, the iterator's GetValue) and the units
// decoder (DecodeUnitsValue) tell the two apart and record the damage in the reader's scope; the must-exist records
// treat absent as damage too. The chain-level cases (a block, a disconnect over damage) are in damage_tests.cpp.
//
// Rows: CR2-28 and its same-root sites, GU1-P1-b (read half), DR-CORE, CR1-27, R5-19 (marker half), HR2-13, D2RV-8.

#include <asset.h>
#include <bill.h>
#include <chain.h>
#include <coins.h>
#include <damage.h>
#include <house.h>
#include <houserate.h>
#include <issued.h>
#include <pool.h>
#include <sidechain.h>
#include <test/sidechain_test_util.h>
#include <test/sidedb_test_access.h>
#include <test/test_bitcoin.h>
#include <txdb.h>
#include <units.h>
#include <validation.h>

#include <functional>

#include <boost/test/unit_test.hpp>

namespace {

/** A value whose bytes are written as they are: a record that doesn't decode. */
struct RawBytes {
    std::string str;
    template <typename Stream>
    void Serialize(Stream& s) const { s.write(str.data(), str.size()); }
};
const RawBytes JUNK{std::string("\x01", 1)};   // too short for any record type (and for a byte vector's length)

/** A units record's stored form (CUnitsView::Put): the value's bytes as a byte vector. */
template <typename T>
UnitsValue UnitsBytes(const T& obj)
{
    CDataStream ss(SER_DISK, CLIENT_VERSION);
    ss << obj;
    return UnitsValue(ss.begin(), ss.end());
}

/** A coin's key in the chainstate, as txdb.cpp's CoinEntry writes it. */
struct CoinKey {
    const COutPoint& out;
    template <typename Stream>
    void Serialize(Stream& s) const
    {
        s << 'C';
        s << out.hash;
        s << VARINT(out.n);
    }
};

struct DamageRecordSetup : public TestingSetup {
    sidechain_test::SideDBScope sideDBs;   // the side DB views on the test's shared root (marked, as init marks it)
};

/** Runs fn in a scope of path and says whether the scope saw damage. */
template <typename Fn>
bool DamagedIn(DamagePath path, Fn fn)
{
    DamageScope scope(path);
    fn();
    return scope.Damaged();
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(damage_record_tests, DamageRecordSetup)

// The point read's three answers; a side DB records Unreadable as damage, Core's DBs don't; Read is false for both.
BOOST_AUTO_TEST_CASE(read_record_absent_found_unreadable)
{
    BOOST_REQUIRE(psidedbroot->IsSideDB());
    BOOST_REQUIRE(phousetree->IsSideDB());
    uint32_t n = 0;
    BOOST_CHECK(DamagedIn(DamagePath::Block, [&] { BOOST_CHECK(phousetree->ReadRecord('K', n) == ReadResult::Absent); }) == false);
    BOOST_REQUIRE(SideDBTestAccess::WriteLastHouseID(*phousetree, 7));
    BOOST_CHECK(DamagedIn(DamagePath::Block, [&] { BOOST_CHECK(phousetree->ReadRecord('K', n) == ReadResult::Found); }) == false);
    BOOST_CHECK_EQUAL(n, 7U);
    BOOST_REQUIRE(SideDBTestAccess::Write(*phousetree, 'K', JUNK));
    BOOST_CHECK(DamagedIn(DamagePath::Block, [&] { BOOST_CHECK(phousetree->ReadRecord('K', n) == ReadResult::Unreadable); }));
    BOOST_CHECK(DamagedIn(DamagePath::Mempool, [&] { BOOST_CHECK(!phousetree->Read('K', n)); }));
    // A Core DB (not marked) answers Unreadable too, but records nothing (its own handling: DR-CORE, CR1-27)
    CDBWrapper core(fs::path("core-db-test"), 1 << 20, true /* fMemory */);
    BOOST_CHECK(!core.IsSideDB());
    BOOST_REQUIRE(core.Write('K', JUNK));
    BOOST_CHECK(!DamagedIn(DamagePath::Block, [&] { BOOST_CHECK(core.ReadRecord('K', n) == ReadResult::Unreadable); }));
}

// RVD-4: every scan in the test list records a row that doesn't decode at the iterator, then skips it as before.
BOOST_AUTO_TEST_CASE(scans_record_an_undecodable_row)
{
    const uint256 id = uint256S("da4a01");
    const uint8_t nSidechain = THIS_SIDECHAIN;
    struct Case {
        const char* pszName;
        std::function<void()> fnDamage;
        std::function<size_t()> fnScan;   // the rows it returned
    };
    const std::vector<Case> vCase = {
        {"GetWithdrawals", [&] { BOOST_REQUIRE(SideDBTestAccess::Write(*psidechaintree, std::make_pair('W', id), JUNK)); },
         [&] { return psidechaintree->GetWithdrawals(nSidechain).size(); }},
        {"GetWithdrawalBundles", [&] { BOOST_REQUIRE(SideDBTestAccess::Write(*psidechaintree, std::make_pair('P', id), JUNK)); },
         [&] { return psidechaintree->GetWithdrawalBundles(nSidechain).size(); }},
        {"GetDeposits", [&] { BOOST_REQUIRE(SideDBTestAccess::Write(*psidechaintree, std::make_pair('D', id), JUNK)); },
         [&] { return psidechaintree->GetDeposits(nSidechain).size(); }},
        {"GetAssets", [&] { BOOST_REQUIRE(SideDBTestAccess::Write(*passettree, std::make_pair('G', id), JUNK)); },
         [&] { return passettree->GetAssets(uint256(), 100).size(); }},
        {"ListTokenKeysets", [&] { BOOST_REQUIRE(SideDBTestAccess::Write(*phousetree, std::make_pair('T', std::make_pair((uint32_t)1, (uint64_t)1)), JUNK)); },
         [&] { return phousetree->ListTokenKeysets(1).size(); }},
        {"ListTokenClaims", [&] { BOOST_REQUIRE(SideDBTestAccess::Write(*phousetree, std::make_pair('L', std::make_pair((uint32_t)1, id)), JUNK)); },
         [&] { return phousetree->ListTokenClaims(1, uint256(), 100).size(); }},
        {"ListHouseMembers", [&] { BOOST_REQUIRE(SideDBTestAccess::Write(*phousetree, std::make_pair('Y', std::make_pair((uint32_t)1, uint160())), JUNK)); },
         [&] { return phousetree->ListHouseMembers(1, uint160(), 100).size(); }},
        {"GetHouses", [&] { BOOST_REQUIRE(SideDBTestAccess::Write(*phousetree, std::make_pair('D', (uint32_t)1), JUNK)); },
         [&] { return phousetree->GetHouses().size(); }},
        {"GetBills", [&] { BOOST_REQUIRE(SideDBTestAccess::Write(*pbilltree, std::make_pair('B', (uint32_t)1), JUNK)); },
         [&] { return pbilltree->GetBills().size(); }},
        {"GetPools", [&] { BOOST_REQUIRE(SideDBTestAccess::Write(*ppooltree, std::make_pair('P', (uint32_t)1), JUNK)); },
         [&] { return ppooltree->GetPools().size(); }},
        {"CUnitsDB::Scan", [&] { BOOST_REQUIRE(SideDBTestAccess::Write(*punitsdb, IssuedFrozenKey(id, 0), JUNK)); },
         [&] { return punitsdb->Scan(UnitsKey(UNITS_ISSUED_FROZEN), UnitsKey(), 100).size(); }},
        {"CUnitsView::Scan", [&] { BOOST_REQUIRE(SideDBTestAccess::Write(*punitsdb, DemandedKey(2, 7), JUNK)); },
         [&] { return CUnitsView(punitsdb.get()).Scan(UnitsKey(UNITS_DEMANDED).U32(2), UnitsKey(), 100).size(); }},
        // The two consensus decoders after a units scan: the vector reads, its payload doesn't decode
        {"HouseVaultRemovedForChecks", [&] { BOOST_REQUIRE(SideDBTestAccess::Write(*punitsdb, HouseVaultRemovedKey(1, 1), UnitsValue{1})); },
         [&] { return HouseVaultRemovedForChecks(ReadView::SoFar, 1).size(); }},
        {"HouseDemandInterestForChecks", [&] { BOOST_REQUIRE(SideDBTestAccess::Write(*punitsdb, DemandedKey(1, 5), UnitsValue{1})); },
         [&] { CHouse h; h.nHouseID = 1; return (size_t)HouseDemandInterestForChecks(ReadView::SoFar, h, 10); }},
    };
    LOCK(cs_main);
    for (const Case& c : vCase) {
        BOOST_CHECK_MESSAGE(!DamagedIn(DamagePath::Block, [&] { c.fnScan(); }), std::string(c.pszName) + ": damage before");
        c.fnDamage();
        size_t nRows = 99;
        BOOST_CHECK_MESSAGE(DamagedIn(DamagePath::Block, [&] { nRows = c.fnScan(); }),
                            std::string(c.pszName) + ": an undecodable row wasn't recorded");
        BOOST_CHECK_MESSAGE(nRows == 0, std::string(c.pszName) + ": the undecodable row was returned");
    }
}

// The must-exist records: absent is damage too. The house partner record beside its house; the last-ID keys once house
// or bill 1 exists (absent before it is the real "no IDs yet"); a withdrawal row the unspent index names.
BOOST_AUTO_TEST_CASE(must_exist_records_absent_is_damage)
{
    LOCK(cs_main);
    uint32_t n = 0;
    // Last IDs: absent before the first record is an answer
    BOOST_CHECK(!DamagedIn(DamagePath::Block, [&] { BOOST_CHECK(!phousetree->GetLastHouseID(n)); }));
    BOOST_CHECK(!DamagedIn(DamagePath::Block, [&] { BOOST_CHECK(!pbilltree->GetLastBillID(n)); }));
    CHouse h;
    h.nHouseID = 1;
    h.houseID = uint256S("a1");
    h.vPartner.Add(HousePartner());
    BOOST_REQUIRE(SideDBTestAccess::WriteHouse(*phousetree, h));
    CBill b;
    b.nBillID = 1;
    b.billID = uint256S("b1");
    BOOST_REQUIRE(SideDBTestAccess::WriteBills(*pbilltree, {b}));
    BOOST_CHECK(DamagedIn(DamagePath::Block, [&] { BOOST_CHECK(!phousetree->GetLastHouseID(n)); }));
    BOOST_CHECK(DamagedIn(DamagePath::Block, [&] { BOOST_CHECK(!pbilltree->GetLastBillID(n)); }));
    BOOST_REQUIRE(SideDBTestAccess::WriteLastHouseID(*phousetree, 1));
    BOOST_REQUIRE(SideDBTestAccess::WriteLastBillID(*pbilltree, 1));
    BOOST_CHECK(!DamagedIn(DamagePath::Block, [&] { BOOST_CHECK(phousetree->GetLastHouseID(n) && n == 1); }));
    BOOST_CHECK(!DamagedIn(DamagePath::Block, [&] { BOOST_CHECK(pbilltree->GetLastBillID(n) && n == 1); }));

    // The partner record: missing is damage, not "no such house" (and so is one that doesn't decode, and a chunk
    // missing from it)
    CHouse hRead;
    BOOST_CHECK(!DamagedIn(DamagePath::Block, [&] { BOOST_CHECK(phousetree->GetHouse(1, hRead)); }));
    std::string strPartners, strWhy;
    BOOST_REQUIRE(ReadSideDBChunks(*phousetree, HouseDB::PartnersRecordKey(1), strPartners, strWhy) == ReadResult::Found);
    BOOST_REQUIRE(SideDBTestAccess::ErasePartners(*phousetree, 1));
    BOOST_CHECK(DamagedIn(DamagePath::Block, [&] { BOOST_CHECK(!phousetree->GetHouse(1, hRead)); }));
    BOOST_REQUIRE(SideDBTestAccess::WritePartnersBytes(*phousetree, 1, "junk"));
    BOOST_CHECK(DamagedIn(DamagePath::Block, [&] { BOOST_CHECK(!phousetree->GetHouse(1, hRead)); }));
    BOOST_REQUIRE(SideDBTestAccess::WritePartnersBytes(*phousetree, 1, strPartners + std::string(SIDEDB_CHUNK_BYTES, 'x')));
    BOOST_REQUIRE(SideDBTestAccess::Erase(*phousetree, RawBytes{SideDBChunkKey(HouseDB::PartnersRecordKey(1), 1)}));
    BOOST_CHECK(DamagedIn(DamagePath::Block, [&] { BOOST_CHECK(!phousetree->GetHouse(1, hRead)); }));
    BOOST_CHECK(!DamagedIn(DamagePath::Block, [&] { BOOST_CHECK(!phousetree->GetHouse(2, hRead)); }));   // a real "no such house"

    // The unspent-withdrawal index names a row that is absent, then one that doesn't decode (a key of the refused class)
    const uint256 id = uint256S("da4a02");
    const RawSideKey keyIndex{std::string{DB_SIDECHAIN_UNSPENT_WITHDRAWAL, (char)UNSPENT_CLASS_REFUSED} +
                              std::string(id.begin(), id.end())};
    BOOST_REQUIRE(SideDBTestAccess::Write(*psidechaintree, keyIndex, (uint8_t)1));
    BOOST_CHECK(DamagedIn(DamagePath::Block, [&] { BOOST_CHECK(psidechaintree->GetUnspentWithdrawals().empty()); }));
    BOOST_REQUIRE(SideDBTestAccess::Write(*psidechaintree, std::make_pair('W', id), JUNK));
    BOOST_CHECK(DamagedIn(DamagePath::Block, [&] { BOOST_CHECK(psidechaintree->GetUnspentWithdrawals().empty()); }));
}

// The two start-up index rebuilds (RVD-3, Startup row): a row that doesn't decode is recorded, and neither rebuilds its
// index around it (before: the row was skipped and its entries erased); init's Startup scope then refuses the start with
// -reindex advice (damage_scope_paths gate).
BOOST_AUTO_TEST_CASE(startup_rebuilds_refuse_around_an_undecodable_row)
{
    const uint256 idW = uint256S("da4a05"), idD = uint256S("da4a06");
    const COutPoint outStale(uint256S("da4a07"), 1);   // an outpoint index entry ('o', txdb.cpp)
    BOOST_REQUIRE(SideDBTestAccess::Write(*psidechaintree, std::make_pair(DB_SIDECHAIN_WITHDRAWAL_OP, idW), JUNK));
    const RawSideKey keyW{std::string{DB_SIDECHAIN_UNSPENT_WITHDRAWAL, (char)UNSPENT_CLASS_REFUSED} +
                          std::string(idW.begin(), idW.end())};
    BOOST_REQUIRE(SideDBTestAccess::Write(*psidechaintree, keyW, (uint8_t)1));
    BOOST_CHECK(DamagedIn(DamagePath::Startup, [&] { BOOST_CHECK(!psidechaintree->CheckUnspentWithdrawalIndex()); }));
    BOOST_CHECK(psidechaintree->Exists(keyW));
    BOOST_REQUIRE(SideDBTestAccess::Write(*psidechaintree, std::make_pair(DB_SIDECHAIN_DEPOSIT_OP, idD), JUNK));
    BOOST_REQUIRE(SideDBTestAccess::Write(*psidechaintree, std::make_pair('o', outStale), idD));
    BOOST_CHECK(DamagedIn(DamagePath::Startup, [&] { BOOST_CHECK(!psidechaintree->BuildDepositOutpointIndex()); }));
    BOOST_CHECK(psidechaintree->HaveDepositOutpoint(outStale));
}

// CR2-28: the shortfall total. Absent is Known(0, 0); one that doesn't decode is Unknown and recorded, and staging a
// block's shortfall over it fails (the block path aborts) instead of restarting the total at 0.
BOOST_AUTO_TEST_CASE(cr2_28_shortfall_total_unreadable_is_unknown)
{
    Readout<std::pair<CAmount, int64_t>> r = Readout<std::pair<CAmount, int64_t>>::Unknown();
    BOOST_CHECK(!DamagedIn(DamagePath::Block, [&] { r = psidechaintree->GetShortfallTotal(); }));
    BOOST_REQUIRE(r.IsKnown());
    BOOST_CHECK(r.Value().first == 0 && r.Value().second == 0);
    BOOST_REQUIRE(SideDBTestAccess::Write(*psidechaintree, 'y', std::make_pair((int64_t)500, (int64_t)2)));
    BOOST_CHECK(!DamagedIn(DamagePath::Block, [&] { r = psidechaintree->GetShortfallTotal(); }));
    BOOST_CHECK(r.IsKnown() && r.Value().first == 500 && r.Value().second == 2);
    BOOST_REQUIRE(SideDBTestAccess::Write(*psidechaintree, 'y', JUNK));
    BOOST_CHECK(DamagedIn(DamagePath::Block, [&] { r = psidechaintree->GetShortfallTotal(); }));
    BOOST_CHECK(!r.IsKnown());
    CSidechainTreeDB::Shortfall sf;
    sf.m6id = uint256S("5f01");
    sf.hashL1Block = uint256S("5f02");
    sf.amount = 1000;
    BOOST_CHECK(DamagedIn(DamagePath::Block, [&] {
        WriteSetBatch batch(*psidechaintree);
        BOOST_CHECK(!psidechaintree->StageBlockEffects(batch, uint256(), uint256(), {}, {}, {}, {sf}, {}));
    }));
}

// D2RV-2's read half: a withdrawal row the pending bundle lists, absent or undecodable, fails the staging with damage
// recorded (before: a plain failure, the node stalled at the parent).
BOOST_AUTO_TEST_CASE(d2rv_2_bundle_rows_must_exist)
{
    SidechainWithdrawalBundle bundle;
    bundle.status = WITHDRAWAL_BUNDLE_FAILED;
    bundle.vWithdrawalID = {uint256S("da4a03")};
    BOOST_CHECK(DamagedIn(DamagePath::Block, [&] {
        WriteSetBatch batch(*psidechaintree);
        BOOST_CHECK(!psidechaintree->StageBlockEffects(batch, uint256(), uint256(), {}, {bundle}, {}, {}, {}));
    }));
    BOOST_REQUIRE(SideDBTestAccess::Write(*psidechaintree, std::make_pair('W', bundle.vWithdrawalID[0]), JUNK));
    BOOST_CHECK(DamagedIn(DamagePath::Block, [&] {
        WriteSetBatch batch(*psidechaintree);
        BOOST_CHECK(!psidechaintree->StageBlockEffects(batch, uint256(), uint256(), {}, {bundle}, {}, {}, {}));
    }));
    SidechainWithdrawal wt;
    BOOST_REQUIRE(SideDBTestAccess::Write(*psidechaintree, std::make_pair('W', bundle.vWithdrawalID[0]), wt));
    BOOST_CHECK(!DamagedIn(DamagePath::Block, [&] {
        WriteSetBatch batch(*psidechaintree);
        BOOST_CHECK(psidechaintree->StageBlockEffects(batch, uint256(), uint256(), {}, {bundle}, {}, {}, {}));
    }));
}

// GU1-P1-b's read half: a truncated units record reads Unreadable (recorded), not absent; Get is false either way.
BOOST_AUTO_TEST_CASE(units_get_record_tells_unreadable_from_absent)
{
    CUnitsView view(punitsdb.get());
    uint64_t n = 0;
    BOOST_CHECK(!DamagedIn(DamagePath::Block, [&] { BOOST_CHECK(view.GetRecord(IssuedFrozenKey(uint256S("01"), 0), n) == ReadResult::Absent); }));
    BOOST_REQUIRE(SideDBTestAccess::Write(*punitsdb, IssuedFrozenKey(uint256S("01"), 0), UnitsValue{1, 2, 3}));   // 3 of 8 bytes
    BOOST_CHECK(DamagedIn(DamagePath::Block, [&] { BOOST_CHECK(view.GetRecord(IssuedFrozenKey(uint256S("01"), 0), n) == ReadResult::Unreadable); }));
    BOOST_CHECK(DamagedIn(DamagePath::Block, [&] { BOOST_CHECK(!view.Get(IssuedFrozenKey(uint256S("01"), 0), n)); }));
    BOOST_REQUIRE(SideDBTestAccess::Write(*punitsdb, IssuedFrozenKey(uint256S("01"), 0), JUNK));   // not even a vector
    BOOST_CHECK(DamagedIn(DamagePath::Block, [&] { BOOST_CHECK(view.GetRecord(IssuedFrozenKey(uint256S("01"), 0), n) == ReadResult::Unreadable); }));
    BOOST_REQUIRE(SideDBTestAccess::Write(*punitsdb, IssuedFrozenKey(uint256S("01"), 0), UnitsBytes((uint64_t)9)));
    BOOST_CHECK(!DamagedIn(DamagePath::Block, [&] { BOOST_CHECK(view.GetRecord(IssuedFrozenKey(uint256S("01"), 0), n) == ReadResult::Found); }));
    BOOST_CHECK_EQUAL(n, 9U);
}

// R5-19's marker half (security's D1 review): the units marker that doesn't decode, with 'c' missing. In step 1 it read
// as no marker, so the clock restarted silently; now the marker read is recorded and the chain clock reads Unknown.
BOOST_AUTO_TEST_CASE(units_marker_undecodable_c_missing_is_unknown)
{
    CUnitsView view(punitsdb.get());
    BOOST_REQUIRE(SideDBTestAccess::Write(*punitsdb, UnitsKey(UNITS_BEST_BLOCK), JUNK));
    BOOST_REQUIRE(!view.Have(ChainClockKey()));
    bool fKnown = true;
    BOOST_CHECK(DamagedIn(DamagePath::Block, [&] {
        BOOST_CHECK(view.DBHasConnected());
        fKnown = ChainClockAt(view).IsKnown();
    }));
    BOOST_CHECK(!fKnown);
    // Control: no marker at all is the real "no block yet"
    BOOST_REQUIRE(SideDBTestAccess::Erase(*punitsdb, UnitsKey(UNITS_BEST_BLOCK)));
    BOOST_CHECK(!DamagedIn(DamagePath::Block, [&] {
        BOOST_CHECK(!view.DBHasConnected());
        fKnown = ChainClockAt(view).IsKnown();
    }));
    BOOST_CHECK(fKnown);
}

// DR-CORE: a coin that doesn't decode throws (CCoinsViewErrorCatcher stops the node) instead of reading "spent", which
// would refuse a valid block as spending a missing input, mark it failed and ban its relayer.
BOOST_AUTO_TEST_CASE(dr_core_undecodable_coin_throws)
{
    const COutPoint out(uint256S("c0c0"), 1);
    {
        CCoinsViewDB db(1 << 20, false /* on disk: the test's datadir */, true /* wipe */);
        CCoinsViewCache cache(&db);
        cache.AddCoin(out, Coin(CTxOut(1000, CScript() << OP_TRUE), 1, false, false, false, uint256()), false);
        cache.SetBestBlock(uint256S("b1"));
        BOOST_REQUIRE(cache.Flush());
        Coin coin;
        BOOST_CHECK(db.GetCoin(out, coin));
        BOOST_CHECK(!db.GetCoin(COutPoint(uint256S("c0c1"), 0), coin));   // absent: a real "spent"
    }
    {
        // The coin's value overwritten with bytes that don't decode (the same obfuscation key: the DB keeps it)
        CDBWrapper raw(GetDataDir() / "chainstate", 1 << 20, false, false, true);
        BOOST_REQUIRE(raw.Write(CoinKey{out}, JUNK));
    }
    CCoinsViewDB db(1 << 20, false, false);
    Coin coin;
    BOOST_CHECK_THROW(db.GetCoin(out, coin), dbwrapper_error);
    CCoinsViewCache cache(&db);
    BOOST_CHECK_THROW(cache.AccessCoin(out), dbwrapper_error);
}

// CR1-27: a block index entry whose header fields don't hash to its key refuses the load (the start); an intact one
// loads.
BOOST_AUTO_TEST_CASE(cr1_27_index_entry_must_hash_to_its_key)
{
    CBlockHeader header;
    header.nVersion = 1;
    header.nTime = 1234;
    header.hashMerkleRoot = uint256S("3e");
    uint256 hash = header.GetHash();
    CBlockIndex index(header);
    index.phashBlock = &hash;
    index.nHeight = 1;
    auto fnInsert = [](const uint256& h, const uint256&) {
        static std::map<uint256, std::unique_ptr<CBlockIndex>> mapIndex;
        std::unique_ptr<CBlockIndex>& p = mapIndex[h];
        if (!p)
            p.reset(new CBlockIndex());
        return p.get();
    };
    {
        CBlockTreeDB db(1 << 20, true /* fMemory */);
        BOOST_REQUIRE(db.WriteBatchSync({}, 0, {&index}));
        BOOST_CHECK(db.LoadBlockIndexGuts(Params().GetConsensus(), fnInsert));
    }
    uint256 hashWrong = uint256S("bad");
    index.phashBlock = &hashWrong;   // stored under a key its fields don't hash to
    CBlockTreeDB db(1 << 20, true /* fMemory */);
    BOOST_REQUIRE(db.WriteBatchSync({}, 0, {&index}));
    BOOST_CHECK(!db.LoadBlockIndexGuts(Params().GetConsensus(), fnInsert));
}

// HR2-13: a house read into an object that holds staged list changes comes back with none (they belong to the object,
// never to the stored record).
BOOST_AUTO_TEST_CASE(hr2_13_house_read_clears_staged_lists)
{
    CHouse h;
    h.nHouseID = 1;
    h.houseID = uint256S("a2");
    h.vPartner.Add(HousePartner());
    BOOST_REQUIRE(SideDBTestAccess::WriteHouse(*phousetree, h));
    CHouse hRead;
    hRead.escrowList[HOUSE_ESCROW_LIST_CHANGE].setAdded.insert(COutPoint(uint256S("5a"), 0));
    hRead.escrowList[HOUSE_ESCROW_LIST_RESERVE].setRemoved.insert(COutPoint(uint256S("5b"), 0));
    BOOST_REQUIRE(phousetree->GetHouse(1, hRead));
    for (const HouseEscrowList& list : hRead.escrowList) {
        BOOST_CHECK(list.setAdded.empty());
        BOOST_CHECK(list.setRemoved.empty());
    }
    // The decoded-record cache path too (the second read is from the cache)
    CHouse hCached;
    hCached.escrowList[HOUSE_ESCROW_LIST_CHANGE].setAdded.insert(COutPoint(uint256S("5c"), 0));
    BOOST_REQUIRE(phousetree->GetHouse(1, hCached));
    BOOST_CHECK(hCached.escrowList[HOUSE_ESCROW_LIST_CHANGE].setAdded.empty());
}

// FR-1 BAN S2b on DAMAGED: the noclock sites' clock read (GetChainClockForRefusal; ChainClockForRefusal in a view).
// Once the units DB has connected a block past genesis a missing 'c' is damage, recorded as ChainClockAt records it,
// so the path's scope voids the "-noclock" refusal (the block path aborts, ATMP gives bad-clock-record-missing at 0).
// Before the first block the miss is the plain refusal: nothing recorded. A clock that is there reads as before, and
// GetChainClock itself (the display and wallet readers) still records nothing.
BOOST_AUTO_TEST_CASE(rulea_s2b_noclock_miss_after_the_first_block_is_damage)
{
    LOCK(cs_main);   // ChainClockForRefusal reads through ReadViewScope, which asserts cs_main (D4-S1)
    CUnitsView view(punitsdb.get());
    BOOST_REQUIRE(!view.Have(ChainClockKey()));
    CChainClock clock;
    // No block yet (no marker): the plain refusal
    SideDBTestAccess::Erase(*punitsdb, UnitsKey(UNITS_BEST_BLOCK));
    BOOST_CHECK(!DamagedIn(DamagePath::Block, [&] {
        BOOST_CHECK(!view.DBHasConnected());
        BOOST_CHECK(!GetChainClockForRefusal(view, clock));
    }));
    BOOST_CHECK(!DamagedIn(DamagePath::Mempool, [&] { BOOST_CHECK(!ChainClockForRefusal(ReadView::SoFar, clock)); }));
    // A block past genesis connected, 'c' missing: damage, on every path the noclock sites run on
    BOOST_REQUIRE(sidedb_test::WriteUnitsChanges(*punitsdb, {}, {}, uint256S("b10c")));
    for (const DamagePath path : {DamagePath::Block, DamagePath::Mempool, DamagePath::Sweep}) {
        BOOST_CHECK(DamagedIn(path, [&] {
            BOOST_CHECK(view.DBHasConnected());
            BOOST_CHECK(!GetChainClockForRefusal(view, clock));
        }));
        BOOST_CHECK(DamagedIn(path, [&] { BOOST_CHECK(!ChainClockForRefusal(ReadView::SoFar, clock)); }));
        BOOST_CHECK(!DamagedIn(path, [&] { BOOST_CHECK(!GetChainClock(view, clock)); }));   // the plain read: as before
    }
    // The clock there: read, nothing recorded
    CChainClock c;
    c.nHeight = 5;
    c.nMonoTime = 1700000000;
    c.nActiveTime = 1200;
    BOOST_REQUIRE(SideDBTestAccess::Write(*punitsdb, ChainClockKey(), UnitsBytes(c)));
    BOOST_CHECK(!DamagedIn(DamagePath::Block, [&] { BOOST_CHECK(GetChainClockForRefusal(view, clock)); }));
    BOOST_CHECK_EQUAL(clock.nHeight, 5U);
    BOOST_CHECK_EQUAL(clock.nActiveTime, 1200);
    clock = CChainClock();
    BOOST_CHECK(!DamagedIn(DamagePath::Mempool, [&] { BOOST_CHECK(ChainClockForRefusal(ReadView::SoFar, clock)); }));
    BOOST_CHECK_EQUAL(clock.nMonoTime, 1700000000);
}

BOOST_AUTO_TEST_SUITE_END()
