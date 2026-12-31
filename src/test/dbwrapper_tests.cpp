// Copyright (c) 2012-2017 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <dbwrapper.h>
#include <crypto/sha256.h>
#include <uint256.h>
#include <random.h>
#include <test/test_bitcoin.h>
#include <test/sidechain_test_util.h>
#include <test/sidedb_test_access.h>
#include <txdb.h>
#include <validation.h>

#include <functional>

#include <boost/test/unit_test.hpp>

// Test if a string consists entirely of null characters
bool is_null_key(const std::vector<unsigned char>& key) {
    bool isnull = true;

    for (unsigned int i = 0; i < key.size(); i++)
        isnull &= (key[i] == '\x00');

    return isnull;
}
 
BOOST_FIXTURE_TEST_SUITE(dbwrapper_tests, BasicTestingSetup)
                       
BOOST_AUTO_TEST_CASE(dbwrapper)
{
    // Perform tests both obfuscated and non-obfuscated.
    for (bool obfuscate : {false, true}) {
        fs::path ph = fs::temp_directory_path() / fs::unique_path();
        CDBWrapper dbw(ph, (1 << 20), true, false, obfuscate);
        char key = 'k';
        uint256 in = InsecureRand256();
        uint256 res;

        // Ensure that we're doing real obfuscation when obfuscate=true
        BOOST_CHECK(obfuscate != is_null_key(dbwrapper_private::GetObfuscateKey(dbw)));

        BOOST_CHECK(dbw.Write(key, in));
        BOOST_CHECK(dbw.Read(key, res));
        BOOST_CHECK_EQUAL(res.ToString(), in.ToString());
    }
}

// Test batch operations
BOOST_AUTO_TEST_CASE(dbwrapper_batch)
{
    // Perform tests both obfuscated and non-obfuscated.
    for (bool obfuscate : {false, true}) {
        fs::path ph = fs::temp_directory_path() / fs::unique_path();
        CDBWrapper dbw(ph, (1 << 20), true, false, obfuscate);

        char key = 'i';
        uint256 in = InsecureRand256();
        char key2 = 'j';
        uint256 in2 = InsecureRand256();
        char key3 = 'k';
        uint256 in3 = InsecureRand256();

        uint256 res;
        CDBBatch batch(dbw);

        batch.Write(key, in);
        batch.Write(key2, in2);
        batch.Write(key3, in3);

        // Remove key3 before it's even been written
        batch.Erase(key3);

        dbw.WriteBatch(batch);

        BOOST_CHECK(dbw.Read(key, res));
        BOOST_CHECK_EQUAL(res.ToString(), in.ToString());
        BOOST_CHECK(dbw.Read(key2, res));
        BOOST_CHECK_EQUAL(res.ToString(), in2.ToString());

        // key3 should've never been written
        BOOST_CHECK(dbw.Read(key3, res) == false);
    }
}

BOOST_AUTO_TEST_CASE(dbwrapper_iterator)
{
    // Perform tests both obfuscated and non-obfuscated.
    for (bool obfuscate : {false, true}) {
        fs::path ph = fs::temp_directory_path() / fs::unique_path();
        CDBWrapper dbw(ph, (1 << 20), true, false, obfuscate);

        // The two keys are intentionally chosen for ordering
        char key = 'j';
        uint256 in = InsecureRand256();
        BOOST_CHECK(dbw.Write(key, in));
        char key2 = 'k';
        uint256 in2 = InsecureRand256();
        BOOST_CHECK(dbw.Write(key2, in2));

        std::unique_ptr<CDBIterator> it(const_cast<CDBWrapper&>(dbw).NewIterator());

        // Be sure to seek past the obfuscation key (if it exists)
        it->Seek(key);

        char key_res;
        uint256 val_res;

        it->GetKey(key_res);
        it->GetValue(val_res);
        BOOST_CHECK_EQUAL(key_res, key);
        BOOST_CHECK_EQUAL(val_res.ToString(), in.ToString());

        it->Next();

        it->GetKey(key_res);
        it->GetValue(val_res);
        BOOST_CHECK_EQUAL(key_res, key2);
        BOOST_CHECK_EQUAL(val_res.ToString(), in2.ToString());

        it->Next();
        BOOST_CHECK_EQUAL(it->Valid(), false);
    }
}

// Test that we do not obfuscation if there is existing data.
BOOST_AUTO_TEST_CASE(existing_data_no_obfuscate)
{
    // We're going to share this fs::path between two wrappers
    fs::path ph = fs::temp_directory_path() / fs::unique_path();
    create_directories(ph);

    // Set up a non-obfuscated wrapper to write some initial data.
    std::unique_ptr<CDBWrapper> dbw = MakeUnique<CDBWrapper>(ph, (1 << 10), false, false, false);
    char key = 'k';
    uint256 in = InsecureRand256();
    uint256 res;

    BOOST_CHECK(dbw->Write(key, in));
    BOOST_CHECK(dbw->Read(key, res));
    BOOST_CHECK_EQUAL(res.ToString(), in.ToString());

    // Call the destructor to free leveldb LOCK
    dbw.reset();

    // Now, set up another wrapper that wants to obfuscate the same directory
    CDBWrapper odbw(ph, (1 << 10), false, false, true);

    // Check that the key/val we wrote with unobfuscated wrapper exists and 
    // is readable.
    uint256 res2;
    BOOST_CHECK(odbw.Read(key, res2));
    BOOST_CHECK_EQUAL(res2.ToString(), in.ToString());

    BOOST_CHECK(!odbw.IsEmpty()); // There should be existing data
    BOOST_CHECK(is_null_key(dbwrapper_private::GetObfuscateKey(odbw))); // The key should be an empty string

    uint256 in2 = InsecureRand256();
    uint256 res3;
 
    // Check that we can write successfully
    BOOST_CHECK(odbw.Write(key, in2));
    BOOST_CHECK(odbw.Read(key, res3));
    BOOST_CHECK_EQUAL(res3.ToString(), in2.ToString());
}
                        
// Ensure that we start obfuscating during a reindex.
BOOST_AUTO_TEST_CASE(existing_data_reindex)
{
    // We're going to share this fs::path between two wrappers
    fs::path ph = fs::temp_directory_path() / fs::unique_path();
    create_directories(ph);

    // Set up a non-obfuscated wrapper to write some initial data.
    std::unique_ptr<CDBWrapper> dbw = MakeUnique<CDBWrapper>(ph, (1 << 10), false, false, false);
    char key = 'k';
    uint256 in = InsecureRand256();
    uint256 res;

    BOOST_CHECK(dbw->Write(key, in));
    BOOST_CHECK(dbw->Read(key, res));
    BOOST_CHECK_EQUAL(res.ToString(), in.ToString());

    // Call the destructor to free leveldb LOCK
    dbw.reset();

    // Simulate a -reindex by wiping the existing data store
    CDBWrapper odbw(ph, (1 << 10), false, true, true);

    // Check that the key/val we wrote with unobfuscated wrapper doesn't exist
    uint256 res2;
    BOOST_CHECK(!odbw.Read(key, res2));
    BOOST_CHECK(!is_null_key(dbwrapper_private::GetObfuscateKey(odbw)));

    uint256 in2 = InsecureRand256();
    uint256 res3;
 
    // Check that we can write successfully
    BOOST_CHECK(odbw.Write(key, in2));
    BOOST_CHECK(odbw.Read(key, res3));
    BOOST_CHECK_EQUAL(res3.ToString(), in2.ToString());
}

BOOST_AUTO_TEST_CASE(iterator_ordering)
{
    fs::path ph = fs::temp_directory_path() / fs::unique_path();
    CDBWrapper dbw(ph, (1 << 20), true, false, false);
    for (int x=0x00; x<256; ++x) {
        uint8_t key = x;
        uint32_t value = x*x;
        if (!(x & 1)) BOOST_CHECK(dbw.Write(key, value));
    }

    // Check that creating an iterator creates a snapshot
    std::unique_ptr<CDBIterator> it(const_cast<CDBWrapper&>(dbw).NewIterator());

    for (int x=0x00; x<256; ++x) {
        uint8_t key = x;
        uint32_t value = x*x;
        if (x & 1) BOOST_CHECK(dbw.Write(key, value));
    }

    for (int seek_start : {0x00, 0x80}) {
        it->Seek((uint8_t)seek_start);
        for (int x=seek_start; x<255; ++x) {
            uint8_t key;
            uint32_t value;
            BOOST_CHECK(it->Valid());
            if (!it->Valid()) // Avoid spurious errors about invalid iterator's key and value in case of failure
                break;
            BOOST_CHECK(it->GetKey(key));
            if (x & 1) {
                BOOST_CHECK_EQUAL(key, x + 1);
                continue;
            }
            BOOST_CHECK(it->GetValue(value));
            BOOST_CHECK_EQUAL(key, x);
            BOOST_CHECK_EQUAL(value, x*x);
            it->Next();
        }
        BOOST_CHECK(!it->Valid());
    }
}

struct StringContentsSerializer {
    // Used to make two serialized objects the same while letting them have a different lengths
    // This is a terrible idea
    std::string str;
    StringContentsSerializer() {}
    explicit StringContentsSerializer(const std::string& inp) : str(inp) {}

    StringContentsSerializer& operator+=(const std::string& s) {
        str += s;
        return *this;
    }
    StringContentsSerializer& operator+=(const StringContentsSerializer& s) { return *this += s.str; }

    ADD_SERIALIZE_METHODS;

    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        if (ser_action.ForRead()) {
            str.clear();
            char c = 0;
            while (true) {
                try {
                    READWRITE(c);
                    str.push_back(c);
                } catch (const std::ios_base::failure& e) {
                    break;
                }
            }
        } else {
            for (size_t i = 0; i < str.size(); i++)
                READWRITE(str[i]);
        }
    }
};

BOOST_AUTO_TEST_CASE(iterator_string_ordering)
{
    char buf[10];

    fs::path ph = fs::temp_directory_path() / fs::unique_path();
    CDBWrapper dbw(ph, (1 << 20), true, false, false);
    for (int x=0x00; x<10; ++x) {
        for (int y = 0; y < 10; y++) {
            snprintf(buf, sizeof(buf), "%d", x);
            StringContentsSerializer key(buf);
            for (int z = 0; z < y; z++)
                key += key;
            uint32_t value = x*x;
            BOOST_CHECK(dbw.Write(key, value));
        }
    }

    std::unique_ptr<CDBIterator> it(const_cast<CDBWrapper&>(dbw).NewIterator());
    for (int seek_start : {0, 5}) {
        snprintf(buf, sizeof(buf), "%d", seek_start);
        StringContentsSerializer seek_key(buf);
        it->Seek(seek_key);
        for (int x=seek_start; x<10; ++x) {
            for (int y = 0; y < 10; y++) {
                snprintf(buf, sizeof(buf), "%d", x);
                std::string exp_key(buf);
                for (int z = 0; z < y; z++)
                    exp_key += exp_key;
                StringContentsSerializer key;
                uint32_t value;
                BOOST_CHECK(it->Valid());
                if (!it->Valid()) // Avoid spurious errors about invalid iterator's key and value in case of failure
                    break;
                BOOST_CHECK(it->GetKey(key));
                BOOST_CHECK(it->GetValue(value));
                BOOST_CHECK_EQUAL(key.str, exp_key);
                BOOST_CHECK_EQUAL(value, x*x);
                it->Next();
            }
        }
        BOOST_CHECK(!it->Valid());
    }
}



/** RF-1 (getsidedbhashes lastid_by_meaning): HashAllRecords' pSkipRecord leaves out the bill or house last-id record
 *  only while it holds 0, so a DB holding that record hashes like one without it. A last id of any other value, and a
 *  record of another key holding the same bytes, still count. TestingSetup: the DBs' paths need a test datadir. */
BOOST_FIXTURE_TEST_CASE(sidedb_lastid_by_meaning, TestingSetup)
{
    // The raw record a batch writes: the one-byte key, the value a uint32 0 (little-endian).
    BOOST_CHECK(BillDB::LastIdZeroRecord() == std::make_pair(std::string("J"), std::string(4, '\0')));
    BOOST_CHECK(HouseDB::LastIdZeroRecord() == std::make_pair(std::string("K"), std::string(4, '\0')));

    const auto check = [](CDBWrapper& db, const std::pair<std::string, std::string>& zero,
                          const std::function<bool(uint32_t)>& fnWriteLastID) {
        // Another key holding the same value bytes: never left out.
        BOOST_CHECK(db.Write('Q', uint32_t(0)));
        size_t n0 = 0, n = 0, nMeaning = 0;
        const uint256 h0 = db.HashAllRecords(n0);
        BOOST_CHECK(db.HashAllRecords(nMeaning, &zero) == h0);   // no last-id record: the option changes nothing
        BOOST_CHECK_EQUAL(nMeaning, n0);
        BOOST_CHECK(fnWriteLastID(0));
        BOOST_CHECK(db.HashAllRecords(n) != h0);                 // byte for byte, the 0 record shows
        BOOST_CHECK_EQUAL(n, n0 + 1);
        BOOST_CHECK(db.HashAllRecords(nMeaning, &zero) == h0);   // by meaning, 0 hashes as no record
        BOOST_CHECK_EQUAL(nMeaning, n0);
        BOOST_CHECK(fnWriteLastID(5));
        const uint256 h5 = db.HashAllRecords(n);
        BOOST_CHECK(h5 != h0);
        BOOST_CHECK(db.HashAllRecords(nMeaning, &zero) == h5);   // any other last id still counts
        BOOST_CHECK_EQUAL(nMeaning, n0 + 1);
    };
    BillDB bills(1 << 20, true /* fMemory */);
    BOOST_CHECK(SideDBTestAccess::WriteBestBlock(bills, uint256S("01")));   // a DB with records, as a node's is before its first ISSUE
    check(bills, BillDB::LastIdZeroRecord(), [&bills](uint32_t nID) { return SideDBTestAccess::WriteLastBillID(bills, nID); });
    HouseDB houses(1 << 20, true /* fMemory */);
    check(houses, HouseDB::LastIdZeroRecord(), [&houses](uint32_t nID) { return SideDBTestAccess::WriteLastHouseID(houses, nID); });
}

/** RF-1: HashSideDBs, the one function getsidedbhashes and -replaylog's FBDBH line both use. With fLastIdByMeaning,
 *  bill and house DBs holding last id 0 give the same house= and bill= hash and count as ones without the record;
 *  without it they differ by that one record. The other DBs are the same either way. */
BOOST_FIXTURE_TEST_CASE(sidedb_hashes_by_meaning, TestingSetup)
{
    sidechain_test::SideDBScope scope;   // in-memory side DBs (TestingSetup creates none)
    const std::vector<SideDBHash> vBytes0 = HashSideDBs(0), vMeaning0 = HashSideDBs(1);
    BOOST_CHECK(SideDBTestAccess::WriteLastBillID(*pbilltree, 0));
    BOOST_CHECK(SideDBTestAccess::WriteLastHouseID(*phousetree, 0));
    const std::vector<SideDBHash> vBytes1 = HashSideDBs(0), vMeaning1 = HashSideDBs(1);
    const std::vector<std::string> vNames{"house", "pool", "bill", "units", "asset", "sidechain"};   // FBDBH's order
    BOOST_REQUIRE_EQUAL(vBytes0.size(), vNames.size());
    BOOST_REQUIRE(vMeaning0.size() == vNames.size() && vBytes1.size() == vNames.size() && vMeaning1.size() == vNames.size());
    for (size_t i = 0; i < vNames.size(); i++) {
        BOOST_CHECK_EQUAL(vBytes0[i].pszName, vNames[i]);
        BOOST_CHECK_EQUAL(vMeaning1[i].pszName, vNames[i]);
        const bool fLastId = vNames[i] == "house" || vNames[i] == "bill";
        BOOST_CHECK(fLastId ? vBytes0[i].fOpen : true);
        // No last-id record: the switch changes nothing.
        BOOST_CHECK(vMeaning0[i].hash == vBytes0[i].hash && vMeaning0[i].nRecords == vBytes0[i].nRecords);
        // By meaning, last id 0 hashes as no record.
        BOOST_CHECK(vMeaning1[i].hash == vBytes0[i].hash && vMeaning1[i].nRecords == vBytes0[i].nRecords);
        if (fLastId) {   // byte for byte, the record shows
            BOOST_CHECK(vBytes1[i].hash != vBytes0[i].hash);
            BOOST_CHECK_EQUAL(vBytes1[i].nRecords, vBytes0[i].nRecords + 1);
        } else {
            BOOST_CHECK(vBytes1[i].hash == vBytes0[i].hash && vBytes1[i].nRecords == vBytes0[i].nRecords);
        }
    }
}

/** RF-3: HashAllRecords' strSkipPrefixes leaves out every record whose raw key starts with one of its bytes, and counts
 *  them; a record of any other key still counts, and so does a change to it. */
BOOST_FIXTURE_TEST_CASE(sidedb_skip_prefixes, TestingSetup)
{
    CDBWrapper db(GetDataDir() / "rf3", 1 << 20, true /* fMemory */);
    BOOST_CHECK(db.Write(std::make_pair('D', uint32_t(1)), uint32_t(7)));
    size_t n0 = 0, n = 0, nSkipped = 99;
    const uint256 h0 = db.HashAllRecords(n0);
    BOOST_CHECK(db.HashAllRecords(n, nullptr, "Nu", &nSkipped) == h0);   // nothing to leave out yet
    BOOST_CHECK_EQUAL(n, n0);
    BOOST_CHECK_EQUAL(nSkipped, 0u);
    BOOST_CHECK(db.Write(std::make_pair('N', uint256S("01")), uint32_t(1)));
    BOOST_CHECK(db.Write(std::make_pair('u', uint256S("02")), uint32_t(2)));
    BOOST_CHECK(db.Write(std::make_pair('u', uint256S("03")), uint32_t(3)));
    BOOST_CHECK(db.HashAllRecords(n) != h0);                                 // byte for byte they show
    BOOST_CHECK_EQUAL(n, n0 + 3);
    BOOST_CHECK(db.HashAllRecords(n, nullptr, "Nu", &nSkipped) == h0);   // left out, and counted
    BOOST_CHECK_EQUAL(n, n0);
    BOOST_CHECK_EQUAL(nSkipped, 3u);
    BOOST_CHECK(db.HashAllRecords(n, nullptr, "u", &nSkipped) != h0);    // 'N' isn't in this set
    BOOST_CHECK_EQUAL(nSkipped, 2u);
    BOOST_CHECK(db.Write(std::make_pair('D', uint32_t(1)), uint32_t(8)));   // another key changes: it shows
    BOOST_CHECK(db.HashAllRecords(n, nullptr, "Nu", &nSkipped) != h0);
    BOOST_CHECK(db.Write(std::make_pair('E', uint32_t(1)), uint32_t(0)));   // and a new one counts
    db.HashAllRecords(n, nullptr, "Nu", &nSkipped);
    BOOST_CHECK_EQUAL(n, n0 + 1);
}

/** RF-3: HashSideDBs' form 2, which getsidedbhashes 2 and -replaylogbymeaning=2 both use. Bookkeeping records (house
 *  'N' and 'u', bill 'u' and 'r', pool 'u', units 'u' since RF-6's GS-C4 prunes it at -sidedbundodepth, and sidechain
 *  'u' since refactor 1 gave it undo records) and the
 *  last-id records at 0 leave every hash and count as before, and each DB reports the prefixes it left out and how many
 *  records they held. Form 1 still shows the bookkeeping, and form 2 still shows any other record. */
BOOST_FIXTURE_TEST_CASE(sidedb_hashes_bookkeeping, TestingSetup)
{
    sidechain_test::SideDBScope scope;
    const std::vector<SideDBHash> vBytes0 = HashSideDBs(0), vForm2_0 = HashSideDBs(2);
    const std::vector<std::string> vNames{"house", "pool", "bill", "units", "asset", "sidechain"};
    const std::vector<std::string> vPrefixes{"Nu", "u", "ur", "u", "", "u"};
    BOOST_REQUIRE_EQUAL(vForm2_0.size(), vNames.size());
    for (size_t i = 0; i < vNames.size(); i++) {
        BOOST_CHECK_EQUAL(vForm2_0[i].pszName, vNames[i]);
        BOOST_CHECK_EQUAL(vForm2_0[i].pszLeftOut, vPrefixes[i]);
        BOOST_CHECK_EQUAL(vForm2_0[i].nLeftOut, 0u);
        BOOST_CHECK(vForm2_0[i].hash == vBytes0[i].hash && vForm2_0[i].nRecords == vBytes0[i].nRecords);
        BOOST_CHECK_EQUAL(HashSideDBs(1)[i].pszLeftOut, std::string());   // forms 0 and 1 leave nothing out by prefix
    }
    const uint256 h1 = uint256S("b1"), h2 = uint256S("b2");
    BOOST_CHECK(SideDBTestAccess::Write(*phousetree, std::make_pair('N', h1), uint32_t(5)));
    BOOST_CHECK(SideDBTestAccess::Write(*phousetree, std::make_pair('u', h1), uint32_t(6)));
    BOOST_CHECK(SideDBTestAccess::WriteLastHouseID(*phousetree, 0));
    BOOST_CHECK(SideDBTestAccess::Write(*pbilltree, std::make_pair('u', h1), uint32_t(7)));
    BOOST_CHECK(SideDBTestAccess::Write(*pbilltree, std::make_pair('u', h2), uint32_t(8)));
    BOOST_CHECK(SideDBTestAccess::Write(*pbilltree, std::make_pair('r', h2), uint32_t(9)));
    BOOST_CHECK(SideDBTestAccess::WriteLastBillID(*pbilltree, 0));
    BOOST_CHECK(SideDBTestAccess::Write(*ppooltree, std::make_pair('u', h1), uint32_t(10)));
    BOOST_CHECK(SideDBTestAccess::Write(*punitsdb, std::make_pair('u', h1), uint32_t(11)));   // units' undo: bookkeeping since GS-C4
    const std::vector<SideDBHash> vForm1 = HashSideDBs(1), vForm2 = HashSideDBs(2);
    const std::vector<size_t> vLeftOut{2, 1, 3, 1, 0, 0};
    for (size_t i = 0; i < vNames.size(); i++) {
        // form 2: as before the bookkeeping, J/K = 0 included
        BOOST_CHECK_MESSAGE(vForm2[i].hash == vBytes0[i].hash && vForm2[i].nRecords == vBytes0[i].nRecords,
                            "form 2 differs: " + vNames[i]);
        BOOST_CHECK_EQUAL(vForm2[i].nLeftOut, vLeftOut[i]);
        if (vLeftOut[i] > 0)   // form 1 shows the bookkeeping
            BOOST_CHECK(vForm1[i].hash != vBytes0[i].hash);
    }
    // Any other record still shows in form 2.
    BOOST_CHECK(SideDBTestAccess::Write(*ppooltree, std::make_pair('Q', h1), uint32_t(12)));
    BOOST_CHECK(HashSideDBs(2)[1].hash != vBytes0[1].hash);
    BOOST_CHECK(SideDBTestAccess::Write(*punitsdb, std::make_pair('Q', h1), uint32_t(13)));
    BOOST_CHECK(HashSideDBs(2)[3].hash != vBytes0[3].hash && HashSideDBs(4)[3].hash != vBytes0[3].hash);
    BOOST_CHECK_EQUAL(HashSideDBs(4)[3].pszLeftOut, std::string("u"));   // form 4 leaves units' undo out as form 2 does
}

// Refactor 2 phase A: namespace views on one LevelDB.

BOOST_AUTO_TEST_CASE(rf2_views_keep_their_keys_apart)
{
    CDBWrapper root(GetDataDir() / "rf2_views_a", 1 << 20, true /* fMemory */);
    CDBWrapper a(root, '\x03'), b(root, '\x04');
    BOOST_CHECK(a.SharesDB(b) && a.SharesDB(root));
    BOOST_CHECK(a.Write(std::make_pair('k', 1u), std::string("in a")));
    BOOST_CHECK(b.Write(std::make_pair('k', 1u), std::string("in b")));
    std::string s;
    BOOST_CHECK(a.Read(std::make_pair('k', 1u), s) && s == "in a");
    BOOST_CHECK(b.Read(std::make_pair('k', 1u), s) && s == "in b");
    BOOST_CHECK(!root.Exists(std::make_pair('k', 1u)));   // the root sees the keys only under their namespace
    BOOST_CHECK(b.Erase(std::make_pair('k', 1u)));
    BOOST_CHECK(a.Exists(std::make_pair('k', 1u)) && !b.Exists(std::make_pair('k', 1u)));
    BOOST_CHECK(!a.IsEmpty() && b.IsEmpty());
    // Raw keys are relative to the view.
    CDataStream ss(SER_DISK, CLIENT_VERSION);
    ss << std::make_pair('k', 1u);
    const std::string strRel(ss.begin(), ss.end());
    std::string strRaw;
    BOOST_CHECK(a.ReadSerialized(strRel, strRaw));
    BOOST_CHECK(root.ReadSerialized(std::string("\x03", 1) + strRel, strRaw));
    BOOST_CHECK(!root.ReadSerialized(strRel, strRaw));
}

BOOST_AUTO_TEST_CASE(rf2_view_iterators_and_hashes_match_a_db_of_its_own)
{
    CDBWrapper root(GetDataDir() / "rf2_views_b", 1 << 20, true /* fMemory */);
    CDBWrapper own(GetDataDir() / "rf2_own_b", 1 << 20, true /* fMemory */);
    CDBWrapper before(root, '\x02'), view(root, '\x03'), after(root, '\x04');
    for (uint32_t i = 0; i < 20; i++) {
        BOOST_CHECK(before.Write(std::make_pair('x', i), i));   // neighbours on both sides
        BOOST_CHECK(after.Write(std::make_pair('a', i), i));
        BOOST_CHECK(view.Write(std::make_pair(i % 2 ? 'p' : 'q', i), i * 7));
        BOOST_CHECK(own.Write(std::make_pair(i % 2 ? 'p' : 'q', i), i * 7));
    }
    size_t nView = 0, nOwn = 0, nSkipView = 0, nSkipOwn = 0;
    BOOST_CHECK(view.HashAllRecords(nView) == own.HashAllRecords(nOwn));
    BOOST_CHECK_EQUAL(nView, 20U);
    BOOST_CHECK_EQUAL(nOwn, 20U);
    BOOST_CHECK(view.HashAllRecords(nView, nullptr, "q", &nSkipView) == own.HashAllRecords(nOwn, nullptr, "q", &nSkipOwn));
    BOOST_CHECK_EQUAL(nSkipView, 10U);
    BOOST_CHECK_EQUAL(nSkipOwn, 10U);
    // The iterator sees only the view's keys, without the namespace, from SeekToFirst and from a Seek.
    std::unique_ptr<CDBIterator> it(view.NewIterator());
    size_t n = 0;
    for (it->SeekToFirst(); it->Valid(); it->Next()) {
        std::pair<char, uint32_t> key;
        uint32_t v;
        BOOST_CHECK(it->GetKey(key) && it->GetValue(v));
        BOOST_CHECK((key.first == 'p' || key.first == 'q') && v == key.second * 7);
        n++;
    }
    BOOST_CHECK_EQUAL(n, 20U);
    it->Seek(std::make_pair('q', 0u));
    n = 0;
    for (; it->Valid(); it->Next())
        n++;
    BOOST_CHECK_EQUAL(n, 10U);   // the q keys, then the next namespace stops it
}

BOOST_AUTO_TEST_CASE(rf2_one_batch_carries_several_views_and_one_undo_record)
{
    CDBWrapper root(GetDataDir() / "rf2_views_c", 1 << 20, true /* fMemory */);
    CDBWrapper bill(root, '\x03'), house(root, '\x04');
    BOOST_CHECK(bill.Write(std::make_pair('b', 1u), std::string("old bill")));
    BOOST_CHECK(house.Write(std::make_pair('h', 1u), std::string("old house")));
    size_t n;
    const uint256 hashBill0 = bill.HashAllRecords(n), hashHouse0 = house.HashAllRecords(n);
    const uint256 hashBlock = uint256S("0x0101"), hashParent = uint256S("0x0100");

    // One batch on the shared DB (the root): each view's writes under its namespace, one undo record of them all.
    UndoRecordingBatch batch(root);
    batch.SetView(bill);
    batch.Write(std::make_pair('b', 1u), std::string("new bill"));
    batch.Write(std::make_pair('b', 2u), std::string("added bill"));
    batch.SetView(house);
    batch.Erase(std::make_pair('h', 1u));
    batch.SetView(root);
    BOOST_CHECK(batch.AddUndoRecord('u', hashBlock, std::set<std::string>()));
    // The touched keys are relative to the root: they carry their namespace.
    for (const auto& kv : batch.Touched())
        BOOST_CHECK(!kv.first.empty() && (kv.first[0] == '\x03' || kv.first[0] == '\x04'));
    BOOST_CHECK_EQUAL(batch.Touched().size(), 3U);
    BOOST_CHECK(!bill.Exists(std::make_pair('b', 2u)));   // nothing visible before the commit
    BOOST_CHECK(root.WriteBatch(batch, true));
    std::string s;
    BOOST_CHECK(bill.Read(std::make_pair('b', 1u), s) && s == "new bill");
    BOOST_CHECK(bill.Exists(std::make_pair('b', 2u)));
    BOOST_CHECK(!house.Exists(std::make_pair('h', 1u)));

    // The undo restores both namespaces from the one record, back to the same bytes.
    std::string strError;
    BOOST_CHECK(RestoreSideDBBlockUndo(root, hashBlock, hashParent, strError));
    BOOST_CHECK(bill.HashAllRecords(n) == hashBill0);
    BOOST_CHECK(house.HashAllRecords(n) == hashHouse0);
}

// Security 12-04: every view's marker equals the shared one after each commit and restore; one view's marker written
// alone (outside the batch) is caught by the start-up check, which init runs before anything moves.
BOOST_AUTO_TEST_CASE(rf2_a_view_marker_written_alone_is_refused_at_start)
{
    CDBWrapper root(GetDataDir() / "rf2_views_d", 1 << 20, true /* fMemory */);
    CDBWrapper bill(root, '\x03'), house(root, '\x04');
    const std::vector<std::string> vMarkers = SideDBViewMarkerKeys({&bill, &house}, nullptr);
    std::string strError;
    BOOST_CHECK(CheckSideDBViewMarkers(root, vMarkers, strError));   // fresh: no marker anywhere

    const uint256 hashA = uint256S("0x0a"), hashB = uint256S("0x0b");
    for (const uint256& hash : {hashA, hashB}) {
        UndoRecordingBatch batch(root);
        batch.SetView(bill);
        batch.Write(std::make_pair('b', 1u), hash);
        BOOST_REQUIRE(CommitSharedSideDBBatch(batch, root, vMarkers, {&bill, &house}, hash, nullptr));
        BOOST_CHECK_MESSAGE(CheckSideDBViewMarkers(root, vMarkers, strError), strError);
    }
    BOOST_REQUIRE(RestoreSideDBBlockUndo(root, hashB, hashA, strError, nullptr, &vMarkers));
    BOOST_CHECK_MESSAGE(CheckSideDBViewMarkers(root, vMarkers, strError), strError);
    uint256 hashShared;
    BOOST_CHECK(GetSharedSideDBMarker(root, hashShared) && hashShared == hashA);

    // One view's marker alone: refused, naming the view's namespace
    {
        CDataStream ss(SER_DISK, CLIENT_VERSION);
        ss << hashB;
        CDBBatch batch(house);
        batch.WriteSerialized(SideDBMarkerKey(), std::string(ss.begin(), ss.end()));
        BOOST_REQUIRE(house.WriteBatch(batch, true));
    }
    BOOST_CHECK(!CheckSideDBViewMarkers(root, vMarkers, strError));
    BOOST_CHECK_MESSAGE(strError.find("0x04") != std::string::npos, strError);

    // A view's marker missing while the shared one is set: refused too
    {
        CDBBatch batch(house);
        batch.EraseSerialized(SideDBMarkerKey());
        BOOST_REQUIRE(house.WriteBatch(batch, true));
    }
    BOOST_CHECK(!CheckSideDBViewMarkers(root, vMarkers, strError));
}

// Security 12-04 (nit c): a block's batch that stages a marker key - a view's or the shared one, written or erased, by
// key or serialized - is refused before anything is written (the markers go in past the undo record, from the block's
// hash alone), so no block's effects can move or clear a marker.
BOOST_AUTO_TEST_CASE(rf2_a_staged_marker_key_is_refused)
{
    CDBWrapper root(GetDataDir() / "rf2_views_e", 1 << 20, true /* fMemory */);
    CDBWrapper bill(root, '\x03'), house(root, '\x04');
    const std::vector<std::string> vMarkers = SideDBViewMarkerKeys({&bill, &house}, nullptr);
    BOOST_REQUIRE_EQUAL(vMarkers.size(), 2U);
    const uint256 hashA = uint256S("0x0a"), hashB = uint256S("0x0b");
    {
        UndoRecordingBatch batch(root);
        batch.SetView(bill);
        batch.Write(std::make_pair('b', 1u), hashA);
        BOOST_REQUIRE(CommitSharedSideDBBatch(batch, root, vMarkers, {&bill, &house}, hashA, nullptr));
    }
    size_t n = 0;
    const uint256 hashRoot0 = root.HashAllRecords(n);
    BOOST_CHECK(n > 0);
    CDataStream ss(SER_DISK, CLIENT_VERSION);
    ss << hashB;
    const std::string strValue(ss.begin(), ss.end());
    const char chMarker = SideDBMarkerKey()[0];
    for (int nCase = 0; nCase < 5; ++nCase) {
        UndoRecordingBatch batch(root);
        batch.SetView(bill);
        batch.Write(std::make_pair('b', 2u), hashB);   // an ordinary effect beside it
        switch (nCase) {
        case 0: batch.SetView(house); batch.Write(chMarker, hashB); break;              // a view's marker, by key
        case 1: batch.SetView(root); batch.WriteSerialized(vMarkers[0], strValue); break;   // a view's, serialized
        case 2: batch.SetView(house); batch.Erase(chMarker); break;                     // a view's marker erased
        case 3: batch.SetView(root); batch.WriteSerialized(SideDBMarkerKey(), strValue); break;   // the shared one
        case 4: batch.SetView(root); batch.EraseSerialized(SideDBMarkerKey()); break;   // the shared one erased
        }
        BOOST_CHECK_MESSAGE(!CommitSharedSideDBBatch(batch, root, vMarkers, {&bill, &house}, hashB, nullptr),
                            "case " << nCase << " was committed");
        size_t nNow = 0;
        BOOST_CHECK_MESSAGE(root.HashAllRecords(nNow) == hashRoot0 && nNow == n, "case " << nCase << " wrote");
    }
    std::string strError;
    BOOST_CHECK_MESSAGE(CheckSideDBViewMarkers(root, vMarkers, strError), strError);
    uint256 hashShared;
    BOOST_CHECK(GetSharedSideDBMarker(root, hashShared) && hashShared == hashA);
    BOOST_CHECK(!bill.Exists(std::make_pair('b', 2u)));
}

// SideDBIdleSwitchDue: due once the commits' memtable growth bound since the last reaches nMinBytes and no block commit
// has ended for nIdleMicros (nApartMicros once the bound reaches the write buffer), nApartMicros after the last; then
// the count starts again. A commit outside a block counts too. SwitchAndCompactSideDBLevelZero writes the memtable out
// though it never filled (LevelDB's memory falls back) and leaves no level-0 table. Each block commit's batch bytes and
// entries and the memtable's growth are recorded, the growth within the batch's bound.
BOOST_AUTO_TEST_CASE(side_db_memtable_switch_when_idle)
{
    const SideDBBatchCheckFn fnCheck = g_fnSideDBBatchCheck;
    g_fnSideDBBatchCheck = nullptr;   // these keys are no side DB record kind
    const size_t nBuffer = 1 << 20, nMin = 256 << 10;
    const int64_t nIdle = 200 * 1000, nApart = 2000 * 1000;
    const fs::path ph = fs::temp_directory_path() / fs::unique_path();
    std::unique_ptr<CDBWrapper> pdb(new CDBWrapper(ph, 1 << 20, false, true, false, nBuffer));
    CDBWrapper& db = *pdb;
    uint32_t nKey = 0;
    auto fnCommit = [&](size_t nEntries) {
        CDBBatch batch(db);
        for (size_t i = 0; i < nEntries; i++)
            batch.Write(std::make_pair('s', nKey++), std::string(1000, 'x'));
        BOOST_REQUIRE(CommitSideDBBlockWrites(db, batch, true));
        return g_sideDBLastBlockWrites;
    };
    int64_t nMicros = 0;
    // Below nMinBytes: no switch, however idle
    SideDBBlockWritesStats w = fnCommit(150);
    BOOST_CHECK(w.nBatchBytes >= 150 * 1000 && w.nEntries == 150);
    BOOST_CHECK(SideDBMemtableGrowthBound(w.nBatchBytes, w.nEntries) < nMin);
    BOOST_CHECK(w.nMemAfter >= w.nMemBefore + 150 * 1000);
    BOOST_CHECK(w.nMemAfter - w.nMemBefore <= SideDBMemtableGrowthBound(w.nBatchBytes, w.nEntries));
    MilliSleep(300);
    BOOST_CHECK(!SideDBIdleSwitchDue(db, nMin, nIdle, nApart));
    // Past nMinBytes: not right after a commit, but once idle for nIdleMicros
    w = fnCommit(200);
    BOOST_CHECK(!SideDBIdleSwitchDue(db, nMin, nIdle, nApart));
    MilliSleep(300);
    const size_t nBefore = db.DynamicMemoryUsage();
    BOOST_CHECK(nBefore >= 350 * 1000);
    BOOST_CHECK(SideDBIdleSwitchDue(db, nMin, nIdle, nApart));
    const std::string strKey(1, 's');   // within every table's key range
    nMicros = SwitchAndCompactSideDBLevelZero(db, strKey);
    BOOST_CHECK(nMicros >= 0);
    // ... and the memtable is written out, with no level-0 table left: LevelDB's memory falls to the empty memtable's
    const size_t nMem = db.DynamicMemoryUsage();
    BOOST_CHECK_MESSAGE(nMem < nBuffer / 4, "LevelDB's memory " << nMem << " bytes after the switch, " << nBefore
                        << " before it");
    std::string strFiles;
    BOOST_CHECK(db.GetProperty("leveldb.num-files-at-level0", strFiles) && strFiles == "0");
    // The count starts again, and the next switch waits nApartMicros after this one
    fnCommit(300);
    MilliSleep(300);
    BOOST_CHECK(!SideDBIdleSwitchDue(db, nMin, nIdle, nApart));
    MilliSleep(1800);
    BOOST_CHECK(SideDBIdleSwitchDue(db, nMin, nIdle, nApart));
    // Once the commits reach the write buffer (LevelDB may have switched itself), it waits nApartMicros idle
    fnCommit(600);
    fnCommit(600);
    MilliSleep(300);
    BOOST_CHECK(!SideDBIdleSwitchDue(db, nMin, nIdle, nApart));
    MilliSleep(1800);
    BOOST_CHECK(SideDBIdleSwitchDue(db, nMin, nIdle, nApart));
    // A commit outside a block (a start-up rebuild's batch) counts as a block's does
    {
        CDBBatch batch(db);
        for (size_t i = 0; i < 300; i++)
            batch.Write(std::make_pair('s', nKey++), std::string(1000, 'x'));
        BOOST_REQUIRE(CommitSideDBOutsideBlock(db, batch, "a rebuild (start-up)", true));
    }
    MilliSleep(2100);
    BOOST_CHECK(SideDBIdleSwitchDue(db, nMin, nIdle, nApart));
    // Every key reads back
    for (uint32_t k = 0; k < nKey; k++) {
        std::string str;
        BOOST_CHECK(db.Read(std::make_pair('s', k), str) && str.size() == 1000);
    }
    pdb.reset();
    fs::remove_all(ph);
    g_fnSideDBBatchCheck = fnCheck;
}

// HandSideDBIdleSwitch hands a due switch to the idle switch's thread, which runs it off the caller's thread and leaves
// no level-0 table; none is handed over while the thread is stopped (the switch stays due) or one is under way, and
// StopSideDBIdleThread leaves none under way.
BOOST_AUTO_TEST_CASE(side_db_idle_switch_thread)
{
    const SideDBBatchCheckFn fnCheck = g_fnSideDBBatchCheck;
    g_fnSideDBBatchCheck = nullptr;   // these keys are no side DB record kind
    const size_t nBuffer = 1 << 20, nMin = 256 << 10;
    const int64_t nIdle = 100 * 1000, nApart = 200 * 1000;
    const fs::path ph = fs::temp_directory_path() / fs::unique_path();
    std::unique_ptr<CDBWrapper> pdb(new CDBWrapper(ph, 1 << 20, false, true, false, nBuffer));
    CDBWrapper& db = *pdb;
    uint32_t nKey = 0;
    auto fnCommit = [&](size_t nEntries) {
        CDBBatch batch(db);
        for (size_t i = 0; i < nEntries; i++)
            batch.Write(std::make_pair('s', nKey++), std::string(1000, 'x'));
        batch.WriteSerialized(SideDBMarkerKey(), std::string(32, 'm'));   // as each block's commit does
        BOOST_REQUIRE(CommitSideDBBlockWrites(db, batch, true));
    };
    fnCommit(400);
    MilliSleep(300);
    BOOST_CHECK(!HandSideDBIdleSwitch(db, nMin, nIdle, nApart));
    StartSideDBIdleThread();
    const uint64_t nEnded = SideDBIdleSwitchLast().nEnded;
    BOOST_CHECK(HandSideDBIdleSwitch(db, nMin, nIdle, nApart));
    BOOST_CHECK(!HandSideDBIdleSwitch(db, 0, 0, 0));   // one under way (or just ended, so not due)
    for (int i = 0; i < 1000 && SideDBIdleSwitchLast().fBusy; i++)
        MilliSleep(10);
    const SideDBIdleSwitchTimes t = SideDBIdleSwitchLast();
    BOOST_CHECK(!t.fBusy && t.nEnded == nEnded + 1 && t.nBegin > 0 && t.nEnd >= t.nBegin);
    std::string strFiles;
    BOOST_CHECK(db.GetProperty("leveldb.num-files-at-level0", strFiles) && strFiles == "0");
    // Due again only once as much more is written
    MilliSleep(300);
    BOOST_CHECK(!HandSideDBIdleSwitch(db, nMin, nIdle, nApart));
    fnCommit(400);
    MilliSleep(300);
    BOOST_CHECK(HandSideDBIdleSwitch(db, nMin, nIdle, nApart));
    StopSideDBIdleThread();
    BOOST_CHECK(!SideDBIdleSwitchLast().fBusy);
    fnCommit(400);
    MilliSleep(300);
    BOOST_CHECK(!HandSideDBIdleSwitch(db, nMin, nIdle, nApart));
    for (uint32_t k = 0; k < nKey; k++) {
        std::string str;
        BOOST_CHECK(db.Read(std::make_pair('s', k), str) && str.size() == 1000);
    }
    pdb.reset();
    fs::remove_all(ph);
    g_fnSideDBBatchCheck = fnCheck;
}

// The record hashes (HashAllRecords, getsidedbhashes) feed each record as its key's length, the key, its value's length
// and the value, each length as 8 bytes little-endian whatever the host.
BOOST_AUTO_TEST_CASE(record_hash_lengths_little_endian)
{
    const std::string strKey("k1"), strValue(300, 'v');
    CSHA256 a;
    HashRecordBytes(a, strKey, strValue);
    uint256 hashA;
    a.Finalize(hashA.begin());

    std::string strExpect;
    strExpect += std::string("\x02\x00\x00\x00\x00\x00\x00\x00", 8) + strKey;
    strExpect += std::string("\x2c\x01\x00\x00\x00\x00\x00\x00", 8) + strValue;   // 300 = 0x012c
    CSHA256 b;
    b.Write((const unsigned char*)strExpect.data(), strExpect.size());
    uint256 hashB;
    b.Finalize(hashB.begin());
    BOOST_CHECK(hashA == hashB);

    // A DB of one record hashes as that record.
    fs::path ph = fs::temp_directory_path() / fs::unique_path();
    CDBWrapper dbw(ph, (1 << 20), true, false, false);
    BOOST_REQUIRE(dbw.Write(strKey, strValue));
    CDataStream ssKey(SER_DISK, CLIENT_VERSION), ssValue(SER_DISK, CLIENT_VERSION);
    ssKey << strKey;
    ssValue << strValue;
    CSHA256 c;
    HashRecordBytes(c, std::string(ssKey.begin(), ssKey.end()), std::string(ssValue.begin(), ssValue.end()));
    uint256 hashC;
    c.Finalize(hashC.begin());
    size_t nCount = 0;
    BOOST_CHECK(dbw.HashAllRecords(nCount) == hashC);
    BOOST_CHECK_EQUAL(nCount, 1U);
}

// On this host the helper feeds the bytes the record hashes fed before it: each length's own 8 in-memory bytes, then
// the key or value. So no getsidedbhashes digest moves here.
BOOST_AUTO_TEST_CASE(record_hash_lengths_as_before_on_this_host)
{
    for (const size_t nKey : {0, 1, 33, 300}) {
        for (const size_t nValue : {0, 2, 255, 256, 70000}) {
            const std::string strKey(nKey, 'k'), strValue(nValue, 'v');
            CSHA256 a;
            HashRecordBytes(a, strKey, strValue);
            uint256 hashA;
            a.Finalize(hashA.begin());
            const uint64_t nKeyLen = strKey.size(), nValueLen = strValue.size();
            CSHA256 b;
            b.Write((const unsigned char*)&nKeyLen, sizeof(nKeyLen));
            b.Write((const unsigned char*)strKey.data(), strKey.size());
            b.Write((const unsigned char*)&nValueLen, sizeof(nValueLen));
            b.Write((const unsigned char*)strValue.data(), strValue.size());
            uint256 hashB;
            b.Finalize(hashB.begin());
            BOOST_CHECK_MESSAGE(hashA == hashB, strprintf("key %u bytes, value %u bytes", nKey, nValue));
        }
    }
}

BOOST_AUTO_TEST_SUITE_END()
