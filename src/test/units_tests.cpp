// Copyright (c) 2026 The FreeBank developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// The units DB and its view (gram-notes release, docs-local/GOLD_USD_SCOPE.md step 1): the overlay, the merged scan,
// one block's atomic write with its undo record and marker, and the undo that puts every key back.

#include <units.h>

#include <arith_uint256.h>
#include <chainparams.h>
#include <damage.h>
#include <houserate.h>
#include <random.h>
#include <test/test_bitcoin.h>
#include <txdb.h>
#include <uint256.h>

#include <boost/test/unit_test.hpp>
#include <test/sidedb_test_access.h>

#include <functional>
#include <iostream>
#ifndef WIN32
#include <signal.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

namespace {

UnitsKey K(uint32_t n) { return UnitsKey(UNITS_TEST).U32(n); }

uint32_t ValueOf(const CUnitsView& view, uint32_t n)
{
    uint32_t x = 0;
    BOOST_REQUIRE(view.Get(K(n), x));
    return x;
}

std::vector<uint32_t> ScanValues(const CUnitsView& view, const UnitsKey& start = UnitsKey(), size_t nMax = SIZE_MAX)
{
    std::vector<uint32_t> v;
    for (const std::pair<UnitsKey, UnitsValue>& p : view.Scan(UnitsKey(UNITS_TEST), start, nMax)) {
        CDataStream ss(p.second, SER_DISK, CLIENT_VERSION);
        uint32_t x;
        ss >> x;
        v.push_back(x);
    }
    return v;
}

bool WriteView(CUnitsDB& db, const CUnitsView& view, const uint256& hashBlock)
{
    std::map<UnitsKey, UnitsSlot> mapChange, mapBefore;
    view.GetChanges(mapChange, mapBefore);
    return SideDBTestAccess::WriteBlock(db, mapChange, mapBefore, hashBlock);
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(units_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(units_key_order_is_field_order)
{
    // Big-endian fields: 256 sorts after 1 (a little-endian or varint key would put it first).
    BOOST_CHECK(K(1) < K(256));
    BOOST_CHECK(K(256) < K(65536));
    BOOST_CHECK(UnitsKey(UNITS_TEST).U32(7).U64(1) < UnitsKey(UNITS_TEST).U32(7).U64(1ULL << 40));
    BOOST_CHECK(K(7).HasPrefix(UnitsKey(UNITS_TEST)));
    BOOST_CHECK(!UnitsKey(UNITS_BEST_BLOCK).HasPrefix(UnitsKey(UNITS_TEST)));
}

BOOST_AUTO_TEST_CASE(units_view_overlay_and_scan)
{
    CUnitsDB db(1 << 20, true, true);   // in-memory
    {
        CUnitsView view(&db);
        for (uint32_t n : {1, 3, 5, 7})
            view.Put(K(n), n * 10);
        BOOST_REQUIRE(WriteView(db, view, uint256S("01")));
    }

    CUnitsView view(&db);
    BOOST_CHECK_EQUAL(ValueOf(view, 3), 30u);
    view.Put(K(3), (uint32_t)31);          // overwrite a stored key
    view.Erase(K(5));                      // erase a stored key
    view.Put(K(4), (uint32_t)40);          // a new key between stored ones
    view.Put(K(9), (uint32_t)90);          // a new key past the last stored one
    BOOST_CHECK_EQUAL(ValueOf(view, 3), 31u);
    BOOST_CHECK(!view.Have(K(5)));

    // The scan merges the DB with the view's writes, in key order.
    BOOST_CHECK((ScanValues(view) == std::vector<uint32_t>{10, 31, 40, 70, 90}));
    BOOST_CHECK((ScanValues(view, K(4)) == std::vector<uint32_t>{40, 70, 90}));
    BOOST_CHECK((ScanValues(view, UnitsKey(), 2) == std::vector<uint32_t>{10, 31}));

    // The DB itself is untouched until the view is written.
    BOOST_CHECK_EQUAL(db.Scan(UnitsKey(UNITS_TEST), UnitsKey(), SIZE_MAX).size(), 4u);

    // A view over no DB is an empty state.
    CUnitsView empty(nullptr);
    BOOST_CHECK(!empty.Have(K(1)));
    empty.Put(K(2), (uint32_t)20);
    BOOST_CHECK((ScanValues(empty) == std::vector<uint32_t>{20}));
}

BOOST_AUTO_TEST_CASE(units_block_write_and_undo)
{
    CUnitsDB db(1 << 20, true, true);
    const uint256 h1 = uint256S("01"), h2 = uint256S("02");
    {
        CUnitsView view(&db);
        view.Put(K(1), (uint32_t)10);
        view.Put(K(2), (uint32_t)20);
        BOOST_REQUIRE(WriteView(db, view, h1));
    }
    {
        CUnitsView view(&db);
        view.Put(K(1), (uint32_t)11);        // changed
        view.Erase(K(2));                    // erased
        view.Put(K(3), (uint32_t)30);        // created
        view.Put(K(4), (uint32_t)40);
        view.Erase(K(4));                    // created and erased in the same block: no change at all
        BOOST_REQUIRE(WriteView(db, view, h2));
    }
    uint256 hashBest;
    BOOST_CHECK(db.GetBestBlock(hashBest) && hashBest == h2);
    BOOST_CHECK(db.Exists(UnitsKey(UNITS_BLOCK_UNDO).Hash(h2)));

    // Undo block 2: every key back to block 1's value, the record gone, the marker at block 1.
    BOOST_REQUIRE(SideDBTestAccess::UndoBlock(db, h2, h1));
    CUnitsView after(&db);
    BOOST_CHECK_EQUAL(ValueOf(after, 1), 10u);
    BOOST_CHECK_EQUAL(ValueOf(after, 2), 20u);
    BOOST_CHECK(!after.Have(K(3)));
    BOOST_CHECK(!after.Have(K(4)));
    BOOST_CHECK(!db.Exists(UnitsKey(UNITS_BLOCK_UNDO).Hash(h2)));
    BOOST_CHECK(db.GetBestBlock(hashBest) && hashBest == h1);

    // Undo block 1 back to the empty state.
    BOOST_REQUIRE(SideDBTestAccess::UndoBlock(db, h1, uint256S("00")));
    BOOST_CHECK(db.Scan(UnitsKey(UNITS_TEST), UnitsKey(), SIZE_MAX).empty());
}

BOOST_AUTO_TEST_CASE(units_unchanged_block_writes_an_empty_record)
{
    CUnitsDB db(1 << 20, true, true);
    {
        CUnitsView view(&db);
        view.Put(K(1), (uint32_t)10);
        BOOST_REQUIRE(WriteView(db, view, uint256S("01")));
    }
    CUnitsView view(&db);
    view.Put(K(1), (uint32_t)10);            // written back to the same value
    std::map<UnitsKey, UnitsSlot> mapChange, mapBefore;
    view.GetChanges(mapChange, mapBefore);
    BOOST_CHECK(mapChange.empty());
    BOOST_REQUIRE(SideDBTestAccess::WriteBlock(db, mapChange, mapBefore, uint256S("02")));
    // RS3-3: the record is written even when empty (a missing one now means damage, and UndoBlock refuses it).
    BOOST_CHECK(db.Exists(UnitsKey(UNITS_BLOCK_UNDO).Hash(uint256S("02"))));
    // The empty record undoes to just a marker step.
    BOOST_REQUIRE(SideDBTestAccess::UndoBlock(db, uint256S("02"), uint256S("01")));
    BOOST_CHECK_EQUAL(ValueOf(CUnitsView(&db), 1), 10u);
    BOOST_CHECK(!db.Exists(UnitsKey(UNITS_BLOCK_UNDO).Hash(uint256S("02"))));
    // A block whose record is gone is refused, nothing written.
    BOOST_CHECK(!SideDBTestAccess::UndoBlock(db, uint256S("02"), uint256S("01")));
}

BOOST_AUTO_TEST_CASE(units_block_cannot_write_reserved_keys)
{
    CUnitsDB db(1 << 20, true, true);
    for (const UnitsKey& key : {UnitsKey(UNITS_BEST_BLOCK), UnitsKey(UNITS_BLOCK_UNDO).Hash(uint256S("01"))}) {
        CUnitsView view(&db);
        view.Put(key, (uint32_t)1);
        BOOST_CHECK(!WriteView(db, view, uint256S("05")));
    }
    uint256 hashBest;
    BOOST_CHECK(!db.GetBestBlock(hashBest));
    // The two reserved keys were put at a type their prefix doesn't hold, on purpose (the key-type table, step 3-pre)
    std::vector<std::string> vMismatch;
    UnitsTypeMismatchesTake(vMismatch);
    BOOST_CHECK_EQUAL(vMismatch.size(), 2U);
}

BOOST_AUTO_TEST_CASE(units_block_undo_record_roundtrip)
{
    CUnitsBlockUndo undo;
    undo.vBefore.emplace_back(K(1), UnitsSlot(UnitsValue{1, 2, 3}));
    undo.vBefore.emplace_back(K(2), boost::none);
    CDataStream ss(SER_DISK, CLIENT_VERSION);
    ss << undo;
    CUnitsBlockUndo back;
    ss >> back;
    BOOST_REQUIRE_EQUAL(back.vBefore.size(), 2u);
    BOOST_CHECK(back.vBefore[0].first == K(1) && back.vBefore[0].second && *back.vBefore[0].second == (UnitsValue{1, 2, 3}));
    BOOST_CHECK(back.vBefore[1].first == K(2) && !back.vBefore[1].second);
}

// S2X-1 (testing 11-20): the template's per-package check writes in place under a journal. A rollback puts the view back
// exactly - values, the keys it holds, and the before-images the undo record is built from; a commit keeps the writes.
BOOST_AUTO_TEST_CASE(s2x_1_journal_rolls_back_and_commits)
{
    CUnitsView view(nullptr);
    view.Put(K(1), (uint32_t)10);
    view.Put(K(2), (uint32_t)20);
    std::map<UnitsKey, UnitsSlot> mapChange0, mapBefore0;
    view.GetChanges(mapChange0, mapBefore0);

    view.BeginJournal();
    view.Put(K(1), (uint32_t)11);   // an existing key, rewritten
    view.Put(K(1), (uint32_t)12);   // and again
    view.Erase(K(2));               // an existing key, erased
    view.Put(K(3), (uint32_t)30);   // a fresh key
    BOOST_CHECK_EQUAL(ValueOf(view, 1), 12u);
    BOOST_CHECK(!view.Have(K(2)));
    BOOST_CHECK_EQUAL(ValueOf(view, 3), 30u);
    view.RollBackJournal();

    BOOST_CHECK_EQUAL(ValueOf(view, 1), 10u);
    BOOST_CHECK_EQUAL(ValueOf(view, 2), 20u);
    BOOST_CHECK(!view.Have(K(3)));
    std::map<UnitsKey, UnitsSlot> mapChange1, mapBefore1;
    view.GetChanges(mapChange1, mapBefore1);
    BOOST_CHECK(mapChange1 == mapChange0);
    BOOST_CHECK(mapBefore1 == mapBefore0);

    // Writes after a rollback aren't journalled until the next BeginJournal; a commit keeps them.
    view.BeginJournal();
    view.Put(K(3), (uint32_t)31);
    view.CommitJournal();
    view.RollBackJournal();   // nothing journalled: a no-op
    BOOST_CHECK_EQUAL(ValueOf(view, 3), 31u);
    BOOST_CHECK_EQUAL(ValueOf(view, 1), 10u);
}

namespace {
/** A units DB on its own shared root, its blocks connected and disconnected as a node's are (one batch each, with its
 *  undo record and the markers), with the clock records the model says each height has. */
struct ClockChain {
    CDBWrapper root;
    CUnitsDB units;
    std::vector<std::string> vMarkers;
    std::vector<uint256> vHash;     // vHash[h]: block h (0: genesis)
    std::vector<CClockAt> vModel;   // vModel[h - 1]: block h's clock record
    int64_t nTime;
    explicit ClockChain(const std::string& strName)
        : root(GetDataDir() / strName, 1 << 20, true /* fMemory */), units(root),
          vMarkers(SideDBViewMarkerKeys({}, &units)), vHash(1, Params().GenesisBlock().GetHash()), nTime(1700000000) {}
    uint32_t Tip() const { return (uint32_t)vModel.size(); }
    /** Connect block Tip() + 1; false (the model unchanged) if the commit fails. */
    bool Connect(FastRandomContext& rng)
    {
        const uint32_t h = Tip() + 1;
        nTime += (int64_t)rng.randrange(1800) - 600;   // a median time past can step back; the clock stays monotone
        DamageScope scope(DamagePath::Block);
        CUnitsView view(&units);
        AdvanceChainClock(view, h, nTime, Params().GetConsensus().GramAt(h));
        BOOST_REQUIRE(!scope.Damaged());
        std::map<UnitsKey, UnitsSlot> mapChange, mapBefore;
        view.GetChanges(mapChange, mapBefore);
        const uint256 hash = ArithToUint256(arith_uint256(rng.rand64()) << 64 | arith_uint256(h));
        UndoRecordingBatch batch(root);
        batch.SetView(units);
        for (const std::pair<const UnitsKey, UnitsSlot>& p : mapChange) {
            if (p.second)
                batch.Write(p.first, *p.second);
            else
                batch.Erase(p.first);
        }
        if (!CommitSharedSideDBBatch(batch, root, vMarkers, {&units}, hash, nullptr))
            return false;
        CClockAt at;
        BOOST_REQUIRE(view.Get(ClockAtKey(h), at));
        vModel.push_back(at);
        vHash.push_back(hash);
        return true;
    }
    void Disconnect()
    {
        std::string strError;
        DamageScope scope(DamagePath::Disconnect);
        BOOST_REQUIRE(!scope.Damaged());
        BOOST_REQUIRE_MESSAGE(RestoreSideDBBlockUndo(root, vHash.back(), vHash[vHash.size() - 2], strError, nullptr,
                                                     &vMarkers), strError);
        vModel.pop_back();
        vHash.pop_back();
    }
    /** Every height to Tip() + 2 through ClockRecordAt, against the model; the heights the index holds are served from it
     *  (and -checkclockindex reads each from the DB too). */
    void Check(uint32_t nServed)
    {
        DamageScope scope(DamagePath::Display);
        const uint64_t nBefore = ClockIndexServedForTest();
        CUnitsView view(&units);
        for (uint32_t h = 1; h <= Tip() + 2; h++) {
            const ClockRecordRead r = ClockRecordAt(view, h);
            if (h <= Tip()) {
                BOOST_REQUIRE(r.state == ClockState::Known);
                BOOST_REQUIRE_EQUAL(r.at.nActive, vModel[h - 1].nActive);
                BOOST_REQUIRE_EQUAL(r.at.nMono, vModel[h - 1].nMono);
            } else {
                BOOST_REQUIRE(r.state != ClockState::Known && r.state != ClockState::Unknown);
            }
        }
        BOOST_REQUIRE_EQUAL(ClockIndexServedForTest() - nBefore, nServed);
        BOOST_REQUIRE(!scope.Damaged());
    }
};

UnitsValue ClockBytes(int64_t nActive, int64_t nMono)
{
    CClockAt at;
    at.nActive = nActive;
    at.nMono = nMono;
    CDataStream ss(SER_DISK, CLIENT_VERSION);
    ss << at;
    return UnitsValue(ss.begin(), ss.end());
}
} // namespace

// The clock index (units.h) after random connects, disconnects, failed commits and reloads: every height it holds reads
// as the DB's record, it holds every height to the tip, and a view's own write is read before it.
BOOST_AUTO_TEST_CASE(clock_index_follows_connects_disconnects_and_failed_commits)
{
    BOOST_REQUIRE(g_fCheckClockIndex);
    ClockChain c("clock_index_a");
    ClockIndexAttach(c.units);
    FastRandomContext rng(uint256S("0c10c1"));
    int nConnect = 0, nDisconnect = 0, nFailed = 0, nReload = 0;
    for (int i = 0; i < 600; i++) {
        const uint32_t nOp = rng.randrange(20);
        if (nOp < 10 || c.Tip() == 0) {
            BOOST_REQUIRE(c.Connect(rng));
            nConnect++;
        } else if (nOp < 16) {
            c.Disconnect();
            nDisconnect++;
        } else if (nOp < 18) {
            g_fTestFailSideDBCommit = true;
            const bool fConnected = c.Connect(rng);
            g_fTestFailSideDBCommit = false;
            BOOST_REQUIRE(!fConnected);
            nFailed++;
        } else {
            ClockIndexDetach();
            ClockIndexAttach(c.units);
            nReload++;
        }
        BOOST_REQUIRE_EQUAL(ClockIndexHeights(), c.Tip());
        c.Check(c.Tip());
    }
    BOOST_CHECK(nConnect > 100 && nDisconnect > 50 && nFailed > 10 && nReload > 10);

    // A view's own write is read first
    {
        DamageScope scope(DamagePath::Display);
        CUnitsView view(&c.units);
        view.Put(ClockAtKey(1), CClockAt());
        CClockAt at;
        at.nActive = -1;
        BOOST_REQUIRE(view.Get(ClockAtKey(1), at));
        BOOST_CHECK_EQUAL(at.nActive, 0);
        BOOST_CHECK(!scope.Damaged());
    }
    ClockIndexDetach();
    BOOST_CHECK(!ClockIndexAttached());
}

// A load or read-on stops at a record that isn't 16 bytes, a gap, or an nActive below the one before; heights from there
// read the DB. Damage recorded anywhere stops it serving until the next written batch reloads it. A destroyed DB detaches.
BOOST_AUTO_TEST_CASE(clock_index_stops_early_and_drops_on_damage)
{
    {
        ClockChain c("clock_index_b");
        FastRandomContext rng(uint256S("0c10c2"));
        for (int i = 0; i < 40; i++)
            BOOST_REQUIRE(c.Connect(rng));
        ClockIndexAttach(c.units);
        BOOST_REQUIRE_EQUAL(ClockIndexHeights(), 40u);
        c.Check(40);

        // An nActive below the one before at 30: the index keeps 1..29
        const CClockAt a29 = c.vModel[28], a30 = c.vModel[29];
        BOOST_REQUIRE(SideDBTestAccess::Write(c.units, ClockAtKey(30), ClockBytes(a29.nActive - 1, a30.nMono)));
        BOOST_CHECK_EQUAL(ClockIndexHeights(), 29u);
        c.vModel[29].nActive = a29.nActive - 1;
        c.Check(29);
        // Put back: read on to 40
        BOOST_REQUIRE(SideDBTestAccess::Write(c.units, ClockAtKey(30), ClockBytes(a30.nActive, a30.nMono)));
        c.vModel[29] = a30;
        BOOST_CHECK_EQUAL(ClockIndexHeights(), 40u);
        c.Check(40);

        // A gap at 20: 1..19, and a reload stops there too
        BOOST_REQUIRE(SideDBTestAccess::Erase(c.units, ClockAtKey(20)));
        BOOST_CHECK_EQUAL(ClockIndexHeights(), 19u);
        ClockIndexDetach();
        ClockIndexAttach(c.units);
        BOOST_CHECK_EQUAL(ClockIndexHeights(), 19u);
        // A block past the gap doesn't read on across it
        BOOST_REQUIRE(c.Connect(rng));
        BOOST_CHECK_EQUAL(ClockIndexHeights(), 19u);
        BOOST_REQUIRE(SideDBTestAccess::Write(c.units, ClockAtKey(20), ClockBytes(c.vModel[19].nActive, c.vModel[19].nMono)));
        BOOST_CHECK_EQUAL(ClockIndexHeights(), 41u);
        c.Check(41);

        // A record of 17 bytes at 10: 1..9; the DB's read of 10 records damage, and the index serves nothing until the
        // next written batch
        UnitsValue vLong = ClockBytes(c.vModel[9].nActive, c.vModel[9].nMono);
        vLong.push_back(0);
        BOOST_REQUIRE(SideDBTestAccess::Write(c.units, ClockAtKey(10), vLong));
        BOOST_CHECK_EQUAL(ClockIndexHeights(), 9u);
        {
            DamageScope scope(DamagePath::Display);
            CUnitsView view(&c.units);
            const uint64_t nBefore = ClockIndexServedForTest();
            CClockAt at;
            BOOST_CHECK(view.Get(ClockAtKey(10), at));   // decodes (trailing bytes are left), from the DB
            BOOST_CHECK_EQUAL(at.nActive, c.vModel[9].nActive);
            BOOST_CHECK_EQUAL(ClockIndexServedForTest(), nBefore);
            BOOST_CHECK(view.Get(ClockAtKey(5), at));   // from the index
            BOOST_CHECK_EQUAL(ClockIndexServedForTest(), nBefore + 1);
            DamageScope::Record("test: a damaged record");
            BOOST_CHECK(view.Get(ClockAtKey(5), at));   // from the DB now
            BOOST_CHECK_EQUAL(at.nActive, c.vModel[4].nActive);
            BOOST_CHECK_EQUAL(ClockIndexServedForTest(), nBefore + 1);
            BOOST_CHECK(scope.Damaged());
        }
        BOOST_REQUIRE(c.Connect(rng));   // a written batch: reloaded, stopping at 10 again
        BOOST_CHECK_EQUAL(ClockIndexHeights(), 9u);
        BOOST_REQUIRE(SideDBTestAccess::Write(c.units, ClockAtKey(10), ClockBytes(c.vModel[9].nActive, c.vModel[9].nMono)));
        BOOST_CHECK_EQUAL(ClockIndexHeights(), 42u);
        c.Check(42);
        BOOST_CHECK(ClockIndexAttached());
    }
    BOOST_CHECK(!ClockIndexAttached());   // the DB's destructor detached it
    BOOST_CHECK_EQUAL(ClockIndexHeights(), 0u);
}

#ifndef WIN32
namespace {
/** fn in a forked child: its stderr into a pipe, no core dump, killed after 30 s. The child works on its own copy of the
 *  parent's memory (the in-memory DB and the index included). Returns the child's wait status and its stderr. */
std::pair<int, std::string> RunInChild(const std::function<int()>& fn)
{
    int fds[2];
    BOOST_REQUIRE(pipe(fds) == 0);
    std::cout.flush();
    std::cerr.flush();
    fflush(nullptr);
    const pid_t pid = fork();
    BOOST_REQUIRE(pid >= 0);
    if (pid == 0) {
        close(fds[0]);
        dup2(fds[1], STDERR_FILENO);
        const struct rlimit rl = {1, 1};   // a pipe core_pattern ignores RLIMIT_CORE 0; 1 stops the dump
        setrlimit(RLIMIT_CORE, &rl);
        signal(SIGABRT, SIG_DFL);   // Boost.Test's handler would catch the abort
        signal(SIGALRM, SIG_DFL);
        alarm(30);
        _exit(fn());
    }
    close(fds[1]);
    std::string strErr;
    char buf[512];
    ssize_t n;
    while ((n = read(fds[0], buf, sizeof(buf))) > 0)
        strErr.append(buf, (size_t)n);
    close(fds[0]);
    int status = 0;
    BOOST_REQUIRE(waitpid(pid, &status, 0) == pid);
    return {status, strErr};
}
} // namespace

// -checkclockindex catches a clock index that no longer matches the
// units DB. A write the index never hears of (a writer that bypassed the commit functions; here the commit hook is
// cleared for it) leaves the index serving the old record. In a child, with the check off, the read gets the stale
// record from the index; with it on, the same read aborts with the assert's text. Control: with the check on, a height
// the write didn't touch reads cleanly in a child, so the abort isn't the child harness's own.
BOOST_AUTO_TEST_CASE(clock_index_check_aborts_on_a_planted_mismatch)
{
    BOOST_REQUIRE(g_fCheckClockIndex);
    ClockChain c("clock_index_check");
    FastRandomContext rng(uint256S("0c10c3"));
    for (int i = 0; i < 20; i++)
        BOOST_REQUIRE(c.Connect(rng));
    ClockIndexAttach(c.units);
    BOOST_REQUIRE_EQUAL(ClockIndexHeights(), 20u);
    c.Check(20);

    // Plant: height 10 rewritten in the DB with the commit hook off, so the index keeps its old record
    const CClockAt old10 = c.vModel[9];
    {
        const SideDBCommitBeforeFn fnBefore = g_fnSideDBCommitBefore;
        BOOST_REQUIRE(fnBefore);   // the index is hooked into the commits
        g_fnSideDBCommitBefore = nullptr;
        const bool fWritten = SideDBTestAccess::Write(c.units, ClockAtKey(10), ClockBytes(old10.nActive + 1, old10.nMono + 1));
        g_fnSideDBCommitBefore = fnBefore;
        BOOST_REQUIRE(fWritten);
    }
    BOOST_REQUIRE_EQUAL(ClockIndexHeights(), 20u);   // it never heard of the write

    // A child's read of height h: 0 if the index served it with nActive nWant; 3 not found, 4 not served, 5 other value
    const auto fnRead = [&c](uint32_t h, bool fCheck, int64_t nWant) {
        return [&c, h, fCheck, nWant]() {
            g_fCheckClockIndex = fCheck;
            const uint64_t nServed = ClockIndexServedForTest();
            DamageScope scope(DamagePath::Display);
            CUnitsView view(&c.units);
            CClockAt at;
            if (!view.Get(ClockAtKey(h), at))
                return 3;
            if (ClockIndexServedForTest() != nServed + 1)
                return 4;
            return at.nActive == nWant ? 0 : 5;
        };
    };
    const std::pair<int, std::string> rControl = RunInChild(fnRead(5, true, c.vModel[4].nActive));
    BOOST_CHECK_MESSAGE(WIFEXITED(rControl.first) && WEXITSTATUS(rControl.first) == 0,
                        strprintf("control: height 5 with the check on: wait status %d, stderr: %s", rControl.first, rControl.second));
    const std::pair<int, std::string> rOff = RunInChild(fnRead(10, false, old10.nActive));
    BOOST_CHECK_MESSAGE(WIFEXITED(rOff.first) && WEXITSTATUS(rOff.first) == 0,
                        strprintf("check off: height 10 should be served stale from the index: wait status %d, stderr: %s",
                                  rOff.first, rOff.second));
    const std::pair<int, std::string> rOn = RunInChild(fnRead(10, true, old10.nActive));
    BOOST_CHECK_MESSAGE(WIFSIGNALED(rOn.first) && WTERMSIG(rOn.first) == SIGABRT,
                        strprintf("check on: height 10 should abort: wait status %d, stderr: %s", rOn.first, rOn.second));
    BOOST_CHECK_MESSAGE(rOn.second.find("the clock index differs from the units DB (-checkclockindex)") != std::string::npos,
                        "check on: the assert's text is missing from the child's stderr: " + rOn.second);

    // Put back through the commit functions: the index re-reads from 10, and every height reads as the model again
    BOOST_REQUIRE(SideDBTestAccess::Write(c.units, ClockAtKey(10), ClockBytes(old10.nActive, old10.nMono)));
    BOOST_CHECK_EQUAL(ClockIndexHeights(), 20u);
    c.Check(20);
    ClockIndexDetach();
}
#endif

BOOST_AUTO_TEST_SUITE_END()

