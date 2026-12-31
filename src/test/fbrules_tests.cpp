// Copyright (c) 2026 The FreeBank developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
//
// fbrules' replay database (src/fbrules/evidence.cpp): EvDB answers every read from the evidence with the block's own
// writes over it, the same as a database holding that ledger would, through CDBWrapper's constructor for a database the
// caller made and through a namespace view on it; a read the evidence doesn't cover ends the run MISSING.

#include <fbrules/evidence.h>

#include <clientversion.h>
#include <dbwrapper.h>
#include <streams.h>
#include <test/test_bitcoin.h>
#include <txdb.h>

#include <boost/test/unit_test.hpp>

#include <map>
#include <memory>
#include <random>
#include <string>
#include <sys/wait.h>
#include <unistd.h>

using namespace fbrules;

namespace {

/** A key the evidence carries: a side DB namespace (1 to 6), then a record kind that is none of the store's own
 *  bookkeeping (IsBookkeeping: 'u' anywhere, a bill's 'r', a house's 'N', the units' 'v', the two-byte markers). */
Bytes LedgerKey(std::mt19937_64& rng)
{
    static const char KINDS[] = {'w', 'X', 'D', 'B', 'h', 'a', 'p', '\0', '\xff'};
    Bytes k(1, (char)(1 + rng() % 6));
    k += KINDS[rng() % sizeof(KINDS)];
    for (size_t n = rng() % 6; n--;) k += (char)(rng() % 256);
    return k;
}

Bytes Value(std::mt19937_64& rng)
{
    Bytes v;
    for (size_t n = rng() % 40; n--;) v += (char)(rng() % 256);
    return v;
}

/** The model's next key at or after k (inclusive) or after it. */
bool ModelNext(const Ledger& m, const Bytes& k, bool inclusive, Bytes& out)
{
    auto it = inclusive ? m.lower_bound(k) : m.upper_bound(k);
    if (it == m.end()) return false;
    out = it->first;
    return true;
}

/** Run f in a child process with fbrules' output on a pipe; the child's output and how it ended. */
template <typename F>
std::string InChild(F f, int& nStatus)
{
    int fd[2];
    BOOST_REQUIRE(pipe(fd) == 0);
    const pid_t pid = fork();
    BOOST_REQUIRE(pid >= 0);
    if (pid == 0) {
        close(fd[0]);
        SetOutput(fd[1]);
        f();
        _exit(7);   // f was to end the run itself
    }
    close(fd[1]);
    std::string s;
    char b[256];
    for (ssize_t r; (r = read(fd[0], b, sizeof(b))) > 0;) s.append(b, r);
    close(fd[0]);
    BOOST_REQUIRE(waitpid(pid, &nStatus, 0) == pid);
    return s;
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(fbrules_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(fbrules_evdb_reads_match_the_ledger_with_the_block_writes_over_it)
{
    std::mt19937_64 rng(20261230);
    for (int nRound = 0; nRound < 40; nRound++) {
        Ledger m;
        ledger::Trie t;
        for (size_t n = rng() % 120; n--;) {
            const Bytes k = LedgerKey(rng), v = Value(rng);
            m[k] = v;
            t.Put(k, v);
        }
        EvDB db(t, uint256());
        // the block's writes: puts and deletes, some of keys the ledger has, through a batch as the node writes
        leveldb::WriteBatch batch;
        for (size_t n = rng() % 30; n--;) {
            const Bytes k = (!m.empty() && rng() % 2) ? std::next(m.begin(), rng() % m.size())->first : LedgerKey(rng);
            if (rng() % 3) {
                const Bytes v = Value(rng);
                batch.Put(k, v);
                m[k] = v;
            } else {
                batch.Delete(k);
                m.erase(k);
            }
        }
        BOOST_REQUIRE(db.Write(leveldb::WriteOptions(), &batch).ok());
        // every key read: the ledger's, the deleted ones and others
        for (int n = 0; n < 60; n++) {
            const Bytes k = (!m.empty() && rng() % 2) ? std::next(m.begin(), rng() % m.size())->first : LedgerKey(rng);
            std::string v;
            const leveldb::Status s = db.Get(leveldb::ReadOptions(), k, &v);
            const auto it = m.find(k);
            BOOST_CHECK_EQUAL(s.ok(), it != m.end());
            if (s.ok() && it != m.end()) BOOST_CHECK(v == it->second);
            BOOST_CHECK(s.ok() || s.IsNotFound());
        }
        // walks from random places, as the node's iterators read: every key in order, each with its value
        std::unique_ptr<leveldb::Iterator> it(db.NewIterator(leveldb::ReadOptions()));
        for (int n = 0; n < 20; n++) {
            Bytes from = n == 0 ? Bytes() : LedgerKey(rng);
            if (n == 0) it->SeekToFirst(); else it->Seek(from);
            Bytes want;
            bool fWant = ModelNext(m, from, true, want);
            for (int nStep = 0; nStep < 25 && fWant; nStep++) {
                BOOST_REQUIRE(it->Valid());
                BOOST_CHECK(it->key().ToString() == want);
                BOOST_CHECK(it->value().ToString() == m.at(want));
                it->Next();
                fWant = ModelNext(m, want, false, want);
            }
            if (!fWant) BOOST_CHECK(!it->Valid());
        }
        BOOST_CHECK(db.w.Changes().size() <= db.w.m.size());
    }
}

BOOST_AUTO_TEST_CASE(fbrules_evdb_serves_a_cdbwrapper_root_and_its_views)
{
    ledger::Trie t;
    const Bytes kBill = Bytes(1, SIDEDB_NS_BILL) + 'B' + Bytes("\x07\x00\x00\x00", 4);
    CDataStream ss(SER_DISK, CLIENT_VERSION);
    ss << std::string("bill seven");
    t.Put(kBill, ss.str());
    EvDB* const pev = new EvDB(t, uint256());
    CDBWrapper root{std::unique_ptr<leveldb::DB>(pev)};
    CDBWrapper view(root, SIDEDB_NS_BILL);
    // a namespace view reads the row under its namespace, through the no-op obfuscation key
    std::string str;
    BOOST_CHECK(view.Read(std::make_pair('B', (uint32_t)7), str));
    BOOST_CHECK_EQUAL(str, "bill seven");
    BOOST_CHECK(!view.Read(std::make_pair('B', (uint32_t)8), str));
    // a write goes to EvDB's log only, and the views read it back
    BOOST_CHECK(view.Write(std::make_pair('B', (uint32_t)8), std::string("bill eight")));
    BOOST_CHECK(view.Read(std::make_pair('B', (uint32_t)8), str));
    BOOST_CHECK_EQUAL(str, "bill eight");
    BOOST_CHECK_EQUAL(pev->w.Changes().size(), 1U);
    BOOST_CHECK(pev->w.Changes().begin()->first == Bytes(1, SIDEDB_NS_BILL) + 'B' + Bytes("\x08\x00\x00\x00", 4));
    // the root's iterator sees both rows in order
    std::unique_ptr<CDBIterator> it(root.NewIterator());
    it->SeekToFirst();
    int n = 0;
    for (; it->Valid(); it->Next()) n++;
    BOOST_CHECK_EQUAL(n, 2);
}

BOOST_AUTO_TEST_CASE(fbrules_evdb_ends_missing_on_a_read_the_evidence_does_not_cover)
{
    // the node hands over only what the block touches: another key's piece is a stub, and reading it ends the run
    ledger::Trie full;
    const Bytes kA = Bytes(1, SIDEDB_NS_HOUSE) + "hA", kB = Bytes(1, SIDEDB_NS_HOUSE) + "hB";
    full.Put(kA, "a");
    full.Put(kB, "b");
    full.Root();
    full.Forget();
    std::string v;
    BOOST_REQUIRE(full.Get(kA, &v));
    const Bytes ev = full.Evidence();
    int nStatus = 0;
    const std::string out = InChild([&]() {
        ledger::Trie t;
        t.Load(ev);
        EvDB db(t, uint256());
        std::string x;
        if (!db.Get(leveldb::ReadOptions(), kA, &x).ok() || x != "a") End("WRONG the covered read");
        db.Get(leveldb::ReadOptions(), kB, &x);   // not covered: MISSING, and the run ends
    }, nStatus);
    BOOST_CHECK(WIFEXITED(nStatus) && WEXITSTATUS(nStatus) == 0);
    BOOST_CHECK_MESSAGE(out.compare(0, 8, "MISSING ") == 0, out);
    // the store's own bookkeeping is never in the evidence: reading it ends MISSING too
    const std::string out2 = InChild([&]() {
        ledger::Trie t;
        t.Load(ev);
        EvDB db(t, uint256());
        std::string x;
        db.Get(leveldb::ReadOptions(), Bytes(1, SIDEDB_NS_HOUSE) + "u", &x);
    }, nStatus);
    BOOST_CHECK(WIFEXITED(nStatus) && WEXITSTATUS(nStatus) == 0);
    BOOST_CHECK_MESSAGE(out2.compare(0, 15, "MISSING record ") == 0, out2);
}

BOOST_AUTO_TEST_CASE(fbrules_evdb_seek_past_the_ledger_reads_no_evidence)
{
    // A seek at a key past the ledger's namespaces (the root's own records, such as a block's undo record, which the node
    // reads back on regtest) finds no evidence key whatever the evidence covers, and finds the block's own writes there
    ledger::Trie full;
    const Bytes kA = Bytes(1, SIDEDB_NS_HOUSE) + "hA", kB = Bytes(1, SIDEDB_NS_HOUSE) + "hB";
    full.Put(kA, "a");
    full.Put(kB, "b");
    full.Root();
    full.Forget();
    std::string v;
    BOOST_REQUIRE(full.Get(kA, &v));
    const Bytes ev = full.Evidence();   // kB, past kA, is a stub
    int nStatus = 0;
    const std::string out = InChild([&]() {
        ledger::Trie t;
        t.Load(ev);
        EvDB db(t, uint256());
        const Bytes kU = Bytes("u") + Bytes(32, '\x5a');
        std::unique_ptr<leveldb::Iterator> it(db.NewIterator(leveldb::ReadOptions()));
        it->Seek(kU);
        if (it->Valid()) End("WRONG a key past the ledger");
        leveldb::WriteBatch b;
        b.Put(kU + Bytes(4, '\0'), "rec");
        if (!db.Write(leveldb::WriteOptions(), &b).ok()) End("WRONG the write");
        std::unique_ptr<leveldb::Iterator> it2(db.NewIterator(leveldb::ReadOptions()));
        it2->Seek(kU);
        if (!it2->Valid() || it2->key().ToString() != kU + Bytes(4, '\0') || it2->value().ToString() != "rec")
            End("WRONG the block's own write");
        it2->Next();
        if (it2->Valid()) End("WRONG a key past the write");
        End("OK");
    }, nStatus);
    BOOST_CHECK(WIFEXITED(nStatus) && WEXITSTATUS(nStatus) == 0);
    BOOST_CHECK_MESSAGE(out == "OK\n", out);
    // a seek inside the ledger the evidence doesn't cover still ends MISSING
    const std::string out2 = InChild([&]() {
        ledger::Trie t;
        t.Load(ev);
        EvDB db(t, uint256());
        std::unique_ptr<leveldb::Iterator> it(db.NewIterator(leveldb::ReadOptions()));
        it->Seek(kA + "\x01");
    }, nStatus);
    BOOST_CHECK(WIFEXITED(nStatus) && WEXITSTATUS(nStatus) == 0);
    BOOST_CHECK_MESSAGE(out2.compare(0, 8, "MISSING ") == 0, out2);
}

BOOST_AUTO_TEST_SUITE_END()
