// Copyright (c) 2026 The FreeBank developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <fbrules/evidence.h>

#include <hash.h>
#include <streams.h>
#include <tinyformat.h>
#include <txdb.h>
#include <utilstrencodings.h>
#include <version.h>

#include <cstdlib>
#include <cstring>
#include <unistd.h>

namespace fbrules {

uint256 U(const ledger::Hash& h)
{
    uint256 u;
    memcpy(u.begin(), h.b, 32);
    return u;
}

bool IsMarker(const Bytes& k) { return k == "Z" || (k.size() == 2 && k[0] >= 1 && k[0] <= 6 && k[1] == 'Z'); }

bool IsBookkeeping(const Bytes& k)
{
    if (k.empty() || k[0] < 1 || k[0] > 6) return true;   // the store's own rows: its marker, undo records, key
    if (k.size() < 2) return true;
    return IsMarker(k) || k[1] == 'u' || (k[0] == SIDEDB_NS_BILL && k[1] == 'r') || (k[0] == SIDEDB_NS_HOUSE && k[1] == 'N') ||
           (k[0] == SIDEDB_NS_UNITS && k[1] == 'v');
}

bool IsZeroLastId(const Bytes& k, const Bytes& v)
{
    static const auto h = HouseDB::LastIdZeroRecord(), b = BillDB::LastIdZeroRecord();
    return (k == SIDEDB_NS_HOUSE + h.first && v == h.second) || (k == SIDEDB_NS_BILL + b.first && v == b.second);
}

Bytes CoinKey(const COutPoint& o)
{
    Bytes k("C");
    k.append((const char*)o.hash.begin(), 32);
    for (int i = 3; i >= 0; i--) k.push_back((char)(o.n >> (8 * i)));
    return k;
}

Bytes CoinValue(const Coin& c)
{
    CDataStream s(SER_DISK, CLIENT_VERSION);
    s << c;
    return s.str();
}

Writes WriteLog::Changes() const
{
    Writes w;
    for (const auto& kv : m)
        if (!IsBookkeeping(kv.first))
            w[kv.first] = kv.second.first && !IsZeroLastId(kv.first, kv.second.second) ? kv.second : std::make_pair(false, Bytes());
    return w;
}

uint256 WriteLog::Hash() const
{
    CHashWriter h(SER_GETHASH, 0);
    h << Changes();
    return h.GetHash();
}

uint256 HashCoinWrites(const CCoinsMap& mapCoins, const uint256& best, uint32_t& n, Writes& w)
{
    std::map<COutPoint, std::string> m;
    for (const auto& kv : mapCoins) {
        if (!(kv.second.flags & CCoinsCacheEntry::DIRTY)) continue;
        std::string v;
        if (!kv.second.coin.IsSpent()) {
            CDataStream ss(SER_DISK, CLIENT_VERSION);
            ss << kv.second.coin;
            v = ss.str();
        }
        m[kv.first] = v;
        w[CoinKey(kv.first)] = std::make_pair(!kv.second.coin.IsSpent(), v);
    }
    n = m.size();
    CHashWriter h(SER_GETHASH, 0);
    h << m << best;
    return h.GetHash();
}

static int g_fdOut = 1;

void SetOutput(int fd) { g_fdOut = fd; }

void Say(const std::string& s)
{
    const std::string l = s + "\n";
    if (write(g_fdOut, l.data(), l.size()) < 0) _exit(3);
}

void Missing(const std::string& what)
{
    Say("MISSING " + what);
    _exit(0);
}

void End(const std::string& s)
{
    Say(s);
    _exit(0);
}

bool EvDB::EvNext(const std::string& k, bool inclusive, std::string& out) const
{
    // Every key at or after one whose first byte is past the ledger's is past it too: none, whatever the evidence holds
    if (!k.empty() && (unsigned char)k[0] > 6) return false;
    try {
        return t.LowerBound(k, inclusive, out) && out[0] <= 6;
    } catch (const ledger::Missing& m) {
        Missing(m.what);
    }
}

bool EvDB::Next(std::string k, bool inclusive, std::string& out) const
{
    while (true) {
        std::string e;
        const bool fE = EvNext(k, inclusive, e);
        auto o = inclusive ? w.m.lower_bound(k) : w.m.upper_bound(k);
        if (!fE && o == w.m.end()) return false;
        if (o != w.m.end() && (!fE || o->first <= e)) {
            if (o->second.first) {
                out = o->first;
                return true;
            }
            k = o->first;
            inclusive = false;
            continue;
        }
        out = e;
        return true;
    }
}

bool EvDB::Value(const std::string& k, std::string& v) const
{
    auto o = w.m.find(k);
    if (o != w.m.end()) {
        v = o->second.second;
        return o->second.first;
    }
    if (IsMarker(k)) {   // the checker knows which block it is on
        v.assign((const char*)parent.begin(), 32);
        return true;
    }
    if (!IsBookkeeping(k)) {
        try {
            return t.Get(k, &v);
        } catch (const ledger::Missing& m) {
            Missing(m.what);
        }
    }
    Missing("record " + HexStr(k.substr(0, 12)));
}

leveldb::Status EvDB::Put(const leveldb::WriteOptions&, const leveldb::Slice&, const leveldb::Slice&) { abort(); }
leveldb::Status EvDB::Delete(const leveldb::WriteOptions&, const leveldb::Slice&) { abort(); }
leveldb::Status EvDB::Write(const leveldb::WriteOptions&, leveldb::WriteBatch* u) { return u->Iterate(&w); }

leveldb::Status EvDB::Get(const leveldb::ReadOptions&, const leveldb::Slice& k, std::string* v)
{
    return Value(k.ToString(), *v) ? leveldb::Status::OK() : leveldb::Status::NotFound(k);
}

const leveldb::Snapshot* EvDB::GetSnapshot() { abort(); }
void EvDB::ReleaseSnapshot(const leveldb::Snapshot*) { abort(); }

void EvDB::GetApproximateSizes(const leveldb::Range*, int n, uint64_t* s)
{
    for (int i = 0; i < n; i++) s[i] = 0;
}

namespace {
struct EvIter : public leveldb::Iterator {
    const EvDB& d;
    bool f = false;
    std::string k, v;
    explicit EvIter(const EvDB& dIn) : d(dIn) {}
    void Go(const std::string& from, bool incl)
    {
        std::string n;
        f = d.Next(from, incl, n);
        if (f) {
            k = n;
            if (!d.Value(k, v)) abort();
        }
    }
    bool Valid() const override { return f; }
    void SeekToFirst() override { Go(std::string(), true); }
    void SeekToLast() override { abort(); }
    void Seek(const leveldb::Slice& t) override { Go(t.ToString(), true); }
    void Next() override { Go(std::string(k), false); }
    void Prev() override { abort(); }
    leveldb::Slice key() const override { return k; }
    leveldb::Slice value() const override { return v; }
    leveldb::Status status() const override { return leveldb::Status::OK(); }
};
} // namespace

leveldb::Iterator* EvDB::NewIterator(const leveldb::ReadOptions&) { return new EvIter(*this); }

bool EvCoins::GetCoin(const COutPoint& o, Coin& coin) const
{
    Bytes v;
    try {
        if (!t.Get(CoinKey(o), &v)) return false;
    } catch (const ledger::Missing& m) {
        Missing(m.what);
    }
    CDataStream s(v.data(), v.data() + v.size(), SER_DISK, CLIENT_VERSION);
    s >> coin;
    return true;
}

bool EvCoins::HaveCoin(const COutPoint& o) const
{
    Coin coin;
    return GetCoin(o, coin);
}

bool EvCoins::BatchWrite(CCoinsMap& m, const uint256& b)
{
    h = HashCoinWrites(m, b, n, w);
    return true;
}

} // namespace fbrules
