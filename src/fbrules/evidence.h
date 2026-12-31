// Copyright (c) 2026 The FreeBank developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
//
// fbrules: which rows are FreeBank's ledger, how the evidence carries them, and the replay database served from the
// evidence (from the proofs session's spike 3). The feed build's recorder includes this file too, so the program and the
// feed hash the same rows the same way.
//
// Replaying, there is no database: every read is answered from the evidence, which must match the fingerprint the
// checker worked out itself, or the run ends MISSING. The block's own writes, applied to the evidence, give the next
// fingerprint.
#ifndef FREEBANK_FBRULES_EVIDENCE_H
#define FREEBANK_FBRULES_EVIDENCE_H

#include <coins.h>
#include <fbrules/ledger_trie.h>
#include <uint256.h>

#include <leveldb/db.h>
#include <leveldb/iterator.h>
#include <leveldb/write_batch.h>

#include <map>
#include <string>
#include <utility>

namespace fbrules {

typedef std::string Bytes;
typedef std::map<Bytes, Bytes> Ledger;
typedef std::map<Bytes, std::pair<bool, Bytes>> Writes;

uint256 U(const ledger::Hash& h);

// ---- which rows are the ledger, and which are a node's own bookkeeping (STATE_ROOT_DESIGN.md, "What goes in") ----
bool IsMarker(const Bytes& k);
bool IsBookkeeping(const Bytes& k);
/** A last-id record holding 0 means the same as none (HashSideDBs), so the fingerprint leaves it out. */
bool IsZeroLastId(const Bytes& k, const Bytes& v);
Bytes CoinKey(const COutPoint& o);
Bytes CoinValue(const Coin& c);

// ---- writes, hashed the same way on both sides ----
struct WriteLog : public leveldb::WriteBatch::Handler {
    std::map<std::string, std::pair<bool, std::string>> m;
    void Put(const leveldb::Slice& k, const leveldb::Slice& v) override { m[k.ToString()] = std::make_pair(true, v.ToString()); }
    void Delete(const leveldb::Slice& k) override { m[k.ToString()] = std::make_pair(false, std::string()); }
    /** The writes that change the ledger: bookkeeping left out, a last-id of 0 as "none". */
    Writes Changes() const;
    uint256 Hash() const;
};
uint256 HashCoinWrites(const CCoinsMap& mapCoins, const uint256& best, uint32_t& n, Writes& w);

// ---- the program's output: one line at a time; MISSING and End finish the run ----
void SetOutput(int fd);
void Say(const std::string& s);
[[noreturn]] void Missing(const std::string& what);
[[noreturn]] void End(const std::string& s);

// ---- replaying: no database exists ----
/** The side DB as the evidence shows it, with the block's writes over it. Writes go to the log only; a read the evidence
 *  doesn't cover ends MISSING. Served to the node's code through CDBWrapper's constructor for a database the caller made. */
struct EvDB : public leveldb::DB {
    ledger::Trie& t;
    const uint256 parent;
    WriteLog w;
    EvDB(ledger::Trie& tIn, const uint256& p) : t(tIn), parent(p) {}
    bool EvNext(const std::string& k, bool inclusive, std::string& out) const;
    bool Next(std::string k, bool inclusive, std::string& out) const;
    bool Value(const std::string& k, std::string& v) const;
    leveldb::Status Put(const leveldb::WriteOptions&, const leveldb::Slice&, const leveldb::Slice&) override;
    leveldb::Status Delete(const leveldb::WriteOptions&, const leveldb::Slice&) override;
    leveldb::Status Write(const leveldb::WriteOptions&, leveldb::WriteBatch* u) override;
    leveldb::Status Get(const leveldb::ReadOptions&, const leveldb::Slice& k, std::string* v) override;
    leveldb::Iterator* NewIterator(const leveldb::ReadOptions&) override;
    const leveldb::Snapshot* GetSnapshot() override;
    void ReleaseSnapshot(const leveldb::Snapshot*) override;
    bool GetProperty(const leveldb::Slice&, std::string*) override { return false; }
    void GetApproximateSizes(const leveldb::Range*, int n, uint64_t* s) override;
    void CompactRange(const leveldb::Slice*, const leveldb::Slice*) override {}
};

/** The coins as the evidence shows them; the block's coin writes are hashed and kept for the next fingerprint. */
struct EvCoins : public CCoinsView {
    ledger::Trie& t;
    uint256 best;
    uint256 h;
    uint32_t n = 0;
    Writes w;
    EvCoins(ledger::Trie& tIn, const uint256& b) : t(tIn), best(b) {}
    bool GetCoin(const COutPoint& o, Coin& coin) const override;
    bool HaveCoin(const COutPoint& o) const override;
    uint256 GetBestBlock() const override { return best; }
    bool BatchWrite(CCoinsMap& m, const uint256& b) override;
};

} // namespace fbrules

#endif // FREEBANK_FBRULES_EVIDENCE_H
