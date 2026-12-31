// Copyright (c) 2026 The FreeBank developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_UNITS_H
#define BITCOIN_UNITS_H

// The units DB (blocks/Units/; docs-local/GOLD_USD_SCOPE.md): the chain state that is neither a coin nor a house
// record - issued tokens, token pools, the chain clock, house rates and rate keys, charters, swaps and shortfalls, the
// per-house indexes. Its undo is generic, so several ops on one record in a block, and chain-wide totals, need no
// per-op priors: each block writes the before-image of every key it touched, keyed by its hash, in the same batch as
// the new values and the best-block marker.
//  - ConnectBlock reads and writes through a CUnitsView over the DB and hands it to WriteBlock at the end. A
//    template check (fJustCheck) and the mempool use a view and drop it.
//  - DisconnectBlock (real disconnects only) undoes the block if the marker is at it.
//  - The marker follows the House/Bill/Pool DBs' crash rule: at a descendant of the block being connected means its
//    effects are already here (the coins DB lagged), and the block's units sections are skipped, not re-applied.

#include <clientversion.h>
#include <dbwrapper.h>
#include <serialize.h>
#include <sidedb_records.h>
#include <streams.h>
#include <uint256.h>

#include <boost/optional.hpp>

#include <map>
#include <typeinfo>
#include <utility>
#include <vector>

/** A units-DB key: a prefix byte, then fixed-width big-endian fields, so leveldb's byte order is the fields' order
 *  (range scans by house, by height). Stored raw, with no length; inside another record write its bytes (`v`). */
class UnitsKey
{
public:
    std::vector<unsigned char> v;

    UnitsKey() {}
    explicit UnitsKey(unsigned char chPrefix) : v(1, chPrefix) {}

    UnitsKey& U8(uint8_t x) { v.push_back(x); return *this; }
    UnitsKey& U32(uint32_t x) { for (int i = 3; i >= 0; i--) v.push_back((x >> (8 * i)) & 0xff); return *this; }
    UnitsKey& U64(uint64_t x) { for (int i = 7; i >= 0; i--) v.push_back((x >> (8 * i)) & 0xff); return *this; }
    UnitsKey& Hash(const uint256& h) { v.insert(v.end(), h.begin(), h.end()); return *this; }
    /** Variable-length bytes: only as the last field, or the order breaks. */
    UnitsKey& Bytes(const std::vector<unsigned char>& b) { v.insert(v.end(), b.begin(), b.end()); return *this; }

    bool HasPrefix(const UnitsKey& prefix) const
    {
        return prefix.v.size() <= v.size() && std::equal(prefix.v.begin(), prefix.v.end(), v.begin());
    }
    bool operator<(const UnitsKey& o) const { return v < o.v; }
    bool operator==(const UnitsKey& o) const { return v == o.v; }
    bool operator!=(const UnitsKey& o) const { return v != o.v; }

    template <typename Stream>
    void Serialize(Stream& s) const
    {
        if (!v.empty())
            s.write((const char*)v.data(), v.size());
    }
    /** The DB hands a key over as a stream holding exactly its bytes. */
    template <typename Stream>
    void Unserialize(Stream& s)
    {
        v.resize(s.size());
        if (!v.empty())
            s.read((char*)v.data(), v.size());
    }
};

typedef std::vector<unsigned char> UnitsValue;   // a serialized record
typedef boost::optional<UnitsValue> UnitsSlot;   // none = no such key

/** Unit tests: every typed read or write of a units key reports the type it uses (sidedb_records.h). */
template <typename T>
inline void UnitsTypeHook(const UnitsKey& key)
{
    if (g_fnUnitsTypeHook)
        g_fnUnitsTypeHook(key, typeid(T));
}

/** Key prefixes: every record kind has its own byte. */
static const unsigned char UNITS_BEST_BLOCK = 'Z';
static const unsigned char UNITS_DB_VERSION = 'v';      // -> uint32 the layout version
/** The units DB's layout version. 3 = no forks (D-2026-11-05-3). 4 (D-2026-11-07-1): the oracle, vault, bond, exit
 *  and reporter records are gone, and the chain clock and house rates are new. A DB with blocks in it and another (or
 *  no) version was written by another build and is refused (CheckOrWriteVersion): from layout 5 on a -reindex rebuilds
 *  it; an older one needs blocks/ and chainstate/ resynced from peers. */
static const uint32_t UNITS_DB_VERSION_CURRENT = 6;   // 5: clock records per height (H), demand bids (B), shortfall ledger (M);
                                                      // 6: CHouseRate's nPrev2Bid / nPrev2PostActive
// Since layout 6 the units records have changed under disk format 8 instead (coins.h): the token record's new fields,
// the vault records ('e', 'i', 'x'), the USD rate series ('U', 'g', 'J') and CHouseRate's earlier postings. The list of
// every units record kind and its bytes is the golden table (test/format_golden.inc), and the layout stamp (coins.h
// FREEBANK_DISK_LAYOUT_STAMP) refuses a datadir from any other layout.
static const unsigned char UNITS_BLOCK_UNDO = 'u';
static const unsigned char UNITS_TEST = '~';     // unit tests only
static const unsigned char UNITS_ISSUED_TOKEN = 'T';    // + token id -> CIssuedToken (issued.h)
static const unsigned char UNITS_ISSUED_FROZEN = 'F';   // + outpoint -> uint64 frozen units, set by FREEZE / UNFREEZE
static const unsigned char UNITS_ISSUED_BURN = 'R';     // + token id + sequence -> CIssuedBurn

static const unsigned char UNITS_TOKEN_POOL = 'L';     // + token id -> CTokenPool (issued.h)
static const unsigned char UNITS_DEMANDED = 'q';        // + house + demand tag -> uint64 units of demanded notes
// Retired by D-2026-11-07-1 (never reuse): V A P D G E N n b f r k h y w p j. Q, X and Y, retired then too, are the
// rate and charter counters below: a DB of any other layout is refused, so no older row can be read as one.
// D-2026-11-07-1 (houserate.h): the chain clock and each house's own rate.
static const unsigned char UNITS_CHAIN_CLOCK = 'c';      // -> CChainClock (one record: the last connected block's clock)
static const unsigned char UNITS_CLOCK_AT = 'H';         // + height -> CClockAt the chain's active and monotone time at that block
static const unsigned char UNITS_SHORTFALL = 'M';        // + house -> CShortfallLedger (failed-swap shortfalls within the lapse)
static const unsigned char UNITS_DEMAND_BID = 'B';       // + house + demand height -> uint64 the bid that demand is priced at
static const unsigned char UNITS_HOUSE_RATE = 'o';       // + house -> CHouseRate (its current and previous posted rate)
static const unsigned char UNITS_RATE_DAY = 'd';         // + house + day -> CRateDay (the highest bid and ask in effect that day)
static const unsigned char UNITS_RATE_KEY = 'K';         // + house -> the rate key's public key (set by the partners)
static const unsigned char UNITS_CHARTER = 'C';          // + house -> CHouseCharter (the gold tokens it pays in kind)
static const unsigned char UNITS_SWAP = 'S';             // + hash lock -> CSwapRecord (every swap ever: H is used once)
static const unsigned char UNITS_RATE_KEY_SEQ = 'Q';      // + house -> uint64 SETKEYs connected (a SETKEY binds it)
static const unsigned char UNITS_RATE_POST_SEQ = 'Y';     // + house -> uint64 POSTs + SETKEYs connected (a POST binds it)
static const unsigned char UNITS_CHARTER_SEQ = 'X';       // + house -> uint64 charter ops connected
static const unsigned char UNITS_SWAP_PENDING = 'W';     // + house -> uint64 mg of its swaps not yet done or paid
// D-2026-12-23-3 (design M): the house's USD rate, a second series of the same records (cents per gram).
static const unsigned char UNITS_HOUSE_RATE_USD = 'U';   // + house -> CHouseRate (its USD rate)
static const unsigned char UNITS_RATE_DAY_USD = 'g';     // + house + day -> CRateDay (the highest USD bid and ask that day)
// D-2026-12-23-3: the house's vault display (the house vault op, op 22), facts only.
static const unsigned char UNITS_HOUSE_VAULT = 'e';      // + house -> CHouseVault (the Ethereum addresses it names)
static const unsigned char UNITS_HOUSE_VAULT_SEQ = 'i';  // + house -> uint64 vault ops connected
static const unsigned char UNITS_HOUSE_VAULT_REMOVED = 'x';   // + house + the vault op's sequence -> CHouseVaultRemoved
// Draft 4 H (D-2026-12-23-3): the USD bid in effect at a USD-choice demand, which values the USD tokens a discharge
// delivers for it (the ECX bid at a demand is 'B').
static const unsigned char UNITS_DEMAND_BID_USD = 'J';   // + house + demand height -> uint64 cents per gram

inline UnitsKey IssuedTokenKey(const uint256& tokenID) { return UnitsKey(UNITS_ISSUED_TOKEN).Hash(tokenID); }
inline UnitsKey IssuedFrozenKey(const uint256& txid, uint32_t n) { return UnitsKey(UNITS_ISSUED_FROZEN).Hash(txid).U32(n); }
inline UnitsKey IssuedBurnKey(const uint256& tokenID, uint64_t nSeq) { return UnitsKey(UNITS_ISSUED_BURN).Hash(tokenID).U64(nSeq); }
/** D-2026-11-04-1 (3c): every demanded note's units by house and full demand tag (the tag fixes how its interest runs),
 *  so the waterfall counts the interest its demands have accrued. */
inline UnitsKey DemandedKey(uint32_t nHouseID, uint32_t nDemandTag) { return UnitsKey(UNITS_DEMANDED).U32(nHouseID).U32(nDemandTag); }
inline UnitsKey TokenPoolKey(const uint256& tokenID) { return UnitsKey(UNITS_TOKEN_POOL).Hash(tokenID); }

/** One block's undo: the value every key it touched had before it. */
struct CUnitsBlockUndo
{
    std::vector<std::pair<UnitsKey, UnitsSlot>> vBefore;

    template <typename Stream>
    void Serialize(Stream& s) const
    {
        WriteCompactSize(s, vBefore.size());
        for (const std::pair<UnitsKey, UnitsSlot>& p : vBefore) {
            ::Serialize(s, p.first.v);
            const uint8_t fPresent = p.second ? 1 : 0;
            ::Serialize(s, fPresent);
            if (fPresent)
                ::Serialize(s, *p.second);
        }
    }
    template <typename Stream>
    void Unserialize(Stream& s)
    {
        const uint64_t n = ReadCompactSize(s);
        vBefore.clear();
        for (uint64_t i = 0; i < n; i++) {
            UnitsKey key;
            ::Unserialize(s, key.v);
            uint8_t fPresent;
            ::Unserialize(s, fPresent);
            if (fPresent > 1)
                throw std::ios_base::failure("CUnitsBlockUndo: bad presence flag");
            UnitsSlot slot;
            if (fPresent) {
                UnitsValue value;
                ::Unserialize(s, value);
                slot = value;
            }
            vBefore.emplace_back(std::move(key), std::move(slot));
        }
    }
};

/** Access to the units database (blocks/Units/). */
class CUnitsDB : public CSideDBView
{
public:
    CUnitsDB(size_t nCacheSize, bool fMemory = false, bool fWipe = false);
    //! Refactor 2: a view on the shared side DB (blocks/sidedb).
    explicit CUnitsDB(CDBWrapper& root);
    ~CUnitsDB();   // detaches the clock index from it

    bool ReadValue(const UnitsKey& key, UnitsValue& value) const { return ReadValueRecord(key, value) == ReadResult::Found; }
    /** As ReadRecord: Absent, Found, or Unreadable (the stored byte vector doesn't decode; recorded as damage). */
    FB_NODISCARD ReadResult ReadValueRecord(const UnitsKey& key, UnitsValue& value) const;
    bool GetBestBlock(uint256& hashBlock) const;
    /** The marker's three answers (an unreadable one is recorded as damage). */
    FB_NODISCARD ReadResult GetBestBlockRecord(uint256& hashBlock) const;
    /** At startup: a DB with no blocks yet gets the current version; one with blocks must carry it. */
    bool CheckOrWriteVersion(std::string& strError);

    /** Refactor 2: a block's final values (each key's new value; none erases it) into batch, the shared block batch, whose
     *  one undo record covers them; no units record or marker. False, writing nothing more, on a reserved key. */
    bool StageBlockChanges(WriteSetBatch& batch, const CUnitsBlockUndo& changes, const uint256& hashBlock);

    /** Does the block's undo record exist (the up-front depth check, SideDBUndoReachable)? */
    bool HaveBlockUndo(const uint256& hashBlock) const;
    /** The block's undo record: every key it changed, with its value before (the coverage log reads the keys). */
    bool GetBlockUndo(const uint256& hashBlock, CUnitsBlockUndo& undo) const;

    /** Up to nMax stored (key, value) pairs with this prefix, from start (inclusive; empty = from the prefix), in key
     *  order. */
    std::vector<std::pair<UnitsKey, UnitsValue>> Scan(const UnitsKey& prefix, const UnitsKey& start, size_t nMax) const;

private:
    friend struct SideDBTestAccess;
    /** Test-only (refactor 2: a side DB never commits by itself; SideDBTestAccess reaches these). A block's units as a
     *  DB of its own wrote them before refactor 2: the new value of every key in mapChange (none erases it), the block's
     *  undo record (mapBefore: each key's value before), the marker = hashBlock, pHashPrune's record erased, in one
     *  batch. WriteBlockChanges reads the before-images from this DB. UndoBlock undoes one such block (false, writing
     *  nothing, if its record is missing or unreadable). */
    bool WriteBlock(const std::map<UnitsKey, UnitsSlot>& mapChange, const std::map<UnitsKey, UnitsSlot>& mapBefore,
                    const uint256& hashBlock, const uint256* pHashPrune = nullptr);
    bool WriteBlockChanges(const CUnitsBlockUndo& changes, const uint256& hashBlock, const uint256* pHashPrune = nullptr);
    bool UndoBlock(const uint256& hashBlock, const uint256& hashPrev);
};

/** The clock index: the clock records ('H', one a height from 1) of the units DB at the tip, held in memory for the one
 *  DB init attaches it to, so a window's clock search reads memory, not the DB. Only that DB's reads use it, and only
 *  for heights it holds: a view's own writes are read first (CUnitsView reaches the DB only for a key it hasn't
 *  written), and any other key or height reads the DB as before.
 *
 *  It changes only after a commit: each side DB batch's keys are checked once its write returns (g_fnSideDBCommitted),
 *  and a batch that writes or erases a clock record at a height it holds cuts it below that height; then it reads on
 *  from the DB. Its lock is held from just before such a write (g_fnSideDBCommitBefore) until then, so no read falls
 *  between the DB's change and its own. A failed write, or any damage recorded (DamageScope::RecordedCount moves),
 *  drops it; it isn't served again until reloaded (at once on a failed write, after the next written batch on damage).
 *
 *  A load reads the DB's records from height 1 and stops at the first gap, a record that isn't 16 bytes or doesn't
 *  decode, or an nActive below the one before; it logs such an early stop. Heights past it read the DB, with its damage
 *  path. 16 bytes a height. The rules program (src/fbrules) never attaches it. All under its own lock; its writers run
 *  under cs_main. */
/** Attach the index to db (init, once the side DBs pass their start-up checks) and load it; one DB at a time. */
void ClockIndexAttach(const CUnitsDB& db);
void ClockIndexDetach();
bool ClockIndexAttached();
bool ClockIndexAttachedTo(const CUnitsDB& db);
/** The heights held (1..n); 0 if detached. */
uint32_t ClockIndexHeights();
/** -checkclockindex (regtest, and the unit tests): every read the index serves is read from the DB too, under its lock,
 *  and a difference aborts. */
extern bool g_fCheckClockIndex;
/** Test-only: the reads the index has served. */
uint64_t ClockIndexServedForTest();

/** DAMAGED rule (readview_damaged.md §3a-2): a units value's bytes as T. False on a decoder error (std::ios_base::failure),
 *  which is recorded as damage in the reader's scope (damage.h); anything else propagates. CUnitsView::Get and GetRecord
 *  decode through here, and so do the scans that decode a value. */
namespace units_detail {
/** The decode alone (the caller has run the type hook once). */
template <typename T>
bool DecodeUnitsBytes(const UnitsValue& value, T& obj)
{
    try {
        CDataStream ss(value, SER_DISK, CLIENT_VERSION);
        ss >> obj;
    } catch (const std::ios_base::failure&) {
        DamageScope::Record("a units DB record that doesn't decode");
        return false;
    }
    return true;
}
} // namespace units_detail

template <typename T>
bool DecodeUnitsValue(const UnitsKey& key, const UnitsValue& value, T& obj)
{
    UnitsTypeHook<T>(key);
    return units_detail::DecodeUnitsBytes(value, obj);
}

/** A block's (or a check's) window on the units state: reads fall through to the DB, writes stay here until Write.
 *  The first write of a key records its before-image for the undo. pdb may be null: an empty state (unit tests). */
class CUnitsView
{
public:
    explicit CUnitsView(const CUnitsDB* pdbIn) : pdb(pdbIn) {}

    /** Absent, Found, or Unreadable (the stored byte vector doesn't decode; recorded as damage). */
    FB_NODISCARD ReadResult GetRawRecord(const UnitsKey& key, UnitsValue& value) const;
    bool GetRaw(const UnitsKey& key, UnitsValue& value) const { return GetRawRecord(key, value) == ReadResult::Found; }
    bool Have(const UnitsKey& key) const { UnitsValue value; return GetRaw(key, value); }
    void PutRaw(const UnitsKey& key, const UnitsValue& value);
    void Erase(const UnitsKey& key);

    /** A record's three answers: Absent (a real answer: the caller keeps its default), Found, or Unreadable (recorded
     *  as damage in the reader's scope, so its owner turns the read into Unknown: damage.h). */
    template <typename T>
    FB_NODISCARD ReadResult GetRecord(const UnitsKey& key, T& obj) const
    {
        UnitsTypeHook<T>(key);
        UnitsValue value;
        const ReadResult r = GetRawRecord(key, value);
        if (r != ReadResult::Found)
            return r;
        return units_detail::DecodeUnitsBytes(value, obj) ? ReadResult::Found : ReadResult::Unreadable;
    }
    /** True only if Found: an unreadable record reads false here too, and is recorded as damage. */
    template <typename T>
    bool Get(const UnitsKey& key, T& obj) const
    {
        return GetRecord(key, obj) == ReadResult::Found;
    }
    template <typename T>
    void Put(const UnitsKey& key, const T& obj)
    {
        UnitsTypeHook<T>(key);
        CDataStream ss(SER_DISK, CLIENT_VERSION);
        ss << obj;
        PutRaw(key, UnitsValue(ss.begin(), ss.end()));
    }

    /** Has the DB under this view connected a block past genesis (its marker is set and isn't genesis)? Block 1's
     *  connect writes the chain clock and the marker in one batch, and its undo takes both back (the marker to genesis),
     *  so a marker past genesis with no clock is damage (ClockRecordAt). No DB: false. */
    bool DBHasConnected() const;

    /** As CUnitsDB::Scan, over the DB with this view's writes applied. */
    std::vector<std::pair<UnitsKey, UnitsValue>> Scan(const UnitsKey& prefix, const UnitsKey& start, size_t nMax) const;

    /** Record every write from here, so RollBackJournal can put the view back exactly as it was
     *  (CommitJournal keeps the writes). The block template's per-package check applies a package in place and undoes it
     *  on failure; copying the view per package would be quadratic in the keys earlier packages wrote (2,000 BURNs:
     *  ~1 s). */
    void BeginJournal() { vJournal.clear(); fJournal = true; }
    void CommitJournal() { vJournal.clear(); fJournal = false; }
    void RollBackJournal();

    /** The keys this view changed (a key written back to its old value is left out) with their new and old values. */
    void GetChanges(std::map<UnitsKey, UnitsSlot>& mapChange, std::map<UnitsKey, UnitsSlot>& mapBefore) const;
    bool IsEmpty() const { return mapChange.empty(); }

private:
    const CUnitsDB* pdb;
    std::map<UnitsKey, UnitsSlot> mapChange;   // current value of every key written
    std::map<UnitsKey, UnitsSlot> mapBefore;   // its value before the first write

    UnitsSlot ReadDB(const UnitsKey& key) const;
    ReadResult ReadDBRecord(const UnitsKey& key, UnitsValue& value) const;
    void Set(const UnitsKey& key, const UnitsSlot& slot);

    struct JournalEntry {
        UnitsKey key;
        bool fHadChange;       // the key was in mapChange before this write
        UnitsSlot change;      // its value there
        bool fHadBefore;       // the key was in mapBefore before this write
    };
    bool fJournal = false;
    std::vector<JournalEntry> vJournal;
};

/** An issued coin's frozen units as consensus counts them: a FREEZE / UNFREEZE record for its outpoint wins, else the
 *  frozen units its creating annex gave it (nAnnexFrozen, the coin's nIssuedFrozen). Read from pdb as it stands, i.e. at
 *  the tip for punitsdb; a FREEZE still in the mempool isn't counted. A read, no rule. */
inline uint64_t IssuedFrozenUnits(const CUnitsDB* pdb, const uint256& txid, uint32_t n, uint64_t nAnnexFrozen)
{
    uint64_t nFrozen = nAnnexFrozen;
    if (pdb) {
        CUnitsView view(pdb);
        view.Get(IssuedFrozenKey(txid, n), nFrozen);
    }
    return nFrozen;
}

#endif // BITCOIN_UNITS_H
