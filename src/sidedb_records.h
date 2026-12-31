// Copyright (c) 2026 The FreeBank developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_SIDEDB_RECORDS_H
#define BITCOIN_SIDEDB_RECORDS_H

#include <stddef.h>
#include <stdint.h>
#include <string>
#include <typeinfo>
#include <vector>

class CDBBatch;
class CDBWrapper;
class UnitsKey;

/** Every kind of record in blocks/sidedb, the one LevelDB that holds the side DBs, each behind its namespace byte
 *  (txdb.h SIDEDB_NS_*; 0 is the shared root's own keys). A kind is the key's first byte after the namespace, and it
 *  holds one value type. The table is what the start-up proof that an intact DB never reads Unknown runs on: a
 *  round-trip fuzz target per kind, and a read-only pass over a copy of a node's side DBs (every record decodes). It
 *  also gives each kind's largest value, how it's stored and what a block pays for it; -checkstages checks every side
 *  DB write against it (SideDBWritesOffTable). */
struct SideDBRecordKind {
    char chNamespace;
    unsigned char chPrefix;
    const char* pszName;   // "house D CHouseHeader": the DB, the prefix and the type
    const std::type_info* pType;   // the value's type
    /** Decodes strValue as the kind's type, encodes what it read and decodes that again. True when both decodes
     *  succeed and re-encoding the second gives the same bytes as the first encoding. strWhy says why not. A decoder
     *  that throws anything but std::ios_base::failure is not caught. */
    bool (*fnRoundTrip)(const std::string& strValue, std::string& strWhy);
    /** The largest value, in bytes as stored, that a block's commit, a disconnect or a start-up writer writes under
     *  the kind (a chunked kind: one chunk, SIDEDB_CHUNK_BYTES); 0 for a kind none of them writes (a test's, or one a
     *  DB from an older build may hold). */
    size_t nMaxBytes;
    /** Stored in chunks of at most SIDEDB_CHUNK_BYTES (dbwrapper.h). */
    bool fChunked;
    /** What a block pays for writing the kind, and for reading it where a read is charged. */
    const char* pszCharge;
    /** A kind stored whole whose largest value is over SIDEDB_CHUNK_BYTES: why it isn't chunked, and its neighbour
     *  read measured (a small record's read with a value of the kind's largest keyed just after it). Null otherwise. */
    const char* pszExempt;
    /** Each variable-length field of the value with its rule cap, "field: cap; field: cap" (several fields may share
     *  a cap, "a, b: cap"; a nested struct's field is outer.inner, a vector element's outer[].inner), or "none: fixed
     *  width", or for a kind nMaxBytes 0 names, why none. nMaxBytes is the value with every field at its cap
     *  (sidedb_records_tests record_kinds_largest_records; test/refactor/sidedb_fields_check.py lists the fields). */
    const char* pszFields;
    /** The bytes column: the most bytes a block's side-DB batch holds for the kind's writers, per 1,000 walk units
     *  they pay (nBatchBytesPerKUnits), or per 1,000 weight units for a writer only weight pays
     *  (nBatchBytesPerKWeight). A writer's bytes are every record it writes with the same charge (each with its key,
     *  its value before the block in the block's undo record, and that record's chunk keys: SideDBWriteBatchBytes),
     *  so a kind's figure is the largest of its writers'. A block's batch is then at most its walk units times the
     *  largest walk figure, plus its weight times the largest weight figure, plus SIDEDB_BLOCK_FIXED_BATCH_BYTES
     *  (SideDBBlockBatchBytesBound). Both 0: a kind no block writes, or one written once a block or at start-up (the
     *  fixed part). sidedb_records_tests record_kinds_batch_bytes_column measures each figure. */
    uint32_t nBatchBytesPerKUnits;
    uint32_t nBatchBytesPerKWeight;
};

/** The bytes a block's side-DB batch holds (CDBBatch::SizeEstimate's count) for one key it writes: a value of nValue
 *  bytes (-1: an erase) under a key of nKey bytes as stored, the key's entry in the block's undo record with its value
 *  before the block (nBefore bytes; -1: none), and that entry's share of the undo record's chunk keys, staged with the
 *  record and erased when a later block prunes it. */
uint64_t SideDBWriteBatchBytes(size_t nKey, int64_t nValue, int64_t nBefore);
/** The records a block writes whatever its transactions: the markers, the chain clock's two, the undo record's own
 *  bytes past its entries, and two withdrawal bundle events (a bundle under its two keys and every withdrawal row it
 *  lists, with their before-images). sidedb_records_tests record_kinds_batch_bytes_column counts them. */
extern const uint64_t SIDEDB_BLOCK_FIXED_BATCH_BYTES;
/** The most bytes a block's side-DB batch holds, for its walk units and its weight (the bytes column). */
uint64_t SideDBBlockBatchBytesBound(uint64_t nWalkUnits, uint64_t nWeight);
/** -checkstages: while one is open on this thread (ConnectBlock, around its commit) and fOn, CheckSideDBWritesOnTable
 *  also checks the block's batch: its bytes (CDBBatch::SizeEstimate) at most SideDBBlockBatchBytesBound for the walk
 *  units and weight given, else a line SideDBWritesOffTableTake returns. fOn false (below the family rules' switch, no
 *  walk budget): nothing more is checked. */
class SideDBBatchBoundScope
{
public:
    SideDBBatchBoundScope(bool fOn, uint64_t nWalkUnits, uint64_t nWeight);
    ~SideDBBatchBoundScope();
    SideDBBatchBoundScope(const SideDBBatchBoundScope&) = delete;
    SideDBBatchBoundScope& operator=(const SideDBBatchBoundScope&) = delete;

private:
    bool m_fPrevOn;
    uint64_t m_nPrevWalkUnits;
    uint64_t m_nPrevWeight;
};

/** A house partner record (put together from its 'P' chunks: SerializeHousePartners' bytes, read by
 *  DeserializeHousePartners), as fnRoundTrip checks a kind's value. */
bool RoundTripHousePartners(const std::string& strValue, std::string& strWhy);

/** The table: one entry per (namespace, prefix). */
const std::vector<SideDBRecordKind>& SideDBRecordKinds();
/** The kind of a key in a namespace, or null for a prefix no code writes (a finding when a copy holds one). */
const SideDBRecordKind* FindSideDBRecordKind(char chNamespace, unsigned char chPrefix);

/** The writes in batch (raw keys on the shared side DB) the table doesn't cover, one line each: a key whose namespace
 *  and prefix are no kind's, a value over its kind's nMaxBytes, and a value over SIDEDB_CHUNK_BYTES under a kind
 *  stored whole with no exemption. Erases aren't checked. */
std::vector<std::string> SideDBWritesOffTable(const CDBBatch& batch);
/** -checkstages (g_fnSideDBBatchCheck, dbwrapper.h): on the node's shared side DB (psidedbroot), each line of
 *  SideDBWritesOffTable logged and kept for SideDBWritesOffTableTake; another DB (a test's) isn't checked. */
void CheckSideDBWritesOnTable(const CDBWrapper& db, const CDBBatch& batch, const char* pszWhat);
/** The lines CheckSideDBWritesOnTable found since the last call (the first 20 kept), moved into vOut; their number. */
uint64_t SideDBWritesOffTableTake(std::vector<std::string>& vOut);

/** The value type each units key prefix holds (units.h UNITS_*), or null for a prefix no code writes. The unit-test
 *  prefix '~' holds anything and answers &typeid(void). */
const std::type_info* UnitsValueTypeOf(unsigned char chPrefix);

/** Unit tests: called with every key a CUnitsView reads or writes at a type and that type (units.h), so a site that
 *  reads a key at another type than the one it holds is found. Null (the default): no check. */
typedef void (*UnitsTypeHookFn)(const UnitsKey& key, const std::type_info& type);
extern UnitsTypeHookFn g_fnUnitsTypeHook;

#endif // BITCOIN_SIDEDB_RECORDS_H
