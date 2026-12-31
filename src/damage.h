// Copyright (c) 2026 The FreeBank developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_DAMAGE_H
#define BITCOIN_DAMAGE_H

#include <readout.h>   // FB_NODISCARD

#include <cstdint>
#include <string>

/** Who owns a read that found a damaged record, and so decides what Unknown means there.
 *
 *  Block / TemplateCheck: ConnectBlock's wrapper; the node aborts (DamageAbort), the block is never marked invalid.
 *  Mempool: AcceptToMemoryPoolWithTime; refused at score 0 (bad-clock-record-missing), never inserted.
 *  Sweep: one pooled tx's re-check after a tip change; the tx is kept.
 *  Miner: one package's check in the block assembler; the package is skipped, nothing blamed or evicted.
 *  Rpc: CRPCTable::execute; an error, or after a wallet commit the result with the node's warning set.
 *  Wallet: the wallet's own entries; Unknown is "not refused" / "not passed", the tx is kept.
 *  Startup / Replay: the start is refused with -reindex advice. Disconnect: the node aborts before any flush.
 *  Display: read-only readers whose fallback changes no verdict; logged, the fallback kept.
 *  Probe: a cache's fill; its damage also goes to the enclosing scope, and the cache doesn't store the answer. */
enum class DamagePath { Block, TemplateCheck, Mempool, Sweep, Miner, Rpc, Wallet, Startup, Replay, Disconnect, Display,
                        Probe };

const char* DamagePathName(DamagePath path);

/** Regtest -checkdamagescope (the strict suite sets it): a units read with no scope open, and a scope closed without
 *  its owner consulting it, assert. Without it the first costs one load and the second logs. */
extern bool g_fCheckDamageScope;

/** One owner's window on damaged reads. A thread-local stack; RAII; not copyable.
 *
 *  A path scope (everything but Probe) keeps its damage: it never passes it to the enclosing scope, so a mempool check
 *  inside an RPC answers for itself and a sweep after a block can't reach the next template check. The owner consults
 *  Damaged() on every exit; a check inside the path that must stop before a write calls PeekDamaged(). */
class DamageScope
{
public:
    explicit DamageScope(DamagePath path);
    ~DamageScope();
    DamageScope(const DamageScope&) = delete;
    DamageScope& operator=(const DamageScope&) = delete;

    /** Was a damaged record read inside this scope? Marks the scope consulted. */
    FB_NODISCARD bool Damaged();
    /** Display readers: consult, and log once per path if damaged; the caller keeps its fallback. */
    void LogIfDamaged(const char* pszWhere);
    /** Did a wallet commit happen inside this scope (NoteCommitted)? */
    bool Committed() const { return fCommitted; }
    /** The first damaged record this scope saw ("" if none). */
    const std::string& What() const { return strWhat; }
    DamagePath Path() const { return path; }

    /** The innermost scope's damage, without consulting it: a check inside the path, before a write. */
    static bool PeekDamaged();
    /** A source reader that makes an Unknown, or a rule's own consistency check that finds two records contradicting
     *  each other, calls this. what: a static string naming the record. */
    static void Record(const char* pszWhat);
    /** How many times Record has run, in any scope or none (the clock index stops serving when it moves, units.h). */
    static uint64_t RecordedCount();
    /** Every units read calls this: under -checkdamagescope, a read with no scope open asserts. */
    static void AssertOpen(const char* pszWhat);
    /** CWallet::CommitTransaction calls this after a commit, so the RPC that made it returns its result. */
    static void NoteCommitted();
    /** The innermost scope's first damaged record, for DamageAbort's text. */
    static std::string CurrentWhat();
    /** The innermost path scope's path (probes skipped); false if none is open. The admission caches key on it: the
     *  path picks the coin view a check reads through (ATMP's mempool view, a sweep's). */
    static bool CurrentPath(DamagePath& pathOut);

private:
    const DamagePath path;
    DamageScope* const pParent;
    bool fDamaged;
    bool fConsulted;
    bool fCommitted;
    std::string strWhat;
};

/** Regtest -testdamagepoint=<name>[@<height>]: the named point records damage in the open scope, as a damaged read
 *  there would (a test hook, like -testcrashpoint). */
extern std::string g_strTestDamagePoint;
extern int g_nTestDamageHeight;
bool IsKnownTestDamagePoint(const std::string& strName);
void TestDamagePoint(const char* pszName, int nHeight);

#endif // BITCOIN_DAMAGE_H
