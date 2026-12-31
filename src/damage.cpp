// Copyright (c) 2026 The FreeBank developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <damage.h>

#include <sync.h>
#include <util.h>

#include <assert.h>
#include <atomic>
#include <exception>
#include <set>

bool g_fCheckDamageScope = false;
std::string g_strTestDamagePoint;
int g_nTestDamageHeight = -1;

namespace {
thread_local DamageScope* g_pDamageScopeTop = nullptr;

const int DAMAGE_PATHS = (int)DamagePath::Probe + 1;
std::atomic<bool> g_fUnconsultedLogged[DAMAGE_PATHS];
std::atomic<bool> g_fDisplayLogged[DAMAGE_PATHS];
std::atomic<bool> g_fUnscopedLogged{false};
std::atomic<uint64_t> g_nDamageRecorded{0};

CCriticalSection cs_damageLog;
std::set<std::string> g_setDamageLogged;   // each damaged record is logged once (cs_damageLog)

const char* const TEST_DAMAGE_POINTS[] = {
    "connect-pertx",          // ConnectBlock's per-tx loop (before the check ahead of the undo write)
    "connect-writephase",     // ConnectBlock's write phase (after that check, before the side-DB commit's)
    "mempool",                // AcceptToMemoryPoolWorker's checks
    "sweep",                  // a pooled FreeBank op's re-check after a tip change
    "miner",                  // the block assembler's per-package check
    "startup",                // init's database loop
    "replay",                 // ReplayBlocks' roll-forward
    "disconnect",             // a block's side-DB restore (DisconnectTip, a roll-back, a replay's), before it commits
    "wallet-before-commit",   // CWallet::CommitTransaction, before its check (an op build's damaged read)
    "wallet-after-commit",    // CWallet::CommitTransaction, after the commit
};
} // namespace

const char* DamagePathName(DamagePath path)
{
    switch (path) {
    case DamagePath::Block: return "block";
    case DamagePath::TemplateCheck: return "template check";
    case DamagePath::Mempool: return "mempool";
    case DamagePath::Sweep: return "mempool sweep";
    case DamagePath::Miner: return "block assembler";
    case DamagePath::Rpc: return "RPC";
    case DamagePath::Wallet: return "wallet";
    case DamagePath::Startup: return "start-up";
    case DamagePath::Replay: return "replay";
    case DamagePath::Disconnect: return "disconnect";
    case DamagePath::Display: return "display";
    case DamagePath::Probe: return "probe";
    }
    return "?";
}

DamageScope::DamageScope(DamagePath pathIn)
    : path(pathIn), pParent(g_pDamageScopeTop), fDamaged(false), fConsulted(false), fCommitted(false)
{
    g_pDamageScopeTop = this;
}

DamageScope::~DamageScope()
{
    assert(g_pDamageScopeTop == this);
    g_pDamageScopeTop = pParent;
    if (fConsulted)
        return;
#if __cplusplus >= 201703L
    const bool fUnwinding = std::uncaught_exceptions() > 0;
#else
    const bool fUnwinding = std::uncaught_exception();
#endif
    if (fUnwinding)
        return;
    if (g_fCheckDamageScope) {
        LogPrintf("DamageScope (%s) closed without its owner consulting it (regtest -checkdamagescope)\n",
                  DamagePathName(path));
        assert(!"a DamageScope closed without its owner consulting it");
    }
    if (!g_fUnconsultedLogged[(int)path].exchange(true))
        LogPrintf("DamageScope (%s) closed without its owner consulting it%s\n", DamagePathName(path),
                  fDamaged ? strprintf(" (it saw a damaged record: %s)", strWhat) : std::string());
}

bool DamageScope::Damaged()
{
    fConsulted = true;
    return fDamaged;
}

void DamageScope::LogIfDamaged(const char* pszWhere)
{
    if (Damaged() && !g_fDisplayLogged[(int)path].exchange(true))
        LogPrintf("%s: a damaged record was read (%s); kept the fallback\n", pszWhere, strWhat);
}

bool DamageScope::PeekDamaged()
{
    return g_pDamageScopeTop && g_pDamageScopeTop->fDamaged;
}

bool DamageScope::CurrentPath(DamagePath& pathOut)
{
    for (const DamageScope* s = g_pDamageScopeTop; s; s = s->pParent) {
        if (s->path != DamagePath::Probe) {
            pathOut = s->path;
            return true;
        }
    }
    return false;
}

uint64_t DamageScope::RecordedCount() { return g_nDamageRecorded; }

void DamageScope::Record(const char* pszWhat)
{
    g_nDamageRecorded++;
    DamageScope* s = g_pDamageScopeTop;
    if (!s) {
        if (g_fCheckDamageScope) {
            LogPrintf("Damaged record read with no damage scope open: %s (regtest -checkdamagescope)\n", pszWhat);
            assert(!"a damaged record read with no damage scope open");
        }
        if (!g_fUnscopedLogged.exchange(true))
            LogPrintf("Damaged record read with no damage scope open: %s\n", pszWhat);
        return;
    }
    {
        LOCK(cs_damageLog);
        if (g_setDamageLogged.insert(pszWhat).second)
            LogPrintf("Damaged record (%s path): %s\n", DamagePathName(s->path), pszWhat);
    }
    for (; s; s = s->pParent) {
        if (!s->fDamaged) {
            s->fDamaged = true;
            s->strWhat = pszWhat;
        }
        if (s->path != DamagePath::Probe)   // a probe passes its damage up; a path scope keeps it
            break;
    }
}

void DamageScope::AssertOpen(const char* pszWhat)
{
    if (g_fCheckDamageScope && !g_pDamageScopeTop) {
        LogPrintf("A %s with no damage scope open (regtest -checkdamagescope)\n", pszWhat);
        assert(!"a database read with no damage scope open");
    }
}

void DamageScope::NoteCommitted()
{
    for (DamageScope* s = g_pDamageScopeTop; s; s = s->pParent)
        s->fCommitted = true;
}

std::string DamageScope::CurrentWhat()
{
    if (g_pDamageScopeTop && !g_pDamageScopeTop->strWhat.empty())
        return g_pDamageScopeTop->strWhat;
    return "a record";
}

bool IsKnownTestDamagePoint(const std::string& strName)
{
    for (const char* p : TEST_DAMAGE_POINTS)
        if (strName == p)
            return true;
    return false;
}

void TestDamagePoint(const char* pszName, int nHeight)
{
    if (g_strTestDamagePoint.empty() || g_strTestDamagePoint != pszName)
        return;
    if (g_nTestDamageHeight >= 0 && nHeight != g_nTestDamageHeight)
        return;
    DamageScope::Record("a record at a test damage point (regtest -testdamagepoint)");
}
