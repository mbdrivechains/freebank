// Copyright (c) 2026 The FreeBank developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
//
// fbrules: FreeBank's rules program for a miner's checker (from the proofs session's MVP). It runs FreeBank's own checks
// on one block, from the node's own objects, with the hooks in chain.h, bmmcache.h, versionbits.cpp and validation.cpp
// pointing at what the job holds; freebankd never sets them.
//
// It reads one job on stdin and answers on stdout. No files, no network, no clock. Everything in the job except "block" and
// "evidence" comes from the miner's own side. The job carries no past headers and no eCash list: the program asks for the ones it
// reads (JOB_WINDOW_DESIGN.md, "The interface, fixed for the build"; JOB_WINDOW_PROGRAM.md).
//   job:     network <name> | family <main|test> | arg <-name=value> ... | state <hex: fingerprint, last deposit> |
//            headers <n> <commitment: the parent's branch, headers 1..n, as a Merkle mountain range> | peaks <hex, largest first> |
//            l1 <height> <hash: E, the eCash block that committed to this block> | block <hex> | evidence <hex> | go
//   asks:    ASK headers <a> <b>      ->  OK <headers a..b, hex> [<the siblings of leaf b-1, bottom up, hex>] | UNKNOWN
//            ASK l1 <hash>            ->  <height> | NONE          (eCash at or below E)
//            ASK l1at <height>        ->  <hash> | NONE
//            ASK events <from> <to>   ->  OK <the enforcer's JSON> | ERR <its error>
//            ASK commitment <block>   ->  YES <hex> | NONE | UNKNOWN
//            ASK time <block>         ->  <seconds> | UNKNOWN
//   answer:  VALID, height, state, bundle, headers <n+1> <commitment>, END | INVALID <why> | CANTTELL <why> | MISSING <what> | REFUSED <why>
#include <fbrules/evidence.h>
#include <fbrules/hooks.h>

#include <base58.h>
#include <bmmcache.h>
#include <chain.h>
#include <chainparams.h>
#include <chainparamsbase.h>
#include <consensus/validation.h>
#include <crypto/common.h>
#include <crypto/sha256.h>
#include <house.h>
#include <key.h>
#include <l1client.h>
#include <pubkey.h>
#include <refusal_ban.h>
#include <script/sigcache.h>
#include <streams.h>
#include <sync.h>
#include <txdb.h>
#include <univalue.h>
#include <util.h>
#include <utilstrencodings.h>
#include <utiltime.h>
#include <validation.h>
#include <versionbits.h>

#include <boost/algorithm/string.hpp>

#include <set>
#include <unistd.h>

namespace fbrules {

//! All the program reads, the job and every answer to its asks together; past it the job ends CANTTELL before more is parsed
static const size_t MAX_INPUT_BYTES = (size_t)512 << 20;

static bool ReadLine(std::string& s)
{
    // seen: how far the unread part has been searched already, so a long line costs its length, not its square (pass 2, #12)
    static std::string buf; static size_t at = 0, seen = 0;
    s.clear();
    while (true) {
        const size_t nl = buf.find('\n', seen > at ? seen : at);
        if (nl != std::string::npos) { s.assign(buf, at, nl - at); at = seen = nl + 1; return true; }
        seen = buf.size() - at; buf.erase(0, at); at = 0;
        char b[65536]; const ssize_t r = read(0, b, sizeof(b));
        if (r <= 0 || buf.size() > (512u << 20)) return false;
        static size_t nTotal = 0;
        nTotal += (size_t)r;
        if (nTotal > MAX_INPUT_BYTES) End("CANTTELL the input is larger than the program reads");
        buf.append(b, r);
    }
}

#ifdef FBRULES_TEST_KNOBS   // ./configure --enable-fbrules-test-knobs, for the proofs session's tests only, never in a release
                            // (JOB_WINDOW_PROGRAM.md): a smaller first window, every eCash read asked (E too, nothing remembered),
                            // one guard turned off at a time, and a list of which reader asked what
static const char* Knob(const char* k) { const char* v = getenv(k); return v ? v : ""; }
static bool Off(const char* who) { return !strcmp(Knob("PROOFS_MUTATE"), who); }
static int Window() { return *Knob("PROOFS_WINDOW") ? atoi(Knob("PROOFS_WINDOW")) : 72; }
static bool AskAll() { return *Knob("PROOFS_ASK_ALL"); }
static void Trace(const char* who, const std::string& what)
{
    if (!*Knob("PROOFS_TRACE")) return;
    FILE* f = fopen(Knob("PROOFS_TRACE"), "a"); if (f) { fprintf(f, "%s %s\n", who, what.c_str()); fclose(f); }
}
#else
static bool Off(const char*) { return false; }
static int Window() { return 72; }
static bool AskAll() { return false; }
static void Trace(const char*, const std::string&) {}
#endif

// CheckMainchainConnection answers yes while the eCash list is the program's (its hook), so no answer needs a time stamp
static std::string Ask(const std::string& q)
{
    Say("ASK " + q); std::string s;
    if (!ReadLine(s)) End("CANTTELL no answer from the shared part");
    return s;
}
static bool Num(const std::string& s, uint64_t max, uint64_t& v)   // a decimal number up to max
{
    if (s.empty() || s.size() > 18) return false;
    v = 0; for (const char c : s) { if (c < '0' || c > '9') return false; v = v * 10 + (c - '0'); }
    return v <= max;
}
static bool Hash32(const std::string& s) { return s.size() == 64 && IsHex(s); }
static std::vector<std::string> Words(const std::string& s) { std::vector<std::string> w; boost::split(w, s, boost::is_any_of(" ")); return w; }

// ---- the parent's headers as a Merkle mountain range (JOB_WINDOW_DESIGN.md, "The interface"). Every hash is one SHA-256, tagged (C2).
static uint256 Sha(unsigned char tag, const unsigned char* a, size_t na, const unsigned char* b = nullptr, size_t nb = 0)
{
    uint256 r; CSHA256().Write(&tag, 1).Write(a, na).Write(b, nb).Finalize(r.begin()); return r;
}
struct Mmr {
    uint64_t n = 0; std::vector<uint256> peaks;   // one for each set bit of n, largest first
    uint256 Root() const
    {
        unsigned char c[8]; WriteLE64(c, n); const unsigned char t = 2; CSHA256 h; h.Write(&t, 1).Write(c, 8);
        for (const uint256& p : peaks) h.Write(p.begin(), 32);
        uint256 r; h.Finalize(r.begin()); return r;
    }
    void Add(const uint256& leaf)   // the trailing ones of n are the peaks that merge with the new leaf
    {
        uint256 x = leaf;
        for (uint64_t m = n; m & 1; m >>= 1) { x = Sha(1, peaks.back().begin(), 32, x.begin(), 32); peaks.pop_back(); }
        peaks.push_back(x); n++;
    }
    void Find(uint64_t i, size_t& k, uint64_t& j, int& levels) const   // leaf i's peak k, its place j in it, and the peak's levels
    {
        uint64_t s = 0; k = 0;
        for (int b = 63; b >= 0; b--) if (n >> b & 1) { if (i < s + (1ull << b)) { j = i - s; levels = b; return; } s += 1ull << b; k++; }
        End("CANTTELL a header is missing");   // i >= n: the callers never ask that
    }
};
static int SkipHeight(int h) { const auto L = [](int x) { return x & (x - 1); }; return h < 2 ? 0 : (h & 1) ? L(L(h - 1)) + 1 : L(h); }   // chain.cpp's

/** The headers the program holds: runs of contiguous headers of the parent's branch, each at its true height, plus the new block.
 *  The node's code reaches them only through the hooks the hooks adds, so a walk below a run asks for the rest (C4, C5). */
struct Headers : public ProofsHeaders {
    Mmr mmr;                                       // the parent's branch, from the job
    std::map<int, CBlockIndex*> held;              // by height
    std::map<int, uint256> prevOf;                 // each held header's hashPrevBlock
    CChain* chain = nullptr;                       // chainActive, once it is set: a held header goes in at its height
    CBlockIndex* Add(const CBlockHeader& h, int nHeight)
    {
        const auto r = mapBlockIndex.insert(std::make_pair(h.GetHash(), (CBlockIndex*)nullptr));
        if (!r.second || held.count(nHeight)) End("CANTTELL a header came twice");
        CBlockIndex* q = r.first->second = new CBlockIndex(h);
        q->phashBlock = &r.first->first; q->hashMainBlock = h.hashMainchainBlock; q->nHeight = nHeight; q->nTimeMax = q->nTime;
        q->nTx = 1; q->nChainTx = nHeight + 1; q->nStatus = BLOCK_VALID_SCRIPTS | BLOCK_HAVE_DATA;   // as when every header was held
        held[nHeight] = q; prevOf[nHeight] = h.hashPrevBlock;
        const auto lo = held.find(nHeight - 1), hi = held.find(nHeight + 1);
        if (lo != held.end()) {
            if (h.hashPrevBlock != lo->second->GetBlockHash()) End("CANTTELL the headers don't link");
            q->pprev = lo->second; q->nTimeMax = std::max(lo->second->nTimeMax, q->nTime);   // within its run only: nothing here reads it
        }
        if (hi != held.end()) { if (prevOf[nHeight + 1] != q->GetBlockHash()) End("CANTTELL the headers don't link"); hi->second->pprev = q; }
        q->BuildSkip();                                                   // pskip stays null (the hooks, C5)
        if (Off("BuildSkip") && q->pprev) q->pskip = q->pprev->GetAncestor(SkipHeight(nHeight));
        if (chain && nHeight <= chain->Height()) chain->PlaceForRules(nHeight, q);
        return q;
    }
    // Ask for headers a..b. Take them only if the top one is leaf b-1 under the parent's commitment, and the rest link up to it (C2)
    void Fetch(int a, int b)
    {
        const std::string r = Ask(strprintf("headers %d %d", a, b));
        if (r.compare(0, 3, "OK ")) End(strprintf("CANTTELL a header is missing: no answer for headers %d to %d", a, b));
        const size_t sp = r.find(' ', 3);
        const std::string hx = r.substr(3, sp == std::string::npos ? std::string::npos : sp - 3), sx = sp == std::string::npos ? "" : r.substr(sp + 1);
        size_t k; uint64_t j; int levels; mmr.Find(b - 1, k, j, levels);
        if (hx.size() != (size_t)(b - a + 1) * 272 || !IsHex(hx) || sx.size() != (size_t)levels * 64 || (levels && !IsHex(sx)))
            End(strprintf("CANTTELL the answer for headers %d to %d is the wrong size", a, b));
        const std::vector<unsigned char> raw = ParseHex(hx), sib = ParseHex(sx);
        uint256 x = Sha(0, &raw[raw.size() - 136], 136);   // the path's steps come from b and n, never from the answer
        for (int l = 0; l < levels; l++) x = j >> l & 1 ? Sha(1, &sib[32 * l], 32, x.begin(), 32) : Sha(1, x.begin(), 32, &sib[32 * l], 32);
        if (x != mmr.peaks[k]) End(strprintf("CANTTELL header %d doesn't match the header commitment", b));
        std::vector<CBlockHeader> v(b - a + 1); CDataStream s(raw, SER_NETWORK, PROTOCOL_VERSION);
        for (CBlockHeader& h : v) s >> h;
        for (size_t i = 1; i < v.size(); i++) if (v[i].hashPrevBlock != v[i - 1].GetHash()) End("CANTTELL the headers don't link");
        for (size_t i = 0; i < v.size(); i++) Add(v[i], a + (int)i);
    }
    // Every header in lo..hi not held, top down, at most 2,016 an answer (C8)
    void Need(int lo, int hi)
    {
        lo = std::max(lo, 1);
        if (hi > (int)mmr.n) End("CANTTELL a header is missing above the parent");
        for (int h = hi; h >= lo; h--) {
            if (held.count(h)) continue;
            int a = h; while (a > lo && !held.count(a - 1) && h - a + 1 < 2016) a--;
            Fetch(a, h); h = a;
        }
    }
    void Mine(const CBlockIndex* p) { const auto it = held.find(p->nHeight); if (it == held.end() || it->second != p) End("CANTTELL a header is missing: a block outside the program's index"); }
    void Below(const CBlockIndex* p, int lo, const char* who) override
    {
        Trace(who, strprintf("%d below %d", lo, p->nHeight)); if (Off(who)) return;
        for (const CBlockIndex* q = p; q->nHeight > std::max(lo, 0); q = q->pprev)
            if (!q->pprev) { Mine(q); Need(lo, q->nHeight - 1); if (!q->pprev) End(std::string("CANTTELL a header is missing below ") + who); }
    }
    const CBlockIndex* At(const CBlockIndex* p, int h) override
    {
        Trace("GetAncestor", strprintf("%d below %d", h, p->nHeight));
        if (Off("GetAncestor")) { while (p->nHeight > h) { assert(p->pprev); p = p->pprev; } return p; }   // as before the patch
        Mine(p);
        if (!held.count(h)) Need(h - 10, h);   // with the 10 below: the median time past that usually follows (BIP68) needs no second ask
        return held.at(h);                     // every held header is on p's branch
    }
    CBlockIndex* InChain(const CChain* c, int h) override
    {
        Trace("chainActive", strprintf("%d", h)); if (c != &chainActive || Off("chainActive")) return nullptr;   // the program uses no other chain
        if (!held.count(h)) Need(h - 10, h);
        return held.at(h);
    }
    [[noreturn]] void Unsupported(const char* who) override { End(std::string("CANTTELL a header is missing: the program doesn't walk headers by ") + who); }
};

/** The eCash blocks the program holds: E, from the job, and what it has asked. A map, so its size doesn't follow eCash's height. A block
 *  it doesn't hold is asked for, never taken as absent (C3). The answers must agree with each other and stay at or below E. */
struct L1List : public ProofsL1List {
    size_t nE = 0; std::map<size_t, uint256> at; std::map<uint256, size_t> pos; std::set<uint256> none;
    void Put(size_t n, const uint256& h, const char* who)
    {
        if (h.IsNull() || n > nE) End(strprintf("CANTTELL an eCash answer above E or null (%s)", who));   // null hashes never go in
        const auto a = at.find(n); const auto p = pos.find(h);
        if ((a != at.end() && a->second != h) || (p != pos.end() && p->second != n) || none.count(h)) End(strprintf("CANTTELL eCash's answers disagree (%s)", who));
        at[n] = h; pos[h] = n;
    }
    size_t Count() override { Trace("Count", ""); return Off("Count") ? 0 : nE + 1; }
    bool Pos(const uint256& h, size_t& n, const char* who) override
    {
        Trace(who, "l1 " + h.ToString());
        if (h.IsNull()) return false;                          // never in the list, as in the node's
        const auto p = pos.find(h); if (p != pos.end() && !AskAll()) { n = p->second; return true; }
        if (none.count(h) || Off(who)) return false;           // NONE: not on eCash at or below E (C7: the miner checks the negatives too)
        const std::string a = Ask("l1 " + h.ToString()); uint64_t v;
        if (a == "NONE") { none.insert(h); return false; }
        if (!Num(a, nE, v)) End(strprintf("CANTTELL eCash's answer for block %s isn't a height up to E (%s)", h.ToString(), who));
        Put(v, h, who); n = v; return true;
    }
    uint256 At(size_t n, const char* who) override
    {
        Trace(who, strprintf("l1at %u (E %u)", n, nE));
        const auto a = at.find(n); if (a != at.end() && !AskAll()) return a->second;
        if (n > nE) End(strprintf("CANTTELL eCash height %u is above E (%s)", n, who));   // the readers check the size first
        if (Off(who)) return uint256();
        const std::string r = Ask(strprintf("l1at %u", n));
        if (!Hash32(r)) End(strprintf("CANTTELL eCash's answer for height %u isn't a block (%s)", n, who));
        const uint256 h = uint256S(r); Put(n, h, who); return h;
    }
    [[noreturn]] void Unsupported(const char* who) override { End(std::string("CANTTELL the program doesn't read the eCash list by ") + who); }
};
static Headers g_hd; static L1List g_l1;

struct AskOracle : public L1Oracle {
    L1Answer EventsInWindow(const uint256& s, const uint256& e, L1PegEvents& ev) override {
        ev = L1PegEvents();
        const std::string a = Ask("events " + s.ToString() + " " + e.ToString());
        if (a.compare(0, 3, "OK ")) return ClassifyPegEventsError(a);
        UniValue r(UniValue::VOBJ);
        if (!r.read(a.substr(3)) || !ParsePegEvents(r, ev)) { ev = L1PegEvents(); return L1Answer::UNKNOWN; }
        return L1Answer::YES; }
    L1Answer BmmCommitment(const uint256& m, const uint256& h) override {
        const std::string a = Ask("commitment " + m.ToString());
        if (a == "NONE") return L1Answer::NO;
        if (a.compare(0, 4, "YES ") || a.size() != 68 || !IsHex(a.substr(4))) return L1Answer::UNKNOWN;
        return uint256(ParseHex(a.substr(4))) == h ? L1Answer::YES : L1Answer::NO; }
    L1Answer BmmBlockTime(const uint256& m, const uint256& h, uint32_t& t) override {
        t = 0; if (BmmCommitment(m, h) != L1Answer::YES) return L1Answer::UNKNOWN;
        const std::string a = Ask("time " + m.ToString());
        return ParseUInt32(a, &t) && t ? L1Answer::YES : L1Answer::UNKNOWN; }
};

/** Does this refusal condemn the block for good? Only when FreeBank's own list (refusal_ban.cpp) says the reason is about the block or the
 *  ledger before it. A refusal that rests on eCash's answers, on this machine or on a missing parent, or that no list knows, is "can't tell":
 *  the commitment stays unmatched and the block is judged again later (security's CK-1 b; CORE10 per freebankd).
 *  Three reasons carry a detail and are in no list, though they rest on nothing but the block, the coins it spends and its height: a script
 *  that fails (security's CK-N6; ConnectBlock checks scripts under the block rules only, so "non-mandatory" is final here too) and an old
 *  version number. FreeBank since dfbd8171 says "block-validation-failed" for a script when it runs without script threads, which is listed. */
static bool Final(const std::string& reason)
{
    for (const char* p : {"mandatory-script-verify-flag-failed", "non-mandatory-script-verify-flag", "bad-version"})
        if (reason.substr(0, reason.find_first_of(" (")) == p) return true;
    bool fKnown = false;
    const BanClass c = RefusalBanClass(reason, fKnown);
    return fKnown && (c == BanClass::BYTES || c == BanClass::STATE || c == BanClass::HELD);
}

int Run()
{
    SetOutput(1);
    std::map<std::string, std::string> j; std::vector<std::string> vArg; std::string l;
    while (ReadLine(l) && l != "go") {
        const size_t sp = l.find(' '); const std::string k = l.substr(0, sp), v = sp == std::string::npos ? "" : l.substr(sp + 1);
        if (k == "arg") vArg.push_back(v); else j[k] = v;
    }
    if (l != "go") End("CANTTELL the job was cut short");
    SHA256AutoDetect(); ECC_Start(); static ECCVerifyHandle verify; fPrintToDebugLog = false; fPrintToConsole = false;
    for (const std::string& a : vArg) { const size_t eq = a.find('='); gArgs.ForceSetArg(a.substr(0, eq), eq == std::string::npos ? "1" : a.substr(eq + 1)); }
    gArgs.ForceSetArg("-maxsigcachesize", "1");
    InitSignatureCache(); InitScriptExecutionCache();
    // Payout addresses decode by eCash's network family, which the node learns from eCash itself at start-up. The job must say it:
    // get it wrong and an honest bundle looks invalid ("bad-bundle-invalid")
    const std::string& strNet = j["network"];
    if (strNet != CBaseChainParams::MAIN && strNet != CBaseChainParams::BETA && strNet != CBaseChainParams::REGTEST &&
        strNet != CBaseChainParams::EASYNET)
        End("CANTTELL the job names no network this release knows");
    if (j["network"] == "regtest") gArgs.ForceSetArg("-regtest", "1");
    if (j["family"] != "main" && j["family"] != "test") End("CANTTELL the job doesn't name eCash's address family");
    g_fMainchainMainFamily = j["family"] == "main";
    SelectParams(j["network"]);
    // Regtest's rule switches. FreeBank's test worlds start their nodes with them, so a job carries them as args. init.cpp applies
    // them through globals, not gArgs (AppInitParameterInteraction at 50c92899), so each is applied here the same way, with the same
    // checks. On a public network init.cpp won't start with any of them, and a bad value stops it: both end CANTTELL here.
    // Not here, because they never change a verdict: -diskformatversion, -sidedbundodepth (0 above), -checkstages,
    // -checkdamagescope, -testdamagepoint, -testcrashpoint, -replaylog*, -pegbundlewindow (the L1 client's), and the mempool's.
    {
        static const char* const SWITCHES[] = {"-familyruleheight", "-nativetokenheight", "-housepooltime", "-dollarpooltime", "-realclock",
            "-attestcadence", "-stressedwindow", "-rampperiod", "-dormant", "-depositstartheight", "-vbparams"};
        for (const char* k : SWITCHES) {
            if (gArgs.IsArgSet(k) && j["network"] != "regtest") End(strprintf("CANTTELL %s may only be set on regtest", k));
            if (gArgs.IsArgSet(strprintf("-no%s", k + 1))) End(strprintf("CANTTELL the job negates %s: give it a value", k));
        }
        const auto Height = [](const char* k, int64_t nMax) {   // strict, as init.cpp: empty, a typo or a negation never reads as 0
            int64_t n = 0;
            if (!ParseInt64(gArgs.GetArg(k, ""), &n) || n < 0 || n > nMax) End(strprintf("CANTTELL a bad %s", k));
            return (int)n;
        };
        if (gArgs.IsArgSet("-familyruleheight")) UpdateFamilyRuleHeight(Height("-familyruleheight", Consensus::FAMILY_RULE_HEIGHT_NEVER));
        if (gArgs.IsArgSet("-nativetokenheight")) UpdateNativeTokenHeight(Height("-nativetokenheight", Consensus::NATIVE_TOKEN_HEIGHT_NEVER));
        if (gArgs.IsArgSet("-housepooltime") || gArgs.IsArgSet("-dollarpooltime")) {
            const Consensus::Params& cp = Params().GetConsensus();
            int64_t v[2] = {cp.nNotePoolTime, cp.nDollarPoolTime}; const char* names[2] = {"-housepooltime", "-dollarpooltime"};
            for (int i = 0; i < 2; i++) {
                if (!gArgs.IsArgSet(names[i])) continue;
                v[i] = gArgs.GetArg(names[i], Consensus::LATER_RULE_NEVER); if (v[i] < 0) End(strprintf("CANTTELL a bad %s", names[i]));
            }
            UpdateLaterRuleTimes(v[0], v[1]);
        }
        if (gArgs.GetBoolArg("-realclock", false)) UpdateClockIsHeight(false);
        if (j["network"] == "regtest") {   // init.cpp sets these two on regtest whether or not they're given
            const int64_t c = gArgs.GetArg("-attestcadence", (int64_t)HOUSE_ATTEST_CADENCE), w = gArgs.GetArg("-stressedwindow", (int64_t)HOUSE_STRESSED_WINDOW);
            if (c < 1 || c > 100000 || w < 1 || w > 1000000) End("CANTTELL a bad -attestcadence or -stressedwindow");
            HOUSE_ATTEST_CADENCE = (uint32_t)c; HOUSE_STRESSED_WINDOW = (uint32_t)w;
        }
        if (gArgs.IsArgSet("-rampperiod")) {
            const int64_t n = gArgs.GetArg("-rampperiod", (int64_t)1);
            if (n < 1 || n > 1000000) End("CANTTELL a bad -rampperiod");
            UpdateRampPeriodForTest((uint32_t)n);
        }
        if (gArgs.IsArgSet("-dormant")) UpdateChainDormantForTest(gArgs.GetBoolArg("-dormant", false));
        if (gArgs.IsArgSet("-depositstartheight")) {
            const int64_t n = gArgs.GetArg("-depositstartheight", (int64_t)0);
            if (n < 0 || n > std::numeric_limits<int>::max()) End("CANTTELL a bad -depositstartheight");
            UpdateDepositStartL1Height((int)n);
        }
        for (const std::string& a : vArg) {   // -vbparams=<deployment>:<start>:<end>, any number of them (gArgs keeps only the last)
            if (a != "-vbparams" && a.compare(0, 10, "-vbparams=") != 0) continue;
            const std::string v = a.substr(std::min<size_t>(a.size(), 10)); std::vector<std::string> p; boost::split(p, v, boost::is_any_of(":")); int64_t nStart = 0, nEnd = 0; int d = -1;
            if (p.size() != 3 || !ParseInt64(p[1], &nStart) || !ParseInt64(p[2], &nEnd)) End("CANTTELL a bad -vbparams");
            for (int i = 0; i < (int)Consensus::MAX_VERSION_BITS_DEPLOYMENTS; i++) if (p[0] == VersionBitsDeploymentInfo[i].name) d = i;
            if (d < 0) End("CANTTELL a bad -vbparams");
            UpdateVersionBitsParameters(Consensus::DeploymentPos(d), nStart, nEnd);
        }
    }
    const CChainParams& params = Params();
    nScriptCheckThreads = 0; hashAssumeValid = uint256(); g_nSideDBUndoDepth = 0;

    const auto Raw = [&](const char* k) { if (!IsHex(j[k]) && !j[k].empty()) End(strprintf("REFUSED %s is not hex", k)); return ParseHex(j[k]); };
    if (!j["peaks"].empty() && !IsHex(j["peaks"])) End("CANTTELL the job's peaks are not hex");
    const std::vector<unsigned char> st = Raw("state"), pk = Raw("peaks"), bl = Raw("block"), ed = Raw("evidence");
    if (st.size() != 64) End("CANTTELL the job is malformed");
    uint256 rootBefore, lastDeposit; memcpy(rootBefore.begin(), st.data(), 32); memcpy(lastDeposit.begin(), st.data() + 32, 32);
    CBlock block;
    try { CDataStream s(bl, SER_NETWORK, PROTOCOL_VERSION); s >> block; if (!s.empty()) End("REFUSED extra bytes after the block"); }
    catch (const std::exception&) { End("REFUSED the block doesn't parse"); }
    if (block.vtx.empty()) End("REFUSED no transactions");

    // The parent's branch: n headers, the commitment, and the peaks it is made from. The count is bound into the commitment (C2)
    Headers& hd = g_hd; std::vector<std::string> ws = Words(j["headers"]); uint64_t n = 0, e = 0;
    if (ws.size() != 2 || !Num(ws[0], 1 << 30, n) || !Hash32(ws[1])) End("CANTTELL the job's headers line is malformed");
    hd.mmr.n = n;
    if (pk.size() != 32 * (size_t)__builtin_popcountll(n)) End("CANTTELL the job's peaks don't fit its header count");
    for (size_t i = 0; i < pk.size(); i += 32) { uint256 p; memcpy(p.begin(), &pk[i], 32); hd.mmr.peaks.push_back(p); }
    const uint256 root = hd.mmr.Root();
    if (ParseHex(ws[1]) != std::vector<unsigned char>(root.begin(), root.end())) End("CANTTELL the job's peaks don't match its header commitment");
    // E: the eCash block that committed to this block. Every eCash answer is limited to it and below (C3, C7)
    L1List& l1 = g_l1; ws = Words(j["l1"]);
    if (ws.size() != 2 || !Num(ws[0], 1 << 30, e) || !Hash32(ws[1])) End("CANTTELL the job's l1 line is malformed");
    l1.nE = e;
    if (uint256S(ws[1]) != block.hashMainchainBlock) End("CANTTELL the job's eCash block isn't the one the block names");
    if (!AskAll()) l1.Put(e, block.hashMainchainBlock, "the job");
    g_pProofsHeaders = &hd; g_pProofsL1 = &l1;   // from here on, a walk below what is held and every eCash read asks (the hooks)

    LOCK(cs_main);
    hd.Add(params.GenesisBlock().GetBlockHeader(), 0);   // not a leaf: the program has it from its parameters
    // The last 72 headers: the median time past and the reserve proofs' as-of hashes (HOUSE_ATTEST_STALENESS) need no more.
    // The first answer's top is leaf n-1, and the block must name it as its parent (C2)
    if (n) hd.Need(std::max<int>(1, (int)n - Window() + 1), (int)n);
    CBlockIndex* prev = hd.held.at((int)n);
    if (block.hashPrevBlock != prev->GetBlockHash()) End("CANTTELL not the next block");
    if (prev->nHeight == 0 && !(rootBefore.IsNull() && lastDeposit.IsNull())) End("CANTTELL the first ledger is empty");
    prev->hashLastDeposit = lastDeposit; chainActive.SetTip(prev); pindexBestHeader = prev;   // SetTip fills the top run only:
    hd.chain = &chainActive;                                                                   // the rest of what is held goes in here
    for (const auto& x : hd.held) if (x.first <= chainActive.Height()) chainActive.PlaceForRules(x.first, x.second);

    ledger::Trie t;
    try { t.Load(Bytes(ed.begin(), ed.end())); } catch (const ledger::Bad& b) { End("REFUSED evidence: " + b.what); }
    if (U(t.Root()) != rootBefore) End("REFUSED evidence: wrong fingerprint");
    EvDB* const pev = new EvDB(t, prev->GetBlockHash()); AskOracle oracle; SetL1OracleForTest(&oracle);
    psidedbroot.reset(new CDBWrapper(std::unique_ptr<leveldb::DB>(pev)));   // no files: every read goes to the evidence (the views share it)
    psidechaintree.reset(new CSidechainTreeDB(*psidedbroot)); passettree.reset(new BitAssetDB(*psidedbroot)); pbilltree.reset(new BillDB(*psidedbroot));
    phousetree.reset(new HouseDB(*psidedbroot)); ppooltree.reset(new PoolDB(*psidedbroot)); punitsdb.reset(new CUnitsDB(*psidedbroot));

    CValidationState state; EvCoins ec(t, prev->GetBlockHash()); bool ok, fHeaderOk = false, fBodyOk = false;
    // A Merkle root doesn't always pin the body: a 64-byte transaction reads the same as two hashes inside the tree (CVE-2017-12842).
    // So a fault CheckBlock finds blames this copy of the body, never the block, as FreeBank's node does (ProcessNewBlock runs CheckBlock
    // before AcceptBlock, and its failure marks nothing). A copy with a 64-byte transaction may not be the named body at all, so any later
    // fault blames the copy too (pass 1, #4; security: "REFUSED whenever CheckBlock is the step that failed").
    bool fAmbiguous = false;
    for (const auto& tx : block.vtx) fAmbiguous |= ::GetSerializeSize(*tx, SER_NETWORK, PROTOCOL_VERSION | SERIALIZE_TRANSACTION_NO_WITNESS) == 64;
    CBlockIndex* pindex = nullptr;
    {
        // the node's own order: the header, the block on its own, the block after its parent, then all the rules
        CCoinsViewCache inner(&ec);
        fHeaderOk = ContextualCheckBlockHeader(block, state, params, prev, block.GetBlockTime());   // its time is eCash's (CheckBlockBMMTime), so no clock
        // ConnectBlockForRules calls CheckBlock first thing.
        fBodyOk = fHeaderOk && CheckBlock(block, state, params.GetConsensus());
        ok = fBodyOk && ContextualCheckBlock(block, state, params.GetConsensus(), prev);
        if (ok) {
            pindex = hd.Add(block.GetBlockHeader(), (int)n + 1); pindex->nStatus = BLOCK_VALID_TREE | BLOCK_HAVE_DATA | BLOCK_HAVE_UNDO; pindex->nUndoPos = 8;
            ok = ConnectBlockForRules(block, state, pindex, inner, params);
        }
        if (ok) inner.Flush();
    }
    if (!ok) {
        const std::string why = state.GetRejectReason() + (state.GetDebugMessage().empty() ? "" : " (" + state.GetDebugMessage() + ")");
        if (state.GetRejectReason().empty()) End("CANTTELL a check failed without saying why: " + why);   // no reason, no verdict (pass 2, #4)
        if (state.CorruptionPossible()) End("REFUSED the block's contents don't match its header: " + why);
        if (fHeaderOk && !fBodyOk) End("REFUSED this copy of the body fails on its own, which blames the copy, not the block: " + why);
        if (fHeaderOk && fAmbiguous) End("REFUSED this copy has a 64-byte transaction, so it may not be the body its header names: " + why);
        if (state.IsInvalid() && Final(state.GetRejectReason())) End("INVALID " + why);
        End("CANTTELL " + why);
    }
    // The bundle as it stands after this block. The shared part checks it against the name in the blocks that follow. Read before Apply:
    // EvDB already sees this block's writes over the trie the evidence was made for, and Apply may lift a leaf into a stub (pass 2, #22)
    std::string bundle = "none"; uint256 h; SidechainWithdrawalBundle b;
    if (psidechaintree->GetLastWithdrawalBundleHash(h) && !h.IsNull()) {
        if (!psidechaintree->GetWithdrawalBundle(h, b)) End("CANTTELL the named bundle has no record");
        CDataStream s(SER_NETWORK, PROTOCOL_VERSION | SERIALIZE_TRANSACTION_NO_WITNESS); s << CTransaction(b.tx);
        bundle = strprintf("%s %d %u %s", b.status == WITHDRAWAL_BUNDLE_CREATED ? "pending" : b.status == WITHDRAWAL_BUNDLE_SPENT ? "paid" : "failed",
                           b.nHeight, b.vWithdrawalID.size(), HexStr(s.begin(), s.end()));
    }
    Writes w = pev->w.Changes(); w.insert(ec.w.begin(), ec.w.end());
    try { t.Apply(w); } catch (const ledger::Missing& m) { Missing(m.what + ", for the next fingerprint"); }
    const uint256 next = U(t.Root());
    Say("VALID"); Say(strprintf("height %d", pindex->nHeight));
    Say("state " + HexStr(next.begin(), next.end()) + HexStr(pindex->hashLastDeposit.begin(), pindex->hashLastDeposit.end()));
    Say("bundle " + bundle);
    Mmr after = hd.mmr; after.Add(Sha(0, bl.data(), 136));   // the block's own header: the first 136 bytes of the block
    const uint256 r = after.Root(); Say(strprintf("headers %u ", after.n) + HexStr(r.begin(), r.end())); End("END");
}
} // namespace fbrules
