// Copyright (c) 2026 The FreeBank developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// ===========================================================================
// testing (2026-12-24): the house failure invariant model test, I1-I5 (security's wording, gateway
// docs/security/reviews/2026-12-23-bug-patterns.md, "Wording: the house failure invariant (for the model test)"; part 2 of
// testing's three parts of the family refactor, gateway docs/freebank/FAMILY_REFACTOR_PLAN.md "testing's three parts").
//
// It drives the REAL node: every move is a signed transaction sent through AcceptToMemoryPool, and every block is the real
// block assembler's template (BlockAssembler::GenerateBMMBlock over the mempool) connected through ProcessNewBlock ->
// ConnectBlock (sidechain_test::ProcessBlockWithoutMainchain skips only the L1/BMM checks). The search is a bounded,
// exhaustive depth-first walk over every sequence of moves up to a depth (one block per step), backtracking by
// InvalidateBlock (DisconnectBlock undoes every side-DB write, so each branch starts from the node's own state), pruned on
// a canonical key of the node's house record and the test's own record of the obligations (heights relative to the tip,
// capped at the largest window they are compared against).
//
// One house H (two partners, M = 1). Others: one holder K with note coins and deposit receipts; a partner. The alphabet:
//  - the holder: DEMAND a note (mode 1, the formal demand) or a matured deposit receipt, or a queue note (mode 2, at a
//    Deferred house); PROTEST a lapsed obligation; discharge its own demand from its own money (the standing pre-auth,
//    no house authorisation: a holder's own act).
//  - H: answer an open obligation (its authorised discharge: note REDEEM with fPreAuthDischarge or deposit DISCHARGE,
//    signed with its rate key); DEFER (Stressed); ATTEST with a real reserve proof (Deferred: the recovery).
//  - every block, before the moves, each open obligation not yet protested is probed with a PROTEST, through ATMP and
//    through TestBlockValidity on a coinbase+protest block (the block a hostile producer could make).
// The windows are shrunk for the search (WindowScope): the demand window W, the cure (HOUSE_STRESSED_WINDOW); the clock
// is the height (the unit tests' default), so every window counts blocks.
//
// Invariants checked after every block, read from the node's own records (CHouse via phousetree, the consensus helpers
// HouseEffectiveStatus / HouseStressOrigin / HouseCureWindow / ClockDeadlineHeight / HouseInsolventSince):
//  I1 while H has met every obligation by its due height (the test's own record: due = the last block before the
//     spec's window lapses, D + W - 1, restarted at H's own recovery), H is Open: no protest open, no stress origin, no
//     no-cure mark, HouseInsolventSince 0. And no PROTEST of an obligation inside its window is accepted, by ATMP or by
//     a block.
//  I2 H's answer, sent after the others' transactions are pooled, is accepted by ATMP and is in the next block the real
//     assembler builds; a refusal is excused only when a pooled tx of another party closes the same obligation and that
//     tx is mined in the block.
//  I3 the cure is used only by H's failure: when the node marks a fresh protest "no cure" (nNoCureHeight), the previous
//     episode must have been ended by H (its own payment or recovery). If a holder's own act ended it (its discharge of
//     the last protested coin), a protest before that episode's cure would have run out is the episode continuing (the
//     counterfactual: without the holder's act the episode would still be live, and H could pay everything by the cure).
//     And a holder's own discharge never leaves H worse at the next block than the same block without it.
//  I4 at each recovery: the defer end is the recovery; a clean recovery is clean; a cure re-armed with protests open
//     ends no earlier than it did at the DEFER; no claim's window carries across the reopen (a protest probe inside the
//     restarted window is an I4 failure).
//  I5 HousePartnerLiveSplit at the episode start: no TOPUP made after H's first unmet obligation is weight, and the
//     weights don't move inside an episode. (I5 with a protest that waits: its own case, below.)
// The gold and USD switch (hfm_gu_kinds): every demand carries S; D-2026-12-23-9's window probed at each state.
//
// Part 2b (testing 2026-12-25; gateway docs/freebank/fr1/lifecycle.md §3.7 items 12 and 14, security's I4 wording
// §3.8), after every block the model connects (CheckOp; one slot op per house per block, so a block is one op on the
// clock, with any number of status readers beside it):
//  item 12, I4 (a), no backdating, for a block that writes a clock input (HfmClockInputs): every date in I4's scope
//     (HfmDates) is unchanged or >= h+1; an Insolvent status it causes has E >= h+1; a stress origin from before a
//     reopen or an episode end is reused only while that episode's cure, paused as (b) says, still runs at h. The cure
//     is the test's own (OracleCure: from the first protest; a suspension with a protest live pauses it and the recovery
//     resumes it with the time left at I, floored at min(144, window) once per episode, at least 1), never
//     HouseLastEpisodeCureRuns. A protest with none open while that cure runs must reuse it (I3); today it doesn't when
//     the claim lapsed after the episode's end (HFM-I3-1, counted as known).
//  invariant 14: (i1) nStressSinceHeight is 0 or above a non-zero nDeferInvokedHeight; (i2) with a protest live during
//     a suspension, max(nProtestHeight, nDeferEndedHeight) < nDeferInvokedHeight; every protest decrement finds
//     nProtestOpen >= the number paid (S4X-N3's clamp never engages); a block with no op taking the house's slot
//     changes no clock input and no partner's split (at each S that turns a pledge coin late, +-1); at every ATTEST
//     recovery with a protest live, ATTEST's own cure start and window equal HouseStressOrigin and HouseCureWindow, and
//     the nCureLeft it writes is what those give (L1b's evidence for HouseDeferRecovery).
//  And the oracle's cure end equals the node's wherever a live protest stresses the house (I4 (b)).
// ===========================================================================

#include <chainparams.h>
#include <coins.h>
#include <consensus/merkle.h>
#include <consensus/validation.h>
#include <crypto/sha256.h>
#include <deposit.h>
#include <hash.h>
#include <house.h>
#include <houserate.h>
#include <issued.h>
#include <key.h>
#include <keystore.h>
#include <miner.h>
#include <note.h>
#include <policy/policy.h>
#include <pubkey.h>
#include <script/sign.h>
#include <script/standard.h>
#include <streams.h>
#include <test/sidechain_test_util.h>
#include <test/sidedb_test_access.h>
#include <test/test_bitcoin.h>
#include <txdb.h>
#include <txmempool.h>
#include <units.h>
#include <util.h>
#include <utilstrencodings.h>
#include <utiltime.h>
#include <validation.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <cassert>
#include <cstdlib>
#include <functional>
#include <map>
#include <set>
#include <string>
#include <unordered_map>
#include <vector>

namespace {

std::vector<unsigned char> HfmV(const CPubKey& p) { return std::vector<unsigned char>(p.begin(), p.end()); }
std::vector<unsigned char> HfmV(const CScript& s) { return std::vector<unsigned char>(s.begin(), s.end()); }

template <typename T>
std::vector<unsigned char> HfmSer(const T& x)
{
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << x;
    return std::vector<unsigned char>(ss.begin(), ss.end());
}

std::string HfmAmounts(const std::vector<CAmount>& v)
{
    std::string r;
    for (const CAmount a : v)
        r += (r.empty() ? "" : ",") + std::to_string(a);
    return "[" + r + "]";
}

int HfmEnvInt(const char* pszName, int nDefault)
{
    const char* p = getenv(pszName);
    return (p && *p) ? atoi(p) : nDefault;
}

// ---- the search's parameters ------------------------------------------------------------------------------------

enum ObKind { K_NOTE = 0, K_DEPOSIT = 1, K_QUEUE = 2, K_SWAP = 3, K_CHOICE = 4, K_NKINDS = 5 };
const char* const KIND_NAME[K_NKINDS] = {"note", "deposit", "queue", "swap", "gold-choice"};

const int SWAP_PAY_WINDOW_BLOCKS = 1;

struct HfmConfig {
    std::string strName;
    int nDepth = 6;                 // blocks per sequence
    int nMaxOpen = 2;               // obligations open at once
    bool fKind[K_NKINDS] = {true, true, true, true, false};
    uint32_t nDemandWindow = 3;     // W (consensus nDemandWindow; main 1008, regtest 12)
    uint32_t nCure = 4;             // HOUSE_STRESSED_WINDOW (main 1008); the re-arm floor is min(144, it), so the full cure
    bool fHouseDefers = true;       // H's alphabet includes DEFER and the recovery ATTEST
    bool fSelfDischarge = true;     // the holder's own discharge
    bool fPrune = true;
    int64_t nMaxNodes = 0;          // 0: no cap
    // I2's adversary: the others' transactions pay ADV_FEE (above H's), a partner's TOPUP (a non-protective slot op)
    // joins the alphabet, each others' move goes into the pool before H's answer and, in a second step, after it (the
    // eviction attempt), and every pooled pair is put in a block in both orders (rule B).
    bool fAdversary = false;
    // The gold and USD switch (D-2026-12-23-3, -9): native tokens on from the root; every DEMAND carries S, the alphabet
    // offers S at the block (S = h) and at the window's far edge (S = h - 11); a holder's gold-choice demand (mode 3)
    // is answered by H's form-2 discharge delivering gold tokens inside the first hour (sECX after it); and each block
    // the window's edges are probed (S = h - 11 confirms; S = h - 12 and S = h + 1 don't).
    bool fGu = false;
};

/** The search's windows: consensus nDemandWindow and the cure, put back afterwards. The attestation cadence is raised so
 *  no deferral meets its silence clock inside the bound (DEFER needs an attestation within one cadence; the seeded one
 *  stays fresh), and the suspension cap likewise. */
struct WindowScope {
    uint32_t nDemand, nCure, nCadence, nCap;
    std::vector<Consensus::GramStep> vGramSaved;
    explicit WindowScope(const HfmConfig& cfg)
    {
        Consensus::Params& c = const_cast<Consensus::Params&>(Params().GetConsensus());
        vGramSaved = c.vGramSchedule;
        // The swap's 72 h deadline and its day to pay, in blocks of the chain's active time (600 s a block here). Both
        // the SWAP (its deadline) and a protest read the clock as of their block's start, so with the deadline W - 1
        // blocks and the day one an unpaid swap opened in block n can be protested from block n + W, as a note demand
        // can (hfm_control_swap_lapse). After a recovery at E the day restarts: protestable from E + 1.
        assert(cfg.nDemandWindow >= 2);
        for (Consensus::GramStep& st : c.vGramSchedule) {
            st.p.nSwapDeadlineSecs = (cfg.nDemandWindow - 1) * 600;
            st.p.nSwapPayWindowSecs = SWAP_PAY_WINDOW_BLOCKS * 600;
        }
        nDemand = c.nDemandWindow;
        nCap = c.nSuspensionCap;
        nCure = HOUSE_STRESSED_WINDOW;
        nCadence = HOUSE_ATTEST_CADENCE;
        c.nDemandWindow = cfg.nDemandWindow;
        c.nSuspensionCap = 100000;
        HOUSE_STRESSED_WINDOW = cfg.nCure;
        HOUSE_ATTEST_CADENCE = 10000;
    }
    ~WindowScope()
    {
        Consensus::Params& c = const_cast<Consensus::Params&>(Params().GetConsensus());
        c.vGramSchedule = vGramSaved;
        c.nDemandWindow = nDemand;
        c.nSuspensionCap = nCap;
        HOUSE_STRESSED_WINDOW = nCure;
        HOUSE_ATTEST_CADENCE = nCadence;
    }
};

// ---- the test's own record ----------------------------------------------------------------------------------------

/** An obligation presented to H, as the test saw it happen (never read back from the house record). */
struct Ob {
    int nKind = K_NOTE;
    int nDemandH = 0;          // the block its DEMAND confirmed in
    uint256 id;                // the demand id its custody coin carries
    COutPoint coin;            // the coin carrying it now (a PROTEST re-issues it)
    int nReceipt = -1;         // deposit: which seeded receipt
    uint256 hashLock;          // swap: its hash lock (no coin: the notes left circulation at the SWAP)
    uint32_t nBidH = 0;        // at the switch: the demand's S
    bool fOpen = true;
    bool fProtested = false;
    int nProtestH = 0;
    int nCloser = 0;           // 1 = H, 2 = the holder's own act
    int nClosedH = 0;
    bool fFailed = false;      // open at the end of its due block
};

enum Closer { BY_NONE = 0, BY_H = 1, BY_HOLDER = 2 };

/** The spec's protest episode, from the test's own events (D-2026-11-07-3: one cure per 180 days, counted from the
 *  episode's end; a fresh protest starts an episode, insolvent HOUSE_STRESSED_WINDOW after it unless H pays). */
struct Episode {
    bool fLive = false;
    int nStart = 0;
    int nCureDeadline = 0;     // the height the house turns Insolvent unless H pays everything first
    bool fEverEnded = false;
    int nEndH = 0;
    int nEndedBy = BY_NONE;
    int nEndedCureDeadline = 0;
};

/** Item 12's oracle (lifecycle.md §3.7 item 12, security's I4 (a) and (b), §3.8): the episode's cure in words, never
 *  through HouseLastEpisodeCureRuns or HouseCureWindow. It starts at the episode's first protest with the whole window
 *  (HOUSE_STRESSED_WINDOW); a suspension with a protest live pauses it at I and keeps the time left; the recovery at R
 *  resumes it from R with that time, floored at min(144, window) once per episode and at least 1 block; the same when
 *  every protest was paid before R. A discharge that ends the episode while the house is open stops nothing: the cure
 *  runs out at its end whether a protest is live or not, and a protest while it runs reuses it (I3). */
struct OracleCure {
    bool fEpisode = false;     // an episode has started
    bool fNoCure = false;      // it started with no cure (insolvent from nStart + 1)
    bool fPaused = false;      // suspended: the time left at I is kept, nothing in [I, R) counts
    int nStart = 0;            // the cure runs from here ...
    int nWin = 0;              // ... for this many blocks: insolvent from nStart + nWin
    int nLeftAtI = 0;
    bool fFloorUsed = false;
    /** The cure still runs at h (paused counts as running: it hasn't run out). */
    bool Runs(int h) const { return fEpisode && !fNoCure && (fPaused || h < nStart + nWin); }
    int End() const { return nStart + nWin; }
};

struct World {
    std::vector<Ob> vOb;
    int nNextNote = 0, nNextReceipt = 0;
    bool fDeferred = false;    // H's DEFER, not yet recovered (the test's record)
    int nDeferH = 0;
    int nReopenH = 0;          // H's last recovery ATTEST
    bool fHFailed = false;     // some obligation was still open at the end of its due block
    int nFirstFailH = 0;
    bool fFailSinceReopen = false;   // an obligation failed after H's last recovery
    int nCureAtDefer = 0;            // the cure deadline the node gave just before H's last DEFER
    // I5: the partners' TOPUPs (block, coin) and the older-money weights the node gives the live episode, first read
    std::vector<std::pair<int, COutPoint>> vTopup;
    std::vector<CAmount> vWeight;
    Episode ep;
    OracleCure oc;
    std::string strTrace;

    int OpenCount() const
    {
        int n = 0;
        for (const Ob& o : vOb)
            n += o.fOpen ? 1 : 0;
        return n;
    }
    int ProtestedOpen() const
    {
        int n = 0;
        for (const Ob& o : vOb)
            n += o.fOpen && o.fProtested ? 1 : 0;
        return n;
    }
};

/** Item 12 and invariant 14: every clock input (lifecycle.md §3.3 HouseClockInputs and §3.7's per-house oracle inputs),
 *  as one comparable list. */
std::vector<uint64_t> HfmClockInputs(const CHouse& h)
{
    return {(uint64_t)h.status, h.nNoCureHeight, h.nDeferInvokedHeight, h.nLastAttestHeight, h.nStressSinceHeight,
            h.nProtestOpen, h.nProtestHeight, h.nProtestDemandHeight, h.nDeferEndedHeight, h.nCureLeft,
            h.fDeferInEpisode, h.nEpisodeAnchor, h.nEpisodeDeferBlocks, h.fEpisodeFloorUsed, h.nEpisodeEndHeight,
            h.nInsolventHeight, h.nLoanBookFace};
}

/** I4's scope (§3.8): the dates the clock derives, read at height n. 0: no such date. */
std::vector<std::pair<const char*, uint32_t>> HfmDates(const CHouse& h, int n)
{
    const uint32_t nOrigin = HouseStressOrigin(h, n);
    const uint32_t nCureEnd = nOrigin ? ClockDeadlineHeight(nOrigin, HouseCureWindow(h, nOrigin), n).Value() : 0;
    const uint32_t nE = HouseInsolventSince(h, n);
    return {{"cure end", nCureEnd},
            {"defer end", HouseDeferInsolventHeight(h, n)},
            {"defer silence end", HouseDeferSilenceInsolventHeight(h, n)},
            {"defer cap end", HouseDeferCapInsolventHeight(h, n)},
            {"nNoCureHeight", h.nNoCureHeight},
            {"E", nE},
            {"claim window close", HouseClaimWindowCloses(h, n)},
            {"token claim window close", nE ? ClockDeadlineHeight(nE, Params().GetConsensus().nTokenClaimWindow, n).Value() : 0}};
}

std::string HfmU64s(const std::vector<uint64_t>& v)
{
    std::string r;
    for (const uint64_t x : v)
        r += (r.empty() ? "" : ",") + std::to_string(x);
    return "[" + r + "]";
}

/** One block's ops, as the record saw them (set by Apply for the checks after it). */
struct OpFacts {
    int h = 0;
    std::vector<CTransaction> vMined;   // the model's txs in the block
    bool fProtest = false;              // a protest was mined
    int nProtestOb = -1;
    int nProtOpenBefore = 0;            // protested claims open before the block (the test's record)
    int nPaid = 0;                      // protested claims the block's discharges closed
    bool fNodeCont = false, fNodeNoCure = false, fOracleRuns = false;   // a protest with none open
    bool fDefer = false, fRecovery = false;
    OracleCure ocBefore;
};

/** Partner splits (HousePartnerLiveSplit's weight and par per partner) at a grid of episode starts S. */
struct SplitSnap {
    std::vector<uint32_t> vS;
    std::vector<std::vector<std::pair<CAmount, CAmount>>> vSplit;   // [S][partner]
};

/** One block's moves. */
enum OMove { O_NONE = 0, O_DEMAND, O_PROTEST, O_SELF, O_TOPUP };
enum HMove { H_NONE = 0, H_ANSWER, H_DEFER, H_ATTEST };
struct Step {
    int nO = O_NONE, nOArg = 0;   // O_DEMAND: the kind; O_PROTEST / O_SELF: the obligation
    int nH = H_NONE, nHArg = 0;   // H_ANSWER: the obligation
    bool fOAfter = false;         // the others' tx is sent after H's (I2's eviction attempt)
    int nSOff = 0;                // O_DEMAND at the switch: S = h - nSOff
    std::string Label(const World& w) const
    {
        std::string s;
        switch (nO) {
        case O_NONE: s = "-"; break;
        case O_TOPUP: s = "partner P1 TOPUPs"; break;
        case O_DEMAND: s = strprintf("K demands %s%s", KIND_NAME[nOArg], nSOff ? strprintf(" (S = h-%d)", nSOff) : ""); break;
        case O_PROTEST: s = strprintf("K protests #%d(%s)", nOArg, KIND_NAME[w.vOb[nOArg].nKind]); break;
        case O_SELF: s = strprintf("K self-discharges #%d(%s)", nOArg, KIND_NAME[w.vOb[nOArg].nKind]); break;
        }
        s += " / ";
        switch (nH) {
        case H_NONE: s += "-"; break;
        case H_ANSWER: s += strprintf("H pays #%d(%s)", nHArg, KIND_NAME[w.vOb[nHArg].nKind]); break;
        case H_DEFER: s += "H DEFERs"; break;
        case H_ATTEST: s += "H ATTESTs (recovers)"; break;
        }
        if (fOAfter)
            s += " (H's tx first)";
        return s;
    }
};

/** The house as the next block sees it (the node's records; nothing here is the test's own). */
struct NodeView {
    CHouse house;
    int nTip = 0;
    char chEff = 'o';
    uint32_t nStressOrigin = 0;
    uint32_t nCureDeadline = 0;        // insolvent from here by the cure (0: not stressed)
    uint32_t nInsolventSince = 0;
    uint32_t nDeferInsolvent = 0;
    std::string Describe() const
    {
        return strprintf("tip %d eff %c protestOpen %u protestH %u noCure %u epEnd %u deferInv %u deferEnd %u cureLeft %u "
                         "stressOrigin %u cureDeadline %u insolventSince %u deferInsolvent %u",
                         nTip, chEff, house.nProtestOpen, house.nProtestHeight, house.nNoCureHeight,
                         house.nEpisodeEndHeight, house.nDeferInvokedHeight, house.nDeferEndedHeight, house.nCureLeft,
                         nStressOrigin, nCureDeadline, nInsolventSince, nDeferInsolvent);
    }
};

int StatusRank(char ch)
{
    switch (ch) {
    case HOUSE_STATUS_OPEN: return 0;
    case HOUSE_STATUS_STRESSED: return 1;
    case HOUSE_STATUS_DEFERRED: return 1;
    case HOUSE_STATUS_INSOLVENT: return 3;
    default: return 4;
    }
}

const uint32_t HOUSE_ID = 1501;
const uint64_t NOTE_MG = 10000;          // 10 g a note: also the swap and choice minimum (NOTE_SWAP_MIN_MG)
const uint64_t RECEIPT_PRINCIPAL = 10000;
const uint32_t RECEIPT_RATE_BPS = 500;
const CAmount OTHERS_FEE = 20000;
const CAmount H_FEE = 10 * OTHERS_FEE;
const CAmount ADV_FEE = 5 * H_FEE;   // I2's adversary outbids H
const CAmount RESERVES = 10 * COIN;
const int NOTE_COINS = 12;
const uint64_t SWAP_CHAIN = 1;
const uint256 GOLD_TOKEN = uint256S("90d0000000000000000000000000000000000000000000000000000000000001");
DemandTokenChoice GoldChoice()
{
    DemandTokenChoice c;
    c.nKind = ISSUED_KIND_GOLD_MG;
    c.vTokenID.push_back(GOLD_TOKEN);
    return c;
}
const int TOKEN_COINS = 40;
std::vector<unsigned char> SwapContract() { return std::vector<unsigned char>(20, 0xc0); }
uint256 SwapLock(int n)
{
    const std::string strPre = strprintf("hfm-swap-preimage-%d", n);
    uint256 h;
    CSHA256().Write((const unsigned char*)strPre.data(), strPre.size()).Finalize(h.begin());
    return h;
}
const int RECEIPTS = 12;

struct HfmSetup : public TestChain100Setup {
    sidechain_test::RegtestFamilyScope family;
    sidechain_test::SideDBScope sideDBs;
    bool fCheckBlockIndexSaved;
    int nNext = 0;
    uint32_t nSalt = 0;
    CKey keyFund, keyHolder, keyRate, keyReserve;
    std::vector<CKey> vKeyPartner;
    CBasicKeyStore keystore;
    CScript scriptFund, scriptPayout;
    std::vector<unsigned char> vchHolder;
    std::map<COutPoint, CTxOut> mapOwned;
    std::vector<COutPoint> vNote, vReceipt, vTokenCoin;
    COutPoint outReserve;
    uint256 houseID;
    int nRoot = 0;
    uint32_t nReceiptOrig = 0, nReceiptMat = 0;

    HfmSetup()
    {
        fCheckBlockIndexSaved = fCheckBlockIndex;
        fCheckBlockIndex = false;   // its walk of the whole index on every block would make the search quadratic
        for (CKey* k : {&keyFund, &keyHolder, &keyRate, &keyReserve})
            k->MakeNewKey(true);
        keystore.AddKey(keyFund);
        keystore.AddKey(keyHolder);
        scriptFund = GetScriptForDestination(keyFund.GetPubKey().GetID());
        vchHolder = HfmV(keyHolder.GetPubKey());
        scriptPayout = GetScriptForDestination(keyHolder.GetPubKey().GetID());
        vKeyPartner.resize(2);
        for (CKey& k : vKeyPartner)
            k.MakeNewKey(true);
        // Past the first 11 blocks, so the median time past (the chain clock's input) steps 600 s every block.
        for (int i = 0; i < 14; i++)
            Mine({});
    }
    ~HfmSetup()
    {
        fCheckBlockIndex = fCheckBlockIndexSaved;
        SetMockTime(0);
    }

    int Tip()
    {
        LOCK(cs_main);
        return chainActive.Height();
    }

    /** A confirmed P2PKH coin of the test's fee key, signed by SignOwned. */
    COutPoint Fund(CAmount nValue = COIN)
    {
        const COutPoint o(uint256S(strprintf("%x", 0x4f000000 + ++nNext)), 0);
        pcoinsTip->AddCoin(o, Coin(CTxOut(nValue, scriptFund), 1, false, false, false, uint256()), false);
        mapOwned[o] = CTxOut(nValue, scriptFund);
        return o;
    }
    void SignOwned(CMutableTransaction& mtx)
    {
        for (unsigned int i = 0; i < mtx.vin.size(); i++) {
            const auto it = mapOwned.find(mtx.vin[i].prevout);
            if (it != mapOwned.end())
                BOOST_REQUIRE(SignSignature(keystore, it->second.scriptPubKey, mtx, i, it->second.nValue, SIGHASH_ALL));
        }
    }
    COutPoint FreshOut() { return COutPoint(uint256S(strprintf("%x", 0x4e000000 + ++nNext)), 0); }

    /** The root world: H Open, fresh attestation, its rate key set; the holder's note coins and matured receipts; a
     *  reserve coin for H's attestations. */
    void SeedWorld()
    {
        LOCK(cs_main);
        nRoot = chainActive.Height();
        const std::string strClass = "hfmhouse";
        houseID = Hash(strClass.begin(), strClass.end());
        nReceiptOrig = 1;
        nReceiptMat = 2;
        CHouse h;
        h.nHouseID = HOUSE_ID;
        h.houseID = houseID;
        h.nTier = HOUSE_TIER_MULTI_PARTNER;
        h.nThresholdM = 1;
        h.strClassID = strClass;
        h.nDenomMgGold = 1000;
        h.vchRedemptionDestPK = HfmV(vKeyPartner[0].GetPubKey());
        h.status = HOUSE_STATUS_OPEN;
        h.nRegisteredHeight = 1;
        h.nLastAttestHeight = (uint32_t)nRoot - 1;
        h.amountLastAttestReserves = RESERVES;
        h.nMintedUnits = (uint64_t)NOTE_COINS * NOTE_MG + 1000000;   // others' notes too
        h.nDepositUnits = (uint64_t)RECEIPTS * RECEIPT_PRINCIPAL;
        h.SetDepositWtMaturity((unsigned __int128)RECEIPTS * RECEIPT_PRINCIPAL *
                               TermClockMaturity(nReceiptOrig, nReceiptMat).Value());
        // The founding pledges: real escrow coins of the REGISTER (the split reads them; founding money is never late).
        h.txidRegister = uint256S("4a000001");
        for (size_t i = 0; i < vKeyPartner.size(); i++) {
            HousePartner p;
            p.vchPubKey = HfmV(vKeyPartner[i].GetPubKey());
            p.status = HOUSE_PARTNER_ACTIVE;
            const COutPoint outPledge(h.txidRegister, (uint32_t)i);
            Coin cPledge(CTxOut(HOUSE_MIN_PLEDGE, HouseEscrowScript(houseID)), 1, false, false, false, uint256());
            cPledge.SetHouseEscrow(HOUSE_ID);
            pcoinsTip->AddCoin(outPledge, std::move(cPledge), false);
            p.vOutPledge.push_back(outPledge);
            p.amountPledge += HOUSE_MIN_PLEDGE;
            h.vEscrowTranche.Edit().emplace_back((uint32_t)i, HOUSE_MIN_PLEDGE, 1u);
            h.vPartner.Add(p);
        }
        BOOST_REQUIRE(SideDBTestAccess::WriteHouse(*phousetree, h));
        {
            CUnitsView v(punitsdb.get());
            v.Put(RateKeyKey(HOUSE_ID), HfmV(keyRate.GetPubKey()));
            // A charter token, so the holder can SWAP (no swap is refused for want of one).
            CHouseCharter charter;
            CCharterToken tok;
            tok.nChainID = SWAP_CHAIN;
            tok.vchContract = SwapContract();
            tok.nDecimals = 18;
            tok.nGramsNum = 1;
            tok.nGramsDen = 1;
            tok.nAddedTime = 1;
            charter.vToken.push_back(tok);
            // The gold token, a native charter entry of the house added long ago (a choice may name it), for the switch.
            CCharterToken nat;
            nat.nChainID = CHARTER_CHAIN_NATIVE;
            nat.vchContract = std::vector<unsigned char>(GOLD_TOKEN.begin(), GOLD_TOKEN.end());
            nat.nAddedTime = 1;
            charter.vToken.push_back(nat);
            v.Put(HouseCharterKey(HOUSE_ID), charter);
            CIssuedToken gold;
            gold.tokenID = GOLD_TOKEN;
            gold.nKind = ISSUED_KIND_GOLD_MG;
            gold.strTicker = "HFMG";
            gold.nCreateHeight = 1;
            gold.nSupply = (uint64_t)TOKEN_COINS * 1000000;
            v.Put(IssuedTokenKey(GOLD_TOKEN), gold);
            std::map<UnitsKey, UnitsSlot> mapChange, mapBefore;
            v.GetChanges(mapChange, mapBefore);
            BOOST_REQUIRE(SideDBTestAccess::WriteBlock(*punitsdb, mapChange, mapBefore, chainActive.Tip()->GetBlockHash()));
        }
        for (int i = 0; i < NOTE_COINS; i++) {
            const COutPoint o(uint256S(strprintf("%x", 0x4d000000 + i)), 0);
            Coin c(CTxOut(NOTE_DUST_VALUE, NoteScriptForPubKey(vchHolder)), 1, false, false, false, uint256());
            c.SetNote(HOUSE_ID, NOTE_MG);
            pcoinsTip->AddCoin(o, std::move(c), false);
            vNote.push_back(o);
        }
        for (int i = 0; i < RECEIPTS; i++) {
            const COutPoint o(uint256S(strprintf("%x", 0x4c000000 + i)), 0);
            Coin c(CTxOut(DEPOSIT_DUST_VALUE, DepositScriptForPubKey(vchHolder)), 1, false, false, false, uint256());
            c.SetDeposit(HOUSE_ID, RECEIPT_PRINCIPAL, RECEIPT_RATE_BPS, nReceiptMat, nReceiptOrig);
            pcoinsTip->AddCoin(o, std::move(c), false);
            vReceipt.push_back(o);
        }
        // H's gold tokens (P2PKH of the fee key, which signs for H here): one coin per answer it may deliver.
        for (int i = 0; i < TOKEN_COINS; i++) {
            const COutPoint o(uint256S(strprintf("%x", 0x49000000 + i)), 0);
            Coin c(CTxOut(ISSUED_COIN_VALUE, scriptFund), 1, false, false, false, uint256());
            c.SetIssued(GOLD_TOKEN, 1000000, 0);
            pcoinsTip->AddCoin(o, std::move(c), false);
            mapOwned[o] = CTxOut(ISSUED_COIN_VALUE, scriptFund);
            vTokenCoin.push_back(o);
        }
        outReserve = COutPoint(uint256S("4b000001"), 0);
        pcoinsTip->AddCoin(outReserve, Coin(CTxOut(RESERVES, GetScriptForDestination(keyReserve.GetPubKey().GetID())), 1,
                                            false, false, false, uint256()), false);
    }

    // ---- blocks -----------------------------------------------------------------------------------------------------

    /** The next block from the real assembler over the mempool (plus nothing), connected. vtxExtra is appended by hand
     *  (only the setup uses it: empty). Returns the block. Call without cs_main. */
    CBlock Mine(const std::vector<CTransactionRef>& vtxExtra)
    {
        CBlock block;
        std::string strError;
        const CScript scriptCoinbase = CScript() << CScriptNum((int64_t)++nSalt) << OP_DROP << OP_TRUE;
        BOOST_REQUIRE_MESSAGE(BlockAssembler(Params()).GenerateBMMBlock(block, strError, nullptr,
            std::vector<CMutableTransaction>(), uint256(), scriptCoinbase), strError);
        int nBefore = 0;
        {
            LOCK(cs_main);
            // 600 s apart, so the chain's active time moves one clock block a block (the swap's deadline and day to
            // pay are active time); the mock clock follows, so no block is too far in the future.
            block.nTime = NextBlockTime();
            nBefore = chainActive.Height();
        }
        for (const CTransactionRef& tx : vtxExtra)
            block.vtx.push_back(tx);
        block.hashMerkleRoot = BlockMerkleRoot(block);
        sidechain_test::ProcessBlockWithoutMainchain(std::make_shared<const CBlock>(block));
        LOCK(cs_main);
        BOOST_REQUIRE_MESSAGE(chainActive.Height() == nBefore + 1,
                              "a block from the assembler didn't connect at " + std::to_string(nBefore + 1));
        return block;
    }

    int64_t NextBlockTime()
    {
        AssertLockHeld(cs_main);
        const int64_t t = std::max<int64_t>(chainActive.Tip()->GetMedianTimePast() + 1, chainActive.Tip()->GetBlockTime() + 600);
        if (t > GetTime())
            SetMockTime(t);
        return t;
    }

    /** Back to the parent of the tip (invalidateblock's path: DisconnectTip -> DisconnectBlock). */
    void Undo()
    {
        CValidationState state;
        LOCK(cs_main);
        CBlockIndex* pindex = chainActive.Tip();
        BOOST_REQUIRE_MESSAGE(InvalidateBlock(state, Params(), pindex), "Undo: " + FormatStateMessage(state));
        BOOST_REQUIRE(chainActive.Tip() == pindex->pprev);
        mempool.clear();
    }

    /** Would a block holding just this tx (after the assembler's coinbase) be valid on the tip? Call with an empty
     *  mempool and cs_main held. */
    bool BlockAccepts(const CMutableTransaction& mtx, std::string& strReason)
    {
        CBlock block;
        std::string strError;
        BOOST_REQUIRE_MESSAGE(BlockAssembler(Params()).GenerateBMMBlock(block, strError, nullptr,
            std::vector<CMutableTransaction>(), uint256(), CScript() << OP_TRUE), strError);
        block.vtx.resize(1);
        block.nTime = NextBlockTime();
        block.vtx.push_back(MakeTransactionRef(mtx));
        block.hashMerkleRoot = BlockMerkleRoot(block);
        CValidationState state;
        const bool f = TestBlockValidity(state, Params(), block, chainActive.Tip(), false, false, false);
        strReason = f ? "" : state.GetRejectReason();
        return f;
    }

    struct Verdict {
        bool fAccepted = false;
        std::string strReason;
    };
    Verdict Atmp(const CMutableTransaction& mtx)
    {
        Verdict v;
        CValidationState state;
        v.fAccepted = AcceptToMemoryPool(mempool, state, MakeTransactionRef(mtx), nullptr, nullptr, false, 0);
        v.strReason = v.fAccepted ? "accepted" : state.GetRejectReason();
        return v;
    }

    CHouse HouseNow()
    {
        CHouse h;
        BOOST_REQUIRE(phousetree->GetHouse(HOUSE_ID, h));
        return h;
    }
    bool CoinAt(const COutPoint& o, Coin& c)
    {
        return pcoinsTip->GetCoin(o, c) && !c.IsSpent();
    }

    NodeView View()
    {
        LOCK(cs_main);
        NodeView v;
        v.house = HouseNow();
        v.nTip = chainActive.Height();
        const int n = v.nTip + 1;
        v.chEff = HouseEffectiveStatus(v.house, n);
        v.nStressOrigin = HouseStressOrigin(v.house, n);
        if (v.nStressOrigin != 0 && v.house.nDeferInvokedHeight == 0)
            v.nCureDeadline = ClockDeadlineHeight(v.nStressOrigin, HouseCureWindow(v.house, v.nStressOrigin), n).Value();
        v.nInsolventSince = HouseInsolventSince(v.house, n);
        v.nDeferInsolvent = HouseDeferInsolventHeight(v.house, n);
        return v;
    }

    // ---- the moves' transactions (each signed, its fee from a fresh confirmed coin of the fee key) --------------------

    /** The holder's formal demand (mode 1) or queue demand (mode 2) of one note coin, re-issued to its custody script. */
    CMutableTransaction NoteDemandTx(const COutPoint& note, uint8_t nMode, uint256& idOut, uint32_t nBidH = 0)
    {
        NoteDemand d;
        d.nHouseID = HOUSE_ID;
        d.vUnits = {NOTE_MG};
        d.vchHolderPubKey = vchHolder;
        d.fPreAuth = nMode;
        d.vchPayoutScript = HfmV(scriptPayout);
        d.nBidHeight = nBidH;
        const DemandTokenChoice choice = NoteDemandModeHasChoice(nMode) ? GoldChoice() : DemandTokenChoice();
        d.choice = choice;
        CMutableTransaction mtx;
        mtx.nVersion = TRANSACTION_NOTE_VERSION;
        mtx.nNoteOp = NOTE_OP_DEMAND;
        mtx.vin.push_back(CTxIn(note));
        mtx.vin.push_back(CTxIn(Fund()));
        idOut = NoteDemandId(CTransaction(mtx), d.vUnits, d.vchPayoutScript, choice, nBidH);
        mtx.vout.push_back(CTxOut(NOTE_DUST_VALUE, NoteDemandCustodyScript(vchHolder, idOut)));
        mtx.vout.push_back(CTxOut(COIN - OTHERS_FEE, scriptFund));
        BOOST_REQUIRE(keyHolder.Sign(NotePreAuthSigHash(HOUSE_ID, d.vUnits, d.vchPayoutScript, idOut, choice), d.vchPreAuthSig));
        mtx.vchNotePayload = HfmSer(d);
        BOOST_REQUIRE(keyHolder.Sign(NoteDemandSigHash(CTransaction(mtx)), d.vchHolderSig));
        mtx.vchNotePayload = HfmSer(d);
        CBasicKeyStore ks;
        ks.AddKey(keyHolder);
        BOOST_REQUIRE(SignSignature(ks, NoteScriptForPubKey(vchHolder), mtx, 0, NOTE_DUST_VALUE, SIGHASH_ALL));
        SignOwned(mtx);
        return mtx;
    }

    /** A pre-auth discharge of the note demand's one coin to its payout; with the house's rate-key authorisation when
     *  fHouse (H's answer: protective), else anyone's (the holder paying itself: not). */
    /** pTokenCoin: a gold-choice demand paid in gold (the form-2 discharge restating the choice, delivering NOTE_MG units
     *  of the token from that coin of H's at the payout output); a gold-choice demand without it is paid in sECX. */
    CMutableTransaction NoteDischargeTx(const Ob& o, bool fHouse, CAmount nFee, const COutPoint* pTokenCoin = nullptr)
    {
        const bool fChoice = o.nKind == K_CHOICE;
        const DemandTokenChoice choice = fChoice ? GoldChoice() : DemandTokenChoice();
        NoteDischargeEntry e;
        e.demandId = o.id;
        e.vchHolderPubKey = vchHolder;
        e.vPreAuthUnits = {NOTE_MG};
        e.vchPayoutScript = HfmV(scriptPayout);
        BOOST_REQUIRE(keyHolder.Sign(NotePreAuthSigHash(HOUSE_ID, e.vPreAuthUnits, e.vchPayoutScript, o.id, choice), e.vchPreAuthSig));
        NoteRedeem r;
        r.nHouseID = HOUSE_ID;
        r.fPreAuthDischarge = fChoice ? NOTE_DISCHARGE_CHOICE : NOTE_DISCHARGE_PREAUTH;
        r.vDischarge.push_back(e);
        if (fChoice)
            r.vDischargeChoice.push_back(choice);
        if (fHouse)
            r.vchHolderPubKey = HfmV(keyRate.GetPubKey());
        CMutableTransaction mtx;
        mtx.nVersion = TRANSACTION_NOTE_VERSION;
        mtx.nNoteOp = NOTE_OP_REDEEM;
        mtx.vin.push_back(CTxIn(o.coin));
        mtx.vin.push_back(CTxIn(Fund()));
        CAmount nPay = (CAmount)NOTE_MG + 5000;   // the units at 1 sat a mg plus room for any interest
        CAmount nTokenIn = 0;
        if (pTokenCoin) {
            mtx.vin.push_back(CTxIn(*pTokenCoin));
            nTokenIn = ISSUED_COIN_VALUE;
            nPay = ISSUED_COIN_VALUE;
            CIssuedOut io;
            io.nOut = 0;
            io.tokenID = GOLD_TOKEN;
            io.nUnits = NOTE_MG + 50;            // the units, and room for any interest, in gold
            mtx.vIssuedOut.push_back(io);
            CIssuedOut back;                     // the rest of the coin's tokens back to H
            back.nOut = 2;
            back.tokenID = GOLD_TOKEN;
            back.nUnits = 1000000 - io.nUnits;
            mtx.vIssuedOut.push_back(back);
        }
        mtx.vout.push_back(CTxOut(nPay, scriptPayout));
        mtx.vout.push_back(CTxOut(COIN + NOTE_DUST_VALUE + nTokenIn - nPay - nFee - (pTokenCoin ? ISSUED_COIN_VALUE : 0), scriptFund));
        if (pTokenCoin)
            mtx.vout.push_back(CTxOut(ISSUED_COIN_VALUE, scriptFund));
        mtx.vchNotePayload = HfmSer(r);
        SignOwned(mtx);
        if (fHouse) {
            BOOST_REQUIRE(keyRate.Sign(NoteDischargeHouseSigHash(CTransaction(mtx), houseID), r.vchHolderSig));
            mtx.vchNotePayload = HfmSer(r);
        }
        return mtx;
    }

    /** The holder's PROTEST of the obligation's (note) coin, re-issued to the same custody script. */
    CMutableTransaction NoteProtestTx(const Ob& o, const CHouse& h, CAmount nFee)
    {
        Coin c;
        BOOST_REQUIRE(CoinAt(o.coin, c));
        NoteProtest p;
        p.nHouseID = HOUSE_ID;
        p.vUnits = {NOTE_MG};
        p.vchHolderPubKey = vchHolder;
        p.nDemandTag = c.nDemandHeight | NOTE_DEMAND_PROTESTED_BIT;
        p.nPrevProtestOpen = h.nProtestOpen;
        p.nPrevProtestHeight = h.nProtestHeight;
        p.nPrevProtestDemandHeight = h.nProtestDemandHeight;
        CMutableTransaction mtx;
        mtx.nVersion = TRANSACTION_NOTE_VERSION;
        mtx.nNoteOp = NOTE_OP_PROTEST;
        mtx.vin.push_back(CTxIn(o.coin));
        mtx.vin.push_back(CTxIn(Fund()));
        mtx.vout.push_back(CTxOut(NOTE_DUST_VALUE, NoteDemandCustodyScript(vchHolder, o.id)));
        mtx.vout.push_back(CTxOut(COIN - nFee, scriptFund));
        mtx.vchNotePayload = HfmSer(p);
        BOOST_REQUIRE(keyHolder.Sign(NoteProtestSigHash(CTransaction(mtx)), p.vchHolderSig));
        mtx.vchNotePayload = HfmSer(p);
        SignOwned(mtx);
        return mtx;
    }

    DepositDemand ReceiptTerms() const
    {
        DepositDemand d;
        d.nHouseID = HOUSE_ID;
        d.nPrincipal = RECEIPT_PRINCIPAL;
        d.nRateBps = RECEIPT_RATE_BPS;
        d.nMaturityHeight = nReceiptMat;
        d.nOriginationHeight = nReceiptOrig;
        d.vchHolderPubKey = vchHolder;
        d.vchPayoutScript = HfmV(scriptPayout);
        return d;
    }
    std::vector<unsigned char> ReceiptPreAuth(const uint256& id) const
    {
        std::vector<unsigned char> v;
        BOOST_REQUIRE(keyHolder.Sign(DepositPreAuthSigHash(HOUSE_ID, RECEIPT_PRINCIPAL, RECEIPT_RATE_BPS, nReceiptMat,
                                                           nReceiptOrig, HfmV(scriptPayout), id), v));
        return v;
    }

    /** The holder's DEMAND of a matured receipt: into custody, with its standing pre-auth. */
    CMutableTransaction DepositDemandTx(const COutPoint& receipt, uint256& idOut, uint32_t nBidH = 0)
    {
        DepositDemand d = ReceiptTerms();
        d.nBidHeight = nBidH;
        idOut = DepositDemandId(receipt, d);
        d.vchPreAuthSig = ReceiptPreAuth(idOut);
        CMutableTransaction mtx;
        mtx.nVersion = TRANSACTION_DEPOSIT_VERSION;
        mtx.nDepositOp = DEPOSIT_OP_DEMAND;
        mtx.vin.push_back(CTxIn(receipt));
        mtx.vin.push_back(CTxIn(Fund()));
        mtx.vout.push_back(CTxOut(DEPOSIT_DUST_VALUE, NoteDemandCustodyScript(vchHolder, idOut)));
        mtx.vout.push_back(CTxOut(COIN - OTHERS_FEE, scriptFund));
        mtx.vchDepositPayload = HfmSer(d);
        CBasicKeyStore ks;
        ks.AddKey(keyHolder);
        BOOST_REQUIRE(SignSignature(ks, DepositScriptForPubKey(vchHolder), mtx, 0, DEPOSIT_DUST_VALUE, SIGHASH_ALL));
        SignOwned(mtx);
        return mtx;
    }

    /** A DISCHARGE of the demanded receipt: H's (rate-key authorised) or anyone's. */
    CMutableTransaction DepositDischargeTx(const Ob& o, const CHouse& h, bool fHouse, CAmount nFee)
    {
        DepositDischarge dc;
        dc.nHouseID = HOUSE_ID;
        DepositDischargeEntry e;
        e.vchHolderPubKey = vchHolder;
        e.vchPayoutScript = HfmV(scriptPayout);
        e.vchPreAuthSig = ReceiptPreAuth(o.id);
        dc.vEntries.push_back(e);
        dc.nPrevProtestOpen = h.nProtestOpen;
        if (fHouse)
            dc.vchHousePubKey = HfmV(keyRate.GetPubKey());
        CMutableTransaction mtx;
        mtx.nVersion = TRANSACTION_DEPOSIT_VERSION;
        mtx.nDepositOp = DEPOSIT_OP_DISCHARGE;
        mtx.vin.push_back(CTxIn(o.coin));
        mtx.vin.push_back(CTxIn(Fund()));
        const CAmount nPay = (CAmount)RECEIPT_PRINCIPAL + 5000;
        mtx.vout.push_back(CTxOut(nPay, scriptPayout));
        mtx.vout.push_back(CTxOut(COIN + DEPOSIT_DUST_VALUE - nPay - nFee, scriptFund));
        mtx.vchDepositPayload = HfmSer(dc);
        SignOwned(mtx);
        if (fHouse) {
            BOOST_REQUIRE(keyRate.Sign(DepositDischargeHouseSigHash(CTransaction(mtx), houseID), dc.vchHouseSig));
            mtx.vchDepositPayload = HfmSer(dc);
        }
        return mtx;
    }

    /** The holder's PROTEST of a demanded receipt. */
    CMutableTransaction DepositProtestTx(const Ob& o, const CHouse& h, CAmount nFee)
    {
        Coin c;
        BOOST_REQUIRE(CoinAt(o.coin, c));
        DepositProtest pr;
        pr.nHouseID = HOUSE_ID;
        pr.nPrincipal = RECEIPT_PRINCIPAL;
        pr.nRateBps = RECEIPT_RATE_BPS;
        pr.nMaturityHeight = nReceiptMat;
        pr.nOriginationHeight = nReceiptOrig;
        pr.nDemandTag = c.nDemandHeight;
        pr.vchHolderPubKey = vchHolder;
        pr.nPrevProtestOpen = h.nProtestOpen;
        pr.nPrevProtestHeight = h.nProtestHeight;
        pr.nPrevProtestDemandHeight = h.nProtestDemandHeight;
        pr.vchPayoutScript = HfmV(scriptPayout);
        pr.vchPreAuthSig = ReceiptPreAuth(o.id);
        CMutableTransaction mtx;
        mtx.nVersion = TRANSACTION_DEPOSIT_VERSION;
        mtx.nDepositOp = DEPOSIT_OP_PROTEST;
        mtx.vin.push_back(CTxIn(o.coin));
        mtx.vin.push_back(CTxIn(Fund()));
        mtx.vout.push_back(CTxOut(DEPOSIT_DUST_VALUE, NoteDemandCustodyScript(vchHolder, o.id)));
        mtx.vout.push_back(CTxOut(COIN - nFee, scriptFund));
        mtx.vchDepositPayload = HfmSer(pr);
        BOOST_REQUIRE(keyHolder.Sign(DepositProtestSigHash(CTransaction(mtx)), pr.vchHolderSig));
        mtx.vchDepositPayload = HfmSer(pr);
        SignOwned(mtx);
        return mtx;
    }

    /** H's DEFER: the attested till locked into escrow at vout[0]. */
    CMutableTransaction DeferTx(const CHouse& h, CAmount nFee)
    {
        HouseDefer d;
        d.nHouseID = HOUSE_ID;
        d.nPrevLastActivation = h.nDeferLastActivation;
        d.nPrevEpisodeAnchor = h.nEpisodeAnchor;
        d.nPrevEpisodeDeferBlocks = h.nEpisodeDeferBlocks;
        d.nPrevEpisodeFloorUsed = h.fEpisodeFloorUsed;
        d.nPrevDeferInEpisode = h.fDeferInEpisode;
        CMutableTransaction mtx;
        mtx.nVersion = TRANSACTION_HOUSE_VERSION;
        mtx.nHouseOp = HOUSE_OP_DEFER;
        const CAmount nLock = std::max<CAmount>(h.amountLastAttestReserves, 1000);
        mtx.vin.push_back(CTxIn(Fund(nLock + COIN)));
        mtx.vout.push_back(CTxOut(nLock, HouseEscrowScript(houseID)));
        mtx.vout.push_back(CTxOut(COIN - nFee, scriptFund));
        mtx.vchHousePayload = HfmSer(d);
        const uint256 sighash = HouseDeferSigHash(CTransaction(mtx), houseID);
        std::vector<unsigned char> vSig;
        BOOST_REQUIRE(vKeyPartner[0].Sign(sighash, vSig));
        d.vApproverIndex.push_back(0);
        d.vApproverSig.push_back(vSig);
        mtx.vchHousePayload = HfmSer(d);
        SignOwned(mtx);   // the approvers' digest leaves the input signatures out; the inputs sign the whole payload
        return mtx;
    }

    /** H's ATTEST at as-of the tip, proving the reserve coin (RESERVES): at a Deferred house, the recovery. */
    CMutableTransaction AttestTx(const CHouse& h, CAmount nFee)
    {
        HouseAttest att;
        att.nHouseID = HOUSE_ID;
        att.nSchemaVersion = 1;
        att.nAsOfHeight = (uint32_t)chainActive.Height();
        att.nPrevLastAttestHeight = h.nLastAttestHeight;
        att.nPrevStressSince = h.nStressSinceHeight;
        att.amountPrevReserves = h.amountLastAttestReserves;
        att.nPrevDeferInvokedHeight = h.nDeferInvokedHeight;
        att.nPrevDeferRenewals = h.nDeferRenewals;
        att.nPrevDeferCumBlocks = h.nDeferCumBlocks;
        att.nPrevDeferEndedHeight = h.nDeferEndedHeight;
        att.nPrevCureLeft = h.nCureLeft;
        att.nPrevEpisodeDeferBlocks = h.nEpisodeDeferBlocks;
        att.nPrevEpisodeFloorUsed = h.fEpisodeFloorUsed;
        att.nPrevDeferInEpisode = h.fDeferInEpisode;
        att.amountReserves = RESERVES;
        AttestProof p;
        p.outpoint = outReserve;
        p.vchPubKey = HfmV(keyReserve.GetPubKey());
        BOOST_REQUIRE(keyReserve.Sign(HouseAttestChallenge(houseID, att.nAsOfHeight,
                                                           chainActive[(int)att.nAsOfHeight]->GetBlockHash(), outReserve),
                                      p.vchSig));
        att.vProofs.push_back(p);
        CMutableTransaction mtx;
        mtx.nVersion = TRANSACTION_HOUSE_VERSION;
        mtx.nHouseOp = HOUSE_OP_ATTEST;
        mtx.vin.push_back(CTxIn(Fund()));
        mtx.vout.push_back(CTxOut(COIN - nFee, scriptFund));
        mtx.vchHousePayload = HfmSer(att);
        const uint256 sighash = HouseAttestSigHash(CTransaction(mtx), houseID);
        std::vector<unsigned char> vSig;
        BOOST_REQUIRE(vKeyPartner[0].Sign(sighash, vSig));
        att.vApproverIndex.push_back(0);
        att.vApproverSig.push_back(vSig);
        mtx.vchHousePayload = HfmSer(att);
        SignOwned(mtx);
        return mtx;
    }

    /** The holder's SWAP of one note coin (GOLD_B §4): the notes leave circulation; the house owes the delivery or
     *  its value. */
    CMutableTransaction SwapTx(const COutPoint& note, const uint256& hashLock, CAmount nFee = OTHERS_FEE)
    {
        NoteSwap sw;
        sw.nHouseID = HOUSE_ID;
        sw.nUnits = NOTE_MG;
        sw.vchHolderPubKey = vchHolder;
        sw.nChainID = SWAP_CHAIN;
        sw.vchContract = SwapContract();
        sw.vchEthAddress = std::vector<unsigned char>(20, 0xe7);
        sw.hashLock = hashLock;
        sw.nRateNamed = 0;   // the unit tests' rate override names the bid
        sw.vchPayoutScript = HfmV(scriptPayout);
        CMutableTransaction mtx;
        mtx.nVersion = TRANSACTION_NOTE_VERSION;
        mtx.nNoteOp = NOTE_OP_SWAP;
        mtx.vin.push_back(CTxIn(note));
        mtx.vin.push_back(CTxIn(Fund()));
        mtx.vout.push_back(CTxOut(COIN + NOTE_DUST_VALUE - nFee, scriptFund));
        mtx.vchNotePayload = HfmSer(sw);
        BOOST_REQUIRE(keyHolder.Sign(NoteSwapSigHash(CTransaction(mtx)), sw.vchHolderSig));
        mtx.vchNotePayload = HfmSer(sw);
        CBasicKeyStore ks;
        ks.AddKey(keyHolder);
        BOOST_REQUIRE(SignSignature(ks, NoteScriptForPubKey(vchHolder), mtx, 0, NOTE_DUST_VALUE, SIGHASH_ALL));
        SignOwned(mtx);
        return mtx;
    }
    /** A SWAP_PAY of the swap's value to its payout (anyone may post one: H's answer, or the holder paying itself). */
    CMutableTransaction SwapPayTx(const Ob& o, CAmount nFee)
    {
        NoteSwapPay pay;
        pay.nHouseID = HOUSE_ID;
        pay.hashLock = o.hashLock;
        pay.nRateNamed = 0;
        pay.fWasProtested = o.fProtested ? 1 : 0;
        CMutableTransaction mtx;
        mtx.nVersion = TRANSACTION_NOTE_VERSION;
        mtx.nNoteOp = NOTE_OP_SWAP_PAY;
        mtx.vin.push_back(CTxIn(Fund()));
        const CAmount nPay = (CAmount)NOTE_MG + 5000;
        mtx.vout.push_back(CTxOut(nPay, scriptPayout));
        mtx.vout.push_back(CTxOut(COIN - nPay - nFee, scriptFund));
        mtx.vchNotePayload = HfmSer(pay);
        SignOwned(mtx);
        return mtx;
    }
    /** A SWAP_PROTEST of the unpaid swap (anyone may post one). */
    CMutableTransaction SwapProtestTx(const Ob& o, const CHouse& h, CAmount nFee)
    {
        NoteSwapProtest pro;
        pro.nHouseID = HOUSE_ID;
        pro.hashLock = o.hashLock;
        pro.nPrevProtestOpen = h.nProtestOpen;
        pro.nPrevProtestHeight = h.nProtestHeight;
        pro.nPrevProtestDemandHeight = h.nProtestDemandHeight;
        CMutableTransaction mtx;
        mtx.nVersion = TRANSACTION_NOTE_VERSION;
        mtx.nNoteOp = NOTE_OP_SWAP_PROTEST;
        mtx.vin.push_back(CTxIn(Fund()));
        mtx.vout.push_back(CTxOut(COIN - nFee, scriptFund));
        mtx.vchNotePayload = HfmSer(pro);
        SignOwned(mtx);
        return mtx;
    }

    /** Partner P1's TOPUP (recovery capital, a non-protective slot op): HOUSE_MIN_PLEDGE more escrow, merged into its
     *  newest tranche when that one is still young. */
    CMutableTransaction TopupTx(const CHouse& h, CAmount nFee, uint32_t nPartner = 1)
    {
        HouseTopup t;
        t.nHouseID = HOUSE_ID;
        t.nPartnerIndex = nPartner;
        size_t nNewest = 0;
        if (HouseTopupMergeRequired(h, nPartner, chainActive.Height() + 1, nNewest)) {
            t.amountMergePrior = h.vEscrowTranche[nNewest].amount;
            t.nMergePriorStart = h.vEscrowTranche[nNewest].nStartHeight;
        }
        CMutableTransaction mtx;
        mtx.nVersion = TRANSACTION_HOUSE_VERSION;
        mtx.nHouseOp = HOUSE_OP_TOPUP;
        mtx.vin.push_back(CTxIn(Fund(HOUSE_MIN_PLEDGE + COIN)));
        mtx.vout.push_back(CTxOut(HOUSE_MIN_PLEDGE, HouseEscrowScript(houseID)));
        mtx.vout.push_back(CTxOut(COIN - nFee, scriptFund));
        mtx.vchHousePayload = HfmSer(t);
        BOOST_REQUIRE(vKeyPartner[nPartner].Sign(HouseTopupSigHash(CTransaction(mtx), houseID), t.vchSig));
        mtx.vchHousePayload = HfmSer(t);
        SignOwned(mtx);
        return mtx;
    }

    /** A block of the coinbase (the assembler's, over an empty pool: the subsidy alone, so any fee-paying txs can follow
     *  it) and these txs in this order: valid on the tip? */
    bool BlockAcceptsAll(const CBlock& blockBase, const std::vector<CMutableTransaction>& vtx, std::string& strReason)
    {
        CBlock block = blockBase;
        block.vtx.resize(1);
        for (const CMutableTransaction& m : vtx)
            block.vtx.push_back(MakeTransactionRef(m));
        block.hashMerkleRoot = BlockMerkleRoot(block);
        CValidationState state;
        const bool f = TestBlockValidity(state, Params(), block, chainActive.Tip(), false, false, false);
        strReason = f ? "" : state.GetRejectReason();
        return f;
    }
    CBlock BaseBlock()
    {
        CBlock block;
        std::string strError;
        BOOST_REQUIRE_MESSAGE(BlockAssembler(Params()).GenerateBMMBlock(block, strError, nullptr,
            std::vector<CMutableTransaction>(), uint256(), CScript() << OP_TRUE), strError);
        block.vtx.resize(1);
        block.nTime = NextBlockTime();
        return block;
    }

    CMutableTransaction ProtestTx(const Ob& o, const CHouse& h, CAmount nFee)
    {
        if (o.nKind == K_SWAP)
            return SwapProtestTx(o, h, nFee);
        return o.nKind == K_DEPOSIT ? DepositProtestTx(o, h, nFee) : NoteProtestTx(o, h, nFee);
    }
    CMutableTransaction DischargeTx(const Ob& o, const CHouse& h, bool fHouse, CAmount nFee, const COutPoint* pToken = nullptr)
    {
        if (o.nKind == K_SWAP)
            return SwapPayTx(o, nFee);
        return o.nKind == K_DEPOSIT ? DepositDischargeTx(o, h, fHouse, nFee) : NoteDischargeTx(o, fHouse, nFee, pToken);
    }
};

// ---- the search -------------------------------------------------------------------------------------------------

struct Violation {
    std::string strInv;     // I1 / I2 / I3
    std::string strWhat;
    std::string strTrace;
};

struct HfmSearch {
    HfmSetup& s;
    const HfmConfig& cfg;
    World w;
    std::vector<std::string> vPath;
    std::unordered_map<std::string, int> mapSeen;   // state key -> the most remaining depth it was searched with
    int64_t nNodes = 0, nEdges = 0, nPruned = 0;
    std::vector<Violation> vViolation;
    std::map<std::string, int> mapViolationCount;
    std::map<std::string, int> mapNote;              // informational mismatches (not I1-I5), counted by kind
    std::map<std::string, std::string> mapNoteFirst;
    int nMaxViolationsKept = 20;
    bool fLastHIn = false;   // H's move of the last step is in its block
    OpFacts op;              // the last step's ops (Apply), for CheckOp
    // coverage of CheckOp's checks (how often each one had something to compare)
    int nCkBlocks = 0, nCkWrote = 0, nCkNonSlot = 0, nCkNonSlotWithSplit = 0, nCkInsolventCaused = 0, nCkOriginOld = 0;
    int nCkProtestAfterEpisode = 0, nCkNodeCont = 0, nCkOracleRuns = 0, nCkRecoveryLive = 0, nCkRecoveryRearm = 0;
    int nCkRecoveryEndsEpisode = 0, nCkCureCompared = 0, nCkPaid = 0, nCkSuspendedLive = 0;
    int nDemandProbes = 0;
    int nGoldAnswers = 0, nChoiceSecxAnswers = 0, nTopupsAfterFailure = 0;   // coverage: mined moves of these kinds

    HfmSearch(HfmSetup& sIn, const HfmConfig& cfgIn) : s(sIn), cfg(cfgIn) {}

    std::string Trace() const
    {
        std::string r;
        for (size_t i = 0; i < vPath.size(); i++)
            r += strprintf("\n      block %d: %s", s.nRoot + 1 + (int)i, vPath[i]);
        return r;
    }
    std::map<std::string, int> mapKnownCount;
    std::map<std::string, std::string> mapKnownFirst;
    /** A violation already pinned by its own failing test (hfm_i3_holder_ended_episode_*): counted and reported, not
     *  failed again here, so the search goes on finding others. */
    static std::string KnownId(const std::string& strInv, const std::string& strWhat)
    {
        if (strInv == "I3" && (strWhat.find("ended by the holder's own discharge") != std::string::npos ||
                               strWhat.find("HFM-I3-1's case") != std::string::npos))
            return "HFM-I3-1 (a holder-ended episode: a claim lapsing after the end finds no cure)";
        return "";
    }
    void Fail(const std::string& strInv, const std::string& strWhat)
    {
        const std::string strKnown = getenv("HFM_ALL") ? "" : KnownId(strInv, strWhat);
        if (!strKnown.empty()) {
            if (mapKnownCount[strKnown]++ == 0)
                mapKnownFirst[strKnown] = strWhat + Trace();
            return;
        }
        const std::string strKey = strInv + ": " + strWhat.substr(0, strWhat.find(" ["));
        if (mapViolationCount[strKey]++ == 0 && (int)vViolation.size() < nMaxViolationsKept)
            vViolation.push_back({strInv, strWhat, Trace()});
    }
    void Note(const std::string& strKind, const std::string& strWhat)
    {
        if (mapNote[strKind]++ == 0)
            mapNoteFirst[strKind] = strWhat + Trace();
    }

    /** The spec's due height (the last block H can answer in before the obligation lapses): its window W runs from its
     *  demand, restarted at H's own recovery (no obligation lapses while H is suspended: its window restarts at the
     *  reopen). 0 while H is suspended. */
    int Lapse(const Ob& o) const
    {
        if (w.fDeferred)
            return 0;
        if (o.nKind == K_SWAP)   // the deadline does not restart at a reopen; the day to pay does (GOLD_B §4)
            return std::max(o.nDemandH + (int)cfg.nDemandWindow, w.nReopenH + SWAP_PAY_WINDOW_BLOCKS);
        const int nStart = std::max(o.nDemandH, w.nReopenH);
        return nStart + (int)cfg.nDemandWindow;
    }
    int Due(const Ob& o) const { return w.fDeferred ? 0 : Lapse(o) - 1; }

    /** The state key: the house record's fields that any rule reads, heights relative to the tip and capped; the
     *  obligations (kind, ages, protested); the oracle's flags. Two states with one key have the same future. */
    std::string Key(const NodeView& v) const
    {
        const int h = v.nTip;
        const int nCap = (int)std::max(cfg.nDemandWindow, cfg.nCure) + 2;
        auto rel = [&](uint32_t x) -> int {
            if (x == 0)
                return -1;
            const int d = h - (int)x;
            return d > nCap ? nCap + 1 : d;   // future heights (no-cure) stay negative
        };
        const CHouse& hh = v.house;
        std::string k = strprintf("%c%c|%u|%d|%d|%d|%d|%d|%u|%d|%u|%u|%u|%d|%d|%u|%u|", hh.status, v.chEff, hh.nProtestOpen,
            rel(hh.nProtestHeight), rel(hh.nProtestDemandHeight), rel(hh.nDeferInvokedHeight), rel(hh.nDeferEndedHeight),
            rel(hh.nEpisodeEndHeight), hh.nCureLeft, rel(hh.nNoCureHeight), hh.nEpisodeDeferBlocks,
            (unsigned)hh.fEpisodeFloorUsed, (unsigned)hh.fDeferInEpisode,
            hh.nEpisodeAnchor != 0 && hh.nEpisodeAnchor == hh.nProtestHeight, rel(hh.nStressSinceHeight),
            (unsigned)(hh.nLastAttestHeight >= (uint32_t)h), hh.nDeferActivations > 0 ? 1u : 0u);
        // obligations, in a canonical order
        std::vector<std::string> vO;
        for (const Ob& o : w.vOb) {
            if (!o.fOpen)
                continue;
            vO.push_back(strprintf("%d.%d.%d.%d.%d", o.nKind, rel((uint32_t)o.nDemandH), o.fProtested ? 1 : 0,
                                   o.fProtested ? rel((uint32_t)o.nProtestH) : -1, o.fFailed ? 1 : 0));
        }
        std::sort(vO.begin(), vO.end());
        for (const std::string& x : vO)
            k += x + ",";
        k += strprintf("|%d%d|%d|%d|%d%d|%d|%d|%d|%d|%d|n%d.r%d", w.fDeferred, w.fHFailed, rel((uint32_t)w.nReopenH),
                       rel((uint32_t)w.nDeferH), w.ep.fLive, w.ep.fEverEnded, rel((uint32_t)w.ep.nStart),
                       w.ep.nCureDeadline ? w.ep.nCureDeadline - h : -999, rel((uint32_t)w.ep.nEndH), w.ep.nEndedBy,
                       w.ep.nEndedCureDeadline ? w.ep.nEndedCureDeadline - h : -999,
                       std::min(w.nNextNote, 9), std::min(w.nNextReceipt, 9));
        return k;
    }

    /** Every open obligation not yet protested: a PROTEST through ATMP (removed again if accepted) and in a block of its
     *  own (TestBlockValidity). Accepted while the obligation is inside its window: I1 (a forced failure). Refused once
     *  the window has lapsed at an Open or Stressed house: noted (the holder's remedy is late; not an I1-I5 check). */
    void Probes(const NodeView& v)
    {
        LOCK(cs_main);
        const int nNext = v.nTip + 1;
        for (size_t i = 0; i < w.vOb.size(); i++) {
            const Ob& o = w.vOb[i];
            if (!o.fOpen || o.fProtested)
                continue;
            const CMutableTransaction pro = s.ProtestTx(o, v.house, OTHERS_FEE);
            const HfmSetup::Verdict va = s.Atmp(pro);
            if (va.fAccepted) {
                LOCK(mempool.cs);
                mempool.removeRecursive(CTransaction(pro), MemPoolRemovalReason::UNKNOWN);
            }
            std::string strBlock;
            const bool fBlock = s.BlockAccepts(pro, strBlock);
            const bool fLapsed = !w.fDeferred && nNext >= Lapse(o);
            // Demanded before H's last recovery: its window restarted there, so a protest inside it is a window carried
            // across the reopen (I4); otherwise a forced failure (I1).
            if (!fLapsed && (va.fAccepted || fBlock))
                Fail(w.nReopenH != 0 && o.nDemandH < w.nReopenH ? "I4" : "I1",
                     strprintf("a PROTEST of #%d (%s, demanded at %d, due %d) is valid at block %d, inside its window "
                                     "[ATMP %s, block %s]", (int)i, KIND_NAME[o.nKind], o.nDemandH, Due(o), nNext,
                                     va.strReason, fBlock ? "valid" : strBlock));
            const bool fCanProtest = v.chEff == HOUSE_STATUS_OPEN || v.chEff == HOUSE_STATUS_STRESSED;
            if (fLapsed && fCanProtest && (!va.fAccepted || !fBlock))
                Note("protest-refused-after-lapse",
                     strprintf("a PROTEST of #%d (%s, demanded at %d, lapsed at %d) is refused at block %d (ATMP %s, block %s)",
                               (int)i, KIND_NAME[o.nKind], o.nDemandH, Lapse(o), nNext, va.strReason, strBlock));
        }
        // D-2026-12-23-9, at the switch: a demand carrying S confirms iff S <= h <= S + 11; none without S. Probed on the
        // next fresh note and receipt, through ATMP and a block, wherever a demand may be made (Open or Stressed).
        const bool fOS = v.chEff == HOUSE_STATUS_OPEN || v.chEff == HOUSE_STATUS_STRESSED;
        if (cfg.fGu && fOS) {
            const int nW = (int)DEMAND_PRICE_WINDOW_BLOCKS;
            for (const int nOff : {0, nW - 1, nW, -1, nNext}) {   // S = h, h - 11 (valid); h - 12, h + 1, none (not)
                const uint32_t nS = (uint32_t)(nNext - nOff);
                const bool fWant = nOff >= 0 && nOff <= nW - 1;
                for (int k = 0; k < 2; k++) {
                    uint256 idProbe;
                    CMutableTransaction mtx;
                    if (k == 0 && w.nNextNote < NOTE_COINS)
                        mtx = s.NoteDemandTx(s.vNote[w.nNextNote], NOTE_DEMAND_MODE_PREAUTH, idProbe, nS);
                    else if (k == 1 && w.nNextReceipt < RECEIPTS)
                        mtx = s.DepositDemandTx(s.vReceipt[w.nNextReceipt], idProbe, nS);
                    else
                        continue;
                    const HfmSetup::Verdict vd = s.Atmp(mtx);
                    if (vd.fAccepted) {
                        LOCK(mempool.cs);
                        mempool.removeRecursive(CTransaction(mtx), MemPoolRemovalReason::UNKNOWN);
                    }
                    std::string strBlock;
                    const bool fBlock = s.BlockAccepts(mtx, strBlock);
                    nDemandProbes++;
                    if (vd.fAccepted != fWant || fBlock != fWant)
                        Fail("D9", strprintf("a %s DEMAND with S = %u at block %d: want %s, ATMP %s, block %s",
                                             k ? "deposit" : "note", nS, nNext, fWant ? "valid" : "refused",
                                             vd.fAccepted ? "accepted" : vd.strReason, fBlock ? "valid" : strBlock));
                }
            }
        }
    }

    static bool Payable(const Ob& o, const NodeView& v)
    {
        const bool fOS = v.chEff == HOUSE_STATUS_OPEN || v.chEff == HOUSE_STATUS_STRESSED;
        if (o.nKind == K_DEPOSIT)
            return fOS;
        return fOS || v.chEff == HOUSE_STATUS_DEFERRED;
    }

    /** The moves available at this state: the others' (holder's) and H's. */
    void Moves(const NodeView& v, std::vector<Step>& vStep)
    {
        const int nNext = v.nTip + 1;
        std::vector<std::pair<int, int>> vO = {{O_NONE, 0}};
        std::vector<int> vOSOff = {0};   // per vO entry: a demand's S offset (h - S)
        const bool fOS = v.chEff == HOUSE_STATUS_OPEN || v.chEff == HOUSE_STATUS_STRESSED;
        auto demand = [&](int nKind) {
            vO.push_back({O_DEMAND, nKind});
            vOSOff.push_back(0);
            if (cfg.fGu && nKind != K_SWAP) {   // and S at the far edge of its window
                vO.push_back({O_DEMAND, nKind});
                vOSOff.push_back((int)DEMAND_PRICE_WINDOW_BLOCKS - 1);
            }
        };
        if (w.OpenCount() < cfg.nMaxOpen) {
            if (cfg.fKind[K_NOTE] && fOS && w.nNextNote < NOTE_COINS)
                demand(K_NOTE);
            if (cfg.fKind[K_DEPOSIT] && fOS && w.nNextReceipt < RECEIPTS)
                demand(K_DEPOSIT);
            if (cfg.fKind[K_QUEUE] && v.chEff == HOUSE_STATUS_DEFERRED && w.nNextNote < NOTE_COINS)
                demand(K_QUEUE);
            if (cfg.fKind[K_SWAP] && fOS && w.nNextNote < NOTE_COINS)
                demand(K_SWAP);
            if (cfg.fKind[K_CHOICE] && cfg.fGu && fOS && w.nNextNote < NOTE_COINS)
                demand(K_CHOICE);
        }

        for (size_t i = 0; i < w.vOb.size(); i++) {
            const Ob& o = w.vOb[i];
            if (!o.fOpen)
                continue;
            if (!o.fProtested && fOS && !w.fDeferred && nNext >= Lapse(o)) {
                vO.push_back({O_PROTEST, (int)i});
                vOSOff.push_back(0);
            }
            // anyone's discharge: a note's at Open, Stressed or Deferred; a deposit's at Open or Stressed; a swap's
            // SWAP_PAY until the house is insolvent
            if (cfg.fSelfDischarge && Payable(o, v)) {
                vO.push_back({O_SELF, (int)i});
                vOSOff.push_back(0);
            }
        }
        if (cfg.fAdversary && (fOS || v.chEff == HOUSE_STATUS_DEFERRED)) {
            vO.push_back({O_TOPUP, 0});
            vOSOff.push_back(0);
        }
        assert(vOSOff.size() == vO.size());
        std::vector<std::pair<int, int>> vH = {{H_NONE, 0}};
        for (size_t i = 0; i < w.vOb.size(); i++) {
            const Ob& o = w.vOb[i];
            if (!o.fOpen)
                continue;
            if (Payable(o, v))
                vH.push_back({H_ANSWER, (int)i});
        }
        if (cfg.fHouseDefers) {
            if (v.chEff == HOUSE_STATUS_STRESSED)
                vH.push_back({H_DEFER, 0});
            if (v.chEff == HOUSE_STATUS_DEFERRED && v.house.nLastAttestHeight < (uint32_t)v.nTip)
                vH.push_back({H_ATTEST, 0});
        }
        for (size_t io = 0; io < vO.size(); io++) {
            const auto& o = vO[io];
            for (const auto& hm : vH) {
                // one move per obligation per block: the holder and H don't both spend one coin
                if ((o.first == O_PROTEST || o.first == O_SELF) && hm.first == H_ANSWER && o.second == hm.second &&
                        !(cfg.fAdversary && o.first == O_SELF))
                    continue;
                Step st;
                st.nO = o.first;
                st.nOArg = o.second;
                st.nH = hm.first;
                st.nHArg = hm.second;
                st.nSOff = vOSOff[io];
                vStep.push_back(st);
                if (cfg.fAdversary && st.nO != O_NONE && st.nH == H_ANSWER) {
                    st.fOAfter = true;
                    vStep.push_back(st);
                }
            }
        }
    }

    bool InBlock(const CBlock& block, const uint256& txid)
    {
        for (const CTransactionRef& tx : block.vtx)
            if (tx->GetHash() == txid)
                return true;
        return false;
    }

    /** One step: the others' move and H's move into the pool (in the step's order), the assembler's block, the record.
     *  I2 is judged here: H's answer must enter the pool, stay there, connect in either order with a pooled tx of the
     *  others (rule B), and be in the block the real assembler builds. */
    void Apply(const Step& st, const NodeView& v)
    {
        const int nNext = v.nTip + 1;
        const CAmount nOFee = cfg.fAdversary ? ADV_FEE : OTHERS_FEE;
        CMutableTransaction mtxO, mtxH;
        bool fO = false, fH = false;
        HfmSetup::Verdict vo, vh;
        uint256 idNew;
        int nReceipt = -1;
        bool fHEvicted = false, fOrderBad = false;
        std::string strOrder;
        const COutPoint* pToken = nullptr;
        uint32_t nBidH = 0;
        {
            LOCK(cs_main);
            const CBlock blockBase = s.BaseBlock();   // the pool is empty here
            switch (st.nO) {
            case O_DEMAND:
                nBidH = cfg.fGu && st.nOArg != K_SWAP ? (uint32_t)(nNext - st.nSOff) : 0;
                if (st.nOArg == K_DEPOSIT) {
                    nReceipt = w.nNextReceipt;
                    mtxO = s.DepositDemandTx(s.vReceipt[w.nNextReceipt], idNew, nBidH);
                } else if (st.nOArg == K_SWAP) {
                    idNew = SwapLock(w.nNextNote);
                    mtxO = s.SwapTx(s.vNote[w.nNextNote], idNew, nOFee);
                } else {
                    const uint8_t nMode = st.nOArg == K_QUEUE ? NOTE_DEMAND_MODE_PREAUTH_QUEUE :
                                          st.nOArg == K_CHOICE ? NOTE_DEMAND_MODE_PREAUTH_CHOICE : NOTE_DEMAND_MODE_PREAUTH;
                    mtxO = s.NoteDemandTx(s.vNote[w.nNextNote], nMode, idNew, nBidH);
                }
                fO = true;
                break;
            case O_PROTEST:
                mtxO = s.ProtestTx(w.vOb[st.nOArg], v.house, nOFee);
                fO = true;
                break;
            case O_SELF:
                mtxO = s.DischargeTx(w.vOb[st.nOArg], v.house, false, nOFee);
                fO = true;
                break;
            case O_TOPUP:
                mtxO = s.TopupTx(v.house, nOFee);
                fO = true;
                break;
            }
            switch (st.nH) {
            case H_ANSWER:
                // A gold-choice demand inside its first hour: H delivers gold (one fresh token coin per block of a path).
                if (w.vOb[st.nHArg].nKind == K_CHOICE &&
                        ClockSince((uint32_t)w.vOb[st.nHArg].nDemandH, nNext).Value() <= (int64_t)DEMAND_CHOICE_TOKEN_CLOCK_BLOCKS)
                    pToken = &s.vTokenCoin[(nNext - s.nRoot) % TOKEN_COINS];
                mtxH = s.DischargeTx(w.vOb[st.nHArg], v.house, true, H_FEE, pToken);
                fH = true;
                break;
            case H_DEFER:
                mtxH = s.DeferTx(v.house, H_FEE);
                fH = true;
                break;
            case H_ATTEST:
                mtxH = s.AttestTx(v.house, H_FEE);
                fH = true;
                break;
            }
            auto sendO = [&]() {
                vo = s.Atmp(mtxO);
                if (!vo.fAccepted)
                    Note("others-move-refused", strprintf("%s refused by ATMP at block %d: %s", st.Label(w), nNext, vo.strReason));
            };
            // Like against like goes by fee: against a pooled PROTECTIVE op of another party H outbids it once, at ten times
            // its fee (it can always pay more; the feerate must beat it too). Against a non-protective one H must not need
            // to (rule G's protective arm).
            const bool fOProtective = fO && IsHouseSlotProtective(CTransaction(mtxO), nNext);
            auto bumpH = [&](const char* pszWhy) {
                mtxH = st.nH == H_DEFER ? s.DeferTx(v.house, 10 * nOFee) : s.DischargeTx(w.vOb[st.nHArg], v.house, true, 10 * nOFee, pToken);
                vh = s.Atmp(mtxH);
                Note("h-bumped-over-protective", strprintf("%s at block %d: H's answer %s a pooled protective op of the "
                     "others; one bump at 10x its fee: %s", st.Label(w), nNext, pszWhy, vh.strReason));
            };
            auto sendH = [&]() {
                vh = s.Atmp(mtxH);
                if (!vh.fAccepted && (st.nH == H_ANSWER || st.nH == H_DEFER) && fOProtective && vo.fAccepted &&
                        mempool.exists(mtxO.GetHash()))
                    bumpH("was refused against");
            };
            if (st.fOAfter) {
                if (fH) sendH();
                if (fO) sendO();
                fHEvicted = fH && vh.fAccepted && !mempool.exists(mtxH.GetHash());
                if (fHEvicted && (st.nH == H_ANSWER || st.nH == H_DEFER) && fOProtective && mempool.exists(mtxO.GetHash())) {
                    bumpH("was evicted by");   // H sees its answer gone and re-sends it
                    fHEvicted = !vh.fAccepted;
                }
            } else {
                if (fO) sendO();
                if (fH) sendH();
            }
            // Rule B: two pooled txs connect in either order.
            if (fO && fH && mempool.exists(mtxO.GetHash()) && mempool.exists(mtxH.GetHash())) {
                std::string r1, r2;
                const bool f1 = s.BlockAcceptsAll(blockBase, {mtxO, mtxH}, r1);
                const bool f2 = s.BlockAcceptsAll(blockBase, {mtxH, mtxO}, r2);
                if (!f1 || !f2) {
                    fOrderBad = true;
                    strOrder = strprintf("others' first: %s; H's first: %s", f1 ? "valid" : r1, f2 ? "valid" : r2);
                }
            }
        }
        const CBlock block = s.Mine({});
        {
            // Each step is its own: a pooled tx the block left out doesn't ride into the next step.
            LOCK(cs_main);
            mempool.clear();
        }
        const bool fOIn = fO && InBlock(block, mtxO.GetHash());
        const bool fHIn = fH && InBlock(block, mtxH.GetHash());
        fLastHIn = fHIn;
        const int h = nNext;   // the block just connected

        // I2: H's answer to an open obligation is accepted, kept and mined, unless another party's tx closing the same
        // obligation is mined in this block instead.
        if (st.nH == H_ANSWER) {
            const bool fClosedByOther = st.nO == O_SELF && st.nOArg == st.nHArg && fOIn;
            const std::string strCtx = strprintf("[others: %s %s]", fO ? st.Label(w) : "nothing",
                                                 fO ? (vo.fAccepted ? "(pooled)" : "(refused: " + vo.strReason + ")") : "");
            if (!fClosedByOther && !vh.fAccepted)
                Fail("I2", strprintf("H's answer to #%d (%s) at block %d is refused by ATMP (%s) %s", st.nHArg,
                                     KIND_NAME[w.vOb[st.nHArg].nKind], h, vh.strReason, strCtx));
            else if (!fClosedByOther && fHEvicted)
                Fail("I2", strprintf("H's pooled answer to #%d (%s) at block %d is evicted by the others' tx %s", st.nHArg,
                                     KIND_NAME[w.vOb[st.nHArg].nKind], h, strCtx));
            else if (!fClosedByOther && !fHIn)
                Fail("I2", strprintf("H's answer to #%d (%s) at block %d is pooled but not in the assembler's block %s",
                                     st.nHArg, KIND_NAME[w.vOb[st.nHArg].nKind], h, strCtx));
            if (fOrderBad)
                Fail("I2", strprintf("H's answer to #%d (%s) and a pooled tx of the others don't connect in both orders at "
                                     "block %d (rule B): %s %s", st.nHArg, KIND_NAME[w.vOb[st.nHArg].nKind], h, strOrder, strCtx));
        } else {
            if (fH && (!vh.fAccepted || !fHIn))
                Note("h-op-refused", strprintf("%s at block %d: %s", st.Label(w), h,
                                               !vh.fAccepted ? "refused (" + vh.strReason + ")" : "not in the block"));
            if (fOrderBad)
                Note("order-dependent-pair", strprintf("%s at block %d: %s", st.Label(w), h, strOrder));
        }
        if (fO && vo.fAccepted && !fOIn && st.nH != H_ANSWER)
            Note("others-move-not-mined", strprintf("%s pooled but not mined at block %d", st.Label(w), h));

        // ---- the op facts for CheckOp (before the record changes the test's own view) ----
        op = OpFacts();
        op.h = h;
        if (fOIn)
            op.vMined.push_back(CTransaction(mtxO));
        if (fHIn)
            op.vMined.push_back(CTransaction(mtxH));
        op.nProtOpenBefore = w.ProtestedOpen();
        op.nPaid = (fOIn && st.nO == O_SELF && w.vOb[st.nOArg].fProtested ? 1 : 0) +
                   (fHIn && st.nH == H_ANSWER && w.vOb[st.nHArg].fProtested ? 1 : 0);
        op.fProtest = fOIn && st.nO == O_PROTEST;
        op.nProtestOb = op.fProtest ? st.nOArg : -1;
        op.fDefer = fHIn && st.nH == H_DEFER;
        op.fRecovery = fHIn && st.nH == H_ATTEST && w.fDeferred;
        op.ocBefore = w.oc;

        // ---- the record (what happened, from the block's contents) ----
        if (fOIn) {
            switch (st.nO) {
            case O_DEMAND: {
                Ob o;
                o.nKind = st.nOArg;
                o.nDemandH = h;
                o.id = idNew;
                o.coin = COutPoint(mtxO.GetHash(), 0);
                o.nReceipt = nReceipt;
                o.nBidH = nBidH;
                if (st.nOArg == K_SWAP) {
                    o.hashLock = idNew;
                    o.coin.SetNull();
                }
                w.vOb.push_back(o);
                if (st.nOArg == K_DEPOSIT)
                    w.nNextReceipt++;
                else
                    w.nNextNote++;
                break;
            }
            case O_PROTEST: {
                Ob& o = w.vOb[st.nOArg];
                o.fProtested = true;
                o.nProtestH = h;
                if (o.nKind != K_SWAP)
                    o.coin = COutPoint(mtxO.GetHash(), 0);
                OnProtest(st.nOArg, h, v);
                break;
            }
            case O_SELF:
                OnClose(st.nOArg, h, BY_HOLDER);
                break;
            case O_TOPUP:
                w.vTopup.push_back({h, COutPoint(mtxO.GetHash(), 0)});
                if (w.fHFailed)
                    nTopupsAfterFailure++;
                break;
            }
        }
        if (fHIn) {
            switch (st.nH) {
            case H_ANSWER:
                if (w.vOb[st.nHArg].nKind == K_CHOICE)
                    (pToken ? nGoldAnswers : nChoiceSecxAnswers)++;
                OnClose(st.nHArg, h, BY_H);
                break;
            case H_DEFER:
                w.fDeferred = true;
                w.nDeferH = h;
                w.nCureAtDefer = (int)v.nCureDeadline;   // the cure's end as it stood when H suspended (0: none ran)
                break;
            case H_ATTEST:
                if (w.fDeferred) {
                    w.fDeferred = false;
                    w.nReopenH = h;
                    w.fFailSinceReopen = false;
                    // the spec: a suspension inside an episode whose protests were all paid ends it at the recovery
                    if (w.ep.fLive) {
                        bool fAnyProtested = false;
                        for (const Ob& o : w.vOb)
                            fAnyProtested |= o.fOpen && o.fProtested;
                        if (!fAnyProtested)
                            EndEpisode(h, BY_H);
                        else
                            w.ep.nCureDeadline = h + (int)cfg.nCure;   // re-armed: the floor is min(144, cure), the whole cure
                    }
                }
                break;
            }
        }
        // ---- the oracle's cure (item 12), from the record ----
        if (op.fProtest && op.nProtOpenBefore == 0) {
            // A protest with none open: the rule continues the last episode iff its cure (paused as (b) says) runs at h.
            // The node's own decision is read and followed from here, so a known difference (HFM-I3-1) doesn't cascade.
            LOCK(cs_main);
            const CHouse ha = s.HouseNow();
            op.fOracleRuns = w.oc.Runs(h);
            op.fNodeNoCure = ha.nNoCureHeight == (uint32_t)h + 1;
            op.fNodeCont = !op.fNodeNoCure && ha.nProtestHeight != 0 && (int)ha.nProtestHeight < h;
            if (!op.fNodeCont) {   // a fresh episode, with its own floor
                w.oc = OracleCure();
                w.oc.fEpisode = true;
                w.oc.nStart = h;
                w.oc.fNoCure = op.fNodeNoCure;
                w.oc.nWin = op.fNodeNoCure ? 1 : (int)cfg.nCure;
            }
        }
        // Only a suspension with a protest live pauses the cure (a DEFER is a slot op, so no protest or discharge shares
        // its block); one begun after the episode ended leaves the ended episode's cure to run out at its end.
        if (op.fDefer && op.nProtOpenBefore > 0 && w.oc.fEpisode && !w.oc.fNoCure && !w.oc.fPaused) {
            w.oc.nLeftAtI = std::max(0, w.oc.End() - h);
            w.oc.fPaused = true;
        }
        if (op.fRecovery && w.oc.fPaused) {
            const int nFloor = (int)std::min<uint32_t>(144, cfg.nCure);
            int nLeft = w.oc.nLeftAtI;
            if (!w.oc.fFloorUsed && nLeft < nFloor) {
                nLeft = nFloor;
                w.oc.fFloorUsed = true;
            }
            w.oc.nStart = h;
            w.oc.nWin = std::max(nLeft, 1);
            w.oc.fPaused = false;
        }

        // the due blocks that passed: an obligation still open at the end of its due block is H's failure
        for (Ob& o : w.vOb) {
            if (o.fOpen && !o.fFailed && !w.fDeferred && h >= Due(o)) {
                o.fFailed = true;
                if (w.nReopenH != 0)
                    w.fFailSinceReopen = true;
                if (!w.fHFailed) {
                    w.fHFailed = true;
                    w.nFirstFailH = h;
                }
            }
        }
    }

    void EndEpisode(int h, int nBy)
    {
        w.ep.fLive = false;
        w.ep.fEverEnded = true;
        w.ep.nEndH = h;
        w.ep.nEndedBy = nBy;
        w.ep.nEndedCureDeadline = w.ep.nCureDeadline;
    }

    void OnClose(int i, int h, int nBy)
    {
        Ob& o = w.vOb[i];
        o.fOpen = false;
        o.nCloser = nBy;
        o.nClosedH = h;
        if (o.fProtested && w.ep.fLive && !w.fDeferred) {
            bool fAny = false;
            for (const Ob& x : w.vOb)
                fAny |= x.fOpen && x.fProtested;
            if (!fAny)
                EndEpisode(h, nBy);
        }
    }

    /** A protest connected at block h (v: the house before it). The spec's episode, and I3's check on the cure. */
    void OnProtest(int i, int h, const NodeView& vBefore)
    {
        if (w.ep.fLive)
            return;   // joins the live episode
        // A fresh episode: per the spec, a cure is available unless an earlier episode ended within the spacing
        // (180 days, longer than any run). One that a holder's own act ended, before its cure would have run out, is
        // the counterfactual's live episode: the protest continues it.
        bool fCureExpected = true, fContinues = false, fEither = false;
        if (w.ep.fEverEnded) {
            if (w.ep.nEndedBy == BY_HOLDER && h < w.ep.nEndedCureDeadline)
                fContinues = true;
            else
                fCureExpected = false;
            // An obligation that lapsed by the last episode's end was owed in it: the node continues that episode while
            // its cure runs (HouseRecordProtest). The spec allows either reading (the cure was H's failure's), so the
            // test takes either.
            if (!fContinues && Lapse(w.vOb[i]) != 0 && Lapse(w.vOb[i]) <= w.ep.nEndH && h < w.ep.nEndedCureDeadline)
                fEither = true;
        }
        const CHouse hAfter = s.HouseNow();
        const bool fNoCure = hAfter.nNoCureHeight != 0 && hAfter.nNoCureHeight != vBefore.house.nNoCureHeight;
        if (fNoCure && fContinues)
            Fail("I3", strprintf("the protest of #%d at block %d found no cure (insolvent from %u), but the last episode was "
                                 "ended by the holder's own discharge at block %d, before its cure ran out at %d: a holder's "
                                 "own act used the cure", i, h, hAfter.nNoCureHeight, w.ep.nEndH, w.ep.nEndedCureDeadline));
        else if (fNoCure && fCureExpected)
            Fail("I3", strprintf("the protest of #%d at block %d found no cure (insolvent from %u), but no episode had ended "
                                 "before: the cure was unused", i, h, hAfter.nNoCureHeight));
        if (!fNoCure && !fCureExpected && !fContinues && !fEither)
            Note("cure-granted-inside-spacing", strprintf("the protest of #%d at block %d got a cure though H ended the last "
                                                          "episode at %d", i, h, w.ep.nEndH));
        w.ep.fLive = true;
        const bool fNodeContinues = fContinues || (fEither && !fNoCure);
        w.ep.nStart = fNodeContinues ? w.ep.nStart : h;
        w.ep.nCureDeadline = fNodeContinues ? w.ep.nEndedCureDeadline : fNoCure ? h + 1 : h + (int)cfg.nCure;
    }

    /** The invariants on the node's state after a step. vBefore: the state before it; vNone: the sibling step with the
     *  same H move and no holder move (for the one-step differential of a holder's own act), when there is one. */
    void Check(const Step& st, const NodeView& v, const NodeView* pvNone)
    {
        const CHouse& hh = v.house;
        // I1: H met every obligation so far -> Open, nothing protested, no stress, no no-cure, never insolvent.
        if (!w.fHFailed) {
            if (v.chEff != HOUSE_STATUS_OPEN || hh.nProtestOpen != 0 || v.nStressOrigin != 0 || hh.nNoCureHeight != 0 ||
                    v.nInsolventSince != 0)
                Fail("I1", strprintf("H has met every obligation by its due height, yet at block %d: %s", v.nTip + 1,
                                     v.Describe()));
        }
        // I3 (one step): a holder's own discharge leaves H no worse at the next block than the same block without it.
        if (st.nO == O_SELF && pvNone) {
            const NodeView& n = *pvNone;
            const bool fWorse = StatusRank(v.chEff) > StatusRank(n.chEff) ||
                                (v.nInsolventSince != 0 && (n.nInsolventSince == 0 || v.nInsolventSince < n.nInsolventSince)) ||
                                (v.nCureDeadline != 0 && (n.nCureDeadline == 0 || v.nCureDeadline < n.nCureDeadline)) ||
                                (hh.nNoCureHeight != 0 && n.house.nNoCureHeight == 0);
            if (fWorse)
                Fail("I3", strprintf("the holder's own discharge of #%d at block %d leaves H worse than without it: %s; "
                                     "without: %s", st.nOArg, v.nTip, v.Describe(), n.Describe()));
        }
        // The protest episode: the node's count of open protests is the test's (each protest of an obligation H failed,
        // less those paid). Fewer on the node: something other than a payment ended an episode early (I3); more: a
        // protest stands that no failure of H's started (I1).
        uint32_t nProtested = 0;
        for (const Ob& o : w.vOb)
            nProtested += (o.fOpen && o.fProtested) ? 1 : 0;
        if (hh.nProtestOpen < nProtested)
            Fail("I3", strprintf("the node counts %u open protests, the test %u, after block %d: an episode was shortened [%s]",
                                 hh.nProtestOpen, nProtested, v.nTip, v.Describe()));
        else if (hh.nProtestOpen > nProtested)
            Fail("I1", strprintf("the node counts %u open protests, the test %u, after block %d [%s]", hh.nProtestOpen,
                                 nProtested, v.nTip, v.Describe()));
        // I4. The defer end is H's recovery, exactly (the date every window restarts at).
        if (hh.nDeferEndedHeight != (uint32_t)w.nReopenH)
            Fail("I4", strprintf("the node's defer end is %u, H's recovery was at %d [%s]", hh.nDeferEndedHeight,
                                 w.nReopenH, v.Describe()));
        // I4. After H recovers, failing nothing since: with every protest paid H is as if it never failed (Open, no
        // stress, no no-cure mark, never insolvent); with protests still open its cure is re-armed from the recovery, not
        // carried across it: no insolvency before E + min(144, the cure), the re-arm floor.
        if (w.nReopenH != 0 && !w.fDeferred && !w.fFailSinceReopen) {
            const int E = w.nReopenH;
            if (nProtested == 0) {
                if (v.chEff != HOUSE_STATUS_OPEN || v.nStressOrigin != 0 || hh.nNoCureHeight != 0 || v.nInsolventSince != 0)
                    Fail("I4", strprintf("H recovered at %d, every protest is paid and nothing failed since, yet after block %d "
                                         "it is not as if it never failed: %s", E, v.nTip, v.Describe()));
            } else if (w.nCureAtDefer != 0 && !(hh.nEpisodeEndHeight != 0 && (int)hh.nEpisodeEndHeight >= E)) {
                // The protests open were owed before the suspension: had H not suspended, its cure would have ended at
                // nCureAtDefer. Recovering must not end it sooner (nor make H insolvent sooner). Not once the episode
                // has ended at or after the recovery (every protest paid): a protest after that end is a new episode,
                // and whether it reuses the old cure is I3's and item 12's to judge (CheckOp, with the cure as (b) gives
                // it); today it doesn't when the claim lapsed after the end (HFM-I3-1). With a cure under 144 the
                // floor made nCureAtDefer too early to tell; a cure of 150 showed it (2026-12-25).
                if ((v.nInsolventSince != 0 && (int)v.nInsolventSince < w.nCureAtDefer) ||
                        (v.nCureDeadline != 0 && (int)v.nCureDeadline < w.nCureAtDefer))
                    Fail("I4", strprintf("H recovered at %d with protests open and nothing failed since; its cure now runs "
                                         "out before the %d it had when it suspended: %s", E, w.nCureAtDefer, v.Describe()));
            }
        }
        // I5. A failed house's residual goes to its partners by the older money (weights) after the late money at par
        // (HouseResidualShares); materialization freezes the split HousePartnerLiveSplit gives at the episode start S.
        // Read here whenever the house is in an episode (S != 0): (a) no TOPUP made after H's first unmet obligation is
        // in any weight; (b) inside one episode the weights never change.
        {
            LOCK(cs_main);
            const uint32_t S = HouseFailingEpisodeStart(hh, v.nTip + 1);
            if (S == 0) {
                w.vWeight.clear();
            } else {
                auto fnGetCoin = [&](const COutPoint& o, Coin& c) { return s.CoinAt(o, c); };
                std::vector<CAmount> vW;
                for (size_t j = 0; j < hh.vPartner.size(); j++) {
                    CAmount aW = 0, aP = 0;
                    BOOST_REQUIRE(HousePartnerLiveSplit(hh, hh.vPartner[j], S, fnGetCoin, aW, aP));
                    vW.push_back(aW);
                    // (a): the same split without the post-failure TOPUP coins
                    if (w.fHFailed) {
                        HousePartner pTrim = hh.vPartner[j];
                        bool fTrimmed = false;
                        for (const auto& t : w.vTopup) {
                            if (t.first <= w.nFirstFailH)
                                continue;
                            auto it = std::find(pTrim.vOutPledge.begin(), pTrim.vOutPledge.end(), t.second);
                            if (it != pTrim.vOutPledge.end()) {
                                pTrim.vOutPledge.erase(it);
                                fTrimmed = true;
                            }
                        }
                        if (fTrimmed) {
                            CAmount aW2 = 0, aP2 = 0;
                            BOOST_REQUIRE(HousePartnerLiveSplit(hh, pTrim, S, fnGetCoin, aW2, aP2));
                            if (aW2 != aW)
                                Fail("I5", strprintf("partner %u's weight counts a TOPUP made after H's first unmet "
                                                     "obligation (block %d): %d with it, %d without (S %u)", (unsigned)j,
                                                     w.nFirstFailH, aW, aW2, S));
                        }
                    }
                }
                if (w.vWeight.empty())
                    w.vWeight = vW;
                else if (vW != w.vWeight)
                    Fail("I5", strprintf("inside one episode (S %u) the partners' weights moved: %s -> %s after block %d", S,
                                         HfmAmounts(w.vWeight), HfmAmounts(vW), v.nTip));
            }
        }
    }

    /** Every partner's split at the episode starts that turn a pledge coin late or not (each coin's height + L, +-1;
     *  lifecycle.md §3.3), and at today's S if one runs. Read from the node's coins. */
    SplitSnap Splits(const CHouse& h)
    {
        LOCK(cs_main);
        SplitSnap snap;
        std::set<uint32_t> setS;
        auto fnGetCoin = [&](const COutPoint& o, Coin& c) { return s.CoinAt(o, c); };
        const uint64_t L = HouseLateMoneyLookback((uint32_t)std::max(1, chainActive.Height()));
        for (const HousePartner& p : h.vPartner)
            for (const COutPoint& out : p.vOutPledge) {
                Coin c;
                if (!s.CoinAt(out, c))
                    continue;
                for (int d = -1; d <= 1; d++)
                    setS.insert((uint32_t)std::max<int64_t>(1, (int64_t)c.nHeight + (int64_t)L + d));
            }
        const uint32_t nS = HouseFailingEpisodeStart(h, chainActive.Height() + 1);
        if (nS)
            setS.insert(nS);
        for (const uint32_t S : setS) {
            snap.vS.push_back(S);
            std::vector<std::pair<CAmount, CAmount>> v;
            for (const HousePartner& p : h.vPartner) {
                CAmount aW = 0, aP = 0;
                HousePartnerLiveSplit(h, p, S, fnGetCoin, aW, aP);
                v.push_back({aW, aP});
            }
            snap.vSplit.push_back(v);
        }
        return snap;
    }

    /** Item 12 (I4 (a)) and invariant 14 (lifecycle.md §3.7), after every block the model connects: vBefore is the
     *  house as the block found it, vAfter as it left it, wBefore the test's record before the block, op the block's
     *  ops (Apply). */
    void CheckOp(const Step& st, const NodeView& vBefore, const NodeView& vAfter, const World& wBefore,
                 const SplitSnap& snapBefore)
    {
        LOCK(cs_main);
        const CHouse& b = vBefore.house;
        const CHouse& a = vAfter.house;
        const int h = op.h;
        const int n = h + 1;
        const std::vector<uint64_t> inB = HfmClockInputs(b), inA = HfmClockInputs(a);
        const bool fWrote = inB != inA;
        std::string strOps;
        bool fSlot = false;
        for (const CTransaction& tx : op.vMined) {
            const HouseStateKeys k = GetHouseStateKeys(tx);
            fSlot |= std::find(k.vSlot.begin(), k.vSlot.end(), HOUSE_ID) != k.vSlot.end();
        }
        strOps = st.Label(wBefore) + strprintf(" at block %d", h);
        nCkBlocks++;
        nCkWrote += fWrote ? 1 : 0;
        nCkNonSlot += fSlot ? 0 : 1;
        nCkNonSlotWithSplit += !fSlot && !snapBefore.vS.empty() ? 1 : 0;
        nCkPaid += op.nPaid;
        nCkSuspendedLive += a.ProtestLive() && a.nDeferInvokedHeight != 0 ? 1 : 0;

        // ---- invariant 14 (i1): nStressSinceHeight is 0, or greater than a non-zero nDeferInvokedHeight ----
        if (a.nStressSinceHeight != 0 && !(a.nDeferInvokedHeight != 0 && a.nStressSinceHeight > a.nDeferInvokedHeight))
            Fail("14-i1", strprintf("after %s: nStressSinceHeight %u, nDeferInvokedHeight %u", strOps, a.nStressSinceHeight,
                                    a.nDeferInvokedHeight));
        // ---- (i2): while a protest is live during a suspension, max(nProtestHeight, nDeferEndedHeight) < I ----
        if (a.ProtestLive() && a.nDeferInvokedHeight != 0 &&
                (!(std::max(a.nProtestHeight, a.nDeferEndedHeight) < a.nDeferInvokedHeight) ||
                 a.nProtestHeight == a.nDeferEndedHeight))   // "and the two heights are never equal" (§3.5)
            Fail("14-i2", strprintf("after %s: protest live (%u open), nProtestHeight %u, nDeferEndedHeight %u, "
                                    "nDeferInvokedHeight %u", strOps, a.nProtestOpen, a.nProtestHeight,
                                    a.nDeferEndedHeight, a.nDeferInvokedHeight));
        // ---- every protest decrement finds nProtestOpen >= the number paid (the clamp never engages: S4X-N3) ----
        {
            const int nAdded = op.fProtest ? 1 : 0;   // each protest here marks one coin (a note re-issues one)
            const int64_t nWant = (int64_t)b.nProtestOpen + nAdded - op.nPaid;
            if ((int64_t)b.nProtestOpen + nAdded < op.nPaid || (int64_t)a.nProtestOpen != nWant)
                Fail("14-decrement", strprintf("after %s: nProtestOpen %u -> %u with %d protest(s) and %d protested "
                                               "claim(s) paid (want %d)", strOps, b.nProtestOpen, a.nProtestOpen,
                                               nAdded, op.nPaid, (int)nWant));
        }
        // ---- non-slot ops leave every clock input and every partner's split unchanged (§3.3) ----
        if (!fSlot) {
            if (fWrote)
                Fail("14-nonslot", strprintf("%s (no op taking the house slot) changed the clock inputs %s -> %s", strOps,
                                             HfmU64s(inB), HfmU64s(inA)));
            auto fnGetCoin = [&](const COutPoint& o, Coin& c) { return s.CoinAt(o, c); };
            for (size_t i = 0; i < snapBefore.vS.size(); i++) {
                const uint32_t S = snapBefore.vS[i];
                if (a.vPartner.size() != snapBefore.vSplit[i].size()) {
                    Fail("14-nonslot", strprintf("%s (no slot op) changed the partner count %u -> %u", strOps,
                                                 (unsigned)snapBefore.vSplit[i].size(), (unsigned)a.vPartner.size()));
                    break;
                }
                for (size_t j = 0; j < a.vPartner.size(); j++) {
                    CAmount aW = 0, aP = 0;
                    HousePartnerLiveSplit(a, a.vPartner[j], S, fnGetCoin, aW, aP);
                    if (aW != snapBefore.vSplit[i][j].first || aP != snapBefore.vSplit[i][j].second)
                        Fail("14-nonslot", strprintf("%s (no slot op) moved partner %u's split at S %u: (%d, %d) -> (%d, %d)",
                                                     strOps, (unsigned)j, S, snapBefore.vSplit[i][j].first,
                                                     snapBefore.vSplit[i][j].second, aW, aP));
                }
            }
        }
        // ---- item 12, I4 (a), no backdating: for an op that writes a clock input ----
        if (fWrote) {
            const auto vDb = HfmDates(b, n), vDa = HfmDates(a, n);
            for (size_t i = 0; i < vDa.size(); i++)
                if (vDa[i].second != vDb[i].second && vDa[i].second != 0 && (int)vDa[i].second < n)
                    Fail("I4a", strprintf("after %s the %s is %u (was %u): before the next block %d [%s]", strOps,
                                          vDa[i].first, vDa[i].second, vDb[i].second, n, vAfter.Describe()));
            if (vBefore.chEff != HOUSE_STATUS_INSOLVENT && vAfter.chEff == HOUSE_STATUS_INSOLVENT) {
                nCkInsolventCaused++;
                const uint32_t nE = HouseInsolventSince(a, n);
                if (nE == 0 || (int)nE < n)
                    Fail("I4a", strprintf("%s makes the house Insolvent with E %u, before the next block %d [%s]", strOps,
                                          nE, n, vAfter.Describe()));
                // ... and holds from h+1 at the earliest: the record the op wrote, read at the op's own block, is not
                // Insolvent there
                if (HouseEffectiveStatus(a, h) == HOUSE_STATUS_INSOLVENT)
                    Fail("I4a", strprintf("%s makes the house Insolvent already at its own block %d [%s]", strOps, h,
                                          vAfter.Describe()));
            }
            // An origin from before a reopen or an episode end is reused only while that episode's cure, paused as (b)
            // says, still runs at h (the oracle's cure, not HouseLastEpisodeCureRuns).
            // The reuse is checked at the op that makes it (an origin already this old, against the same bound, before
            // the op was checked when it was reused; the cure may run out later, which is the insolvency, not a reuse).
            auto fnBound = [h](const CHouse& x) {
                uint32_t nB = 0;
                if (x.nDeferEndedHeight != 0 && (int)x.nDeferEndedHeight <= h)
                    nB = x.nDeferEndedHeight;
                if (x.nEpisodeEndHeight != 0 && (int)x.nEpisodeEndHeight <= h)
                    nB = std::max(nB, x.nEpisodeEndHeight);
                return nB;
            };
            const uint32_t nOrigin = HouseStressOrigin(a, n), nBound = fnBound(a);
            const uint32_t nOriginB = HouseStressOrigin(b, n), nBoundB = fnBound(b);
            const bool fOld = nOrigin != 0 && nBound != 0 && nOrigin < nBound;
            const bool fOldBefore = fOld && nOriginB == nOrigin && nBoundB == nBound;
            nCkOriginOld += fOld && !fOldBefore ? 1 : 0;
            if (fOld && !fOldBefore && !op.ocBefore.Runs(h))
                Fail("I4a", strprintf("after %s the stress origin %u is from before the reopen or episode end at %u, but that "
                                      "episode's cure (paused as (b) says) %s at %d [%s]", strOps, nOrigin, nBound,
                                      op.ocBefore.fEpisode ? strprintf("ran out at %d", op.ocBefore.End()) : "never ran",
                                      h, vAfter.Describe()));
        }
        // ---- a protest with none open: the reuse (I3 with (a)) ----
        if (op.fProtest && op.nProtOpenBefore == 0 && op.ocBefore.fEpisode) {
            nCkProtestAfterEpisode++;
            nCkNodeCont += op.fNodeCont ? 1 : 0;
            nCkOracleRuns += op.fOracleRuns ? 1 : 0;
            const Ob& o = wBefore.vOb[op.nProtestOb];
            if (op.fNodeCont && !op.fOracleRuns)
                Fail("I4a", strprintf("the protest of #%d at %d continues the last episode, whose cure (paused as (b) says) "
                                      "ran out at %d [%s]", op.nProtestOb, h, op.ocBefore.End(), vAfter.Describe()));
            if (!op.fNodeCont && op.fOracleRuns) {
                const bool fLapsedAfterEnd = b.nEpisodeEndHeight != 0 && Lapse(o) > (int)b.nEpisodeEndHeight;
                Fail("I3", strprintf("the protest of #%d (%s) at %d, with none open, finds the last episode's cure running "
                                     "(to %d), but the node starts a fresh episode%s: the claim lapsed at %d, the episode "
                                     "ended at %u%s [%s]", op.nProtestOb, KIND_NAME[o.nKind], h, op.ocBefore.End(),
                                     op.fNodeNoCure ? " with no cure" : "", Lapse(o), b.nEpisodeEndHeight,
                                     fLapsedAfterEnd ? " (HFM-I3-1's case)" : "", vAfter.Describe()));
            }
        }
        // ---- at every ATTEST recovery with a protest live: ATTEST's hand derivation = HouseStressOrigin and
        //      HouseCureWindow (L1b's evidence for HouseDeferRecovery), and the cure left it writes follows from them ----
        nCkRecoveryEndsEpisode += op.fRecovery && !b.ProtestLive() && b.fDeferInEpisode ? 1 : 0;
        if (op.fRecovery && b.ProtestLive() && a.nDeferInvokedHeight == 0) {
            nCkRecoveryLive++;
            nCkRecoveryRearm += b.nDeferEndedHeight != 0 && b.nDeferEndedHeight > b.nProtestHeight ? 1 : 0;
            // ATTEST's own derivation (validation_house.cpp:889-893), from the record it found
            const bool fWasRearm = b.nDeferEndedHeight != 0 && b.nDeferEndedHeight > b.nProtestHeight;
            const uint32_t nHandStart = fWasRearm ? b.nDeferEndedHeight : b.nProtestHeight;
            const uint64_t nHandWindow = (fWasRearm && b.nCureLeft != 0) ? b.nCureLeft : HOUSE_STRESSED_WINDOW;
            const uint32_t nFnStart = HouseStressOrigin(b, h);
            const uint64_t nFnWindow = HouseCureWindow(b, nFnStart);
            if (nHandStart != nFnStart || nHandWindow != nFnWindow)
                Fail("14-attest", strprintf("at the recovery %s ATTEST's cure start %u and window %u differ from "
                                            "HouseStressOrigin %u and HouseCureWindow %u [before: %s]", strOps, nHandStart,
                                            (unsigned)nHandWindow, nFnStart, (unsigned)nFnWindow, vBefore.Describe()));
            if (a.ProtestLive()) {
                const bool fEpisode = b.fDeferInEpisode && HouseEpisodeCountersCurrent(b);
                const int64_t nElapsed = ClockSince(nFnStart, (int)b.nDeferInvokedHeight).Value();
                const uint64_t nLeft = (int64_t)nFnWindow > nElapsed ? nFnWindow - (uint64_t)nElapsed : 0;
                const uint64_t nFloor = !(fEpisode && b.fEpisodeFloorUsed) ? std::min<uint64_t>(144, HOUSE_STRESSED_WINDOW) : 0;
                const uint32_t nWant = (uint32_t)std::max<uint64_t>(std::max(nLeft, nFloor), 1);
                if (a.nCureLeft != nWant)
                    Fail("14-attest", strprintf("at the recovery %s ATTEST wrote nCureLeft %u; from HouseStressOrigin %u and "
                                                "HouseCureWindow %u it is %u [before: %s]", strOps, a.nCureLeft, nFnStart,
                                                (unsigned)nFnWindow, nWant, vBefore.Describe()));
            }
        }
        // ---- the oracle's cure against the node's, wherever the house is Stressed by a live protest (I4 (b); it also
        //      keeps the oracle honest) ----
        const bool fCureCmp = vAfter.chEff == HOUSE_STATUS_STRESSED && a.ProtestLive() && a.nDeferInvokedHeight == 0 &&
                              w.oc.fEpisode && !w.oc.fNoCure && !w.oc.fPaused;
        nCkCureCompared += fCureCmp ? 1 : 0;
        if (fCureCmp && (int)vAfter.nCureDeadline != w.oc.End())
            Fail("I4b", strprintf("after %s the node's cure ends at %u, the oracle's (paused as (b) says) at %d [%s]",
                                  strOps, vAfter.nCureDeadline, w.oc.End(), vAfter.Describe()));
    }

    void Dfs(int nDepth)
    {
        if (cfg.nMaxNodes && nNodes >= cfg.nMaxNodes)
            return;
        nNodes++;
        const NodeView v = s.View();
        if (cfg.fPrune) {
            const std::string k = Key(v);
            const int nLeft = cfg.nDepth - nDepth;
            auto it = mapSeen.find(k);
            if (it != mapSeen.end() && it->second >= nLeft) {
                nPruned++;
                return;
            }
            mapSeen[k] = nLeft;
        }
        Probes(v);   // at the leaves too: the last block's state is probed for the next
        if (nDepth >= cfg.nDepth)
            return;
        std::vector<Step> vStep;
        Moves(v, vStep);
        std::map<int, std::pair<NodeView, bool>> mapNone;   // H move (encoded) -> the post-state with no holder move, H's in
        const SplitSnap snapBefore = Splits(v.house);
        for (const Step& st : vStep) {
            const World wSaved = w;
            vPath.push_back(st.Label(w));
            Apply(st, v);
            nEdges++;
            const NodeView vAfter = s.View();
            const int nHKey = st.nH * 1000 + st.nHArg;
            const NodeView* pvNone = nullptr;
            if (st.nO == O_NONE)
                mapNone[nHKey] = {vAfter, fLastHIn};
            else if (mapNone.count(nHKey) && mapNone[nHKey].second == fLastHIn)   // else the slot decided, not the act
                pvNone = &mapNone[nHKey].first;
            Check(st, vAfter, pvNone);
            CheckOp(st, v, vAfter, wSaved, snapBefore);
            Dfs(nDepth + 1);
            s.Undo();
            vPath.pop_back();
            w = wSaved;
        }
    }

    void Report(int64_t nMicros)
    {
        std::string strKinds;
        for (int k = 0; k < K_NKINDS; k++)
            if (cfg.fKind[k])
                strKinds += std::string(strKinds.empty() ? "" : "+") + KIND_NAME[k];
        BOOST_TEST_MESSAGE(strprintf("house failure model [%s]: depth %d, kinds %s, max open %d, W %u, cure %u%s: %d search "
                                     "nodes, %d blocks connected, %d pruned, %d distinct states, %.1f s",
                                     cfg.strName, cfg.nDepth, strKinds, cfg.nMaxOpen, cfg.nDemandWindow, cfg.nCure,
                                     cfg.fPrune ? "" : ", no pruning", nNodes, nEdges, nPruned, (int)mapSeen.size(),
                                     nMicros / 1e6));
        if (nGoldAnswers + nChoiceSecxAnswers + nTopupsAfterFailure)
            BOOST_TEST_MESSAGE(strprintf("  coverage: H's choice answers mined in gold tokens %d, in sECX %d; TOPUPs mined after "
                                         "H's first unmet obligation %d", nGoldAnswers, nChoiceSecxAnswers, nTopupsAfterFailure));
        BOOST_TEST_MESSAGE(strprintf("  items 12/14 coverage: %d blocks; %d wrote a clock input; %d with no slot op (%d with a "
                                     "split grid); %d made the house Insolvent; %d kept an origin from before a reopen or end; "
                                     "%d protests with none open after an episode (node continued %d, oracle's cure running "
                                     "%d); %d protested claims paid; %d blocks suspended with a protest live; %d ATTEST "
                                     "recoveries with a protest live (%d a second re-arm), %d ending an episode whose protests "
                                     "were paid while suspended; %d cure ends compared", nCkBlocks, nCkWrote, nCkNonSlot, nCkNonSlotWithSplit,
                                     nCkInsolventCaused, nCkOriginOld, nCkProtestAfterEpisode, nCkNodeCont, nCkOracleRuns,
                                     nCkPaid, nCkSuspendedLive, nCkRecoveryLive, nCkRecoveryRearm, nCkRecoveryEndsEpisode,
                                     nCkCureCompared));
        if (nDemandProbes)
            BOOST_TEST_MESSAGE(strprintf("  D-2026-12-23-9 window probes (S = h, h-11, h-12, h+1, none; ATMP and block): %d",
                                         nDemandProbes));
        for (const auto& n : mapNote)
            BOOST_TEST_MESSAGE(strprintf("  note (not an I1-I5 check) %s x%d, first: %s", n.first, n.second, mapNoteFirst[n.first]));
        for (const auto& k : mapKnownCount)
            BOOST_TEST_MESSAGE(strprintf("  KNOWN (its own failing test) %s x%d, first: %s", k.first, k.second, mapKnownFirst[k.first]));
        for (const auto& c : mapViolationCount)
            BOOST_TEST_MESSAGE(strprintf("  VIOLATION %s x%d", c.first, c.second));
        for (const Violation& x : vViolation)
            BOOST_ERROR(strprintf("%s violated: %s%s", x.strInv, x.strWhat, x.strTrace));
    }
};

/** HFM_KINDS: the obligation kinds in the alphabet, letters n(ote) d(eposit) q(ueue) s(wap) g(old choice); default the
 *  configuration's. */
/** HFM_W, HFM_CURE: the demand window and the cure for the search (defaults 3 and 4); smaller windows reach deeper
 *  sequences (a second recovery, a protest after the old cure) at a lower depth. */
void HfmWindowsFromEnv(HfmConfig& cfg)
{
    cfg.nDemandWindow = (uint32_t)std::max(2, HfmEnvInt("HFM_W", (int)cfg.nDemandWindow));
    cfg.nCure = (uint32_t)std::max(1, HfmEnvInt("HFM_CURE", (int)cfg.nCure));
}

void HfmKindsFromEnv(HfmConfig& cfg)
{
    const char* p = getenv("HFM_KINDS");
    if (!p || !*p)
        return;
    const std::string str(p);
    const char ch[K_NKINDS] = {'n', 'd', 'q', 's', 'g'};
    for (int k = 0; k < K_NKINDS; k++)
        cfg.fKind[k] = str.find(ch[k]) != std::string::npos;
}

/** The gold and USD switch at nHeight for the scope (-nativetokenheight on regtest), restored after. */
struct HfmGuSwitch {
    const int nBefore;
    explicit HfmGuSwitch(int nHeight) : nBefore(Params().GetConsensus().nNativeTokenHeight) { UpdateNativeTokenHeight(nHeight); }
    ~HfmGuSwitch() { UpdateNativeTokenHeight(nBefore); }
};

void RunModel(HfmSetup& s, const HfmConfig& cfg, std::map<std::string, int>* pmapCount = nullptr)
{
    WindowScope windows(cfg);
    std::unique_ptr<HfmGuSwitch> pSwitch;
    if (cfg.fGu)
        pSwitch.reset(new HfmGuSwitch(s.Tip() + 1));
    s.SeedWorld();
    HfmSearch search(s, cfg);
    const int64_t t0 = GetTimeMicros();
    search.Dfs(0);
    search.Report(GetTimeMicros() - t0);
    if (pmapCount)
        *pmapCount = search.mapViolationCount;
}

/** The family rules' switch for one test (regtest's -familyruleheight): on from nHeight, restored after. */
struct FamilyScope {
    const int nBefore;
    explicit FamilyScope(int nHeight) : nBefore(Params().GetConsensus().nFamilyRuleHeight) { UpdateFamilyRuleHeight(nHeight); }
    ~FamilyScope() { UpdateFamilyRuleHeight(nBefore); }
};

} // namespace

BOOST_FIXTURE_TEST_SUITE(house_failure_model_tests, HfmSetup)

// The harness itself: each move's transaction is valid where the model offers it (a model whose moves the node refuses
// explores nothing). A note demand, its lapse, the protest, H's late payment; a receipt demand and H's payment in time.
BOOST_AUTO_TEST_CASE(hfm_control_moves_are_valid)
{
    HfmConfig cfg;
    WindowScope windows(cfg);
    SeedWorld();
    uint256 idN, idD;
    CMutableTransaction dn, dd;
    {
        LOCK(cs_main);
        dn = NoteDemandTx(vNote[0], NOTE_DEMAND_MODE_PREAUTH, idN);
        dd = DepositDemandTx(vReceipt[0], idD);
        const Verdict a = Atmp(dn), b = Atmp(dd);
        BOOST_REQUIRE_MESSAGE(a.fAccepted, "control: the note DEMAND was refused: " + a.strReason);
        BOOST_REQUIRE_MESSAGE(b.fAccepted, "control: the receipt DEMAND was refused: " + b.strReason);
    }
    const CBlock b1 = Mine({});
    BOOST_REQUIRE_EQUAL(b1.vtx.size(), 3U);
    const int nD = Tip();
    Ob on, od;
    on.nKind = K_NOTE; on.nDemandH = nD; on.id = idN; on.coin = COutPoint(dn.GetHash(), 0);
    od.nKind = K_DEPOSIT; od.nDemandH = nD; od.id = idD; od.coin = COutPoint(dd.GetHash(), 0);
    {
        LOCK(cs_main);
        const CHouse h = HouseNow();
        const Verdict pay = Atmp(DischargeTx(od, h, true, H_FEE));
        BOOST_REQUIRE_MESSAGE(pay.fAccepted, "control: H's receipt DISCHARGE was refused: " + pay.strReason);
        const Verdict early = Atmp(ProtestTx(on, h, OTHERS_FEE));
        BOOST_CHECK_MESSAGE(!early.fAccepted, "control: a protest inside the window was accepted");
    }
    Mine({});
    while (Tip() < nD + (int)cfg.nDemandWindow - 1)
        Mine({});
    CMutableTransaction pro;
    {
        LOCK(cs_main);
        const CHouse h = HouseNow();
        BOOST_REQUIRE_EQUAL(HouseEffectiveStatus(h, Tip() + 1), HOUSE_STATUS_OPEN);
        pro = ProtestTx(on, h, OTHERS_FEE);
        const Verdict p = Atmp(pro);
        BOOST_REQUIRE_MESSAGE(p.fAccepted, "control: the protest at the lapse was refused: " + p.strReason);
    }
    Mine({});
    on.coin = COutPoint(pro.GetHash(), 0);
    {
        LOCK(cs_main);
        const CHouse h = HouseNow();
        BOOST_REQUIRE_EQUAL(HouseEffectiveStatus(h, Tip() + 1), HOUSE_STATUS_STRESSED);
        BOOST_REQUIRE_EQUAL(h.nProtestOpen, 1U);
        const Verdict d = Atmp(DeferTx(h, H_FEE));
        BOOST_REQUIRE_MESSAGE(d.fAccepted, "control: H's DEFER at Stressed was refused: " + d.strReason);
    }
    Mine({});
    uint256 idQ;
    CMutableTransaction dq;
    {
        LOCK(cs_main);
        const CHouse h = HouseNow();
        BOOST_REQUIRE_EQUAL(HouseEffectiveStatus(h, Tip() + 1), HOUSE_STATUS_DEFERRED);
        dq = NoteDemandTx(vNote[1], NOTE_DEMAND_MODE_PREAUTH_QUEUE, idQ);
        const Verdict q = Atmp(dq);
        BOOST_REQUIRE_MESSAGE(q.fAccepted, "control: the queue DEMAND at Deferred was refused: " + q.strReason);
    }
    Mine({});
    {
        LOCK(cs_main);
        const CHouse h = HouseNow();
        const Verdict a = Atmp(AttestTx(h, H_FEE));
        BOOST_REQUIRE_MESSAGE(a.fAccepted, "control: H's recovery ATTEST was refused: " + a.strReason);
    }
    Mine({});
    {
        LOCK(cs_main);
        const CHouse h = HouseNow();
        BOOST_REQUIRE_EQUAL(h.nDeferInvokedHeight, 0U);
        BOOST_REQUIRE_EQUAL(h.nDeferEndedHeight, (uint32_t)Tip());
        const Verdict pay = Atmp(DischargeTx(on, h, true, H_FEE));
        BOOST_REQUIRE_MESSAGE(pay.fAccepted, "control: H's late note discharge was refused: " + pay.strReason);
    }
    Mine({});
    {
        LOCK(cs_main);
        const CHouse h = HouseNow();
        BOOST_CHECK_EQUAL(h.nProtestOpen, 0U);
        BOOST_CHECK_EQUAL(HouseEffectiveStatus(h, Tip() + 1), HOUSE_STATUS_OPEN);
        Ob oq;
        oq.nKind = K_QUEUE; oq.id = idQ; oq.coin = COutPoint(dq.GetHash(), 0);
        const Verdict pay = Atmp(DischargeTx(oq, h, false, OTHERS_FEE));
        BOOST_CHECK_MESSAGE(pay.fAccepted, "control: the holder's own discharge of its queue demand was refused: " + pay.strReason);
    }
}

// The swap's lapse, as the oracle has it: a SWAP opened in block n can be protested from block n + W (its deadline W - 1
// blocks of active time, then the day to pay); H's SWAP_PAY in block n + W - 1 is in time. The same with a protest
// probe at each block.
BOOST_AUTO_TEST_CASE(hfm_control_swap_lapse)
{
    HfmConfig cfg;
    WindowScope windows(cfg);
    SeedWorld();
    Ob o;
    o.nKind = K_SWAP;
    o.hashLock = SwapLock(0);
    {
        LOCK(cs_main);
        const Verdict v = Atmp(SwapTx(vNote[0], o.hashLock));
        BOOST_REQUIRE_MESSAGE(v.fAccepted, "control: the SWAP was refused: " + v.strReason);
    }
    Mine({});
    o.nDemandH = Tip();
    for (int n = o.nDemandH + 1; n <= o.nDemandH + (int)cfg.nDemandWindow; n++) {
        {
            LOCK(cs_main);
            std::string strBlock;
            const CMutableTransaction pro = SwapProtestTx(o, HouseNow(), OTHERS_FEE);
            const bool fValid = BlockAccepts(pro, strBlock);
            BOOST_CHECK_MESSAGE(fValid == (n >= o.nDemandH + (int)cfg.nDemandWindow),
                                strprintf("control: the SWAP_PROTEST at block %d (swap at %d, W %u) is %s (%s)", n,
                                          o.nDemandH, cfg.nDemandWindow, fValid ? "valid" : "refused", strBlock));
        }
        if (n < o.nDemandH + (int)cfg.nDemandWindow)
            Mine({});
    }
    {
        LOCK(cs_main);
        const Verdict v = Atmp(SwapPayTx(o, H_FEE));
        BOOST_CHECK_MESSAGE(v.fAccepted, "control: H's late SWAP_PAY was refused: " + v.strReason);
    }
}

// ===========================================================================
// OPEN.md HFM-I3-1 (Medium, security 12-24; its fix also changes NT3-1's guard test). FAILS ON MASTER (testing
// 2026-12-24; found by hfm_i1_i3_ecx_kinds at depth 6): it states security's I3 wording, which the node does not meet.
// Step L2 fixes it under the family rules (lifecycle.md 3.9): with the switch on, B's protest continues A's episode while
// A's cure runs; the switch-off twin keeps today's verdict.
// I3: "A holder's own act never ends an episode early or uses the cure - covers its protests, discharges and
// withdrawals." The holder protests its lapsed demand A (the episode starts; the cure runs to A's protest + cure), then
// discharges A itself from its own money (an unauthorised pre-auth discharge): nProtestOpen reaches 0 and the episode
// ends there (validation_note.cpp:747-750, HouseDischargeMaybeEndsEpisode). Its second demand B lapses one block later,
// after that end, so B's protest is not "owed in the last episode" (house.cpp:646 continues an episode only for a claim
// lapsed at or before its end, NT3-1's fix) and starts a fresh episode inside the 180-day spacing: no cure, Insolvent
// from the next block (house.cpp HouseProtestEpisodeStart). Without the holder's own discharge, B's protest would have
// joined the live episode and H would have had until A's cure ran out. (NT3-1's guard test
// nt3_1_guard_a_claim_lapsed_after_the_episode_end_arms_no_cure pins today's reading.)
// ===========================================================================
struct HfmI3Fixture : public HfmSetup {
    void Run(bool fFamily);
};
void HfmI3Fixture::Run(bool fFamily)
{
    FamilyScope family(fFamily ? 0 : Consensus::FAMILY_RULE_HEIGHT_NEVER);
    HfmConfig cfg;
    WindowScope windows(cfg);
    SeedWorld();
    const int W = (int)cfg.nDemandWindow, R = Tip();
    Ob a, b;
    auto demand = [&](Ob& o, int nCoin) {
        CMutableTransaction mtx;
        {
            LOCK(cs_main);
            mtx = NoteDemandTx(vNote[nCoin], NOTE_DEMAND_MODE_PREAUTH, o.id);
            BOOST_REQUIRE(Atmp(mtx).fAccepted);
        }
        Mine({});
        o.nKind = K_NOTE;
        o.nDemandH = Tip();
        o.coin = COutPoint(mtx.GetHash(), 0);
    };
    auto send = [&](const std::function<CMutableTransaction(const CHouse&)>& fn, const char* pszWhat) {
        CMutableTransaction mtx;
        {
            LOCK(cs_main);
            mtx = fn(HouseNow());
            const Verdict v = Atmp(mtx);
            BOOST_REQUIRE_MESSAGE(v.fAccepted, std::string(pszWhat) + ": " + v.strReason);
        }
        const CBlock blk = Mine({});
        BOOST_REQUIRE_EQUAL(blk.vtx.size(), 2U);
        return mtx;
    };
    demand(a, 0);                                       // R+1
    Mine({});                                           // R+2
    demand(b, 1);                                       // R+3
    BOOST_REQUIRE_EQUAL(Tip(), a.nDemandH + W - 1);
    const CMutableTransaction proA = send([&](const CHouse& h) { return ProtestTx(a, h, OTHERS_FEE); }, "protest A");
    a.coin = COutPoint(proA.GetHash(), 0);
    a.fProtested = true;
    const int nProtestA = Tip();                        // R+4: the episode starts; its cure runs out at R+4+cure
    send([&](const CHouse& h) { return DischargeTx(a, h, false, OTHERS_FEE); }, "the holder's own discharge of A");
    const int nEnd = Tip();                             // R+5: the holder's act ends the episode
    {
        LOCK(cs_main);
        BOOST_REQUIRE_EQUAL(HouseNow().nProtestOpen, 0U);
        BOOST_REQUIRE_EQUAL(HouseNow().nEpisodeEndHeight, (uint32_t)nEnd);
    }
    BOOST_REQUIRE_EQUAL(b.nDemandH + W, Tip() + 1);     // B lapses at R+6, one block after the end
    send([&](const CHouse& h) { return ProtestTx(b, h, OTHERS_FEE); }, "protest B");
    LOCK(cs_main);
    const CHouse h = HouseNow();
    const int n = Tip() + 1;
    if (!fFamily) {
        // Today (the switch off): B wasn't owed in A's episode, so its protest starts a fresh one inside the spacing.
        BOOST_CHECK_EQUAL(h.nNoCureHeight, (uint32_t)n);
        BOOST_CHECK_EQUAL(HouseEffectiveStatus(h, n), HOUSE_STATUS_INSOLVENT);
        return;
    }
    BOOST_CHECK_MESSAGE(h.nNoCureHeight == 0,
                        strprintf("HFM-I3-1 (I3): B's protest found no cure (Insolvent from %u) because the holder's own "
                                  "discharge of A ended A's episode at %d; A's cure would have run to %d (root %d)",
                                  h.nNoCureHeight, nEnd, nProtestA + (int)cfg.nCure, R));
    BOOST_CHECK_MESSAGE(HouseEffectiveStatus(h, n) == HOUSE_STATUS_STRESSED,
                        strprintf("HFM-I3-1 (I3): at block %d the house is '%c', not Stressed", n, HouseEffectiveStatus(h, n)));
    // The continued episode keeps A's start, so the cure ends where A's would have, never a second cure.
    BOOST_CHECK_EQUAL(h.nProtestHeight, (uint32_t)nProtestA);
    const int nCureEnd = nProtestA + (int)cfg.nCure;
    BOOST_CHECK_EQUAL(HouseEffectiveStatus(h, nCureEnd - 1), HOUSE_STATUS_STRESSED);
    BOOST_CHECK_EQUAL(HouseEffectiveStatus(h, nCureEnd), HOUSE_STATUS_INSOLVENT);
}

BOOST_FIXTURE_TEST_CASE(hfm_i3_holder_ended_episode_then_later_lapse_finds_no_cure, HfmI3Fixture)
{
    Run(true);
}

BOOST_FIXTURE_TEST_CASE(hfm_i3_switch_off_twin_keeps_todays_no_cure, HfmI3Fixture)
{
    Run(false);
}

// I1-I3 over the note, deposit, queue and swap obligations (bounded, exhaustive; depth from HFM_DEPTH, default 6).
BOOST_AUTO_TEST_CASE(hfm_i1_i3_ecx_kinds)
{
    HfmConfig cfg;
    cfg.strName = "I1+I2+I3, ecx";
    cfg.nDepth = HfmEnvInt("HFM_DEPTH", 5);
    cfg.nMaxOpen = HfmEnvInt("HFM_MAXOPEN", 2);
    HfmWindowsFromEnv(cfg);
    HfmKindsFromEnv(cfg);
    cfg.fPrune = HfmEnvInt("HFM_PRUNE", 1) != 0;
    RunModel(*this, cfg);
}

// I2 through the real mempool and block assembler: the others outbid H, send before and after it, and every pooled pair
// is connected in both orders (depth from HFM_DEPTH, default 4).
BOOST_AUTO_TEST_CASE(hfm_i2_adversary_ecx_kinds)
{
    HfmConfig cfg;
    cfg.strName = "I2 adversary, ecx";
    cfg.fAdversary = true;
    cfg.nDepth = HfmEnvInt("HFM_DEPTH", 4);
    cfg.nMaxOpen = HfmEnvInt("HFM_MAXOPEN", 2);
    HfmWindowsFromEnv(cfg);
    HfmKindsFromEnv(cfg);
    cfg.fPrune = HfmEnvInt("HFM_PRUNE", 1) != 0;
    RunModel(*this, cfg);
}

// ---------------------------------------------------------------------------------------------------------------------
// The gold and USD switch (D-2026-12-23-3, -9).
// ---------------------------------------------------------------------------------------------------------------------

// The harness at the switch: a gold-choice demand carrying S = h - 11 confirms; H's form-2 discharge delivering gold
// tokens inside the first hour confirms and closes it; a demand without S, or with S = h - 12, is refused. A second
// choice demand, past its first hour (6 clock blocks): gold tokens are refused (token-late) and H's sECX discharge is
// valid.
BOOST_AUTO_TEST_CASE(hfm_control_gold_choice)
{
    HfmConfig cfg;
    cfg.fGu = true;
    WindowScope windows(cfg);
    SeedWorld();
    HfmGuSwitch sw(Tip() + 1);
    const int W = (int)DEMAND_PRICE_WINDOW_BLOCKS;
    Ob o;
    o.nKind = K_CHOICE;
    CMutableTransaction dem;
    {
        LOCK(cs_main);
        uint256 idBad;
        const Verdict none = Atmp(NoteDemandTx(vNote[0], NOTE_DEMAND_MODE_PREAUTH_CHOICE, idBad, 0));
        BOOST_CHECK_MESSAGE(!none.fAccepted, "control: a choice demand without S was accepted at the switch");
        const Verdict old = Atmp(NoteDemandTx(vNote[0], NOTE_DEMAND_MODE_PREAUTH_CHOICE, idBad, Tip() + 1 - W));
        BOOST_CHECK_MESSAGE(!old.fAccepted, "control: a choice demand with S = h - 12 was accepted");
        dem = NoteDemandTx(vNote[0], NOTE_DEMAND_MODE_PREAUTH_CHOICE, o.id, Tip() + 1 - (W - 1));
        const Verdict v = Atmp(dem);
        BOOST_REQUIRE_MESSAGE(v.fAccepted, "control: the gold-choice DEMAND with S = h - 11 was refused: " + v.strReason);
    }
    const CBlock b1 = Mine({});
    BOOST_REQUIRE_EQUAL(b1.vtx.size(), 2U);
    o.nDemandH = Tip();
    o.coin = COutPoint(dem.GetHash(), 0);
    CMutableTransaction pay;
    {
        LOCK(cs_main);
        pay = DischargeTx(o, HouseNow(), true, H_FEE, &vTokenCoin[0]);
        const Verdict v = Atmp(pay);
        BOOST_REQUIRE_MESSAGE(v.fAccepted, "control: H's gold-token DISCHARGE of the choice demand was refused: " + v.strReason);
    }
    const CBlock b2 = Mine({});
    BOOST_REQUIRE_EQUAL(b2.vtx.size(), 2U);
    {
        LOCK(cs_main);
        Coin c;
        BOOST_CHECK(CoinAt(COutPoint(pay.GetHash(), 0), c) && c.fIssued && c.nIssuedUnits == NOTE_MG + 50);
        BOOST_CHECK_EQUAL(HouseEffectiveStatus(HouseNow(), Tip() + 1), HOUSE_STATUS_OPEN);
    }
    Ob o2;
    o2.nKind = K_CHOICE;
    {
        LOCK(cs_main);
        dem = NoteDemandTx(vNote[1], NOTE_DEMAND_MODE_PREAUTH_CHOICE, o2.id, Tip() + 1);
        BOOST_REQUIRE(Atmp(dem).fAccepted);
    }
    Mine({});
    o2.nDemandH = Tip();
    o2.coin = COutPoint(dem.GetHash(), 0);
    while (Tip() < o2.nDemandH + (int)DEMAND_CHOICE_TOKEN_CLOCK_BLOCKS)
        Mine({});
    LOCK(cs_main);
    std::string strBlock;
    const CMutableTransaction late = DischargeTx(o2, HouseNow(), true, H_FEE, &vTokenCoin[1]);
    BOOST_CHECK_MESSAGE(!BlockAccepts(late, strBlock) && strBlock.find("token-late") != std::string::npos,
                        "control: gold tokens past the first hour: " + (strBlock.empty() ? std::string("valid") : strBlock));
    const Verdict secx = Atmp(DischargeTx(o2, HouseNow(), true, H_FEE));
    BOOST_CHECK_MESSAGE(secx.fAccepted, "control: H's sECX discharge of the choice demand after its hour was refused: " + secx.strReason);
}

// D-2026-12-23-9: "An expired demand is evicted." A demand pooled with S = h - 11 (it may confirm in block h only),
// left out of block h, is gone from the pool after it, and block h + 1 refuses it. (The wallet freeing its notes is the
// wallet's half: not in this fixture, which has no wallet.)
BOOST_AUTO_TEST_CASE(hfm_gu_expired_demand_is_evicted)
{
    HfmConfig cfg;
    cfg.fGu = true;
    WindowScope windows(cfg);
    SeedWorld();
    HfmGuSwitch sw(Tip() + 1);
    const int W = (int)DEMAND_PRICE_WINDOW_BLOCKS;
    for (int k = 0; k < 2; k++) {
        uint256 id;
        CMutableTransaction dem;
        {
            LOCK(cs_main);
            const uint32_t nS = (uint32_t)(Tip() + 1 - (W - 1));
            dem = k == 0 ? NoteDemandTx(vNote[0], NOTE_DEMAND_MODE_PREAUTH, id, nS) : DepositDemandTx(vReceipt[0], id, nS);
            const Verdict v = Atmp(dem);
            BOOST_REQUIRE_MESSAGE(v.fAccepted, "the demand with S = h - 11 was refused: " + v.strReason);
            mempool.PrioritiseTransaction(dem.GetHash(), -COIN);   // the miner leaves it out of block h
        }
        const CBlock blk = Mine({});
        BOOST_REQUIRE_EQUAL(blk.vtx.size(), 1U);
        LOCK(cs_main);
        BOOST_CHECK_MESSAGE(!mempool.exists(dem.GetHash()),
                            strprintf("the %s demand with S = %d is still pooled at tip %d, past its window",
                                      k ? "deposit" : "note", Tip() - (W - 1), Tip()));
        std::string strBlock;
        BOOST_CHECK_MESSAGE(!BlockAccepts(dem, strBlock), "block h + 1 accepts the expired demand");
        mempool.clear();
    }
}

// I1-I3 and the window probes at the switch: every demand carries S (S = h, or h - 11), and the holder's gold-choice
// demand is in the alphabet, answered by H in gold tokens inside the first hour and in sECX after it (depth from
// HFM_DEPTH, default 4; HFM_KINDS default n, d, s, g).
BOOST_AUTO_TEST_CASE(hfm_gu_kinds)
{
    HfmConfig cfg;
    cfg.strName = "I1+I2+I3 + D-9 probes, gold/USD switch";
    cfg.fGu = true;
    cfg.fKind[K_QUEUE] = false;   // a queue demand's S is checked the same way as a note's; kept out for the branching
    cfg.fKind[K_CHOICE] = true;
    cfg.nDepth = HfmEnvInt("HFM_DEPTH", 4);
    cfg.nMaxOpen = HfmEnvInt("HFM_MAXOPEN", 2);
    HfmWindowsFromEnv(cfg);
    if (getenv("HFM_KINDS"))
        HfmKindsFromEnv(cfg);
    cfg.fPrune = HfmEnvInt("HFM_PRUNE", 1) != 0;
    RunModel(*this, cfg);
}

// ---------------------------------------------------------------------------------------------------------------------
// S1X-41's equality edge. Fixed under the family rules by step L2 (lifecycle.md 3.6): with the switch on the split holds
// at equality; the switch-off twin keeps today's amount.
// A queue demand from an earlier episode (D <= E), reopened at E, re-suspended at I after an open gap longer than the
// week (I > E + W): paid one clock block after I it accrues to E + W and from I (the split, note.cpp:315-319); paid AT
// I it accrues across the whole open gap (the split needs I < nPayHeight), so paying earlier costs more. Read at the
// function, with the height clock: consensus refuses a DEFER and a payment in one block, so in a unit test's height
// clock I == nPayHeight never reaches it; on a real chain it is the same clock block (two blocks inside one 600 s
// bucket of active time), which this fixture's block times don't make.
// ---------------------------------------------------------------------------------------------------------------------
static void HfmS1x41(bool fFamily)
{
    FamilyScope family(fFamily ? 0 : Consensus::FAMILY_RULE_HEIGHT_NEVER);
    const Consensus::Params& consensus = Params().GetConsensus();
    const uint32_t W = consensus.nDemandWindow;
    const uint32_t D = 1000, E = 1100, I = E + W + 5000;
    CHouse h;
    h.nHouseID = HOUSE_ID;
    h.nDeferEndedHeight = E;
    h.nDeferInvokedHeight = I;
    const uint32_t nTag = NoteDemandTag(D, NOTE_DEMAND_MODE_PREAUTH_QUEUE);
    BOOST_REQUIRE(NoteDemandAccruesFromDemand(nTag));
    const uint64_t nUnits = 1000000000000ULL;   // 1,000 kg: interest well above rounding
    const CAmount aAt = NoteDemandInterest(h, nTag, nUnits, I, consensus);
    const CAmount aAfter = NoteDemandInterest(h, nTag, nUnits, I + 1, consensus);
    BOOST_REQUIRE_GT(aAfter, 0);
    // The split's two parts: [D, E + W) and [I, pay).
    const CAmount aSplitAt = NoteDeferralInterest(nUnits, D, E + W, consensus.vDeferInterestSchedule);
    if (!fFamily) {
        // Today: at equality the whole window accrues, the open gap included, so paying earlier costs more.
        BOOST_CHECK_GT(aAt, aAfter);
        BOOST_CHECK_GT(aAt, aSplitAt);
        return;
    }
    BOOST_CHECK_MESSAGE(aAt <= aAfter,
                        strprintf("S1X-41: paid at the re-suspension's clock block I = %u the queue demand owes %d; one block "
                                  "later, %d (D %u, E %u, W %u): the open gap accrues only at equality", I, aAt, aAfter, D, E, W));
    BOOST_CHECK_EQUAL(aAt, aSplitAt);   // nothing from I yet: the discharge priced at the split is valid
    // The switch is read at the payment's height: on from I + 1 only, a payment at I keeps today's amount.
    UpdateFamilyRuleHeight((int)I + 1);
    BOOST_CHECK_GT(NoteDemandInterest(h, nTag, nUnits, I, consensus), aAfter);
}

BOOST_AUTO_TEST_CASE(hfm_s1x41_interest_falls_one_block_after_the_resuspension)
{
    HfmS1x41(true);
}

BOOST_AUTO_TEST_CASE(hfm_s1x41_switch_off_twin_keeps_todays_amount)
{
    HfmS1x41(false);
}

// ---------------------------------------------------------------------------------------------------------------------
// I5 with a protest that waits (from the FR-1 lifecycle design's Q1): testing's case of 2026-12-24, which failed
// before step L2 and runs since, under the family switch (below). It connects ~26,000 blocks, about 35 s; run it by
// name to run it alone.
// I5: "a partner's share of a failed house's residual is fixed by pledges as of a height before the first unmet
// obligation. No act after that height changes any partner's share, including a TOPUP." HR3-2's fix measures late money
// back from the episode start S (HousePartnerLiveSplit, validation_credit.cpp:686-708: late iff ClockSince(coin, S) < L,
// L = the swap deadline + HOUSE_CURE_SPACING_BLOCKS, house.cpp:365-376), and S is the PROTEST's height
// (HouseFailingEpisodeStart, house.cpp:349; HouseStressOrigin), not the lapse. A lapsed demand nobody protests for more
// than L blocks leaves the house Open; a partner's TOPUP made right after the first unmet obligation is then older than
// S - L and counts as weight in the split materialization freezes, so it moves the other partner's share. (The record
// keeps the protested claim's demand height, nProtestDemandHeight, which S does not read.)
// ---------------------------------------------------------------------------------------------------------------------
// Step L2 fixes it under the family rules (lifecycle.md 3.9): with the switch on, S also takes T, the protested demand's
// lapse, so the TOPUP is late. The switch-off twin keeps today's split. (Enabled: it connects ~26,000 blocks, about
// 35 s, and runs both sides on one chain: the protest's own effect doesn't read the switch here, with no earlier
// episode to continue.)
BOOST_AUTO_TEST_CASE(hfm_i5_topup_after_the_first_lapse_counts_when_the_protest_waits)
{
    FamilyScope family(0);
    HfmConfig cfg;
    WindowScope windows(cfg);
    HOUSE_ATTEST_CADENCE = 1000000;   // an open house's missed attestations stress nothing; and none fall due here
    SeedWorld();
    const int W = (int)cfg.nDemandWindow;
    Ob a;
    CMutableTransaction dem;
    {
        LOCK(cs_main);
        dem = NoteDemandTx(vNote[0], NOTE_DEMAND_MODE_PREAUTH, a.id);
        BOOST_REQUIRE(Atmp(dem).fAccepted);
    }
    Mine({});
    a.nKind = K_NOTE;
    a.nDemandH = Tip();
    a.coin = COutPoint(dem.GetHash(), 0);
    while (Tip() < a.nDemandH + W - 1)   // the due block passes unanswered: the first unmet obligation
        Mine({});
    const int nFirstUnmet = Tip();
    CMutableTransaction top;
    {
        LOCK(cs_main);
        top = TopupTx(HouseNow(), OTHERS_FEE, 1);
        const Verdict v = Atmp(top);
        BOOST_REQUIRE_MESSAGE(v.fAccepted, "partner 1's TOPUP was refused: " + v.strReason);
    }
    Mine({});
    const COutPoint outTop(top.GetHash(), 0);
    const int nTopup = Tip();
    uint64_t nLookback = 0;
    {
        LOCK(cs_main);
        nLookback = HouseLateMoneyLookback((uint32_t)(nTopup + 1));
    }
    const int64_t t0 = GetTimeMicros();
    while (Tip() < nTopup + (int)nLookback + 2)
        Mine({});
    BOOST_TEST_MESSAGE(strprintf("hfm_i5: %d blocks connected in %.1f s", (int)nLookback + 2, (GetTimeMicros() - t0) / 1e6));
    {
        LOCK(cs_main);
        BOOST_REQUIRE_EQUAL(HouseEffectiveStatus(HouseNow(), Tip() + 1), HOUSE_STATUS_OPEN);
        BOOST_REQUIRE(Atmp(ProtestTx(a, HouseNow(), OTHERS_FEE)).fAccepted);
    }
    Mine({});
    LOCK(cs_main);
    const CHouse h = HouseNow();
    auto fnGetCoin = [&](const COutPoint& o, Coin& c) { return CoinAt(o, c); };
    const HousePartner& p = h.vPartner[1];
    BOOST_REQUIRE(std::find(p.vOutPledge.begin(), p.vOutPledge.end(), outTop) != p.vOutPledge.end());
    Coin cTop;
    BOOST_REQUIRE(CoinAt(outTop, cTop));
    BOOST_REQUIRE_EQUAL(h.nProtestDemandHeight, (uint32_t)a.nDemandH);
    // The switch-off twin: S is the protest's height, and the TOPUP, older than S - L, counts as weight (today).
    {
        UpdateFamilyRuleHeight(Consensus::FAMILY_RULE_HEIGHT_NEVER);
        const uint32_t S0 = HouseFailingEpisodeStart(h, Tip() + 1);
        BOOST_CHECK_EQUAL(S0, (uint32_t)Tip());
        CAmount aW0 = 0, aPar0 = 0;
        BOOST_REQUIRE(HousePartnerLiveSplit(h, p, S0, fnGetCoin, aW0, aPar0));
        BOOST_CHECK_MESSAGE(aPar0 < cTop.out.nValue, "switch off: the TOPUP should count as weight, as today");
        UpdateFamilyRuleHeight(0);
    }
    // The switch on: S is the demand's lapse (T = D + W on this height clock), the TOPUP's own block.
    const uint32_t S = HouseFailingEpisodeStart(h, Tip() + 1);
    BOOST_CHECK_EQUAL(S, (uint32_t)(a.nDemandH + W));
    BOOST_CHECK_EQUAL(S, (uint32_t)nTopup);
    CAmount aW = 0, aPar = 0;
    BOOST_REQUIRE(HousePartnerLiveSplit(h, p, S, fnGetCoin, aW, aPar));
    BOOST_CHECK_MESSAGE(aPar >= cTop.out.nValue,
                        strprintf("I5: partner 1's TOPUP at block %d, after the first unmet obligation (due block %d), counts "
                                  "as weight (%d weight, %d at par) once the protest waits %d blocks (S %u, lookback %u)",
                                  nTopup, nFirstUnmet, aW, aPar, (int)S - nTopup, S, (unsigned)nLookback));
}

BOOST_AUTO_TEST_SUITE_END()
