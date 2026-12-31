// Copyright (c) 2026 The FreeBank developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// The ban column (refusal_ban.cpp) and the exit scorer (ScoreRefusal, validation.cpp), score only: FR-1 BAN S2a (the
// mempool's paths only lower) and S2b (the block rule: every refusal of a block scores 100, but L1 and CORE10 at 10 and
// the closed ZERO list at 0).

#include <chainparams.h>
#include <coins.h>
#include <consensus/tx_verify.h>
#include <consensus/validation.h>
#include <refusal_ban.h>
#include <script/standard.h>
#include <test/test_bitcoin.h>
#include <txmempool.h>
#include <issued.h>
#include <units.h>
#include <validation.h>

#include <map>
#include <set>
#include <string>
#include <vector>

#include <boost/test/unit_test.hpp>

BOOST_FIXTURE_TEST_SUITE(ban_score_tests, BasicTestingSetup)

namespace {

struct Scored {
    bool fInvalid;
    int nDoS;
    unsigned int nCode;
    std::string strReason;
    bool fCorruption;
    std::string strDebug;
};

Scored Read(const CValidationState& state)
{
    Scored s;
    s.nDoS = -1;
    s.fInvalid = state.IsInvalid(s.nDoS);
    s.nCode = state.GetRejectCode();
    s.strReason = state.GetRejectReason();
    s.fCorruption = state.CorruptionPossible();
    s.strDebug = state.GetDebugMessage();
    return s;
}

/** The score a refusal of `strReason` at `nDoS` leaves with on `path`. */
int ScoreOn(const std::string& strReason, int nDoS, OpPath path, bool fStateIndependent = false)
{
    CValidationState state;
    if (fStateIndependent)
        state.DoSStateIndependent(nDoS, false, REJECT_INVALID, strReason);
    else
        state.DoS(nDoS, false, REJECT_INVALID, strReason);
    ScoreRefusal(state, path);
    int nOut = -1;
    BOOST_CHECK(state.IsInvalid(nOut));
    BOOST_CHECK_EQUAL(state.GetRejectReason(), strReason);
    return nOut;
}

BanClass ClassOf(const std::string& strReason)
{
    bool fKnown = false;
    const BanClass c = RefusalBanClass(strReason, fKnown);
    BOOST_CHECK_MESSAGE(fKnown, strReason << " is in no list");
    return c;
}

// The reasons CheckTxInputs refuses at DoS 100 from a coin stamp that can differ by branch (the check's RAB6 table,
// STATE), each with a site ATMP reaches: 100 -> 0 on the mempool's paths.
const char* const MOVED[] = {
    "bad-txns-coin-form",                  // GU1-F-n
    "bad-deposit-demanded",                // BL2-3
    "bad-deposit-not-demanded",            // BL2-3
    "bad-deposit-input-not-holder",        // BL2-3
    "bad-deposit-demand-terms-mismatch",   // BL2-3
    "bad-deposit-protest-terms-mismatch",  // BL2-3
    "bad-note-demand-upgrade-prior",       // BL2-3
    "bad-note-protest-tag-mismatch",       // BL2-3
    "bad-bill-input-id-mismatch",
    "bad-house-inputs-mixed",
    "bad-house-input-id-mismatch",
    "bad-note-swap-claim-inputs",
    "bad-note-claim-escrow-mismatch",
    "bad-token-collect-escrow-mismatch",
    "bad-deposit-claim-escrow-mismatch",
    "bad-note-inputs-mixed-demand",
    "bad-note-transfer-demand-mismatch",
    "bad-txns-inputs-missingorspent",      // ATMP answers missing inputs first: moved, never met there
};

} // namespace

BOOST_AUTO_TEST_CASE(ban_lists_each_reason_once)
{
    const auto v = RefusalBanEntries();
    std::set<std::string> seen;
    std::map<BanClass, int> count;
    for (const auto& e : v) {
        BOOST_CHECK_MESSAGE(seen.insert(e.first).second, e.first << " is in two lists, or twice in one");
        BOOST_CHECK_MESSAGE(std::string(e.first).find('(') == std::string::npos, e.first << ": a list entry is a head");
        count[e.second]++;
        bool fKnown = false;
        BOOST_CHECK(RefusalBanClass(e.first, fKnown) == e.second && fKnown);
    }
    // The closed lists (rulea_ban.md 3.2.4): their sizes are part of the design.
    BOOST_CHECK_EQUAL(count[BanClass::L1], 9);
    BOOST_CHECK_EQUAL(count[BanClass::CORE10], 1);
    BOOST_CHECK_EQUAL(count[BanClass::ZERO], 7);   // S2b: bad-bundle-hash-null, bad-prevblk-l1-orphaned and
                                                   // bad-prevblk-selfcheck
    BOOST_CHECK_EQUAL(count[BanClass::NODE], 8);   // EC-2: bad-house-merge-parts-damaged (a merged pledge record that
                                                   // doesn't match its coin, refused only inside the open DamageScope)
    BOOST_CHECK_EQUAL(count[BanClass::HELD], 0);   // none held now
    BOOST_CHECK(count[BanClass::BYTES] > 0 && count[BanClass::STATE] > 0);
}

BOOST_AUTO_TEST_CASE(ban_class_lookup)
{
    BOOST_CHECK(ClassOf("bad-txns-coin-form") == BanClass::STATE);
    BOOST_CHECK(ClassOf("bad-token-claim-dleq") == BanClass::BYTES);   // the claim names its keyset record by txid
    BOOST_CHECK(ClassOf("bad-token-claim-sig") == BanClass::BYTES);
    BOOST_CHECK(ClassOf("prev-blk-not-found") == BanClass::CORE10);
    BOOST_CHECK(ClassOf("duplicate") == BanClass::ZERO);
    BOOST_CHECK(ClassOf("bad-bmm") == BanClass::L1);
    BOOST_CHECK(ClassOf("bad-clock-record-missing") == BanClass::NODE);
    // A strprintf'd reason is matched by its head, up to the first '(' with the spaces before it.
    BOOST_CHECK(ClassOf("bad-txns-coin-form (vin 2)") == BanClass::STATE);
    BOOST_CHECK(ClassOf("bad-token-claim-dleq(3)") == BanClass::BYTES);
    // A reason in no list: unknown, given as BYTES (kept).
    bool fKnown = true;
    BOOST_CHECK(RefusalBanClass("no-such-reason", fKnown) == BanClass::BYTES);
    BOOST_CHECK(!fKnown);
    fKnown = true;
    RefusalBanClass("", fKnown);
    BOOST_CHECK(!fKnown);
}

BOOST_AUTO_TEST_CASE(score_mempool_lowers_state_only)
{
    // STATE at 100: 0 on ATMP and the sweep, every field but the score kept.
    for (const OpPath path : {OpPath::ATMP, OpPath::SWEEP}) {
        CValidationState state;
        state.DoS(100, false, REJECT_NONSTANDARD, "bad-house-input-id-mismatch", true, "the escrow's id");
        ScoreRefusal(state, path);
        const Scored s = Read(state);
        BOOST_CHECK(s.fInvalid);
        BOOST_CHECK_EQUAL(s.nDoS, 0);
        BOOST_CHECK_EQUAL(s.nCode, (unsigned int)REJECT_NONSTANDARD);
        BOOST_CHECK_EQUAL(s.strReason, "bad-house-input-id-mismatch");
        BOOST_CHECK(s.fCorruption);
        BOOST_CHECK_EQUAL(s.strDebug, "the escrow's id");
    }
    // The block path: STATE stays 100 (the block's own chain decides).
    BOOST_CHECK_EQUAL(ScoreOn("bad-house-input-id-mismatch", 100, OpPath::BLOCK), 100);
    // BYTES and HELD keep their score, the StateIndependent flag or not.
    BOOST_CHECK_EQUAL(ScoreOn("bad-token-claim-sig", 100, OpPath::ATMP, true), 100);
    BOOST_CHECK_EQUAL(ScoreOn("bad-bill-issue-payload", 100, OpPath::ATMP), 100);
    BOOST_CHECK_EQUAL(ScoreOn("bad-token-claim-dleq", 100, OpPath::ATMP, true), 100);
    BOOST_CHECK_EQUAL(ScoreOn("bad-token-claim-dleq", 100, OpPath::SWEEP), 100);
    // A score below 100 is lowered the same way, and 0 stays 0.
    BOOST_CHECK_EQUAL(ScoreOn("bad-note-inputs-mixed-demand", 10, OpPath::ATMP), 0);
    BOOST_CHECK_EQUAL(ScoreOn("bad-note-inputs-mixed-demand", 0, OpPath::ATMP), 0);
    // A switch-gated reason is STATE (R6): 0 on the mempool's paths.
    BOOST_CHECK(ClassOf("bad-issued-op-not-yet") == BanClass::STATE);
    BOOST_CHECK_EQUAL(ScoreOn("bad-issued-op-not-yet", 100, OpPath::ATMP), 0);
    // BINDING's class commit moved the settle band's refusal to STATE: 0 on the mempool's paths, 100 in a block.
    BOOST_CHECK(ClassOf("bad-settle-band") == BanClass::STATE);
    BOOST_CHECK_EQUAL(ScoreOn("bad-settle-band", 100, OpPath::ATMP), 0);
    BOOST_CHECK_EQUAL(ScoreOn("bad-settle-band", 100, OpPath::SWEEP), 0);
    BOOST_CHECK_EQUAL(ScoreOn("bad-settle-band", 100, OpPath::BLOCK), 100);
    // A block-path class that a mempool refusal can't carry is still not a ban there.
    BOOST_CHECK_EQUAL(ScoreOn("bad-bmm", 100, OpPath::ATMP), 0);
    BOOST_CHECK_EQUAL(ScoreOn("prev-blk-not-found", 10, OpPath::ATMP), 0);
    // A reason in no list keeps its score.
    BOOST_CHECK_EQUAL(ScoreOn("no-such-reason", 100, OpPath::ATMP), 100);
}

BOOST_AUTO_TEST_CASE(score_leaves_valid_and_error_alone)
{
    CValidationState valid;
    ScoreRefusal(valid, OpPath::ATMP);
    BOOST_CHECK(valid.IsValid());

    CValidationState error;
    error.Error("bad-txns-coin-form");   // a STATE reason, but state.Error: can't tell, never a ban, never rescored
    ScoreRefusal(error, OpPath::ATMP);
    BOOST_CHECK(error.IsError());
    BOOST_CHECK_EQUAL(error.GetRejectReason(), "bad-txns-coin-form");
}

BOOST_AUTO_TEST_CASE(moved_reasons_score_zero_on_the_mempool_paths)
{
    for (const char* psz : MOVED) {
        BOOST_CHECK_MESSAGE(ClassOf(psz) == BanClass::STATE, psz << " isn't STATE");
        BOOST_CHECK_MESSAGE(ScoreOn(psz, 100, OpPath::ATMP) == 0, psz << ": ATMP kept a score");
        BOOST_CHECK_MESSAGE(ScoreOn(psz, 100, OpPath::SWEEP) == 0, psz << ": the sweep kept a score");
        BOOST_CHECK_MESSAGE(ScoreOn(psz, 100, OpPath::BLOCK) == 100, psz << ": the block path lowered it");
    }
}

// S2b, the block rule (rulea_ban.md 3.2.4), by class: every listed reason a block can be refused with leaves the block
// path at its class's score, whatever score its site gave, with its code, reason, corruption flag and debug message.
// A NODE reason never reaches the scorer as a refusal (state.Error, or a damaged read's abort; R4): not scored here,
// but for the noclock three at height <= 1 (below).
BOOST_AUTO_TEST_CASE(rulea_s2b_block_rule_scores_by_class)
{
    int nScored = 0;
    for (const auto& e : RefusalBanEntries()) {
        if (e.second == BanClass::NODE)
            continue;
        const int nWant = e.second == BanClass::L1 || e.second == BanClass::CORE10 ? 10
                        : e.second == BanClass::ZERO ? 0 : 100;
        for (const int nSite : {0, 10, 25, 90, 100}) {
            CValidationState state;
            state.DoS(nSite, false, REJECT_INVALID, e.first, nSite == 25, "site " + std::to_string(nSite));
            ScoreRefusal(state, OpPath::BLOCK);
            const Scored s = Read(state);
            BOOST_CHECK_MESSAGE(s.fInvalid && s.nDoS == nWant, e.first << " at " << nSite << ": block path " << s.nDoS
                                << ", its class says " << nWant);
            BOOST_CHECK_EQUAL(s.strReason, e.first);
            BOOST_CHECK_EQUAL(s.nCode, (unsigned int)REJECT_INVALID);
            BOOST_CHECK_EQUAL(s.fCorruption, nSite == 25);
            BOOST_CHECK_EQUAL(s.strDebug, "site " + std::to_string(nSite));
        }
        nScored++;
    }
    BOOST_CHECK(nScored > 1000);
    // A reason in no list (a script error's, strprintf'd) is a block's own fault: 100.
    BOOST_CHECK_EQUAL(ScoreOn("mandatory-script-verify-flag-failed (Signature must be zero)", 0, OpPath::BLOCK), 100);
    BOOST_CHECK_EQUAL(ScoreOn("no-such-reason", 0, OpPath::BLOCK), 100);
    BOOST_CHECK_EQUAL(ScoreOn("bad-version(0x00000001)", 0, OpPath::BLOCK), 100);   // ContextualCheckBlockHeader's Invalid
    // The noclock reasons are NODE through a damaged read above height 1 (their sites record the miss), where
    // ConnectBlock aborts first; one that reaches the block rule was issued at height <= 1, where no node has a clock
    // yet: 100 (3.2.4). The mempool: 0.
    for (const char* psz : {"bad-house-rate-noclock", "bad-note-swap-noclock", "bad-house-charter-noclock"}) {
        BOOST_CHECK(ClassOf(psz) == BanClass::NODE);
        BOOST_CHECK_EQUAL(ScoreOn(psz, 0, OpPath::BLOCK), 100);
        BOOST_CHECK_EQUAL(ScoreOn(psz, 0, OpPath::ATMP), 0);
    }
    // A valid state and state.Error (can't tell) are left alone on the block path too.
    CValidationState valid;
    ScoreRefusal(valid, OpPath::BLOCK);
    BOOST_CHECK(valid.IsValid());
    for (const char* psz : {"chain-dormant", "time-too-new", "bmm-unknown: the L1 cannot tell yet"}) {
        CValidationState error;
        error.Error(psz);
        ScoreRefusal(error, OpPath::BLOCK);
        BOOST_CHECK(error.IsError());
        BOOST_CHECK_EQUAL(error.GetRejectReason(), psz);
    }
}

namespace {
/** A row of 3.2.4's tables: a reason as its block-path site scores it before S2b, and after. */
struct BlockRow {
    const char* pszReason;
    int nBefore;
    int nAfter;
};
// The declared score difference of the block rule (rulea_ban.md 3.2.4's tables), a sample of every kind of row: the
// checkers' literal 0s, validation.cpp's block-path 0s, 90s, 25s and 10s, tx_verify's 10s, and the entries that keep
// their score. Each through ScoreRefusal on the block path, and on the mempool path, which never raises.
const BlockRow BLOCK_ROWS[] = {
    // checkers' DoS(0) -> 100 (NT3-14, TK1-6 and the rest of the table)
    {"bad-bill-issue-ref-no-rate", 0, 100}, {"bad-bill-discount-rate-stale", 0, 100},
    {"bad-deposit-originate-rate-stale", 0, 100}, {"bad-deposit-claim-swaps-pending", 0, 100},
    {"bad-house-exit-cap", 0, 100}, {"bad-house-close-swaps-pending", 0, 100}, {"bad-house-reclaim-cap", 0, 100},
    {"bad-note-swap-house-closed", 0, 100}, {"bad-note-swap-protest-status", 0, 100},
    {"bad-note-swap-protest-priors", 0, 100}, {"bad-note-mint-rate-stale", 0, 100},
    {"bad-settle-band-too-wide", 0, 100}, {"bad-settle-no-rate", 0, 100}, {"bad-settle-net-no-rate", 0, 100},
    {"bad-token-collect-swaps-pending", 0, 100}, {"bad-house-rate-stale", 0, 100}, {"bad-house-rate-nokey", 0, 100},
    {"bad-note-swap-no-rate", 0, 100}, {"bad-house-charter-stale", 0, 100}, {"bad-house-vault-stale", 0, 100},
    {"bad-issued-create-fee", 0, 100}, {"bad-issued-pool-lp-prior", 0, 100}, {"bad-house-rate-rise", 0, 100},
    // validation.cpp's block path
    {"bad-deposit-l1", 0, 10}, {"invalid-deposit-amount", 90, 10}, {"bad-bundle-mark-l1", 0, 10},
    {"bad-shortfall-below-start", 0, 10}, {"bad-shortfall-l1-order", 0, 10}, {"bad-shortfall-l1", 0, 10},
    {"bad-shortfall-l1-unlisted", 0, 10}, {"bad-header-withdrawal-bundle-nonnull", 0, 100},
    {"bad-bundle-mark-not-pending", 0, 100}, {"bad-bundle-still-pending", 0, 100}, {"bad-bundle-not-new", 0, 100},
    {"bad-bundle-invalid", 0, 100}, {"bad-bundle-hash-null", 0, 0}, {"bad-mc-prev-orphaned", 0, 0},
    {"time-too-old", 0, 100}, {"duplicate", 0, 0}, {"bad-prevblk", 100, 100},
    {"bad-prevblk-l1-orphaned", 0, 0}, {"bad-prevblk-selfcheck", 0, 0},
    // the other sub-100 scores
    {"bad-mc-prev", 25, 100}, {"bad-txns-nonfinal", 10, 100}, {"bad-bmm", 10, 10}, {"bad-bmm-time", 10, 10},
    {"prev-blk-not-found", 10, 10}, {"bad-txns-vin-empty", 10, 100}, {"bad-txns-vout-empty", 10, 100},
    {"bad-txns-prevout-null", 10, 100}, {"bad-house-stale-base", 0, 0}, {"bad-op-table-apply", 0, 0},
    {"bad-txns-premature-spend-of-coinbase", 0, 100},
    // the checkers' DoS(10)s
    {"bad-bill-claim-early", 10, 100}, {"bad-house-close-book-open", 10, 100}, {"bad-house-member-prior", 10, 100},
    {"bad-note-claim-collecting", 10, 100}, {"bad-deposit-protest-early", 10, 100},
    {"bad-token-claim-window-closed", 10, 100}, {"bad-house-not-member", 10, 100},
};
} // namespace

BOOST_AUTO_TEST_CASE(rulea_s2b_block_rule_declared_rows)
{
    for (const BlockRow& row : BLOCK_ROWS) {
        bool fKnown = false;
        RefusalBanClass(row.pszReason, fKnown);
        BOOST_CHECK_MESSAGE(fKnown, row.pszReason << " is in no list (the row names no real reason)");
        BOOST_CHECK_MESSAGE(ScoreOn(row.pszReason, row.nBefore, OpPath::BLOCK) == row.nAfter, row.pszReason << ": block "
                            "path " << ScoreOn(row.pszReason, row.nBefore, OpPath::BLOCK) << ", 3.2.4 says " << row.nAfter);
        // The mempool's paths never raise
        BOOST_CHECK_MESSAGE(ScoreOn(row.pszReason, row.nBefore, OpPath::ATMP) <= row.nBefore, row.pszReason << ": ATMP "
                            "raised it");
    }
}

// The ZERO list (3.2.4): closed, each entry tagged with what reverses it. The SELF sublist is four: three checks, issued
// only through RefuseSelfCheck, and their one child entry.
BOOST_AUTO_TEST_CASE(rulea_s2b_zero_list_is_closed)
{
    std::set<std::string> zero;
    for (const auto& e : RefusalBanEntries())
        if (e.second == BanClass::ZERO)
            zero.insert(e.first);
    const std::set<std::string> want = {"duplicate", "bad-mc-prev-orphaned", "bad-prevblk-l1-orphaned",
                                        "bad-op-table-apply", "bad-house-stale-base", "bad-bundle-hash-null",
                                        "bad-prevblk-selfcheck"};
    BOOST_CHECK(zero == want);
    for (const std::string& str : want)
        BOOST_CHECK_MESSAGE(ScoreOn(str, 100, OpPath::BLOCK) == 0, str << " scores on the block path");
    // Only the three checks set BLOCK_FAILED_SELF; their child and the rest don't
    for (const char* psz : {"bad-op-table-apply", "bad-house-stale-base", "bad-bundle-hash-null"})
        BOOST_CHECK(IsSelfCheckReason(psz));
    for (const char* psz : {"bad-prevblk-selfcheck", "bad-prevblk-l1-orphaned", "duplicate", "bad-prevblk", ""})
        BOOST_CHECK(!IsSelfCheckReason(psz));
}

// RefuseSelfCheck: the one tag, then the refusal at 0 (REJECT_INVALID, the reason, no corruption flag).
BOOST_AUTO_TEST_CASE(rulea_s2b_refuse_self_check_logs_the_tag_and_refuses_at_0)
{
    BOOST_CHECK_EQUAL(std::string(SELF_CHECK_TAG), "FB-SELFCHECK-FAILED");
    BOOST_CHECK_EQUAL(SelfCheckLine("bad-house-stale-base", "house 7 staged from a stale copy"),
                      "FB-SELFCHECK-FAILED bad-house-stale-base: house 7 staged from a stale copy");
    const uint64_t nLines = SelfCheckLinesForTest();
    CValidationState state;
    BOOST_CHECK(!RefuseSelfCheck(state, "bad-house-stale-base", "detail"));
    BOOST_CHECK_EQUAL(SelfCheckLinesForTest(), nLines + 1);
    const Scored s = Read(state);
    BOOST_CHECK(s.fInvalid);
    BOOST_CHECK_EQUAL(s.nDoS, 0);
    BOOST_CHECK_EQUAL(s.nCode, (unsigned int)REJECT_INVALID);
    BOOST_CHECK_EQUAL(s.strReason, "bad-house-stale-base");
    BOOST_CHECK(!s.fCorruption);
    LogSelfCheck("bad-op-table-apply", "log only");
    BOOST_CHECK_EQUAL(SelfCheckLinesForTest(), nLines + 2);
    // The hook names one check at a time
    BOOST_CHECK(!SelfCheckFaultForTest("bad-house-stale-base"));
    SetSelfCheckFaultForTest("bad-house-stale-base");
    BOOST_CHECK(SelfCheckFaultForTest("bad-house-stale-base"));
    BOOST_CHECK(!SelfCheckFaultForTest("bad-op-table-apply"));
    SetSelfCheckFaultForTest(nullptr);
    BOOST_CHECK(!SelfCheckFaultForTest("bad-house-stale-base"));
}

// RAB-29: bad-op-table-apply keeps its regtest gate. With the hook set, a plain transaction's ConnectIssuedTx refuses
// at 0 on regtest's params, and on main's, beta's and easynet's logs the same tag and refuses nothing (the block goes
// on, as today).
BOOST_AUTO_TEST_CASE(rulea_s2b_op_table_self_check_refuses_on_regtest_only)
{
    struct ParamsScope {
        ~ParamsScope() { SelectParams(CBaseChainParams::BETA); }   // the suite's fixture network
    } paramsScope;
    struct FaultScope {
        FaultScope() { SetSelfCheckFaultForTest("bad-op-table-apply"); }
        ~FaultScope() { SetSelfCheckFaultForTest(nullptr); }
    } fault;
    CUnitsDB db(1 << 20, true, true);
    CCoinsView coinsBase;
    CCoinsViewCache coins(&coinsBase);
    CMutableTransaction mtx;
    mtx.nVersion = 2;
    mtx.vin.emplace_back(COutPoint(uint256S("5b2b"), 0));
    mtx.vout.emplace_back(1000, CScript() << OP_TRUE);
    const CTransaction tx(mtx);
    for (const std::string& strNet : {CBaseChainParams::MAIN, CBaseChainParams::BETA, CBaseChainParams::EASYNET,
                                      CBaseChainParams::REGTEST}) {
        SelectParams(strNet);
        CUnitsView units(&db);
        CValidationState state;
        const uint64_t nLines = SelfCheckLinesForTest();
        const bool fConnected = ConnectIssuedTx(tx, coins, units, 10, state, OpPath::BLOCK);
        BOOST_CHECK_MESSAGE(SelfCheckLinesForTest() == nLines + 1, strNet << ": the tag was not logged once");
        if (strNet == CBaseChainParams::REGTEST) {
            int nDoS = -1;
            BOOST_CHECK_MESSAGE(!fConnected && state.IsInvalid(nDoS) && nDoS == 0, strNet << ": not refused at 0");
            BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-op-table-apply");
        } else {
            BOOST_CHECK_MESSAGE(fConnected && state.IsValid(), strNet << ": refused (" << state.GetRejectReason() << ")");
        }
    }
    // With the check passing (no fault), nothing is logged anywhere
    SetSelfCheckFaultForTest(nullptr);
    SelectParams(CBaseChainParams::REGTEST);
    CUnitsView units(&db);
    CValidationState state;
    const uint64_t nLines = SelfCheckLinesForTest();
    BOOST_CHECK(ConnectIssuedTx(tx, coins, units, 10, state, OpPath::BLOCK));
    BOOST_CHECK_EQUAL(SelfCheckLinesForTest(), nLines);
}

// GU1-F-n, end to end: a coin whose form isn't 0, in the tip's UTXO set. CheckTxInputs refuses its spend at 100 (the
// block path's score); AcceptToMemoryPool refuses the same spend, the same reason, at 0.
BOOST_FIXTURE_TEST_CASE(gu1_f_n_coin_form_atmp_scores_zero, TestingSetup)
{
    const CScript spk = GetScriptForDestination(CKeyID(uint160(std::vector<unsigned char>(20, 0x4c))));
    const COutPoint out(uint256S("f0f0"), 0);
    Coin coin(CTxOut(50000, spk), 0, false, false, false, uint256());
    coin.nCoinForm = 1;
    {
        LOCK(cs_main);
        pcoinsTip->AddCoin(out, std::move(coin), false);
    }
    CMutableTransaction mtx;
    mtx.vin.push_back(CTxIn(out));
    mtx.vout.push_back(CTxOut(40000, spk));
    const CTransactionRef ptx = MakeTransactionRef(mtx);

    {
        LOCK(cs_main);
        CCoinsViewCache view(pcoinsTip.get());
        CValidationState state;
        CAmount nFee = 0;
        BOOST_CHECK(!Consensus::CheckTxInputs(*ptx, state, view, chainActive.Height() + 1, nFee));
        int nDoS = -1;
        BOOST_CHECK(state.IsInvalid(nDoS));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-txns-coin-form");
        BOOST_CHECK_EQUAL(nDoS, 100);
    }
    CValidationState state;
    bool fMissing = false;
    bool fAccepted;
    {
        LOCK(cs_main);
        fAccepted = AcceptToMemoryPool(mempool, state, ptx, &fMissing, nullptr, false, 0);
    }
    BOOST_CHECK(!fAccepted);
    BOOST_CHECK(!fMissing);
    int nDoS = -1;
    BOOST_CHECK(state.IsInvalid(nDoS));
    BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-txns-coin-form");
    BOOST_CHECK_EQUAL(nDoS, 0);
    BOOST_CHECK_EQUAL(state.GetRejectCode(), (unsigned int)REJECT_INVALID);
    {
        LOCK(cs_main);
        pcoinsTip->SpendCoin(out);
    }
}

BOOST_AUTO_TEST_SUITE_END()
