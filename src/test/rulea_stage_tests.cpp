// Copyright (c) 2026 The FreeBank developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// FR-1 RULE-A S1 (gateway docs/freebank/fr1/rulea_ban.md 3.1.2-3.1.3): the op table's auth columns, the stage gate
// (OpStages, OpRead, the latch, the key allowance, SetForm, AllowAuthKeys, the record mode) and OpPath. No checker
// declares a scope yet, so the gate is tested on its own here; the steps that reorder each family's arms (S3-S6) add
// their per-op stage and count assertions.

#include <chainparamsbase.h>
#include <consensus_ops.h>
#include <consensus/validation.h>
#include <note.h>
#include <primitives/transaction.h>
#include <test/test_bitcoin.h>
#include <uint256.h>

#include <boost/test/unit_test.hpp>

#include <atomic>
#include <functional>
#include <map>
#include <set>
#include <string>
#include <thread>
#include <tuple>
#include <type_traits>

// OpPath has no conversion from bool, and the score guard can't be built from one: every call site names its path.
static_assert(!std::is_convertible<bool, OpPath>::value, "OpPath: no conversion from bool");
static_assert(!std::is_constructible<MempoolRefusalScoresZero, CValidationState&, bool>::value,
              "the score guard takes a path, never a bool");

namespace {

/** Runs a block with the gate off (counted and logged, no assert) or in record mode, restoring both flags after. */
struct StageModeScope {
    const bool fCheck, fRecord;
    StageModeScope(bool fCheckIn, bool fRecordIn) : fCheck(g_fCheckStages.load()), fRecord(g_fRecordStages.load())
    {
        g_fCheckStages = fCheckIn;
        g_fRecordStages = fRecordIn;
    }
    ~StageModeScope()
    {
        g_fCheckStages = fCheck;
        g_fRecordStages = fRecord;
    }
};

const OpRule& Row(int nVersion, uint8_t nOp) { return GetOpRule(nVersion, nOp); }

// One row of each kind the tests need (looked up by name, so a renumbering can't point them at another op).
const OpRule& Named(int nVersion, const std::string& strName)
{
    for (const OpFamilyRule& f : GetOpFamilies())
        if (f.nVersion == nVersion)
            for (unsigned i = 0; i < f.nRows; i++)
                if (strName == f.pRows[i].pszName)
                    return f.pRows[i];
    BOOST_FAIL("no row " + strName);
    return Row(0, 0);
}

uint32_t N(const OpStageCounts& c, OpStage s, OpReadKind k) { return c.n[(int)s][(int)k]; }

} // namespace

BOOST_FIXTURE_TEST_SUITE(rulea_stage_tests, BasicTestingSetup)

// The auth columns, frozen: every live op's authorizer kind and key allowance, by family and name. A new live op fails
// here until it is classified (rulea_ban.md 3.1.2: PAYLOAD only for a payload signature over the tx by a key fixed
// before it; self-named keys and standing signatures count for nothing).
BOOST_AUTO_TEST_CASE(auth_column_complete)
{
    using A = OpAuth;
    const std::map<std::pair<std::string, std::string>, std::pair<OpAuth, OpAuthKeys>> mapFrozen = {
        // bills: ISSUE's keys name themselves (SCRIPT); ENDORSE's link signature is standing; HCLAIM_ESCROW and
        // TITLE_RELEASE carry no signature
        {{"bill", "ISSUE"}, {A::SCRIPT, OpAuthKeys::FIXED}},
        {{"bill", "ENDORSE"}, {A::NONE, OpAuthKeys::FIXED}},
        {{"bill", "RETIRE"}, {A::PAYLOAD, OpAuthKeys::FIXED}},
        {{"bill", "CLAIM"}, {A::PAYLOAD, OpAuthKeys::FIXED}},
        {{"bill", "DISCOUNT"}, {A::PAYLOAD, OpAuthKeys::FIXED}},
        {{"bill", "RECOURSE"}, {A::PAYLOAD, OpAuthKeys::FIXED}},
        {{"bill", "HRETIRE"}, {A::PAYLOAD, OpAuthKeys::FIXED}},
        {{"bill", "HCLAIM"}, {A::PAYLOAD, OpAuthKeys::FIXED}},
        {{"bill", "HRETIRE_NOTES"}, {A::PAYLOAD, OpAuthKeys::FIXED}},
        {{"bill", "HRETIRE_ESCROW"}, {A::PAYLOAD, OpAuthKeys::FIXED}},
        {{"bill", "HCLAIM_ESCROW"}, {A::NONE, OpAuthKeys::FIXED}},
        {{"bill", "TITLE_RELEASE"}, {A::NONE, OpAuthKeys::FIXED}},
        // houses: the register ops' partner keys name themselves (SCRIPT); ADMIT's approvals sign the terms (house,
        // new key, value, expiry), not the tx; CLOSE and ESCROW_MERGE carry no signature
        {{"house", "REGISTER"}, {A::SCRIPT, OpAuthKeys::FIXED}},
        {{"house", "TOPUP"}, {A::PAYLOAD, OpAuthKeys::FIXED}},
        {{"house", "ADMIT"}, {A::NONE, OpAuthKeys::FIXED}},
        {{"house", "EXIT"}, {A::PAYLOAD, OpAuthKeys::FIXED}},
        {{"house", "WINDDOWN"}, {A::PAYLOAD, OpAuthKeys::FIXED}},
        {{"house", "RECLAIM"}, {A::PAYLOAD, OpAuthKeys::FIXED}},
        {{"house", "ATTEST"}, {A::PAYLOAD, OpAuthKeys::FIXED}},
        {{"house", "DEFER"}, {A::PAYLOAD, OpAuthKeys::FIXED}},
        {{"house", "RELEASE"}, {A::PAYLOAD, OpAuthKeys::FIXED}},
        {{"house", "REGISTER_MO"}, {A::SCRIPT, OpAuthKeys::FIXED}},
        {{"house", "MEMBER_ADD"}, {A::PAYLOAD, OpAuthKeys::FIXED}},
        {{"house", "MEMBER_REMOVE"}, {A::PAYLOAD, OpAuthKeys::FIXED}},
        {{"house", "MEMBER_PURGE"}, {A::PAYLOAD, OpAuthKeys::FIXED}},
        {{"house", "CLOSE"}, {A::NONE, OpAuthKeys::FIXED}},
        {{"house", "RATE"}, {A::PAYLOAD, OpAuthKeys::FIXED}},
        {{"house", "CHARTER"}, {A::PAYLOAD, OpAuthKeys::FIXED}},
        {{"house", "ESCROW_MERGE"}, {A::NONE, OpAuthKeys::FIXED}},
        {{"house", "VAULT"}, {A::PAYLOAD, OpAuthKeys::FIXED}},
        // notes: the holder keys are the spent note coins' (CheckTxInputs ties them); the token CLAIM is BEARER; the
        // token COLLECT and the swap's closing ops carry no signature
        {{"note", "MINT"}, {A::PAYLOAD, OpAuthKeys::FIXED}},
        {{"note", "TRANSFER"}, {A::PAYLOAD, OpAuthKeys::FIXED}},
        {{"note", "REDEEM"}, {A::PAYLOAD, OpAuthKeys::FIXED}},
        {{"note", "LOCK"}, {A::PAYLOAD, OpAuthKeys::FIXED}},
        {{"note", "UNLOCK"}, {A::PAYLOAD, OpAuthKeys::FIXED}},
        {{"note", "CLAIM"}, {A::PAYLOAD, OpAuthKeys::FIXED}},
        {{"note", "DEMAND"}, {A::PAYLOAD, OpAuthKeys::FIXED}},
        {{"note", "PROTEST"}, {A::PAYLOAD, OpAuthKeys::FIXED}},
        {{"note", "TOKEN_KEYSET"}, {A::PAYLOAD, OpAuthKeys::FIXED}},
        {{"note", "TOKEN_POST"}, {A::PAYLOAD, OpAuthKeys::FIXED}},
        {{"note", "TOKEN_CLAIM"}, {A::BEARER, OpAuthKeys::FIXED}},
        {{"note", "TOKEN_COLLECT"}, {A::NONE, OpAuthKeys::FIXED}},
        {{"note", "SWAP"}, {A::PAYLOAD, OpAuthKeys::FIXED}},
        {{"note", "SWAP_DONE"}, {A::NONE, OpAuthKeys::FIXED}},
        {{"note", "SWAP_PAY"}, {A::NONE, OpAuthKeys::FIXED}},
        {{"note", "SWAP_PROTEST"}, {A::NONE, OpAuthKeys::FIXED}},
        {{"note", "SWAP_EXPIRE"}, {A::NONE, OpAuthKeys::FIXED}},
        {{"note", "SWAP_CLAIM"}, {A::NONE, OpAuthKeys::FIXED}},
        // the failed-house claim registration: the holder's signature over the whole tx, its key the payload's
        // (CheckTxInputs ties it to the burned coins)
        {{"note", "CLAIM_REGISTER"}, {A::PAYLOAD, OpAuthKeys::FIXED}},
        {{"note", "CLAIM_COLLECT"}, {A::NONE, OpAuthKeys::FIXED}},   // as the token COLLECT: no signature
        // deposits: DEMAND's only signature is the pre-auth over the demand's terms (standing)
        {{"deposit", "ORIGINATE"}, {A::PAYLOAD, OpAuthKeys::FIXED}},
        {{"deposit", "TRANSFER"}, {A::PAYLOAD, OpAuthKeys::FIXED}},
        {{"deposit", "WITHDRAW"}, {A::PAYLOAD, OpAuthKeys::FIXED}},
        {{"deposit", "CLAIM"}, {A::PAYLOAD, OpAuthKeys::FIXED}},
        {{"deposit", "DEMAND"}, {A::NONE, OpAuthKeys::FIXED}},
        {{"deposit", "PROTEST"}, {A::PAYLOAD, OpAuthKeys::FIXED}},
        {{"deposit", "DISCHARGE"}, {A::PAYLOAD, OpAuthKeys::FIXED}},
        {{"deposit", "CLAIM_REGISTER"}, {A::PAYLOAD, OpAuthKeys::FIXED}},   // as the note form
        // pools: the provider's and trader's keys are their spent coins' (CheckTxInputs); a swap spending no note coin
        // names its trader's key itself, a NONE form (SetForm) when its arm is staged
        {{"pool", "CREATE"}, {A::PAYLOAD, OpAuthKeys::FIXED}},
        {{"pool", "ADD_LIQ"}, {A::PAYLOAD, OpAuthKeys::FIXED}},
        {{"pool", "REMOVE_LIQ"}, {A::PAYLOAD, OpAuthKeys::FIXED}},
        {{"pool", "SWAP"}, {A::PAYLOAD, OpAuthKeys::FIXED}},
        {{"pool", "RETIRE"}, {A::PAYLOAD, OpAuthKeys::FIXED}},
        // settles: NET's digest needs every named house's permanent id, so it reads them all before its verifies
        {{"settle", "EXCHANGE"}, {A::PAYLOAD, OpAuthKeys::FIXED}},
        {{"settle", "NET"}, {A::PAYLOAD, OpAuthKeys::PER_NAMED}},
        // issued tokens: CREATE's keys name themselves; BURN, TRANSFER and the pool ops are their coins' scripts';
        // POOL_SWAP is SCRIPT (its coinless buy has no candidate input)
        {{"token", "CREATE"}, {A::NONE, OpAuthKeys::FIXED}},
        {{"token", "MINT"}, {A::PAYLOAD, OpAuthKeys::FIXED}},
        {{"token", "BURN"}, {A::NONE, OpAuthKeys::FIXED}},
        {{"token", "TRANSFER"}, {A::NONE, OpAuthKeys::FIXED}},
        {{"token", "FREEZE"}, {A::PAYLOAD, OpAuthKeys::FIXED}},
        {{"token", "UNFREEZE"}, {A::PAYLOAD, OpAuthKeys::FIXED}},
        {{"token", "POOL_CREATE"}, {A::NONE, OpAuthKeys::FIXED}},
        {{"token", "POOL_ADD"}, {A::NONE, OpAuthKeys::FIXED}},
        {{"token", "POOL_REMOVE"}, {A::NONE, OpAuthKeys::FIXED}},
        {{"token", "POOL_SWAP"}, {A::SCRIPT, OpAuthKeys::FIXED}},
        {{"token", "CREATE_V2"}, {A::NONE, OpAuthKeys::FIXED}},
        {{"token", "BURN_V2"}, {A::NONE, OpAuthKeys::FIXED}},
        {{"token", "ROTATE_ISSUER"}, {A::PAYLOAD, OpAuthKeys::FIXED}},
        {{"token", "ROTATE_FREEZE"}, {A::PAYLOAD, OpAuthKeys::FIXED}},
    };
    std::set<std::pair<std::string, std::string>> setSeen;
    std::map<OpAuth, int> mapCount;
    for (const OpFamilyRule& f : GetOpFamilies()) {
        for (unsigned i = 0; i < f.nRows; i++) {
            const OpRule& r = f.pRows[i];
            const std::pair<std::string, std::string> key(f.pszName, r.pszName);
            if (r.status != OpStatus::LIVE) {
                BOOST_CHECK_MESSAGE(r.auth == OpAuth::NONE && r.authKeys == OpAuthKeys::FIXED,
                                    std::string(f.pszName) + " op " + std::to_string(i) + ": not live, so NONE and FIXED");
                continue;
            }
            const auto it = mapFrozen.find(key);
            BOOST_CHECK_MESSAGE(it != mapFrozen.end(), std::string(f.pszName) + " " + r.pszName +
                                    ": a live op with no frozen auth here; classify it (rulea_ban.md 3.1.2)");
            if (it == mapFrozen.end())
                continue;
            setSeen.insert(key);
            BOOST_CHECK_MESSAGE(r.auth == it->second.first, std::string(f.pszName) + " " + r.pszName + ": auth differs");
            BOOST_CHECK_MESSAGE(r.authKeys == it->second.second,
                                std::string(f.pszName) + " " + r.pszName + ": authKeys differs");
            mapCount[r.auth]++;
        }
        BOOST_CHECK(f.pDefault->auth == OpAuth::NONE && f.pDefault->authKeys == OpAuthKeys::FIXED);
    }
    BOOST_CHECK_EQUAL(setSeen.size(), mapFrozen.size());   // no frozen row for an op that is gone
    const OpRule& rNone = GetOpRule(2, 0);                  // a version with no family
    BOOST_CHECK(rNone.auth == OpAuth::NONE && rNone.authKeys == OpAuthKeys::FIXED);
    // The closed sets: SCRIPT is exactly ISSUE, the two register ops and the token POOL_SWAP; BEARER the token CLAIM
    BOOST_CHECK_EQUAL(mapCount[OpAuth::SCRIPT], 4);
    BOOST_CHECK_EQUAL(mapCount[OpAuth::BEARER], 1);
    BOOST_CHECK_EQUAL(mapCount[OpAuth::PAYLOAD] + mapCount[OpAuth::NONE] + 5, (int)mapFrozen.size());
}

// The stage table and the latch on a PAYLOAD row: each stage's reads pass, counted per stage and kind.
BOOST_AUTO_TEST_CASE(stage_gate_counts_a_well_ordered_check)
{
    BOOST_CHECK(g_fCheckStages);   // the unit tests assert on a violation, as regtest does
    const uint64_t nBefore = OpStageViolations();
    {
        OpStages stages(Named(TRANSACTION_NOTE_VERSION, "REDEEM"), OpPath::ATMP);
        OpRead(OpReadKind::INPUT, "test");
        stages.Enter(OpStage::AUTH);
        OpRead(OpReadKind::KEY, "test");
        OpRead(OpReadKind::KEY, "test");
        OpRead(OpReadKind::INPUT, "test");
        stages.Authorized();
        OpRead(OpReadKind::KEY, "test");   // one more per authorizer verified
        stages.Enter(OpStage::GUARD);
        OpRead(OpReadKind::INDEX, "test");
        OpRead(OpReadKind::KEY, "test");
        stages.Enter(OpStage::WORK);
        OpRead(OpReadKind::SCAN, "test");
        OpRead(OpReadKind::INDEX, "test");
    }
    BOOST_CHECK_EQUAL(OpStageViolations(), nBefore);
    const OpStageCounts& c = OpStageLast();
    BOOST_CHECK_EQUAL(N(c, OpStage::BYTES, OpReadKind::INPUT), 1u);
    BOOST_CHECK_EQUAL(N(c, OpStage::AUTH, OpReadKind::KEY), 3u);
    BOOST_CHECK_EQUAL(N(c, OpStage::AUTH, OpReadKind::INPUT), 1u);
    BOOST_CHECK_EQUAL(N(c, OpStage::GUARD, OpReadKind::INDEX), 1u);
    BOOST_CHECK_EQUAL(N(c, OpStage::GUARD, OpReadKind::KEY), 1u);
    BOOST_CHECK_EQUAL(N(c, OpStage::WORK, OpReadKind::SCAN), 1u);
    BOOST_CHECK_EQUAL(N(c, OpStage::WORK, OpReadKind::INDEX), 1u);
    BOOST_CHECK(c.refusedAt == OpStage::WORK);
    // A scope that ends in GUARD (a refusal there) says so
    {
        OpStages stages(Named(TRANSACTION_NOTE_VERSION, "SWAP_DONE"), OpPath::BLOCK);
        stages.Enter(OpStage::GUARD);   // a NONE row: no latch
        OpRead(OpReadKind::INDEX, "test");
    }
    BOOST_CHECK(OpStageLast().refusedAt == OpStage::GUARD);
    BOOST_CHECK_EQUAL(OpStageViolations(), nBefore);
}

// Every violation the gate knows, each counted (the gate off here, so none asserts).
BOOST_AUTO_TEST_CASE(stage_gate_violations)
{
    StageModeScope mode(false, false);
    const OpRule& rPayload = Named(TRANSACTION_HOUSE_VERSION, "DEFER");
    const auto Count = [](const std::function<void()>& f) {
        const uint64_t n = OpStageViolations();
        f();
        return OpStageViolations() - n;
    };
    // the stage table
    BOOST_CHECK_EQUAL(Count([&] { OpStages s(rPayload, OpPath::ATMP); OpRead(OpReadKind::KEY, "t"); }), 1u);
    BOOST_CHECK_EQUAL(Count([&] { OpStages s(rPayload, OpPath::ATMP); OpRead(OpReadKind::INDEX, "t"); }), 1u);
    BOOST_CHECK_EQUAL(Count([&] { OpStages s(rPayload, OpPath::ATMP); s.Enter(OpStage::AUTH); OpRead(OpReadKind::INDEX, "t"); }), 1u);
    BOOST_CHECK_EQUAL(Count([&] { OpStages s(rPayload, OpPath::ATMP); s.Enter(OpStage::AUTH); OpRead(OpReadKind::SCAN, "t"); }), 1u);
    BOOST_CHECK_EQUAL(Count([&] {
        OpStages s(rPayload, OpPath::ATMP); s.Enter(OpStage::AUTH); s.Authorized(); s.Enter(OpStage::GUARD);
        OpRead(OpReadKind::SCAN, "t");
    }), 1u);
    // the key allowance in AUTH: two, plus one per authorizer verified
    BOOST_CHECK_EQUAL(Count([&] {
        OpStages s(rPayload, OpPath::BLOCK); s.Enter(OpStage::AUTH);
        OpRead(OpReadKind::KEY, "t"); OpRead(OpReadKind::KEY, "t"); OpRead(OpReadKind::KEY, "t");
    }), 1u);
    BOOST_CHECK_EQUAL(Count([&] {
        OpStages s(rPayload, OpPath::BLOCK); s.Enter(OpStage::AUTH);
        OpRead(OpReadKind::KEY, "t"); OpRead(OpReadKind::KEY, "t"); s.Authorized(); OpRead(OpReadKind::KEY, "t");
    }), 0u);
    // the latch: a PAYLOAD row leaves AUTH only after its authorizer, and never goes back
    BOOST_CHECK_EQUAL(Count([&] { OpStages s(rPayload, OpPath::SWEEP); s.Enter(OpStage::AUTH); s.Enter(OpStage::GUARD); }), 1u);
    BOOST_CHECK_EQUAL(Count([&] { OpStages s(rPayload, OpPath::SWEEP); s.Enter(OpStage::WORK); }), 1u);
    BOOST_CHECK_EQUAL(Count([&] {
        OpStages s(rPayload, OpPath::SWEEP); s.Enter(OpStage::AUTH); s.Authorized(); s.Enter(OpStage::WORK);
        s.Enter(OpStage::GUARD);
    }), 1u);
    // NONE, SCRIPT and BEARER rows have no latch
    for (const OpRule* p : {&Named(TRANSACTION_HOUSE_VERSION, "CLOSE"), &Named(TRANSACTION_BILL_VERSION, "ISSUE"),
                            &Named(TRANSACTION_NOTE_VERSION, "TOKEN_CLAIM")}) {
        BOOST_CHECK_EQUAL(Count([&] { OpStages s(*p, OpPath::ATMP); s.Enter(OpStage::AUTH); s.Enter(OpStage::GUARD);
                                      OpRead(OpReadKind::INDEX, "t"); s.Enter(OpStage::WORK); }), 0u);
    }
    // SetForm: in BYTES, PAYLOAD to NONE, lifts the latch; anywhere else, or on another row, it is a violation
    BOOST_CHECK_EQUAL(Count([&] { OpStages s(rPayload, OpPath::ATMP); s.SetForm(OpAuth::NONE); s.Enter(OpStage::GUARD); }), 0u);
    BOOST_CHECK_EQUAL(Count([&] { OpStages s(rPayload, OpPath::ATMP); s.Enter(OpStage::AUTH); s.SetForm(OpAuth::NONE); }), 1u);
    BOOST_CHECK_EQUAL(Count([&] { OpStages s(rPayload, OpPath::ATMP); s.SetForm(OpAuth::SCRIPT); }), 1u);
    BOOST_CHECK_EQUAL(Count([&] { OpStages s(Named(TRANSACTION_HOUSE_VERSION, "CLOSE"), OpPath::ATMP); s.SetForm(OpAuth::NONE); }), 1u);
    // AllowAuthKeys: in BYTES on the PER_NAMED row (settle NET), n more key reads in AUTH
    const OpRule& rNet = Named(TRANSACTION_SETTLE_VERSION, "NET");
    BOOST_CHECK_EQUAL(Count([&] {
        OpStages s(rNet, OpPath::ATMP); s.AllowAuthKeys(5); s.Enter(OpStage::AUTH);
        for (int i = 0; i < 7; i++) OpRead(OpReadKind::KEY, "t");
    }), 0u);
    BOOST_CHECK_EQUAL(Count([&] {
        OpStages s(rNet, OpPath::ATMP); s.AllowAuthKeys(5); s.Enter(OpStage::AUTH);
        for (int i = 0; i < 8; i++) OpRead(OpReadKind::KEY, "t");
    }), 1u);
    BOOST_CHECK_EQUAL(Count([&] { OpStages s(rNet, OpPath::ATMP); s.Enter(OpStage::AUTH); s.AllowAuthKeys(5); }), 1u);
    BOOST_CHECK_EQUAL(Count([&] { OpStages s(rPayload, OpPath::ATMP); s.AllowAuthKeys(5); }), 1u);
    // the record mode counts the same violations and never asserts, even with the gate on
    {
        StageModeScope record(true, true);
        BOOST_CHECK_EQUAL(Count([&] { OpStages s(rPayload, OpPath::ATMP); OpRead(OpReadKind::SCAN, "t"); s.Enter(OpStage::WORK); }), 2u);
    }
}

// Outside any scope OpRead does nothing; scopes nest (the outer one is restored), and each thread has its own.
BOOST_AUTO_TEST_CASE(stage_gate_scopes)
{
    StageModeScope mode(false, false);
    const uint64_t nBefore = OpStageViolations();
    OpRead(OpReadKind::SCAN, "outside");   // no scope: nothing counted, no violation
    BOOST_CHECK_EQUAL(OpStageViolations(), nBefore);
    {
        OpStages outer(Named(TRANSACTION_SETTLE_VERSION, "EXCHANGE"), OpPath::ATMP);
        outer.Enter(OpStage::AUTH);
        {
            OpStages inner(Named(TRANSACTION_SETTLE_VERSION, "EXCHANGE"), OpPath::ATMP);
            OpRead(OpReadKind::INPUT, "inner");
        }
        BOOST_CHECK_EQUAL(N(OpStageLast(), OpStage::BYTES, OpReadKind::INPUT), 1u);
        OpRead(OpReadKind::KEY, "outer");   // the outer scope again: AUTH allows it
        std::thread([] { OpRead(OpReadKind::SCAN, "other thread"); }).join();   // no scope on that thread
    }
    BOOST_CHECK_EQUAL(N(OpStageLast(), OpStage::AUTH, OpReadKind::KEY), 1u);
    BOOST_CHECK_EQUAL(N(OpStageLast(), OpStage::BYTES, OpReadKind::INPUT), 0u);
    BOOST_CHECK_EQUAL(OpStageViolations(), nBefore);
}

// -checkstages=1 and =record are for regtest only (init refuses them elsewhere, RA-S1-1); 0 is allowed everywhere. The
// off mode's log line starts with a fixed tag, for alerts.
BOOST_AUTO_TEST_CASE(stage_gate_regtest_only)
{
    for (const std::string& strNet : {CBaseChainParams::MAIN, CBaseChainParams::EASYNET, CBaseChainParams::BETA,
                                      CBaseChainParams::REGTEST}) {
        const bool fRegtest = strNet == CBaseChainParams::REGTEST;
        BOOST_CHECK_MESSAGE(CheckStagesAllowed(strNet, false, false), strNet << ": 0 refused");
        BOOST_CHECK_MESSAGE(CheckStagesAllowed(strNet, true, false) == fRegtest, strNet << ": 1");
        BOOST_CHECK_MESSAGE(CheckStagesAllowed(strNet, false, true) == fRegtest, strNet << ": record");
    }
    BOOST_CHECK(!CheckStagesAllowed("", true, false));
    BOOST_CHECK_EQUAL(std::string(STAGE_ORDER_LOG_TAG), "FB-STAGE-ORDER");
}

// A coin read is INPUT when the scope's tx spends the coin, INDEX otherwise (and INDEX in a scope with no tx).
BOOST_AUTO_TEST_CASE(stage_gate_coin_reads)
{
    StageModeScope mode(false, false);
    CMutableTransaction mtx;
    mtx.nVersion = TRANSACTION_NOTE_VERSION;
    mtx.nNoteOp = NOTE_OP_TRANSFER;
    mtx.vin.emplace_back(COutPoint(uint256S("a1"), 0));
    const CTransaction tx(mtx);
    {
        OpStages s(tx, OpPath::BLOCK);
        OpReadCoin(COutPoint(uint256S("a1"), 0), "fnGetCoin");
        OpReadCoin(COutPoint(uint256S("a1"), 1), "fnGetCoin");
    }
    BOOST_CHECK_EQUAL(N(OpStageLast(), OpStage::BYTES, OpReadKind::INPUT), 1u);
    BOOST_CHECK_EQUAL(N(OpStageLast(), OpStage::BYTES, OpReadKind::INDEX), 1u);
    {
        OpStages s(Named(TRANSACTION_NOTE_VERSION, "TRANSFER"), OpPath::BLOCK);
        OpReadCoin(COutPoint(uint256S("a1"), 0), "fnGetCoin");
    }
    BOOST_CHECK_EQUAL(N(OpStageLast(), OpStage::BYTES, OpReadKind::INDEX), 1u);
}

// The score guard by path: ATMP and SWEEP re-issue a refusal at DoS 0, BLOCK keeps it; a state-independent refusal
// keeps its score on every path.
BOOST_AUTO_TEST_CASE(score_guard_by_path)
{
    for (const OpPath path : {OpPath::ATMP, OpPath::SWEEP, OpPath::BLOCK}) {
        CValidationState state;
        {
            const MempoolRefusalScoresZero guard(state, path);
            state.DoS(100, false, REJECT_INVALID, "bad-test");
        }
        int nDoS = -1;
        BOOST_CHECK(state.IsInvalid(nDoS));
        BOOST_CHECK_EQUAL(nDoS, path == OpPath::BLOCK ? 100 : 0);
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-test");
        CValidationState stateFree;
        {
            const MempoolRefusalScoresZero guard(stateFree, path);
            stateFree.DoSStateIndependent(100, false, REJECT_INVALID, "bad-test-free");
        }
        BOOST_CHECK(stateFree.IsInvalid(nDoS));
        BOOST_CHECK_EQUAL(nDoS, 100);
    }
}

BOOST_AUTO_TEST_SUITE_END()
