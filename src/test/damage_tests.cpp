// Copyright (c) 2026 The FreeBank developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// FR-1 package 1, DAMAGED-RECORD step 1 (readview_damaged.md §3a, §5 step 1): Readout, DamageScope and the paths that own
// a damaged read. A damaged record never becomes a verdict: the block path aborts before any write (the side DBs' marker
// stays on the parent, the block is never marked invalid), the mempool refuses at score 0, the block assembler skips the
// package, a disconnect or a replay stops before its flush, and an RPC reports it (or, after a wallet commit, returns
// its result with the node's warning set). Rows: R7-17, S1X-12, R5-19, HR1-6, R6-C, HR1-13; RVD-1, RVD-3, D2RV-3, D2RV-6.
// Step 2: the clock reads return a Readout (R5-36, S1X-12), the till's clock (GU1-P5-c4) and the caps log's ramp
// (TK1-7).

#include <chainparams.h>
#include <coins.h>
#include <hash.h>
#include <consensus/merkle.h>
#include <consensus/validation.h>
#include <damage.h>
#include <house.h>
#include <houserate.h>
#include <issued.h>
#include <key.h>
#include <keystore.h>
#include <miner.h>
#include <readout.h>
#include <streams.h>
#include <rpc/protocol.h>
#include <rpc/server.h>
#include <script/sign.h>
#include <script/standard.h>
#include <test/sidechain_test_util.h>
#include <test/sidedb_test_access.h>
#include <test/test_bitcoin.h>
#include <txdb.h>
#include <txmempool.h>
#include <units.h>
#include <validation.h>
#include <warnings.h>

#include <boost/test/unit_test.hpp>

bool TipCoin(const COutPoint& out, Coin& coin);
bool MaterializeInsolvency(CHouse& house, int nHeight, const std::function<bool(const COutPoint&, Coin&)>& fnGetCoin,
                           OpPath path);   // validation_credit.cpp

namespace {

/** The test damage point (damage.h) armed for one block of a case. */
struct DamagePointScope {
    DamagePointScope(const std::string& strPoint, int nHeight = -1)
    {
        g_strTestDamagePoint = strPoint;
        g_nTestDamageHeight = nHeight;
    }
    ~DamagePointScope()
    {
        g_strTestDamagePoint.clear();
        g_nTestDamageHeight = -1;
        ClearTestShutdownRequest();
    }
};

UniValue DamageTestRpc(const JSONRPCRequest& request)
{
    const std::string strMode = request.params[0].get_str();
    if (strMode == "damaged" || strMode == "committed" || strMode == "throws")
        DamageScope::Record("a record a test RPC read");
    if (strMode == "committed")
        DamageScope::NoteCommitted();
    if (strMode == "throws")
        throw JSONRPCError(RPC_WALLET_ERROR, "the handler's own error");
    return UniValue("result");
}
const CRPCCommand vDamageTestCommand = {"test", "damagetestrpc", &DamageTestRpc, {"mode"}};

int RpcErrorCode(const UniValue& e) { return find_value(e, "code").get_int(); }

/** A units record's stored bytes (the DB holds each record as a UnitsValue), or none. */
UnitsSlot ReadUnitsRecord(const UnitsKey& key)
{
    CUnitsView view(punitsdb.get());
    UnitsValue value;
    if (!view.GetRaw(key, value))
        return boost::none;
    return value;
}
template <typename T>
UnitsValue UnitsRecordBytes(const T& obj)
{
    CDataStream ss(SER_DISK, CLIENT_VERSION);
    ss << obj;
    return UnitsValue(ss.begin(), ss.end());
}

/** A clock of three clock blocks per block (house_tests' sparse clock) with holes: the heights in the set read as a
 *  missing past record (recorded, Unknown), as ClockBlocksForChecks reads one. */
std::set<int> g_setClockHoles;
Readout<int64_t> ClockWithHoles(int nHeight)
{
    if (nHeight <= 0)
        return Readout<int64_t>::Known(0);
    if (g_setClockHoles.count(nHeight)) {
        DamageScope::Record("a test clock record");
        return Readout<int64_t>::Unknown();
    }
    return Readout<int64_t>::Known(3 * (int64_t)nHeight);
}
struct ClockHookScope {
    const ClockAtFn fnPrev;
    const bool fHeightPrev;
    explicit ClockHookScope(ClockAtFn fn) : fnPrev(g_fnClockAt), fHeightPrev(g_fClockIsHeightForTests)
    {
        g_fnClockAt = fn;
        g_fClockIsHeightForTests = false;   // the real clock (the fixture counts plain heights)
    }
    ~ClockHookScope()
    {
        g_fnClockAt = fnPrev;
        g_fClockIsHeightForTests = fHeightPrev;
        g_setClockHoles.clear();
    }
};
struct NativeTokensScope {
    const int nBefore;
    NativeTokensScope() : nBefore(Params().GetConsensus().nNativeTokenHeight) { UpdateNativeTokenHeight(0); }
    ~NativeTokensScope() { UpdateNativeTokenHeight(nBefore); }
};
struct RampPeriodScope {
    const uint32_t nBefore;
    explicit RampPeriodScope(uint32_t n) : nBefore(Params().GetConsensus().GramAt(1).nRampPeriodBlocks)
    {
        UpdateRampPeriodForTest(n);
    }
    ~RampPeriodScope() { UpdateRampPeriodForTest(nBefore); }
};

} // namespace

BOOST_FIXTURE_TEST_SUITE(damage_tests, BasicTestingSetup)

// R5-36, S1X-12: each clock read answers Known or Unknown, never an in-band -1 or UINT32_MAX; a read that makes none
// (nNow <= nStart, a term with no start) stays Known. The bisection's missing midpoint is Unknown: the search never
// steps past it as time not yet run (it would have answered a later deadline than the clock gives).
BOOST_AUTO_TEST_CASE(clock_reads_carry_unknown)
{
    ClockHookScope hook(&ClockWithHoles);
    {
        DamageScope scope(DamagePath::Block);
        BOOST_CHECK_EQUAL(ClockSince(100, 110).Value(), 30);
        BOOST_CHECK_EQUAL(ClockDeadlineHeight(1000, 1008, 5000).Value(), 1336u);   // searched: 3h - 3000 >= 1008
        BOOST_CHECK_EQUAL(ClockDeadlineHeight(1000, 1008, 1100).Value(), 1808u);   // estimated
        BOOST_CHECK_EQUAL(TermDeadlineHeight(1000, 2000, 0, 5000).Value(), 1334u);
        BOOST_CHECK_EQUAL(TermClockMaturity(1000, 2000).Value(), 4000u);           // clock 3000 + the 1000-block term
        BOOST_CHECK(!scope.Damaged());
    }
    g_setClockHoles = {1000};   // the start's record
    {
        DamageScope scope(DamagePath::Block);
        BOOST_CHECK(!ClockSince(1000, 1100).IsKnown());
        BOOST_CHECK(!ClockDeadlineHeight(1000, 1008, 5000).IsKnown());
        BOOST_CHECK(!TermDeadlineHeight(1000, 2000, 0, 5000).IsKnown());
        const Readout<uint64_t> rMaturity = TermClockMaturity(1000, 2000);
        BOOST_CHECK(!rMaturity.IsKnown());
        // The call sites fold it to the value the in-band -1 gave: the term alone (the start's clock counted as 0).
        BOOST_CHECK_EQUAL(rMaturity.ValueOr(2000 - 1000), 1000u);
        BOOST_CHECK(scope.Damaged());
    }
    {
        DamageScope scope(DamagePath::Block);
        BOOST_CHECK_EQUAL(ClockSince(1100, 1000).Value(), 0);                       // no read: nNow <= nStart
        BOOST_CHECK_EQUAL(TermDeadlineHeight(0, 2000, 0, 1000).Value(), 2000u);      // from the target, not the start
        BOOST_CHECK_EQUAL(TermClockMaturity(0, 2000).Value(), 2000u);                // no start: the nominal target
        BOOST_CHECK(!scope.Damaged());
    }
    g_setClockHoles = {3000};   // the search's first midpoint in [1000, 5000]; both ends are there
    {
        DamageScope scope(DamagePath::Block);
        BOOST_CHECK_MESSAGE(!ClockDeadlineHeight(1000, 1008, 5000).IsKnown(),
                            "a missing midpoint was searched past as time not yet run");
        BOOST_CHECK(scope.Damaged());
        DamageScope estimate(DamagePath::Block);
        BOOST_CHECK_EQUAL(ClockDeadlineHeight(1000, 1008, 1100).Value(), 1808u);   // no search, no read of the hole
        BOOST_CHECK(!estimate.Damaged());
    }
}

// GU1-P5-c4: the till's clock is the block start's chain clock. A missing one once the units DB has connected a block
// is damage (recorded), and no token counts on a made-up time 0: an entry removed before the real clock, still live at
// time 0, counted before.
BOOST_AUTO_TEST_CASE(gu1_p5_c4_till_never_judged_at_time_zero)
{
    LOCK(cs_main);   // the units reads assert it (ReadViewScope)
    NativeTokensScope tokens;
    const uint32_t HOUSE = 7;
    const uint256 GOLD = uint256S("a1");
    const int H = 10;
    auto fnSetup = [&](CUnitsView& u) {
        CIssuedToken t;
        t.tokenID = GOLD;
        t.nKind = ISSUED_KIND_GOLD_MG;
        u.Put(IssuedTokenKey(GOLD), t);
        CHouseCharter ch;
        CCharterToken e;
        e.nChainID = CHARTER_CHAIN_NATIVE;
        e.vchContract.assign(GOLD.begin(), GOLD.end());
        e.nAddedTime = 0;
        e.nRemoveAt = 4000;   // removed at 4000: not live at the real clock (5000), live at time 0
        ch.vToken.push_back(e);
        u.Put(HouseCharterKey(HOUSE), ch);
    };
    CHouse house;
    house.nHouseID = HOUSE;
    Coin coin;
    coin.out = CTxOut(546, CScript() << OP_TRUE);
    coin.nHeight = H;
    coin.fIssued = true;
    coin.assetID = GOLD;
    coin.nIssuedUnits = 1000;
    const COutPoint out(uint256S("c1"), 0);
    uint64_t nUnits = 0;
    std::string strWhy;
    const std::map<UnitsKey, UnitsSlot> mapNone;

    // The clock there: the entry was removed at 4000, so the token counts nothing.
    CUnitsDB dbClock(1 << 20, true, true);
    BOOST_REQUIRE(SideDBTestAccess::WriteBlock(dbClock, mapNone, mapNone, uint256S("01")));
    {
        CUnitsView units(&dbClock);
        fnSetup(units);
        CChainClock clock;
        clock.nHeight = H - 1;
        clock.nMonoTime = clock.nActiveTime = 5000;
        units.Put(ChainClockKey(), clock);
        const ReadViewScope check(&units, &units);
        DamageScope scope(DamagePath::Block);
        BOOST_CHECK(HouseTokenTillValues(house, H, {{GOLD, 1000}}) == std::vector<uint64_t>(1, 0));
        BOOST_CHECK(!HouseTokenCoinCountable(HOUSE, out, coin, H, nUnits, strWhy));
        BOOST_CHECK_EQUAL(strWhy, "-coin-token-charter");
        BOOST_CHECK(!scope.Damaged());
    }
    // Before the first block (no marker): the zero clock, as before.
    CUnitsDB dbFresh(1 << 20, true, true);
    {
        CUnitsView units(&dbFresh);
        fnSetup(units);
        const ReadViewScope check(&units, &units);
        DamageScope scope(DamagePath::Block);
        BOOST_CHECK(HouseTokenTillValues(house, H, {{GOLD, 1000}}) == std::vector<uint64_t>(1, 1000));
        BOOST_CHECK(HouseTokenCoinCountable(HOUSE, out, coin, H, nUnits, strWhy));
        BOOST_CHECK(!scope.Damaged());
    }
    // 'c' missing with the marker past genesis: damage, and the token isn't counted at time 0.
    CUnitsDB dbDamaged(1 << 20, true, true);
    BOOST_REQUIRE(SideDBTestAccess::WriteBlock(dbDamaged, mapNone, mapNone, uint256S("01")));
    {
        CUnitsView units(&dbDamaged);
        fnSetup(units);
        const ReadViewScope check(&units, &units);
        DamageScope till(DamagePath::Block);
        BOOST_CHECK_MESSAGE(HouseTokenTillValues(house, H, {{GOLD, 1000}}) == std::vector<uint64_t>(1, 0),
                            "GU1-P5-c4: the till counted a token on a made-up clock of 0");
        BOOST_CHECK(till.Damaged());
        DamageScope coinScope(DamagePath::Block);
        strWhy.clear();
        BOOST_CHECK_MESSAGE(!HouseTokenCoinCountable(HOUSE, out, coin, H, nUnits, strWhy),
                            "GU1-P5-c4: a token coin counted on a made-up clock of 0");
        BOOST_CHECK_EQUAL(strWhy, "-coin-token-charter");
        BOOST_CHECK(coinScope.Damaged());
    }
}

// TK1-7: the caps log's tranche on a missing clock record counts no clean periods (1x), as the capital count does. On a
// one-block ramp period the in-band -1 made nPeriods -1, and 1 << -1 is undefined (in practice the top multiple).
BOOST_AUTO_TEST_CASE(tk1_7_caps_log_missing_record_counts_one_times)
{
    LOCK(cs_main);   // the units reads assert it (ReadViewScope)
    ClockHookScope hook([](int nHeight) { return ClockBlocksForChecks(ReadView::SoFar, nHeight); });
    RampPeriodScope period(1);
    const Consensus::GramParams gp = Params().GetConsensus().GramAt(1);
    const uint64_t nMaxMultiple = std::max<uint64_t>(1, 10000 / std::max<uint32_t>(1, gp.nCapitalMinBps));
    CUnitsDB db(1 << 20, true, true);
    const std::map<UnitsKey, UnitsSlot> mapNone;
    BOOST_REQUIRE(SideDBTestAccess::WriteBlock(db, mapNone, mapNone, uint256S("01")));
    CUnitsView units(&db);
    for (uint32_t h = 1; h <= 10; h++)
        AdvanceChainClock(units, h, 1000000 + (int64_t)h * 600, gp);
    CHouse house;
    house.nHouseID = 9;
    house.nRegisteredHeight = 5;
    HousePartner partner;
    partner.amountPledge = 1000000;
    house.vPartner.Add(partner);
    house.vEscrowTranche.Edit().push_back(CEscrowTranche(0, 1000000, 5));
    auto fnTranches = [](const std::string& str) {
        const size_t n = str.find("tranches=");
        BOOST_REQUIRE(n != std::string::npos);
        return str.substr(n + 9, str.find(' ', n) - n - 9);
    };
    const ReadViewScope check(&units, &units);
    {
        // Control: the record there; block 10 is judged on the record of 9, the tranche (from 5) on the record of 4.
        DamageScope scope(DamagePath::Block);
        BOOST_CHECK_EQUAL(fnTranches(HouseCapsLogFields(house, 10, 0)),
                          "0:1000000:5:5:5:" + std::to_string(std::min<uint64_t>(nMaxMultiple, 1 << 5)));
        BOOST_CHECK(!scope.Damaged());
    }
    units.Erase(ClockAtKey(4));   // the tranche's start reads it: below the clock's tip (10), so a damaged DB
    {
        DamageScope scope(DamagePath::Block);
        BOOST_CHECK_EQUAL(fnTranches(HouseCapsLogFields(house, 10, 0)), "0:1000000:5:5:-1:1");
        BOOST_CHECK(scope.Damaged());
    }
}


BOOST_AUTO_TEST_CASE(readout_is_known_or_unknown)
{
    const Readout<int> k = Readout<int>::Known(7);
    BOOST_CHECK(k.IsKnown());
    BOOST_CHECK_EQUAL(k.Value(), 7);
    BOOST_CHECK_EQUAL(k.ValueOr(3), 7);
    const Readout<int> u = Readout<int>::Unknown();
    BOOST_CHECK(!u.IsKnown());
    BOOST_CHECK_EQUAL(u.ValueOr(3), 3);
}

// R7-17: a path scope keeps its damage; the enclosing scope (an RPC around a mempool check) never sees it, and a scope
// opened after it (the next template check after a sweep) starts clean. A probe passes its damage up (HR1-13).
BOOST_AUTO_TEST_CASE(path_scopes_keep_their_damage_probes_pass_it_up)
{
    DamageScope outer(DamagePath::Rpc);
    {
        DamageScope inner(DamagePath::Mempool);
        BOOST_CHECK(!DamageScope::PeekDamaged());
        DamageScope::Record("first");
        DamageScope::Record("second");
        BOOST_CHECK(DamageScope::PeekDamaged());
        BOOST_CHECK(inner.Damaged());
        BOOST_CHECK_EQUAL(inner.What(), "first");
        BOOST_CHECK_EQUAL(DamageScope::CurrentWhat(), "first");
    }
    BOOST_CHECK(!DamageScope::PeekDamaged());
    {
        DamageScope sweep(DamagePath::Sweep);
        DamageScope::Record("a pooled op's re-check");
        BOOST_CHECK(sweep.Damaged());
    }
    {
        DamageScope next(DamagePath::TemplateCheck);
        BOOST_CHECK_MESSAGE(!next.Damaged(), "R7-17: a sweep's damage reached the next template check");
    }
    {
        DamageScope probe(DamagePath::Probe);
        DamageScope::Record("a cache's fill");
        BOOST_CHECK(probe.Damaged());
    }
    BOOST_CHECK_MESSAGE(outer.Damaged(), "a probe's damage didn't reach its enclosing scope");
    BOOST_CHECK_EQUAL(outer.What(), "a cache's fill");
}

// D2RV-3: without -checkdamagescope an unconsulted scope, a record with no scope and an unscoped units read log; none
// asserts (Core builds keep assertions on).
BOOST_AUTO_TEST_CASE(unconsulted_scope_logs_without_the_check)
{
    BOOST_REQUIRE(!g_fCheckDamageScope);
    {
        DamageScope unconsulted(DamagePath::Display);
        DamageScope::Record("never consulted");
    }
    DamageScope::Record("no scope open");
    DamageScope::AssertOpen("units read");
    BOOST_CHECK(!DamageScope::PeekDamaged());
}

// ClockRecordAt's three answers (R5-19, HR1-6, R6-C): Known, NotYet past the chain clock, Unknown (recorded) for a
// missing past record, and for a missing 'c' once the units DB has connected a block.
BOOST_AUTO_TEST_CASE(clock_record_at_known_notyet_unknown)
{
    const Consensus::GramParams gp = Params().GetConsensus().GramAt(1);
    CUnitsView units(nullptr);
    {
        DamageScope scope(DamagePath::Block);
        const ClockRecordRead r = ClockRecordAt(units, 3);   // no clock, no DB: before the first block
        BOOST_CHECK(r.state == ClockState::NotYet && !r.fHaveChainClock);
        BOOST_CHECK(ClockRecordAt(units, 0).state == ClockState::Known);
        BOOST_CHECK(!scope.Damaged());
    }
    for (uint32_t h = 1; h <= 5; h++)
        AdvanceChainClock(units, h, 1000000 + (int64_t)h * 600, gp);
    units.Erase(ClockAtKey(2));
    {
        DamageScope scope(DamagePath::Block);
        const ClockRecordRead rKnown = ClockRecordAt(units, 3);
        BOOST_CHECK(rKnown.state == ClockState::Known && rKnown.at.nMono == 1000000 + 3 * 600);
        const ClockRecordRead rAhead = ClockRecordAt(units, 9);
        BOOST_CHECK(rAhead.state == ClockState::NotYet && rAhead.fHaveChainClock && rAhead.clock.nHeight == 5);
        BOOST_CHECK(!scope.Damaged());
        BOOST_CHECK(ClockRecordAt(units, 2).state == ClockState::Unknown);
        BOOST_CHECK(scope.Damaged());
    }
    // 'c' missing: NotYet before any block (no marker) and after block 1's disconnect (the marker back on genesis, the
    // clock gone with block 1's undo), so block 1 connects again; Unknown once the marker names a block past genesis
    CUnitsDB db(1 << 20, true, true);
    const std::map<UnitsKey, UnitsSlot> mapNone;
    for (int nCase = 0; nCase < 2; nCase++) {
        if (nCase == 1)
            BOOST_REQUIRE(SideDBTestAccess::WriteBlock(db, mapNone, mapNone, Params().GenesisBlock().GetHash()));
        CUnitsView atGenesis(&db);
        DamageScope scope(DamagePath::Block);
        BOOST_CHECK(ClockRecordAt(atGenesis, 1).state == ClockState::NotYet);
        AdvanceChainClock(atGenesis, 1, 1000000, gp);
        BOOST_CHECK_MESSAGE(!scope.Damaged(), (nCase ? "block 1 over a genesis marker" : "block 1 on a fresh DB")
                                                  << " read as damage");
    }
    BOOST_REQUIRE(SideDBTestAccess::WriteBlock(db, mapNone, mapNone, uint256S("01")));
    {
        CUnitsView connected(&db);
        DamageScope scope(DamagePath::Block);
        BOOST_CHECK(ClockRecordAt(connected, 1).state == ClockState::Unknown);
        BOOST_CHECK(scope.Damaged());
        // AdvanceChainClock over the missing 'c' records it too (the block path's write-phase check stops on it)
        DamageScope advance(DamagePath::Block);
        AdvanceChainClock(connected, 2, 1000000, gp);
        BOOST_CHECK(advance.Damaged());
    }
}

// D2RV-6: the Rpc path's three outcomes in CRPCTable::execute.
BOOST_AUTO_TEST_CASE(rpc_path_outcomes)
{
    BOOST_REQUIRE(tableRPC.appendCommand("damagetestrpc", &vDamageTestCommand));
    if (RPCIsInWarmup(nullptr))
        SetRPCWarmupFinished();
    auto fnCall = [](const std::string& strMode) {
        JSONRPCRequest request;
        request.strMethod = "damagetestrpc";
        request.params = UniValue(UniValue::VARR);
        request.params.push_back(strMode);
        return tableRPC.execute(request);
    };
    BOOST_CHECK_EQUAL(fnCall("clean").get_str(), "result");
    // Returned with no commit after a damaged read: an error, not the result
    try {
        fnCall("damaged");
        BOOST_ERROR("D2RV-6: a damaged read without a commit returned its result");
    } catch (const UniValue& e) {
        BOOST_CHECK_EQUAL(RpcErrorCode(e), RPC_DATABASE_ERROR);
        BOOST_CHECK(find_value(e, "message").get_str().find("restart with -reindex") != std::string::npos);
    }
    // The handler threw: its own error stands
    try {
        fnCall("throws");
        BOOST_ERROR("the throwing handler returned");
    } catch (const UniValue& e) {
        BOOST_CHECK_EQUAL(RpcErrorCode(e), RPC_WALLET_ERROR);
    }
    // After a commit: the result, with the node's warning set (a send that went through is never retried)
    BOOST_CHECK_EQUAL(fnCall("committed").get_str(), "result");
    BOOST_CHECK(GetWarnings("statusbar").find("Damaged database record") != std::string::npos);
    SetMiscWarning("");
}

BOOST_AUTO_TEST_SUITE_END()

namespace {

struct DamageChainSetup : public TestChain100Setup {
    sidechain_test::RegtestFamilyScope family;
    sidechain_test::SideDBScope sideDBs;   // block connects write the side DBs (TestingSetup makes none)
    CBasicKeyStore keystore;
    CKey keyFund;
    CScript scriptFund;
    std::map<COutPoint, CTxOut> mapOwned;
    uint32_t nNext = 0;

    DamageChainSetup()
    {
        keyFund.MakeNewKey(true);
        keystore.AddKey(keyFund);
        scriptFund = GetScriptForDestination(keyFund.GetPubKey().GetID());
        for (int i = 0; i < 3; i++)
            BOOST_REQUIRE(Connect(Build()));
    }
    ~DamageChainSetup() { ClearTestShutdownRequest(); }   // a damage abort asks for shutdown

    /** An empty-coinbase BMM block on the tip, with the pool's txs the template takes. cs_main not held. */
    std::shared_ptr<const CBlock> Build()
    {
        CBlock block;
        std::string strError;
        BOOST_REQUIRE_MESSAGE(BlockAssembler(Params()).GenerateBMMBlock(block, strError, nullptr,
            std::vector<CMutableTransaction>(), uint256(), CScript() << OP_TRUE), strError);
        {
            LOCK(cs_main);
            block.nTime = chainActive.Tip()->GetMedianTimePast() + 1;
        }
        block.hashMerkleRoot = BlockMerkleRoot(block);
        return std::make_shared<const CBlock>(block);
    }
    /** Process it; true if it became the tip. */
    bool Connect(const std::shared_ptr<const CBlock>& pblock)
    {
        sidechain_test::ProcessBlockWithoutMainchain(pblock);
        LOCK(cs_main);
        return chainActive.Tip()->GetBlockHash() == pblock->GetHash();
    }
    uint256 TipHash()
    {
        LOCK(cs_main);
        return chainActive.Tip()->GetBlockHash();
    }
    uint256 SideMarker()
    {
        uint256 hash;
        BOOST_REQUIRE(GetSharedSideDBMarker(*psidedbroot, hash));
        return hash;
    }
    /** The node aborted on the block: not connected, never marked invalid, the side DBs' marker still on the parent. */
    void CheckAbortedOn(const std::shared_ptr<const CBlock>& pblock, const uint256& hashParent, const std::string& strCase)
    {
        LOCK(cs_main);
        BOOST_CHECK_MESSAGE(chainActive.Tip()->GetBlockHash() == hashParent, strCase + ": the block connected");
        BOOST_CHECK_MESSAGE(SideMarker() == hashParent, strCase + ": the side DBs' marker moved off the parent");
        const auto it = mapBlockIndex.find(pblock->GetHash());
        BOOST_REQUIRE(it != mapBlockIndex.end());
        BOOST_CHECK_MESSAGE(!(it->second->nStatus & BLOCK_FAILED_MASK), strCase + ": the block was marked invalid");
        BOOST_CHECK_MESSAGE(GetWarnings("statusbar").find("Damaged database record") != std::string::npos,
                            strCase + ": no damage abort");
    }
    /** After the damage is gone: the stored block connects (processed again: the test's L1-free connect). */
    void CheckConnectsAfter(const std::shared_ptr<const CBlock>& pblock, const std::string& strCase)
    {
        ClearTestShutdownRequest();
        SetMiscWarning("");
        BOOST_CHECK_MESSAGE(Connect(pblock), strCase + ": the block didn't connect once the damage was gone");
    }
    CTransactionRef FundedSpend()
    {
        const COutPoint o(uint256S(strprintf("%x", 0xda4a0000 + ++nNext)), 0);
        {
            LOCK(cs_main);
            pcoinsTip->AddCoin(o, Coin(CTxOut(COIN, scriptFund), 1, false, false, false, uint256()), false);
        }
        CMutableTransaction mtx;
        mtx.vin.push_back(CTxIn(o));
        mtx.vout.push_back(CTxOut(COIN - 100000, scriptFund));
        BOOST_REQUIRE(SignSignature(keystore, scriptFund, mtx, 0, COIN, SIGHASH_ALL));
        return MakeTransactionRef(mtx);
    }
};

/** A view whose head blocks say a flush was cut between parent and tip (ReplayBlocks rolls the tip forward), and that
 *  counts flushes. */
class InterruptedFlushView : public CCoinsViewBacked
{
public:
    InterruptedFlushView(CCoinsView* base, const uint256& hashNew, const uint256& hashOld)
        : CCoinsViewBacked(base), vHeads{hashNew, hashOld} {}
    std::vector<uint256> GetHeadBlocks() const override { return vHeads; }
    bool BatchWrite(CCoinsMap& mapCoins, const uint256& hashBlock) override
    {
        nFlushes++;
        mapCoins.clear();
        return true;
    }
    int nFlushes = 0;

private:
    std::vector<uint256> vHeads;
};

} // namespace

BOOST_FIXTURE_TEST_SUITE(damage_chain_tests, DamageChainSetup)

// RVD-1, check (1): a damaged read in the per-tx loop, whatever its fallback concluded, aborts before the undo write.
BOOST_AUTO_TEST_CASE(rvd1_per_tx_damage_aborts_with_the_marker_on_the_parent)
{
    const uint256 hashParent = TipHash();
    const std::shared_ptr<const CBlock> pblock = Build();
    {
        DamagePointScope point("connect-pertx");
        Connect(pblock);
        CheckAbortedOn(pblock, hashParent, "RVD-1 per-tx");
    }
    CheckConnectsAfter(pblock, "RVD-1 per-tx");
}

// RVD-1, check (2): a damaged read in the write phase (after the per-tx check) aborts before the side-DB commit.
BOOST_AUTO_TEST_CASE(rvd1_write_phase_point_aborts_before_the_side_commit)
{
    const uint256 hashParent = TipHash();
    const std::shared_ptr<const CBlock> pblock = Build();
    {
        DamagePointScope point("connect-writephase");
        Connect(pblock);
        CheckAbortedOn(pblock, hashParent, "RVD-1 write phase");
    }
    CheckConnectsAfter(pblock, "RVD-1 write phase");
}

// RVD-1 on a real damaged record (R5-19): the chain clock 'c' missing past block 1. AdvanceChainClock reads it
// in the write phase; the check before the side-DB commit stops the block, so nothing of it is committed.
BOOST_AUTO_TEST_CASE(rvd1_write_phase_damage_aborts_before_the_side_commit)
{
    const uint256 hashParent = TipHash();
    const std::shared_ptr<const CBlock> pblock = Build();
    UnitsSlot clock;
    {
        LOCK(cs_main);
        clock = ReadUnitsRecord(ChainClockKey());
        BOOST_REQUIRE(clock);
        BOOST_REQUIRE(SideDBTestAccess::Erase(*punitsdb, ChainClockKey()));
    }
    Connect(pblock);
    CheckAbortedOn(pblock, hashParent, "R5-19 'c' missing");
    {
        LOCK(cs_main);
        BOOST_REQUIRE(SideDBTestAccess::Write(*punitsdb, ChainClockKey(), *clock));
    }
    CheckConnectsAfter(pblock, "R5-19 'c' missing");
}

// R5-19's marker half (security's D1 review): the units marker that doesn't decode, with 'c' missing. Before step 3 the
// marker read as "no block yet", so the missing clock read as the zero clock and the block connected on a restarted
// clock; now the marker read is damage and the node aborts with the side marker on the parent.
BOOST_AUTO_TEST_CASE(r5_19_units_marker_undecodable_c_missing_aborts)
{
    const uint256 hashParent = TipHash();
    const std::shared_ptr<const CBlock> pblock = Build();
    UnitsSlot clock;
    std::string strMarker;
    {
        LOCK(cs_main);
        clock = ReadUnitsRecord(ChainClockKey());
        BOOST_REQUIRE(clock);
        BOOST_REQUIRE(punitsdb->ReadSerialized("Z", strMarker));
        BOOST_REQUIRE(SideDBTestAccess::Erase(*punitsdb, ChainClockKey()));
        CDBBatch batch(*punitsdb);
        batch.WriteSerialized("Z", std::string("\x01", 1));
        BOOST_REQUIRE(SideDBTestAccess::WriteBatch(*punitsdb, batch));
    }
    Connect(pblock);
    CheckAbortedOn(pblock, hashParent, "R5-19 units marker undecodable, 'c' missing");
    {
        LOCK(cs_main);
        BOOST_REQUIRE(SideDBTestAccess::Write(*punitsdb, ChainClockKey(), *clock));
        CDBBatch batch(*punitsdb);
        batch.WriteSerialized("Z", strMarker);
        BOOST_REQUIRE(SideDBTestAccess::WriteBatch(*punitsdb, batch));
    }
    CheckConnectsAfter(pblock, "R5-19 units marker undecodable, 'c' missing");
}

// RVD-3 (Disconnect): a damaged read before a block's side-DB restore aborts; nothing is restored or flushed.
BOOST_AUTO_TEST_CASE(disconnect_aborts_before_the_restore_and_the_flush)
{
    LOCK(cs_main);
    CBlockIndex* pindexTip = chainActive.Tip();
    const uint256 hashTip = pindexTip->GetBlockHash();
    {
        DamagePointScope point("disconnect");
        CValidationState state;
        BOOST_CHECK(!InvalidateBlock(state, Params(), pindexTip));
        BOOST_CHECK(IsDamageAbort(state));
        BOOST_CHECK_MESSAGE(chainActive.Tip() == pindexTip, "the tip was disconnected over a damaged read");
        BOOST_CHECK_MESSAGE(SideMarker() == hashTip, "the side DBs were restored over a damaged read");
        BOOST_CHECK_MESSAGE(pcoinsTip->GetBestBlock() == hashTip, "the coins were flushed over a damaged read");
    }
    ResetBlockFailureFlags(pindexTip);
    SetMiscWarning("");
}

// RVD-3 (Replay): a damaged read while rolling forward refuses the start before the flush, and says so (pfDamaged).
BOOST_AUTO_TEST_CASE(replay_refuses_before_the_flush)
{
    uint256 hashTip, hashParent;
    {
        LOCK(cs_main);
        hashTip = chainActive.Tip()->GetBlockHash();
        hashParent = chainActive.Tip()->pprev->GetBlockHash();
    }
    InterruptedFlushView view(pcoinsTip.get(), hashTip, hashParent);
    bool fDamaged = false;
    {
        DamagePointScope point("replay");
        BOOST_CHECK(!ReplayBlocks(Params(), &view, &fDamaged));
    }
    BOOST_CHECK(fDamaged);
    BOOST_CHECK_EQUAL(view.nFlushes, 0);
    // Control: the same replay without damage flushes
    fDamaged = true;
    BOOST_CHECK(ReplayBlocks(Params(), &view, &fDamaged));
    BOOST_CHECK(!fDamaged);
    BOOST_CHECK_EQUAL(view.nFlushes, 1);
}

// The mempool refuses at score 0, never inserting; S1X-12: the block assembler skips the package, no abort, no eviction.
BOOST_AUTO_TEST_CASE(mempool_refuses_and_miner_skips_on_damage)
{
    const CTransactionRef ptx = FundedSpend();
    {
        LOCK(cs_main);
        DamagePointScope point("mempool");
        CValidationState state;
        bool fMissing = false;
        BOOST_CHECK(!AcceptToMemoryPool(mempool, state, ptx, &fMissing, nullptr, false, 0));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-clock-record-missing");
        int nDoS = -1;
        BOOST_CHECK(state.IsInvalid(nDoS) && nDoS == 0);
        BOOST_CHECK(!mempool.exists(ptx->GetHash()));
    }
    {
        LOCK(cs_main);
        CValidationState state;
        bool fMissing = false;
        BOOST_REQUIRE_MESSAGE(AcceptToMemoryPool(mempool, state, ptx, &fMissing, nullptr, false, 0),
                              FormatStateMessage(state));
    }
    {
        DamagePointScope point("miner");
        const std::shared_ptr<const CBlock> pblock = Build();
        BOOST_CHECK_MESSAGE(pblock->vtx.size() == 1, "S1X-12: a package checked over a damaged read went in the block");
        BOOST_CHECK(Connect(pblock));
        LOCK(cs_main);
        BOOST_CHECK_MESSAGE(mempool.exists(ptx->GetHash()), "S1X-12: the skipped package was evicted");
    }
    const std::shared_ptr<const CBlock> pblock = Build();
    BOOST_CHECK_EQUAL(pblock->vtx.size(), 2u);
    BOOST_CHECK(Connect(pblock));
}

// HR1-13: an admission snapshot computed over a damaged read is never cached. Before: the refusal stuck at this tip after
// the record was back. The damaged record: the clock record HouseRateMaxAtForChecks dates the failure window by (HR1-6:
// no fallback to the tip's clock).
/** A bonded solo house failing at the tip (no cure since the tip), one partner with one 10-coin pledge coin, and its rate
 *  record, for the admission snapshot cases. The real window read (no rate override) while the scope lives. cs_main
 *  held. */
struct FailingHouseScope {
    const uint64_t nOverride = g_nHouseRateTestOverride;
    CHouse h;
    COutPoint outPledge;
    explicit FailingHouseScope(uint32_t nHouseID, const std::string& strClass)
    {
        CKey keyPartner;
        keyPartner.MakeNewKey(true);
        const CPubKey pubPartner = keyPartner.GetPubKey();
        const std::vector<unsigned char> vchPartner(pubPartner.begin(), pubPartner.end());
        h.nHouseID = nHouseID;
        h.houseID = Hash(strClass.begin(), strClass.end());
        h.nTier = HOUSE_TIER_BONDED_SOLO;
        h.nThresholdM = 1;
        h.strClassID = strClass;
        h.nDenomMgGold = 1000;
        h.vchRedemptionDestPK = vchPartner;
        h.status = HOUSE_STATUS_OPEN;
        h.nRegisteredHeight = 1;
        h.nLastAttestHeight = 1;
        h.nNoCureHeight = (uint32_t)chainActive.Height();
        h.nMintedUnits = 1000000;
        HousePartner p;
        p.vchPubKey = vchPartner;
        p.status = HOUSE_PARTNER_ACTIVE;
        outPledge = COutPoint(Hash(strClass.begin(), strClass.end()), 7);
        Coin coin(CTxOut(10 * COIN, HouseEscrowScript(h.houseID)), 1, false, false, false, uint256());
        coin.SetHouseEscrow(h.nHouseID);
        pcoinsTip->AddCoin(outPledge, std::move(coin), false);
        p.vOutPledge.push_back(outPledge);
        p.amountPledge = 10 * COIN;
        h.vEscrowTranche.Edit().emplace_back(0u, 10 * COIN, 1u);
        h.vPartner.Add(p);
        BOOST_REQUIRE(SideDBTestAccess::WriteHouse(*phousetree, h));
        g_nHouseRateTestOverride = 0;   // the real window read, which dates the window by a clock record
        CHouseRate rate;
        rate.nBid = rate.nAsk = rate.nPrevBid = rate.nPrevAsk = 1000;
        rate.nPostHeight = 1;
        BOOST_REQUIRE(SideDBTestAccess::Write(*punitsdb, HouseRateKey(h.nHouseID), UnitsRecordBytes(rate)));
    }
    ~FailingHouseScope() { g_nHouseRateTestOverride = nOverride; }
};

BOOST_AUTO_TEST_CASE(hr1_13_damaged_admission_snapshot_is_not_cached)
{
    LOCK(cs_main);
    FailingHouseScope house(113, "hr113house");
    const CHouse& h = house.h;
    const int nSpend = chainActive.Height() + 1;
    const uint32_t nE = HouseInsolventSince(h, nSpend);
    const UnitsKey keyClock = ClockAtKey((uint32_t)((nE ? (int)nE : nSpend) - 1));
    const UnitsSlot at = ReadUnitsRecord(keyClock);
    BOOST_REQUIRE(at);
    BOOST_REQUIRE(SideDBTestAccess::Erase(*punitsdb, keyClock));
    {
        CHouse hRead;
        BOOST_REQUIRE(phousetree->GetHouse(h.nHouseID, hRead));
        DamageScope mempoolScope(DamagePath::Mempool);
        BOOST_CHECK(!MaterializeInsolvency(hRead, nSpend, TipCoin, OpPath::ATMP));
        BOOST_CHECK_MESSAGE(mempoolScope.Damaged(), "HR1-6: the window was dated by another clock than its record's");
    }
    BOOST_REQUIRE(SideDBTestAccess::Write(*punitsdb, keyClock, *at));
    {
        CHouse hRead;
        BOOST_REQUIRE(phousetree->GetHouse(h.nHouseID, hRead));
        DamageScope mempoolScope(DamagePath::Mempool);
        BOOST_CHECK_MESSAGE(MaterializeInsolvency(hRead, nSpend, TipCoin, OpPath::ATMP),
                            "HR1-13: the refusal computed over the damaged record was cached");
        BOOST_CHECK(!mempoolScope.Damaged());
    }
}

// FR-1 DAMAGED step 3, one damaged record per side DB on the block path (CR2-28's same root): each DB's own marker
// overwritten with bytes that don't decode. Before step 3 it read as no marker ("bootstrap") and the block connected
// over it; now the read records the damage, and the node aborts with the shared marker on the parent. Once the record
// is back the block connects. (A damaged record in the mempool scope refuses at DoS 0: mempool_refuses_and_miner_skips_
// on_damage; each DB's reads recording their damage: damage_record_tests.)
BOOST_AUTO_TEST_CASE(cr2_28_each_side_db_damaged_record_aborts_the_block)
{
    const std::string strJunk("\x01", 1);
    struct Db {
        const char* pszName;
        CDBWrapper* pdb;
        std::string strKey;   // the marker's key, raw relative to the DB
    };
    const std::vector<Db> vDb = {
        {"house", phousetree.get(), "Z"},
        {"bill", pbilltree.get(), "Z"},
        {"pool", ppooltree.get(), "Z"},
        {"units", punitsdb.get(), "Z"},
        {"sidechain", psidechaintree.get(), "Z"},
    };
    for (const Db& db : vDb) {
        const uint256 hashParent = TipHash();
        const std::shared_ptr<const CBlock> pblock = Build();
        std::string strValue;
        BOOST_REQUIRE_MESSAGE(db.pdb->ReadSerialized(db.strKey, strValue), db.pszName);
        {
            CDBBatch batch(*db.pdb);
            batch.WriteSerialized(db.strKey, strJunk);
            BOOST_REQUIRE(SideDBTestAccess::WriteBatch(*db.pdb, batch));
        }
        Connect(pblock);
        CheckAbortedOn(pblock, hashParent, std::string("a damaged ") + db.pszName + " record");
        {
            CDBBatch batch(*db.pdb);
            batch.WriteSerialized(db.strKey, strValue);
            BOOST_REQUIRE(SideDBTestAccess::WriteBatch(*db.pdb, batch));
        }
        CheckConnectsAfter(pblock, std::string("a damaged ") + db.pszName + " record");
    }
}

// D2RV-3: a reorg over a shared side-DB marker that doesn't decode aborts with the -reindex text (before: DisconnectBlock
// read it as "marker elsewhere" and skipped the side undo, or failed with DISCONNECT_FAILED's plain error). The tip
// stays, nothing is restored or flushed.
BOOST_AUTO_TEST_CASE(d2rv_3_reorg_over_a_damaged_shared_marker_aborts)
{
    LOCK(cs_main);
    CBlockIndex* pindexTip = chainActive.Tip();
    const uint256 hashTip = pindexTip->GetBlockHash();
    {
        CDBBatch batch(*psidedbroot);
        batch.WriteSerialized(SideDBMarkerKey(), std::string("\x01", 1));
        BOOST_REQUIRE(SideDBTestAccess::WriteBatch(*psidedbroot, batch));
    }
    CValidationState state;
    BOOST_CHECK(!InvalidateBlock(state, Params(), pindexTip));
    BOOST_CHECK(IsDamageAbort(state));
    BOOST_CHECK(GetWarnings("statusbar").find("-reindex") != std::string::npos);
    BOOST_CHECK(chainActive.Tip() == pindexTip);
    BOOST_CHECK(pcoinsTip->GetBestBlock() == hashTip);
    BOOST_REQUIRE(WriteSharedSideDBMarker(*psidedbroot, hashTip));
    ResetBlockFailureFlags(pindexTip);
    SetMiscWarning("");
}

// D2RV-4: a disconnect over a last-bundle pointer that doesn't decode commits no restore: the side marker stays on the
// tip (before: the pointer read as no bundle, and the restore went ahead).
BOOST_AUTO_TEST_CASE(d2rv_4_disconnect_over_a_damaged_bundle_pointer_restores_nothing)
{
    LOCK(cs_main);
    CBlockIndex* pindexTip = chainActive.Tip();
    const uint256 hashTip = pindexTip->GetBlockHash();
    std::string strPointer;
    const bool fHadPointer = psidechaintree->ReadSerialized("w", strPointer);
    {
        CDBBatch batch(*psidechaintree);
        batch.WriteSerialized("w", std::string("\x01", 1));
        BOOST_REQUIRE(SideDBTestAccess::WriteBatch(*psidechaintree, batch));
    }
    CValidationState state;
    BOOST_CHECK(!InvalidateBlock(state, Params(), pindexTip));
    BOOST_CHECK(IsDamageAbort(state));
    BOOST_CHECK(chainActive.Tip() == pindexTip);
    BOOST_CHECK_MESSAGE(SideMarker() == hashTip, "the side DBs were restored over a damaged bundle pointer");
    {
        CDBBatch batch(*psidechaintree);
        if (fHadPointer)
            batch.WriteSerialized("w", strPointer);
        else
            batch.EraseSerialized("w");
        BOOST_REQUIRE(SideDBTestAccess::WriteBatch(*psidechaintree, batch));
    }
    ResetBlockFailureFlags(pindexTip);
    SetMiscWarning("");
}

// D2RV-5: a crash replay of a block that registered a house, with the house's hash index entry absent, refuses the start
// before the flush (before: the lookup read as id 0, and AddCoins tagged the escrow coin 0, which anyone can spend). The
// replay rolls the tip forward again (the side DBs already hold it, as after a cut flush). With the entry there, the same
// replay flushes.
BOOST_AUTO_TEST_CASE(d2rv_5_crash_replay_over_an_absent_house_entry_refuses)
{
    CKey keyPartner, keyRedeem;
    keyPartner.MakeNewKey(true);
    keyRedeem.MakeNewKey(true);
    const CPubKey pubRedeem = keyRedeem.GetPubKey(), pubPartner = keyPartner.GetPubKey();
    HouseRegister reg;
    reg.nTier = HOUSE_TIER_BONDED_SOLO;
    reg.nThresholdM = 1;
    reg.strClassID = "d2rv5";
    reg.nDenomMgGold = 1000;
    reg.vchRedemptionDestPK.assign(pubRedeem.begin(), pubRedeem.end());
    reg.vPartnerPubKey.emplace_back(pubPartner.begin(), pubPartner.end());
    reg.vPledgeAmount.push_back(HOUSE_MIN_PLEDGE);
    std::vector<unsigned char> vchSig;
    BOOST_REQUIRE(keyPartner.Sign(HouseRegisterSigHash(HouseDeclarationDigest(reg), 0, HOUSE_MIN_PLEDGE), vchSig));
    reg.vPartnerSig.push_back(vchSig);
    const uint256 houseID = HouseIDFromDeclaration(reg, 0);
    const CAmount nIn = HOUSE_MIN_PLEDGE + COIN;
    const COutPoint o(uint256S("d2a5"), 0);
    {
        LOCK(cs_main);
        pcoinsTip->AddCoin(o, Coin(CTxOut(nIn, scriptFund), 1, false, false, false, uint256()), false);
    }
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << reg;
    CMutableTransaction mtx;
    mtx.nVersion = TRANSACTION_HOUSE_VERSION;
    mtx.nHouseOp = HOUSE_OP_REGISTER;
    mtx.vchHousePayload.assign(ss.begin(), ss.end());
    mtx.vin.push_back(CTxIn(o));
    mtx.vout.push_back(CTxOut(HOUSE_MIN_PLEDGE, HouseEscrowScript(houseID)));
    mtx.vout.push_back(CTxOut(nIn - HOUSE_MIN_PLEDGE - COIN / 100, scriptFund));
    BOOST_REQUIRE(SignSignature(keystore, scriptFund, mtx, 0, nIn, SIGHASH_ALL));
    {
        LOCK(cs_main);
        CValidationState state;
        bool fMissing = false;
        BOOST_REQUIRE_MESSAGE(AcceptToMemoryPool(mempool, state, MakeTransactionRef(mtx), &fMissing, nullptr, false, 0),
                              FormatStateMessage(state));
    }
    const uint256 hashParent = TipHash();
    const std::shared_ptr<const CBlock> pblock = Build();
    BOOST_REQUIRE_EQUAL(pblock->vtx.size(), 2U);
    BOOST_REQUIRE(Connect(pblock));
    uint32_t nID = 0;
    BOOST_REQUIRE(phousetree->GetHouseIDByHash(houseID, nID));
    BOOST_REQUIRE(SideDBTestAccess::Erase(*phousetree, std::make_pair('E', houseID)));
    InterruptedFlushView view(pcoinsTip.get(), pblock->GetHash(), hashParent);
    bool fDamaged = false;
    BOOST_CHECK(!ReplayBlocks(Params(), &view, &fDamaged));
    BOOST_CHECK(fDamaged);
    BOOST_CHECK_EQUAL(view.nFlushes, 0);
    // The entry back: the replay tags the escrow coin with the house's id and flushes
    BOOST_REQUIRE(SideDBTestAccess::Write(*phousetree, std::make_pair('E', houseID), nID));
    fDamaged = true;
    BOOST_CHECK(ReplayBlocks(Params(), &view, &fDamaged));
    BOOST_CHECK(!fDamaged);
    BOOST_CHECK_EQUAL(view.nFlushes, 1);
}

// HR2-14: the admission snapshot cache keys cover the resolver and the record. A sweep at the same tip and HouseDB
// generation as ATMP reads coins through its own view, so it gets its own entry (before: ATMP's, made from ATMP's
// coins); a caller that edited the record gets one made from its record (before: the stored record's).
BOOST_AUTO_TEST_CASE(hr2_14_resolvers_and_records_get_their_own_admission_entries)
{
    LOCK(cs_main);
    FailingHouseScope house(214, "hr214house");
    const int nSpend = chainActive.Height() + 1;
    const COutPoint outPledge = house.outPledge;
    const auto fnSpent = [&](const COutPoint& out, Coin& coin) { return out != outPledge && TipCoin(out, coin); };
    auto fnRun = [&](DamagePath path, const std::function<bool(const COutPoint&, Coin&)>& fnGetCoin,
                     const std::function<void(CHouse&)>& fnEdit) {
        CHouse hRead;
        BOOST_REQUIRE(phousetree->GetHouse(house.h.nHouseID, hRead));
        if (fnEdit)
            fnEdit(hRead);
        DamageScope scope(path);
        BOOST_REQUIRE(MaterializeInsolvency(hRead, nSpend, fnGetCoin, OpPath::ATMP));
        BOOST_REQUIRE(!scope.Damaged());
        return hRead;
    };
    BOOST_CHECK_EQUAL(fnRun(DamagePath::Mempool, TipCoin, nullptr).amountInsolventPot, 10 * COIN);
    BOOST_CHECK_MESSAGE(fnRun(DamagePath::Sweep, fnSpent, nullptr).amountInsolventPot == 0,
                        "the sweep's snapshot came from ATMP's entry (its coin view)");
    BOOST_CHECK_EQUAL(fnRun(DamagePath::Mempool, TipCoin, nullptr).amountInsolventPot, 10 * COIN);   // ATMP's kept
    const CHouse hEdited = fnRun(DamagePath::Mempool, TipCoin, [](CHouse& h) { h.nMintedUnits = 2000000; });
    BOOST_CHECK_MESSAGE(hEdited.nInsolventUnits == 2000000, "the edited record's snapshot came from the stored record's");
    BOOST_CHECK_EQUAL(fnRun(DamagePath::Mempool, TipCoin, nullptr).nInsolventUnits, 1000000U);
}

BOOST_AUTO_TEST_SUITE_END()
