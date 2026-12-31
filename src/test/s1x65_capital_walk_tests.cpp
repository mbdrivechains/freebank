// Copyright (c) 2026 The FreeBank developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// S1X-65 (run 7 #2; security 11-29; D-2026-11-29-1): HouseCapitalForChecks now makes one pass over the escrow tranches
// and shares its clock reads (the clock at nHeight once, each distinct clean height once). That must not change a single
// result. This test keeps the v1.2.8 walk (partners x tranches, ClockSince per counted tranche) as a reference and
// compares the two over randomised houses on a real clock: out-of-range partner indices, tail partners, tranches over the
// pledge, start heights past the check height, protests and suspensions, and missing clock records (the -1 path and
// the damage the read records).

#include <chainparams.h>
#include <consensus/tx_verify.h>
#include <house.h>
#include <houserate.h>
#include <issued.h>
#include <random.h>
#include <script/standard.h>
#include <test/sidechain_test_util.h>
#include <test/damage_watch.h>
#include <test/test_bitcoin.h>
#include <validation.h>

#include <algorithm>
#include <limits>

#include <boost/test/unit_test.hpp>
#include <test/sidedb_test_access.h>

namespace {

struct RealCapitalScope {
    std::function<void(const CHouse&, int, CHouseCapital&)> fnCap;
    uint64_t nRate;
    bool fClock;
    bool fParamsClock;
    RealCapitalScope() : fnCap(g_fnCapitalForChecksTestOverride), nRate(g_nHouseRateTestOverride),
                         fClock(g_fClockIsHeightForTests), fParamsClock(Params().GetConsensus().fClockIsHeight)
    {
        g_fnCapitalForChecksTestOverride = nullptr;
        g_nHouseRateTestOverride = 0;
        g_fClockIsHeightForTests = false;
        UpdateClockIsHeight(false);
    }
    ~RealCapitalScope()
    {
        g_fnCapitalForChecksTestOverride = fnCap;
        g_nHouseRateTestOverride = nRate;
        g_fClockIsHeightForTests = fClock;
        UpdateClockIsHeight(fParamsClock);
    }
};

struct CapitalWalkSetup : public TestChain100Setup {
    sidechain_test::RegtestFamilyScope family;
    sidechain_test::SideDBScope sideDBs;
};

uint64_t RefSatsToMgAt(CAmount nSats, uint64_t nSatsPerGram)
{
    if (nSats <= 0 || nSatsPerGram == 0)
        return 0;
    const unsigned __int128 n = (unsigned __int128)(uint64_t)nSats * 1000 / nSatsPerGram;
    return n > (unsigned __int128)MAX_MONEY ? (uint64_t)MAX_MONEY : (uint64_t)n;
}

/** HouseCapitalForChecks as v1.2.8 shipped it (issued_connect.cpp at 619ba73b), the test override aside. */
bool RefCapital(const CHouse& house, int nHeight, CAmount amountTillSats, CHouseCapital& cap)
{
    cap = CHouseCapital();
    const Consensus::GramParams& gp = Params().GetConsensus().GramAt(nHeight);
    const uint64_t nMaxMultiple = std::max<uint64_t>(1, 10000 / std::max<uint32_t>(1, gp.nCapitalMinBps));
    uint64_t nBidMax = 0, nAskMax = 0;
    if (!HouseRateMaxForChecks(ReadView::SoFar, house.nHouseID, nHeight, 30, nBidMax, nAskMax) || nAskMax == 0)
        return false;
    cap.nEscrowMg = RefSatsToMgAt(house.ActiveEscrow(), nAskMax);
    cap.nTillMg = RefSatsToMgAt(amountTillSats, nAskMax);
    unsigned __int128 nCapacity = 0;
    auto fnAdd = [&](CAmount amount, uint32_t nStart) {
        if (amount <= 0)
            return;
        const uint32_t nClean = std::max({nStart, house.nProtestHeight, house.nDeferEndedHeight});
        // v1.2.8's in-band -1 for a missing record (-1 / the period is 0 on these values)
        const int64_t nSince = ClockSince(nClean, nHeight).ValueOr(CLOCK_IF_UNKNOWN);
        const int64_t nPeriods = gp.nRampPeriodBlocks ? nSince / (int64_t)gp.nRampPeriodBlocks : 63;
        const uint64_t m = nPeriods >= 16 ? nMaxMultiple : std::min<uint64_t>(nMaxMultiple, (uint64_t)1 << nPeriods);
        nCapacity += (unsigned __int128)RefSatsToMgAt(amount, nAskMax) * m;
    };
    for (uint32_t i = 0; i < house.vPartner.size(); i++) {
        const HousePartner& p = house.vPartner[i];
        if (p.status != HOUSE_PARTNER_ACTIVE)
            continue;
        CAmount covered = 0;
        for (const CEscrowTranche& tr : house.vEscrowTranche) {
            if (tr.nPartner != i || covered + tr.amount > p.amountPledge)
                continue;
            covered += tr.amount;
            fnAdd(tr.amount, tr.nStartHeight);
        }
        fnAdd(p.amountPledge - covered, house.nRegisteredHeight);
    }
    cap.nCapacityMg = (uint64_t)std::min<unsigned __int128>(nCapacity, std::numeric_limits<uint64_t>::max());
    return true;
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(s1x65_capital_walk_tests, CapitalWalkSetup)

BOOST_AUTO_TEST_CASE(s1x65_one_pass_walk_matches_v128)
{
    LOCK(cs_main);
    RealCapitalScope real;
    // A clock long enough for several ramp periods (regtest's gram params make a period one clock block; mainnet's are
    // 25,920): one record per height, 600 s apart, with a few deliberate gaps (a damaged units DB: the -1 path).
    const Consensus::GramParams& gp0 = Params().GetConsensus().GramAt(1);
    const uint32_t nPeriod = std::max<uint32_t>(1, gp0.nRampPeriodBlocks);
    const uint32_t N = std::min<uint32_t>(4 * nPeriod + 500, 120000);
    static const int64_t BASE = 300 * 86400;
    const int nHeight = (int)N + 1;
    const Consensus::GramParams& gp = Params().GetConsensus().GramAt(nHeight);
    const std::vector<uint32_t> vGap = {N / 3, N / 3 + 1, (2 * N) / 3};
    static const uint32_t HOUSES[] = {971, 972, 973};
    {
        CUnitsView v(punitsdb.get());
        for (uint32_t h = 1; h <= N; h++) {
            if (std::find(vGap.begin(), vGap.end(), h) != vGap.end())
                continue;
            CClockAt at;
            at.nActive = at.nMono = BASE + (int64_t)h * 600;
            v.Put(ClockAtKey(h), at);
        }
        CChainClock clock;
        clock.nHeight = N;
        clock.nMonoTime = clock.nActiveTime = BASE + (int64_t)N * 600;
        v.Put(ChainClockKey(), clock);
        for (uint32_t nHouse : HOUSES) {
            std::string strReject;
            BOOST_REQUIRE_MESSAGE(ApplyHouseRatePost(v, nHouse, 100000 + nHouse, 101000 + nHouse, N - 10,
                                                     BASE + (int64_t)(N - 10) * 600, gp, strReject),
                                  "setup: rate post refused: " + strReject);
        }
        std::map<UnitsKey, UnitsSlot> mapChange, mapBefore;
        v.GetChanges(mapChange, mapBefore);
        BOOST_REQUIRE(SideDBTestAccess::WriteBlock(*punitsdb, mapChange, mapBefore, chainActive.Tip()->GetBlockHash()));
    }

    FastRandomContext rng(uint256S("5165"));   // fixed seed: a failure reproduces
    auto fnHeightNear = [&](uint32_t nMax) -> uint32_t {
        switch (rng.randrange(6)) {
        case 0: return 0;
        case 1: return vGap[rng.randrange(vGap.size())];               // a missing record
        case 2: return (uint32_t)nHeight + (uint32_t)rng.randrange(5);  // at or past the check height
        case 3: return N - (uint32_t)rng.randrange(20 * nPeriod + 1);   // every multiple from 1x to the cap
        default: return 1 + (uint32_t)rng.randrange(nMax);
        }
    };
    int nCases = 0, nMissing = 0, nRefused = 0;
    for (int iter = 0; iter < 400; iter++) {
        CHouse h;
        h.nHouseID = rng.randrange(8) == 0 ? 999 : HOUSES[rng.randrange(3)];   // 999 has no rate: both must refuse
        h.nRegisteredHeight = fnHeightNear(N);
        h.nProtestHeight = rng.randrange(3) == 0 ? fnHeightNear(N) : 0;
        h.nDeferEndedHeight = rng.randrange(4) == 0 ? fnHeightNear(N) : 0;
        const size_t nPartners = 1 + rng.randrange(rng.randrange(4) == 0 ? MAX_HOUSE_PARTNERS : 6);
        for (size_t i = 0; i < nPartners; i++) {
            HousePartner p;
            p.status = rng.randrange(5) == 0 ? HOUSE_PARTNER_TAIL : HOUSE_PARTNER_ACTIVE;
            p.amountPledge = (CAmount)(rng.randrange(40) + 1) * HOUSE_MIN_PLEDGE;
            h.vPartner.Add(p);
        }
        const size_t nTranches = rng.randrange(rng.randrange(4) == 0 ? 600 : 40);
        for (size_t t = 0; t < nTranches; t++) {
            // Some indices past the partner list (the old loop never matched them); amounts that can overrun the pledge.
            const uint32_t nPartner = rng.randrange(10) == 0 ? (uint32_t)(nPartners + rng.randrange(3))
                                                             : (uint32_t)rng.randrange(nPartners);
            const CAmount amount = rng.randrange(12) == 0 ? 0 : (CAmount)(rng.randrange(8) + 1) * HOUSE_MIN_PLEDGE;
            h.vEscrowTranche.Edit().emplace_back(nPartner, amount, fnHeightNear(N));
        }
        const CAmount amountTill = rng.randrange(3) == 0 ? 0 : (CAmount)rng.randrange(50) * COIN;

        CHouseCapital capRef, capNew;
        TestDamageWatch watch;
        const bool fRef = RefCapital(h, nHeight, amountTill, capRef);
        const bool fRefMissing = watch.Seen();
        watch.Reset();
        const bool fNew = HouseCapitalForChecks(h, nHeight, amountTill, capNew);
        const bool fNewMissing = watch.Seen();
        watch.Reset();

        BOOST_CHECK_MESSAGE(fRef == fNew, strprintf("iter %d: result %d vs %d", iter, fRef, fNew));
        BOOST_CHECK_MESSAGE(fRefMissing == fNewMissing, strprintf("iter %d: missing-record flag %d vs %d", iter,
                                                                  fRefMissing, fNewMissing));
        // A missing record makes consensus discard the result (SA-H3: the flag fails the block or the mempool check), and
        // v1.2.8 shifted by -1 there on regtest's one-block ramp period (undefined): the flag and the verdict must match,
        // the capacity only when every record was there.
        if (!fRefMissing)
        BOOST_CHECK_MESSAGE(capRef.nCapacityMg == capNew.nCapacityMg,
                            strprintf("iter %d: capacity %u vs %u (%u partners, %u tranches)", iter, capRef.nCapacityMg,
                                      capNew.nCapacityMg, h.vPartner.size(), h.vEscrowTranche.size()));
        BOOST_CHECK_EQUAL(capRef.nEscrowMg, capNew.nEscrowMg);
        BOOST_CHECK_EQUAL(capRef.nTillMg, capNew.nTillMg);
        // The till-only reader (no walk) gives the same verdict and till.
        uint64_t nTillOnly = 0;
        const bool fTill = HouseTillMgForChecks(h, nHeight, amountTill, nTillOnly);
        watch.Reset();
        BOOST_CHECK_EQUAL(fTill, fRef);
        if (fRef)
            BOOST_CHECK_EQUAL(nTillOnly, capRef.nTillMg);
        nCases++;
        if (fRefMissing) nMissing++;
        if (!fRef) nRefused++;
    }
    // The randomisation must reach the edges it is there for.
    BOOST_CHECK_MESSAGE(nMissing > 10, strprintf("only %d cases read a missing clock record", nMissing));
    BOOST_CHECK_MESSAGE(nRefused > 10, strprintf("only %d cases had no rate", nRefused));
    BOOST_TEST_MESSAGE(strprintf("s1x65: %d houses compared, %d read a missing record, %d had no rate", nCases, nMissing,
                                 nRefused));
}

BOOST_AUTO_TEST_SUITE_END()

// ---------------------------------------------------------------------------------------------------------------------
// S1X-65's bound (D-2026-11-29-1; security 11-29): a TOPUP merges into the partner's newest tranche while that tranche is
// still in its first ramp period, and the payload names the tranche as it stands. The rules at CheckHouseOperation; the
// disconnect's restore is covered by the round-trip and twin-hash crash gates (-rampperiod).
// ---------------------------------------------------------------------------------------------------------------------

bool CheckHouseOperation(const CTransaction& tx, CValidationState& state, int nHeight,
                         const std::function<bool(uint32_t, CHouse&)>& fnGetHouse,
                         const std::function<bool(const uint256&)>& fnHaveHouseHash,
                         const std::function<bool(const std::string&)>& fnHaveClassID,
                         const std::function<bool(const COutPoint&, Coin&)>& fnGetProofCoin,
                         const std::function<bool(uint32_t, uint256&)>& fnGetBlockHash,
                         CHouse& houseOut, OpPath path, size_t* pnPinnedPayouts = nullptr);

namespace {
struct RampPeriodScope {
    uint32_t nSaved;
    explicit RampPeriodScope(uint32_t n) : nSaved(Params().GetConsensus().GramAt(1).nRampPeriodBlocks) { UpdateRampPeriodForTest(n); }
    ~RampPeriodScope() { UpdateRampPeriodForTest(nSaved); }
};
} // namespace

BOOST_FIXTURE_TEST_SUITE(s1x65_topup_merge_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(s1x65_topup_merges_into_a_young_tranche)
{
    const int H = 20000;
    const uint32_t P = 100;   // the ramp period for this test, in clock blocks (= blocks: unit tests count blocks)
    RampPeriodScope ramp(P);
    CKey key; key.MakeNewKey(true);
    const CPubKey pub = key.GetPubKey();

    CHouse house;
    house.nHouseID = 7;
    house.houseID = uint256S("f00d");
    house.nTier = HOUSE_TIER_MULTI_PARTNER;
    house.nThresholdM = 1;
    house.strClassID = "merge";
    house.nDenomMgGold = 1000;
    house.status = HOUSE_STATUS_OPEN;
    house.nRegisteredHeight = 1000;
    house.nLastAttestHeight = H;
    house.amountLastAttestReserves = 100 * COIN;
    for (int i = 0; i < 3; i++) {
        HousePartner p;
        p.vchPubKey.assign(pub.begin(), pub.end());
        p.amountPledge = 2 * HOUSE_MIN_PLEDGE;
        p.vOutPledge.push_back(COutPoint(uint256S(strprintf("a%d", i)), 0));
        p.status = HOUSE_PARTNER_ACTIVE;
        house.vPartner.Add(p);
    }
    // Partner 0: registration tranche (old), then a young one at H - 10. Partner 1: one old tranche at H - 150.
    // Partner 2: no tranche (a pre-tranche record).
    house.vEscrowTranche.Edit().emplace_back(0u, HOUSE_MIN_PLEDGE, 1000u);
    house.vEscrowTranche.Edit().emplace_back(1u, 2 * HOUSE_MIN_PLEDGE, (uint32_t)(H - 150));
    house.vEscrowTranche.Edit().emplace_back(0u, HOUSE_MIN_PLEDGE, (uint32_t)(H - 10));
    BOOST_REQUIRE_EQUAL(HouseEffectiveStatus(house, H), HOUSE_STATUS_OPEN);

    auto fnBuild = [&](uint32_t nPartner, CAmount nValue, CAmount amountPrior, uint32_t nPriorStart) {
        HouseTopup topup;
        topup.nHouseID = house.nHouseID;
        topup.nPartnerIndex = nPartner;
        topup.amountMergePrior = amountPrior;
        topup.nMergePriorStart = nPriorStart;
        CMutableTransaction mtx;
        mtx.nVersion = TRANSACTION_HOUSE_VERSION;
        mtx.nHouseOp = HOUSE_OP_TOPUP;
        mtx.vin.push_back(CTxIn(COutPoint(uint256S("0f01"), 0)));
        mtx.vout.push_back(CTxOut(nValue, HouseEscrowScript(house.houseID)));
        mtx.vout.push_back(CTxOut(1 * COIN, GetScriptForDestination(CKeyID())));
        { CDataStream s0(SER_NETWORK, PROTOCOL_VERSION); s0 << topup; mtx.vchHousePayload.assign(s0.begin(), s0.end()); }
        BOOST_REQUIRE(key.Sign(HouseTopupSigHash(CTransaction(mtx), house.houseID), topup.vchSig));
        { CDataStream s1(SER_NETWORK, PROTOCOL_VERSION); s1 << topup; mtx.vchHousePayload.assign(s1.begin(), s1.end()); }
        return CTransaction(mtx);
    };
    auto fnGetHouse = [&](uint32_t id, CHouse& out) { if (id == house.nHouseID) { out = house; return true; } return false; };
    auto fnNoHash = [](const uint256&) { return false; };
    auto fnNoClass = [](const std::string&) { return false; };
    auto fnNoCoin = [](const COutPoint&, Coin&) { return false; };
    auto fnNoBlock = [](uint32_t, uint256&) { return false; };
    auto fnCheck = [&](const CTransaction& tx, CHouse& houseOut) {
        CValidationState s1;
        if (!CheckTransaction(tx, s1))
            return "shape: " + s1.GetRejectReason();
        CValidationState s2;
        if (!CheckHouseOperation(tx, s2, H, fnGetHouse, fnNoHash, fnNoClass, fnNoCoin, fnNoBlock, houseOut, OpPath::BLOCK))
            return "contextual: " + s2.GetRejectReason();
        return std::string();
    };
    const CAmount V = 3 * HOUSE_MIN_PLEDGE;
    CHouse out;

    // Partner 0's newest tranche is young: a new tranche is refused, the merge with the right priors is accepted.
    size_t nNewest = 0;
    BOOST_CHECK(HouseTopupMergeRequired(house, 0, H, nNewest));
    BOOST_CHECK_EQUAL(nNewest, 2u);
    BOOST_CHECK_EQUAL(fnCheck(fnBuild(0, V, 0, 0), out), "contextual: bad-house-topup-merge-required");
    BOOST_CHECK_EQUAL(fnCheck(fnBuild(0, V, HOUSE_MIN_PLEDGE, H - 10), out), "");
    BOOST_CHECK_EQUAL(out.vEscrowTranche.size(), house.vEscrowTranche.size());   // grown, not added
    BOOST_CHECK_EQUAL(out.vEscrowTranche[2].amount, HOUSE_MIN_PLEDGE + V);
    // The amount-weighted start, rounded up: ceil((1 x (H - 10) + 3 x H) / 4) = H - 2.
    BOOST_CHECK_EQUAL(out.vEscrowTranche[2].nStartHeight, (uint32_t)(H - 2));
    BOOST_CHECK_EQUAL(out.vEscrowTranche[0].amount, HOUSE_MIN_PLEDGE);           // the older tranche untouched
    BOOST_CHECK_EQUAL(out.vEscrowTranche[0].nStartHeight, 1000u);
    BOOST_CHECK_EQUAL(out.vPartner[0].amountPledge, 2 * HOUSE_MIN_PLEDGE + V);
    // Priors that don't match the tranche as it stands: refused.
    BOOST_CHECK_EQUAL(fnCheck(fnBuild(0, V, HOUSE_MIN_PLEDGE + 1, H - 10), out), "contextual: bad-house-topup-merge-prior");
    BOOST_CHECK_EQUAL(fnCheck(fnBuild(0, V, HOUSE_MIN_PLEDGE, H - 11), out), "contextual: bad-house-topup-merge-prior");
    BOOST_CHECK_EQUAL(fnCheck(fnBuild(0, V, HOUSE_MIN_PLEDGE, 1000), out), "contextual: bad-house-topup-merge-prior");   // not the newest
    // The shape check: no start without an amount, no negative or over-MAX_MONEY amount, and the pledge minimum.
    BOOST_CHECK_EQUAL(fnCheck(fnBuild(0, V, 0, H - 10), out), "shape: bad-house-topup-merge-prior");
    BOOST_CHECK_EQUAL(fnCheck(fnBuild(0, V, -1, H - 10), out), "shape: bad-house-topup-merge-prior");
    BOOST_CHECK_EQUAL(fnCheck(fnBuild(0, V, MAX_MONEY + 1, H - 10), out), "shape: bad-house-topup-merge-prior");
    BOOST_CHECK_EQUAL(fnCheck(fnBuild(0, HOUSE_MIN_PLEDGE - 1, HOUSE_MIN_PLEDGE, H - 10), out), "shape: bad-house-topup-vout");

    // Partner 1's newest tranche is a period old: a new tranche is accepted, and a merge is refused (the weighted start
    // would hand new money more than one period of age).
    BOOST_CHECK(!HouseTopupMergeRequired(house, 1, H, nNewest));
    BOOST_CHECK_EQUAL(fnCheck(fnBuild(1, V, 0, 0), out), "");
    BOOST_CHECK_EQUAL(out.vEscrowTranche.size(), house.vEscrowTranche.size() + 1);
    BOOST_CHECK_EQUAL(out.vEscrowTranche.back().nPartner, 1u);
    BOOST_CHECK_EQUAL(out.vEscrowTranche.back().amount, V);
    BOOST_CHECK_EQUAL(out.vEscrowTranche.back().nStartHeight, (uint32_t)H);
    BOOST_CHECK_EQUAL(fnCheck(fnBuild(1, V, 2 * HOUSE_MIN_PLEDGE, H - 150), out), "contextual: bad-house-topup-merge-not-young");
    // Exactly one period old is no longer young.
    {
        CHouse saved = house;
        house.vEscrowTranche.Edit()[1].nStartHeight = (uint32_t)(H - (int)P);
        BOOST_CHECK(!HouseTopupMergeRequired(house, 1, H, nNewest));
        house.vEscrowTranche.Edit()[1].nStartHeight = (uint32_t)(H - (int)P + 1);
        BOOST_CHECK(HouseTopupMergeRequired(house, 1, H, nNewest));
        house = saved;
    }

    // Partner 2 has no tranche: nothing to merge into.
    BOOST_CHECK(!HouseTopupMergeRequired(house, 2, H, nNewest));
    BOOST_CHECK_EQUAL(nNewest, house.vEscrowTranche.size());
    BOOST_CHECK_EQUAL(fnCheck(fnBuild(2, V, 0, 0), out), "");
    BOOST_CHECK_EQUAL(fnCheck(fnBuild(2, V, HOUSE_MIN_PLEDGE, H - 10), out), "contextual: bad-house-topup-merge-not-young");

    // A merged amount past MAX_MONEY: refused.
    {
        CHouse saved = house;
        house.vEscrowTranche.Edit()[2].amount = MAX_MONEY;
        BOOST_CHECK_EQUAL(fnCheck(fnBuild(0, V, MAX_MONEY, H - 10), out), "contextual: bad-house-topup-merge-prior");
        house = saved;
    }
}

namespace {
/** The wallet's (and consensus's) choice at height h, applied to the house: merge while young, else a new tranche. */
void ApplyTopup(CHouse& house, CAmount amount, int h)
{
    size_t nNewest = 0;
    if (HouseTopupMergeRequired(house, 0, h, nNewest)) {
        CEscrowTranche& tr = house.vEscrowTranche.Edit()[nNewest];
        uint32_t nMerged = 0;
        BOOST_REQUIRE(HouseTopupMergedStart(tr.amount, tr.nStartHeight, amount, (uint32_t)h, nMerged));
        tr.amount += amount;
        tr.nStartHeight = nMerged;
    } else {
        house.vEscrowTranche.Edit().emplace_back(0u, amount, (uint32_t)h);
    }
}
CHouse OnePartnerHouse()
{
    CHouse house;
    HousePartner p;
    p.status = HOUSE_PARTNER_ACTIVE;
    house.vPartner.Add(p);
    house.vEscrowTranche.Edit().emplace_back(0u, HOUSE_MIN_PLEDGE, 1000u);
    return house;
}
} // namespace

BOOST_AUTO_TEST_CASE(s1x65_topup_merge_bounds_the_tranches)
{
    // security 11-29: topping up every block for 2 periods ends with at most 3 tranches.
    const uint32_t P = 50;
    RampPeriodScope ramp(P);
    CHouse house = OnePartnerHouse();
    for (int h = 1001; h <= 1000 + 2 * (int)P; h++)
        ApplyTopup(house, HOUSE_MIN_PLEDGE, h);
    BOOST_CHECK_MESSAGE(house.vEscrowTranche.size() <= 3, strprintf("%u tranches after 2 periods of top-ups every block",
                                                                    house.vEscrowTranche.size()));
    // And over 20 periods, at most about one per period (the attacker's best is exactly one per period).
    for (int h = 1001 + 2 * (int)P; h <= 1000 + 20 * (int)P; h++)
        ApplyTopup(house, HOUSE_MIN_PLEDGE, h);
    BOOST_CHECK_MESSAGE(house.vEscrowTranche.size() <= 21, strprintf("%u tranches after 20 periods", house.vEscrowTranche.size()));
}

BOOST_AUTO_TEST_CASE(s1x65_monthly_topups_reach_2x)
{
    // security 11-29: a partner who tops up six times a period (monthly, on a 180-day ramp) still sees its top-ups ramp.
    // With "the merge takes the newer height" the merged tranche never aged: 1x forever.
    const uint32_t P = 180;
    RampPeriodScope ramp(P);
    CHouse house = OnePartnerHouse();
    bool fDoubled = false;
    for (int h = 1001; h <= 1000 + 6 * (int)P; h++) {
        if ((h - 1000) % 30 == 0)
            ApplyTopup(house, HOUSE_MIN_PLEDGE, h);
        for (const CEscrowTranche& tr : house.vEscrowTranche)
            if (tr.nStartHeight != 1000u && h - (int)tr.nStartHeight >= (int)P)   // a merged tranche a period old: 2x
                fDoubled = true;
    }
    BOOST_CHECK_MESSAGE(fDoubled, "monthly top-ups never reached 2x");
}

BOOST_AUTO_TEST_CASE(s1x65_merged_multiple_lies_between_the_parts)
{
    // security 11-29: over random merges, s_old <= s_w <= s_new, so at every later height the merged multiple is at most
    // the old part's and at least the new part's.
    const uint32_t P = 100;
    FastRandomContext rng(uint256S("5166"));
    auto fnMultiple = [&](uint32_t nStart, int h) -> uint64_t {
        const int64_t nPeriods = h > (int)nStart ? (h - (int)nStart) / (int)P : 0;
        return nPeriods >= 16 ? 10 : std::min<uint64_t>(10, (uint64_t)1 << nPeriods);
    };
    for (int i = 0; i < 2000; i++) {
        const uint32_t sNew = 10000 + (uint32_t)rng.randrange(100000);
        const uint32_t sOld = sNew - (uint32_t)rng.randrange(P);   // a merge needs the old part under one period old
        const CAmount aOld = 1 + (CAmount)rng.randrange(rng.randrange(2) ? 1000 * COIN : 1000);
        const CAmount aNew = 1 + (CAmount)rng.randrange(rng.randrange(2) ? 1000 * COIN : 1000);
        uint32_t sW = 0;
        BOOST_REQUIRE(HouseTopupMergedStart(aOld, sOld, aNew, sNew, sW));
        BOOST_CHECK(sOld <= sW && sW <= sNew);
        for (int h = (int)sNew; h <= (int)sNew + 20 * (int)P; h += 1 + (int)rng.randrange(P / 2)) {
            BOOST_CHECK(fnMultiple(sW, h) <= fnMultiple(sOld, h));
            BOOST_CHECK(fnMultiple(sW, h) >= fnMultiple(sNew, h));
        }
    }
    // Refusals: no amount, a start past the new one, a sum past MAX_MONEY.
    uint32_t sW = 0;
    BOOST_CHECK(!HouseTopupMergedStart(0, 5, COIN, 10, sW));
    BOOST_CHECK(!HouseTopupMergedStart(COIN, 5, 0, 10, sW));
    BOOST_CHECK(!HouseTopupMergedStart(COIN, 11, COIN, 10, sW));
    BOOST_CHECK(!HouseTopupMergedStart(MAX_MONEY, 5, 1, 10, sW));
    // Rounding up: 1 at 0 and 1 at 1 -> 1, not 0.
    BOOST_REQUIRE(HouseTopupMergedStart(1, 0, 1, 1, sW));
    BOOST_CHECK_EQUAL(sW, 1u);
}

BOOST_AUTO_TEST_SUITE_END()
