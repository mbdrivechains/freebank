// Copyright (c) 2026 The FreeBank developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// FR-1 package 1, step EC-2 (gateway docs/freebank/fr1/optable.md 3.3d): the pledge MERGE (ESCROW_MERGE list 2, from
// the family rules' switch) gathers one partner's pledge coins into one and keeps each piece of money's height on the
// partner's record, so HR3-2's split is the same with or without it at every episode start (FR1P1-OPT-1, I5-LAPSE).
// HR2-8 (a partner at the pledge-coin cap tops up again after a merge), HR1-5 and R5-12 (CLOSE and the settle spend one
// merged coin per partner). The 'P' record's version 3, the split's damage, the tranche fold, D2-1's block and pool
// cases, the undo.

#include <chainparams.h>
#include <coins.h>
#include <consensus/merkle.h>
#include <consensus/validation.h>
#include <consensus_ops.h>
#include <damage.h>
#include <hash.h>
#include <house.h>
#include <issued.h>
#include <key.h>
#include <keystore.h>
#include <miner.h>
#include <pool.h>       // validation_credit.h's types
#include <readview.h>
#include <script/sign.h>
#include <script/standard.h>
#include <streams.h>
#include <test/damage_watch.h>
#include <test/sidechain_test_util.h>
#include <test/sidedb_test_access.h>
#include <test/test_bitcoin.h>
#include <txdb.h>
#include <txmempool.h>
#include <units.h>
#include <validation.h>
#include <validation_credit.h>
#include <warnings.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <functional>
#include <map>
#include <set>
#include <string>
#include <vector>

namespace {

using Bytes = std::vector<unsigned char>;

template <typename T>
Bytes Ec2Ser(const T& p)
{
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << p;
    return Bytes(ss.begin(), ss.end());
}
Bytes Ec2Pub(const CKey& k)
{
    const CPubKey p = k.GetPubKey();
    return Bytes(p.begin(), p.end());
}
CScript Ec2Plain(unsigned char c) { return GetScriptForDestination(CKeyID(uint160(Bytes(20, c)))); }

/** The family rules' switch at nHeight for one scope, put back however it ends. */
struct Ec2Switch {
    const int nBefore;
    explicit Ec2Switch(int nHeight) : nBefore(Params().GetConsensus().nFamilyRuleHeight) { UpdateFamilyRuleHeight(nHeight); }
    ~Ec2Switch() { UpdateFamilyRuleHeight(nBefore); }
};

std::string Reason(const CValidationState& state, int* pnDoS = nullptr)
{
    int nDoS = 0;
    state.IsInvalid(nDoS);
    if (pnDoS)
        *pnDoS = nDoS;
    return state.GetRejectReason();
}

bool NoHash(const uint256&) { return false; }
bool NoClass(const std::string&) { return false; }
bool NoBlock(uint32_t, uint256&) { return false; }

/** The partner's split at S, with the outputs preset so a refusal that leaves them is visible. */
struct Split {
    bool fOk = false;
    CAmount nWeight = -1, nPar = -1;
};
Split SplitAt(const CHouse& house, const HousePartner& p, uint32_t S,
              const std::function<bool(const COutPoint&, Coin&)>& fnCoin)
{
    Split r;
    r.fOk = HousePartnerLiveSplit(house, p, S, fnCoin, r.nWeight, r.nPar);
    return r;
}

// ---------------------------------------------------------------------------------------------------------------------
// A two-partner house: A (0) and B (1), each with a founding pledge of 10 coins at the REGISTER (height 100); B's
// further coins come from TOPUPs at the heights a case gives. Coins live in mapCoin.
// ---------------------------------------------------------------------------------------------------------------------
struct PledgeScene {
    std::vector<CKey> vKey;
    CHouse house;
    std::map<COutPoint, Coin> mapCoin;
    COutPoint outFee;
    uint32_t nNext = 0;

    COutPoint AddCoin(const COutPoint& out, CAmount v, int nHeight)
    {
        Coin coin(CTxOut(v, HouseEscrowScript(house.houseID)), nHeight, false, false, false, uint256());
        coin.SetHouseEscrow(house.nHouseID);
        mapCoin[out] = coin;
        return out;
    }
    /** A TOPUP's coin for partner j at nHeight, on its pledge list (sorted). */
    COutPoint Topup(size_t j, CAmount v, int nHeight)
    {
        const COutPoint out = AddCoin(COutPoint(uint256S(strprintf("ec2a%04x", ++nNext)), 0), v, nHeight);
        std::vector<COutPoint>& vOut = house.vPartner.Edit(j).vOutPledge;
        vOut.push_back(out);
        std::sort(vOut.begin(), vOut.end());
        return out;
    }
    PledgeScene()
    {
        house.nHouseID = 12;
        house.houseID = uint256S("ec2");
        house.txidRegister = uint256S("ec2f");
        house.nTier = HOUSE_TIER_MULTI_PARTNER;
        house.nThresholdM = 1;
        house.strClassID = "ec2pledge";
        house.nDenomMgGold = 1000;
        house.status = HOUSE_STATUS_OPEN;
        house.nRegisteredHeight = 100;
        for (int j = 0; j < 2; j++) {
            vKey.emplace_back();
            vKey.back().MakeNewKey(true);
            HousePartner p;
            p.vchPubKey = Ec2Pub(vKey.back());
            p.amountPledge = 10 * COIN;
            p.vOutPledge.push_back(AddCoin(COutPoint(house.txidRegister, j), 10 * COIN, 100));
            p.status = HOUSE_PARTNER_ACTIVE;
            house.vPartner.Add(p);
        }
        outFee = COutPoint(uint256S("ec2fee"), 0);
        mapCoin[outFee] = Coin(CTxOut(COIN, Ec2Plain(7)), 50, false, false, false, uint256());
    }
    bool GetCoin(const COutPoint& out, Coin& coin) const
    {
        const auto it = mapCoin.find(out);
        if (it == mapCoin.end())
            return false;
        coin = it->second;
        return true;
    }
    std::function<bool(const COutPoint&, Coin&)> CoinFn() const
    {
        return [this](const COutPoint& out, Coin& coin) { return GetCoin(out, coin); };
    }
    CAmount Value(const COutPoint& out) const { return mapCoin.at(out).out.nValue; }
    /** A pledge MERGE of vIn (vout[0] their sum, unless nOut says otherwise) with the scene's fee coin. */
    CMutableTransaction Merge(const std::vector<COutPoint>& vIn, uint8_t nList = HOUSE_ESCROW_LIST_PLEDGE,
                              CAmount nOut = -1) const
    {
        CAmount nSum = 0;
        CMutableTransaction m;
        m.nVersion = TRANSACTION_HOUSE_VERSION;
        m.nHouseOp = HOUSE_OP_ESCROW_MERGE;
        for (const COutPoint& out : vIn) {
            m.vin.push_back(CTxIn(out));
            const auto it = mapCoin.find(out);
            nSum += it == mapCoin.end() ? 0 : it->second.out.nValue;
        }
        m.vin.push_back(CTxIn(outFee));
        m.vout.push_back(CTxOut(nOut >= 0 ? nOut : nSum, HouseEscrowScript(house.houseID)));
        m.vout.push_back(CTxOut(COIN / 2, Ec2Plain(8)));
        HouseEscrowMerge pay;
        pay.nHouseID = house.nHouseID;
        pay.nList = nList;
        m.vchHousePayload = Ec2Ser(pay);
        return m;
    }
    /** CheckHouseOperation on m. houseStart: the record as of the block's start (the block path reads it through the
     *  read view; the pool's getter is the confirmed record); pStaged: the record so far, if a same-block op changed
     *  it (default: the block-start record). */
    bool Check(const CMutableTransaction& m, int nHeight, OpPath path, CValidationState& state, CHouse& houseOut,
               const CHouse* pStaged = nullptr) const
    {
        CUnitsView units(nullptr);
        const CHouse& start = house;
        const CHouse& staged = pStaged ? *pStaged : house;
        const std::function<bool(uint32_t, CHouse&)> fnStart = [&start](uint32_t id, CHouse& out) {
            if (id != start.nHouseID)
                return false;
            out = start;
            return true;
        };
        const auto fnGetHouse = [&staged](uint32_t id, CHouse& out) {
            if (id != staged.nHouseID)
                return false;
            out = staged;
            return true;
        };
        LOCK(cs_main);   // ReadViewScope asserts cs_main (D4-S1)
        ReadViewScope scope(&units, &units, path == OpPath::BLOCK ? &fnStart : nullptr);
        return CheckHouseOperation(CTransaction(m), state, nHeight, fnGetHouse, NoHash, NoClass, CoinFn(), NoBlock,
                                   houseOut, path);
    }
};

/** A house record's bytes as written, for the record tests. */
std::string PBytes(const CHouse& h) { return SerializeHousePartners(h); }

/** A version-3 'P' record from parts given directly (the writer never makes a bad one). */
std::string V3Bytes(const CHouse& h, const std::vector<COutPoint>& vMerged, const std::vector<CAmount>& vFounding,
                    const std::vector<std::vector<CPledgePart>>& vParts)
{
    CDataStream ss(SER_DISK, CLIENT_VERSION);
    std::vector<CAmount> vPar(h.vPartner.size(), 0);
    ss << HOUSE_PARTNERS_SER_VERSION_MERGED << h.vPartner << h.vEscrowTranche << vPar;
    for (size_t j = 0; j < h.vPartner.size(); j++) {
        ss << vMerged[j];
        if (!vMerged[j].IsNull())
            ss << vFounding[j] << vParts[j];
    }
    return std::string(ss.begin(), ss.end());
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(ec2_pledge_merge_tests, BasicTestingSetup)

// Every network runs one gram-schedule entry, which the fold needs (FR1P1-OPT-8): a second entry stops the fold, and
// this test fails so the release that adds one revisits it.
BOOST_AUTO_TEST_CASE(ec2_one_gram_schedule_entry_on_every_network)
{
    for (const std::string& strNet : {CBaseChainParams::MAIN, CBaseChainParams::BETA, CBaseChainParams::REGTEST,
                                      CBaseChainParams::EASYNET}) {
        const std::unique_ptr<const CChainParams> p = CreateChainParams(strNet);
        BOOST_CHECK_MESSAGE(p->GetConsensus().vGramSchedule.size() == 1, strNet + ": the gram schedule has " +
                            std::to_string(p->GetConsensus().vGramSchedule.size()) + " entries");
    }
}

// The 'P' record: version 3 only with a merged coin, the old bytes without one, every read refusal, the meaning hash's
// marked trailer, and a merged coin spent by EXIT, WINDDOWN, CLOSE or the settle (they keep the lists) still reads.
BOOST_AUTO_TEST_CASE(ec2_p_record_version_3)
{
    PledgeScene sc;
    CHouse& h = sc.house;
    h.vEscrowTranche.Edit().emplace_back(0, 10 * COIN, 100);
    h.vEscrowTranche.Edit().emplace_back(1, 10 * COIN, 100);

    // No merged coin: the version-1 bytes, exactly as before the fields (and version 2 with a par amount)
    {
        CDataStream ss(SER_DISK, CLIENT_VERSION);
        ss << HOUSE_PARTNERS_SER_VERSION_NO_PAR << h.vPartner << h.vEscrowTranche;
        BOOST_CHECK(PBytes(h) == std::string(ss.begin(), ss.end()));
        CHouse hPar = h;
        hPar.vPartner.Edit(1).amountInsolventPar = 5;
        BOOST_CHECK_EQUAL((uint8_t)PBytes(hPar)[0], HOUSE_PARTNERS_SER_VERSION);
        BOOST_CHECK(SerializeHouseMasterV15(h).find("merged-pledge") == std::string::npos);
    }
    const std::string strMasterBefore = SerializeHouseMasterV15(h);

    // B's merged coin: founding 10 + parts {300: 2, 400: 3}
    const COutPoint outM = sc.AddCoin(COutPoint(uint256S("ec2a01"), 0), 15 * COIN, 500);
    h.vPartner.Edit(1).vOutPledge = {outM};
    h.vPartner.Edit(1).outMerged = outM;
    h.vPartner.Edit(1).amountMergedFounding = 10 * COIN;
    h.vPartner.Edit(1).vMergedPart = {CPledgePart(300, 2 * COIN), CPledgePart(400, 3 * COIN)};
    const std::string strV3 = PBytes(h);
    BOOST_CHECK_EQUAL((uint8_t)strV3[0], HOUSE_PARTNERS_SER_VERSION_MERGED);
    {
        CHouse r;
        BOOST_REQUIRE(DeserializeHousePartners(strV3, r));
        BOOST_CHECK(r.vPartner[0].outMerged.IsNull());
        BOOST_CHECK_EQUAL(r.vPartner[0].amountMergedFounding, 0);
        BOOST_CHECK(r.vPartner[0].vMergedPart.empty());
        BOOST_CHECK(r.vPartner[1].outMerged == outM);
        BOOST_CHECK_EQUAL(r.vPartner[1].amountMergedFounding, 10 * COIN);
        BOOST_REQUIRE_EQUAL(r.vPartner[1].vMergedPart.size(), 2U);
        BOOST_CHECK_EQUAL(r.vPartner[1].vMergedPart[1].nHeight, 400U);
        BOOST_CHECK_EQUAL(r.vPartner[1].vMergedPart[1].amount, 3 * COIN);
        BOOST_CHECK(PBytes(r) == strV3);   // one encoding per state
        // The par amounts ride in version 3 too, zeros allowed
        CHouse hPar = h;
        hPar.vPartner.Edit(0).amountInsolventPar = 7;
        CHouse r2;
        BOOST_REQUIRE(DeserializeHousePartners(PBytes(hPar), r2));
        BOOST_CHECK_EQUAL(r2.vPartner[0].amountInsolventPar, 7);
        BOOST_CHECK_EQUAL(r2.vPartner[1].amountInsolventPar, 0);
    }
    // The meaning hash: the old bytes plus a marked trailer
    {
        const std::string strMaster = SerializeHouseMasterV15(h);
        const size_t nMark = strMaster.find("merged-pledge");
        BOOST_REQUIRE(nMark != std::string::npos);
        CHouse hNoMerge = h;
        hNoMerge.vPartner.Edit(1).outMerged.SetNull();
        hNoMerge.vPartner.Edit(1).amountMergedFounding = 0;
        hNoMerge.vPartner.Edit(1).vMergedPart.clear();
        BOOST_CHECK(strMaster.compare(0, SerializeHouseMasterV15(hNoMerge).size(), SerializeHouseMasterV15(hNoMerge)) == 0);
        BOOST_CHECK(strMaster != strMasterBefore);
    }
    // A merged coin that a CLOSE or settle spent stays a pledge entry (the lists keep their coins): still reads
    sc.mapCoin[outM].Clear();
    {
        CHouse r;
        BOOST_CHECK(DeserializeHousePartners(PBytes(h), r));
    }

    // The read refusals
    const std::vector<CPledgePart> vGood = {CPledgePart(300, 2 * COIN), CPledgePart(400, 3 * COIN)};
    const COutPoint outNone;
    const auto Reads = [&h](const std::string& s) { CHouse r; return DeserializeHousePartners(s, r); };
    BOOST_CHECK(Reads(V3Bytes(h, {outNone, outM}, {0, 10 * COIN}, {{}, vGood})));
    BOOST_CHECK_MESSAGE(!Reads(V3Bytes(h, {outNone, outNone}, {0, 0}, {{}, {}})), "version 3 with no merged coin");
    BOOST_CHECK_MESSAGE(!Reads(V3Bytes(h, {outNone, COutPoint(uint256S("ec2a04"), 0)}, {0, 10 * COIN}, {{}, vGood})),
                        "a merged coin not on its partner's pledge list");
    BOOST_CHECK_MESSAGE(!Reads(V3Bytes(h, {outM, outNone}, {0, 0}, {{}, {}})),
                        "a merged coin on another partner's list");
    BOOST_CHECK_MESSAGE(!Reads(V3Bytes(h, {outNone, outM}, {0, 10 * COIN},
                                       {{}, {CPledgePart(400, 3 * COIN), CPledgePart(300, 2 * COIN)}})), "unsorted");
    BOOST_CHECK_MESSAGE(!Reads(V3Bytes(h, {outNone, outM}, {0, 10 * COIN},
                                       {{}, {CPledgePart(300, 2 * COIN), CPledgePart(300, 3 * COIN)}})), "a height twice");
    BOOST_CHECK_MESSAGE(!Reads(V3Bytes(h, {outNone, outM}, {0, 10 * COIN}, {{}, {CPledgePart(300, 0)}})), "a 0 part");
    BOOST_CHECK_MESSAGE(!Reads(V3Bytes(h, {outNone, outM}, {0, 10 * COIN}, {{}, {CPledgePart(300, MAX_MONEY + 1)}})),
                        "a part over MAX_MONEY");
    BOOST_CHECK_MESSAGE(!Reads(V3Bytes(h, {outNone, outM}, {0, -1}, {{}, vGood})), "a negative founding amount");
    BOOST_CHECK_MESSAGE(!Reads(V3Bytes(h, {outNone, outM}, {0, MAX_MONEY}, {{}, vGood})), "a sum past MAX_MONEY");
    std::vector<CPledgePart> vMax, vOver;
    for (uint32_t k = 0; k <= MAX_HOUSE_PLEDGE_PARTS; k++)
        (k < MAX_HOUSE_PLEDGE_PARTS ? vMax : vOver).emplace_back(1000 + k, 1);
    vOver.insert(vOver.begin(), vMax.begin(), vMax.end());
    BOOST_CHECK(Reads(V3Bytes(h, {outNone, outM}, {0, 0}, {{}, vMax})));
    BOOST_CHECK_MESSAGE(!Reads(V3Bytes(h, {outNone, outM}, {0, 0}, {{}, vOver})), "129 parts");
    // Version 2 still needs a non-zero par amount
    {
        CDataStream ss(SER_DISK, CLIENT_VERSION);
        ss << HOUSE_PARTNERS_SER_VERSION << h.vPartner << h.vEscrowTranche << std::vector<CAmount>(2, 0);
        BOOST_CHECK(!Reads(std::string(ss.begin(), ss.end())));
    }
}

// HR3-2's split with a pledge MERGE in place, swept over every episode start S from before the oldest part's lateness
// boundary to past the youngest's: the same weight and par as the coins it merged gave, founding money always weight.
// The CHouse copy the wallet's settle preview takes carries the parts, so it splits the same.
BOOST_AUTO_TEST_CASE(ec2_split_same_with_or_without_merge)
{
    PledgeScene sc;
    sc.Topup(1, 5 * COIN, 1000);
    sc.Topup(1, 2 * COIN, 1500);
    sc.Topup(1, 3 * COIN, 1500);   // the same height as the last: one part
    sc.Topup(1, 4 * COIN, 2000);
    const CHouse hCoins = sc.house;
    const uint64_t L = HouseLateMoneyLookback(2000);
    const int hMerge = 2000 + (int)L + 100;

    CHouse hMerged = sc.house;
    const COutPoint outM = sc.AddCoin(COutPoint(uint256S("ec2a01"), 0), 24 * COIN, hMerge);
    HousePartner& pB = hMerged.vPartner.Edit(1);
    pB.vOutPledge = {outM};
    pB.outMerged = outM;
    pB.amountMergedFounding = 10 * COIN;
    pB.vMergedPart = {CPledgePart(1000, 5 * COIN), CPledgePart(1500, 5 * COIN), CPledgePart(2000, 4 * COIN)};
    const CHouse hPreview = hMerged;   // as the wallet's settle preview copies it

    std::string strFirst;
    int nLateSeen = 0;
    for (uint32_t S = 1; S <= (uint32_t)hMerge + 10; S++) {
        const Split a = SplitAt(hCoins, hCoins.vPartner[1], S, sc.CoinFn());
        const Split b = SplitAt(hMerged, hMerged.vPartner[1], S, sc.CoinFn());
        const Split c = SplitAt(hPreview, hPreview.vPartner[1], S, sc.CoinFn());
        if (strFirst.empty() && (!a.fOk || !b.fOk || !c.fOk || a.nWeight != b.nWeight || a.nPar != b.nPar ||
                                 b.nWeight != c.nWeight || b.nPar != c.nPar || b.nWeight < 10 * COIN))
            strFirst = strprintf("S %u: coins %d/%d, merged %d/%d, preview %d/%d", S, a.nWeight, a.nPar, b.nWeight,
                                 b.nPar, c.nWeight, c.nPar);
        nLateSeen += b.nPar > 0;
    }
    BOOST_CHECK_MESSAGE(strFirst.empty(), strFirst);
    BOOST_CHECK(nLateSeen > 0);   // the sweep crossed every part's boundary
    // At S past every boundary all of it is weight; at S before the oldest part all of the TOPUP money is late
    BOOST_CHECK_EQUAL(SplitAt(hMerged, hMerged.vPartner[1], 2000 + (uint32_t)L, sc.CoinFn()).nPar, 0);
    BOOST_CHECK_EQUAL(SplitAt(hMerged, hMerged.vPartner[1], 999, sc.CoinFn()).nPar, 14 * COIN);
    // Partner A has no merged coin: its founding coin is weight at every S
    BOOST_CHECK_EQUAL(SplitAt(hMerged, hMerged.vPartner[0], 150, sc.CoinFn()).nWeight, 10 * COIN);
}

// I5-LAPSE's case: a TOPUP after a demand was left unpaid, merged once older than L, then a late protest that moves S
// before the TOPUP. The TOPUP's money is late with or without the merge (the restriction form would have kept it weight).
// Merged founding money stays weight at every S, even a house younger than L.
BOOST_AUTO_TEST_CASE(ec2_i5_lapse_and_founding)
{
    PledgeScene sc;
    const COutPoint outT = sc.Topup(1, 6 * COIN, 5000);
    const uint64_t L = HouseLateMoneyLookback(5000);
    const CHouse hCoins = sc.house;
    CHouse hMerged = sc.house;
    const COutPoint outM = sc.AddCoin(COutPoint(uint256S("ec2a01"), 0), 16 * COIN, 5000 + (int)L + 10);
    hMerged.vPartner.Edit(1).vOutPledge = {outM};
    hMerged.vPartner.Edit(1).outMerged = outM;
    hMerged.vPartner.Edit(1).amountMergedFounding = 10 * COIN;
    hMerged.vPartner.Edit(1).vMergedPart = {CPledgePart(5000, 6 * COIN)};
    (void)outT;
    const uint32_t S = 4900;   // the late protest's start, before the TOPUP
    const Split a = SplitAt(hCoins, hCoins.vPartner[1], S, sc.CoinFn());
    const Split b = SplitAt(hMerged, hMerged.vPartner[1], S, sc.CoinFn());
    BOOST_REQUIRE(a.fOk && b.fOk);
    BOOST_CHECK_EQUAL(a.nPar, 6 * COIN);
    BOOST_CHECK_EQUAL(b.nPar, 6 * COIN);
    BOOST_CHECK_EQUAL(b.nWeight, 10 * COIN);
    // Founding money merged: weight at S = 101, where every non-founding coin of height 100 would be late
    CHouse hFounding = sc.house;
    const COutPoint outF = sc.AddCoin(COutPoint(uint256S("ec2a02"), 0), 10 * COIN, 120);
    hFounding.vPartner.Edit(0).vOutPledge = {outF};
    hFounding.vPartner.Edit(0).outMerged = outF;
    hFounding.vPartner.Edit(0).amountMergedFounding = 10 * COIN;
    const Split f = SplitAt(hFounding, hFounding.vPartner[0], 101, sc.CoinFn());
    BOOST_REQUIRE(f.fOk);
    BOOST_CHECK_EQUAL(f.nWeight, 10 * COIN);
    BOOST_CHECK_EQUAL(f.nPar, 0);
}

// A merged coin whose founding amount and parts don't sum to it is a damaged record: the split records the damage and
// returns false with its outputs unset, and materialization (which all six snapshot callers share) returns false. A
// spent merged coin counts nothing, as its parts' coins wouldn't.
BOOST_AUTO_TEST_CASE(ec2_split_damage)
{
    PledgeScene sc;
    const COutPoint outM = sc.AddCoin(COutPoint(uint256S("ec2a01"), 0), 15 * COIN, 500);
    sc.house.vPartner.Edit(1).vOutPledge = {outM};
    sc.house.vPartner.Edit(1).outMerged = outM;
    sc.house.vPartner.Edit(1).amountMergedFounding = 10 * COIN;
    sc.house.vPartner.Edit(1).vMergedPart = {CPledgePart(300, 4 * COIN)};   // 14, the coin holds 15
    {
        TestDamageWatch watch;
        const Split s = SplitAt(sc.house, sc.house.vPartner[1], 400, sc.CoinFn());
        BOOST_CHECK(!s.fOk);
        BOOST_CHECK_EQUAL(s.nWeight, -1);
        BOOST_CHECK_EQUAL(s.nPar, -1);
        BOOST_CHECK(watch.Seen());
    }
    {
        TestDamageWatch watch;
        CUnitsView units(nullptr);
        LOCK(cs_main);   // ReadViewScope asserts cs_main (D4-S1)
        ReadViewScope scope(&units);
        CHouse h = sc.house;
        h.nLastAttestHeight = 1;   // long stale: lazily insolvent
        BOOST_CHECK(!MaterializeInsolvency(h, 30000, sc.CoinFn(), OpPath::ATMP));
        BOOST_CHECK(watch.Seen());
    }
    // Spent: counts nothing, so no mismatch to see
    sc.mapCoin[outM].Clear();
    {
        TestDamageWatch watch;
        const Split s = SplitAt(sc.house, sc.house.vPartner[1], 400, sc.CoinFn());
        BOOST_CHECK(s.fOk);
        BOOST_CHECK_EQUAL(s.nWeight + s.nPar, 0);
        BOOST_CHECK(!watch.Seen());
    }
}

// The verdict and its effect (the scene's record is the block's start).
BOOST_AUTO_TEST_CASE(ec2_pledge_merge_verdict)
{
    const int H = 3000;
    PledgeScene sc;
    const COutPoint outB0(sc.house.txidRegister, 1);
    const COutPoint outB1 = sc.Topup(1, 2 * COIN, 1000);
    const COutPoint outB2 = sc.Topup(1, 3 * COIN, 1000);
    const COutPoint outB3 = sc.Topup(1, 4 * COIN, 2000);
    const COutPoint outA0(sc.house.txidRegister, 0);
    const std::vector<COutPoint> vAllB = {outB0, outB1, outB2, outB3};

    // Below the switch: refused, 100 in a block and 0 in the pool
    {
        Ec2Switch sw(H + 1);
        CValidationState state;
        CHouse out;
        int nDoS = 0;
        BOOST_CHECK(!sc.Check(sc.Merge(vAllB), H, OpPath::BLOCK, state, out));
        BOOST_CHECK_EQUAL(Reason(state, &nDoS), "bad-house-merge-pledge-not-yet");
        BOOST_CHECK_EQUAL(nDoS, 100);
        CValidationState statePool;
        BOOST_CHECK(!sc.Check(sc.Merge(vAllB), H, OpPath::ATMP, statePool, out));
        BOOST_CHECK_EQUAL(Reason(statePool, &nDoS), "bad-house-merge-pledge-not-yet");
        BOOST_CHECK_EQUAL(nDoS, 0);
    }
    Ec2Switch sw(0);
    const auto Refusal = [&](const CMutableTransaction& m, OpPath path = OpPath::BLOCK, const CHouse* pStaged = nullptr) {
        CValidationState state;
        CHouse out;
        return sc.Check(m, H, path, state, out, pStaged) ? std::string("accepted") : Reason(state);
    };
    // Every escrow input a block-start pledge entry of ONE partner
    BOOST_CHECK_EQUAL(Refusal(sc.Merge({outB0, outB1, outB2, outB3, outA0})), "bad-house-merge-not-listed");
    {
        CHouse hList = sc.house;   // a CHANGE coin is no pledge
        const COutPoint outC = sc.AddCoin(COutPoint(uint256S("ec2c"), 0), COIN, 900);
        hList.EscrowListAdd(HOUSE_ESCROW_LIST_CHANGE, outC);
        PledgeScene sc2 = sc;
        sc2.house = hList;
        CValidationState state;
        CHouse out;
        BOOST_CHECK(!sc2.Check(sc2.Merge({outB0, outB1, outB2, outB3, outC}), H, OpPath::BLOCK, state, out));
        BOOST_CHECK_EQUAL(Reason(state), "bad-house-merge-not-listed");
    }
    // Every coin the partner held at the block's start
    BOOST_CHECK_EQUAL(Refusal(sc.Merge({outB0, outB1, outB2})), "bad-house-merge-pledge-left");
    BOOST_CHECK_EQUAL(Refusal(sc.Merge({outB1, outB2, outB3})), "bad-house-merge-pledge-left");
    {
        CValidationState state;
        CHouse out;
        int nDoS = 0;
        BOOST_CHECK(!sc.Check(sc.Merge({outB0, outB1, outB2}), H, OpPath::ATMP, state, out));
        BOOST_CHECK_EQUAL(Reason(state, &nDoS), "bad-house-merge-pledge-left");
        BOOST_CHECK_EQUAL(nDoS, 0);
    }
    // A listed coin spent before the block's start isn't held
    {
        PledgeScene sc2 = sc;
        sc2.mapCoin[outB3].Clear();
        CValidationState state;
        CHouse out;
        BOOST_CHECK_MESSAGE(sc2.Check(sc2.Merge({outB0, outB1, outB2}), H, OpPath::BLOCK, state, out), Reason(state));
    }
    // The output must hold the sum
    BOOST_CHECK_EQUAL(Refusal(sc.Merge(vAllB, HOUSE_ESCROW_LIST_PLEDGE, 19 * COIN - 1)), "bad-house-merge-output");

    // Accepted: the effect
    const CMutableTransaction m = sc.Merge(vAllB);
    CValidationState state;
    CHouse out;
    BOOST_REQUIRE_MESSAGE(sc.Check(m, H, OpPath::BLOCK, state, out), Reason(state));
    const COutPoint outM(m.GetHash(), 0);
    const HousePartner& pB = out.vPartner[1];
    BOOST_CHECK(pB.vOutPledge == std::vector<COutPoint>{outM});
    BOOST_CHECK(pB.outMerged == outM);
    BOOST_CHECK_EQUAL(pB.amountMergedFounding, 10 * COIN);
    BOOST_REQUIRE_EQUAL(pB.vMergedPart.size(), 2U);   // 1000 (2 + 3, one part) and 2000
    BOOST_CHECK_EQUAL(pB.vMergedPart[0].nHeight, 1000U);
    BOOST_CHECK_EQUAL(pB.vMergedPart[0].amount, 5 * COIN);
    BOOST_CHECK_EQUAL(pB.vMergedPart[1].nHeight, 2000U);
    BOOST_CHECK_EQUAL(pB.vMergedPart[1].amount, 4 * COIN);
    BOOST_CHECK_EQUAL(pB.amountPledge, sc.house.vPartner[1].amountPledge);   // cumulative, unchanged
    BOOST_CHECK(out.vPartner[0].vOutPledge == sc.house.vPartner[0].vOutPledge);
    BOOST_CHECK(out.vPartner[0].outMerged.IsNull());
    BOOST_CHECK(HousePledgePartsValid(pB));

    // A second merge: the merged coin's record carries over, a new coin at an old height joins its part
    PledgeScene sc3 = sc;
    sc3.house = out;
    sc3.AddCoin(outM, 19 * COIN, H);
    const COutPoint outB4 = sc3.Topup(1, COIN, 2000);
    const COutPoint outB5 = sc3.Topup(1, COIN, 2500);
    const CMutableTransaction m2 = sc3.Merge({outM, outB4, outB5});
    CValidationState state2;
    CHouse out2;
    BOOST_REQUIRE_MESSAGE(sc3.Check(m2, H + 5, OpPath::BLOCK, state2, out2), Reason(state2));
    const HousePartner& pB2 = out2.vPartner[1];
    BOOST_CHECK_EQUAL(pB2.amountMergedFounding, 10 * COIN);
    BOOST_REQUIRE_EQUAL(pB2.vMergedPart.size(), 3U);
    BOOST_CHECK_EQUAL(pB2.vMergedPart[1].amount, 5 * COIN);   // 2000: 4 + 1
    BOOST_CHECK_EQUAL(pB2.vMergedPart[2].nHeight, 2500U);
    // Leaving the merged coin out
    {
        CValidationState s;
        CHouse o;
        BOOST_CHECK(!sc3.Check(sc3.Merge({outB4, outB5}), H + 5, OpPath::BLOCK, s, o));
        BOOST_CHECK_EQUAL(Reason(s), "bad-house-merge-pledge-left");
    }
    // A merged record that doesn't match its coin: damage, never carried on (0, the node's own record)
    {
        PledgeScene sc4 = sc3;
        sc4.house.vPartner.Edit(1).amountMergedFounding = 9 * COIN;
        TestDamageWatch watch;
        CValidationState s;
        CHouse o;
        int nDoS = -1;
        BOOST_CHECK(!sc4.Check(sc4.Merge({outM, outB4, outB5}), H + 5, OpPath::BLOCK, s, o));
        BOOST_CHECK_EQUAL(Reason(s, &nDoS), "bad-house-merge-parts-damaged");
        BOOST_CHECK_EQUAL(nDoS, 0);
        BOOST_CHECK(watch.Seen());
    }
    // The parts cap: 128 heights merge, the 129th doesn't
    {
        PledgeScene sc5 = sc3;
        HousePartner& p = sc5.house.vPartner.Edit(1);
        p.vMergedPart.clear();
        p.amountMergedFounding = 0;
        for (uint32_t k = 0; k < MAX_HOUSE_PLEDGE_PARTS; k++)
            p.vMergedPart.emplace_back(10000 + k, 1000);
        sc5.mapCoin[outM].out.nValue = (CAmount)MAX_HOUSE_PLEDGE_PARTS * 1000;
        p.vOutPledge = {outM};
        const COutPoint outOld = sc5.Topup(1, COIN, 10000);   // an existing height: 128 parts
        CValidationState s;
        CHouse o;
        BOOST_CHECK_MESSAGE(sc5.Check(sc5.Merge({outM, outOld}), H + 5, OpPath::BLOCK, s, o), Reason(s));
        BOOST_CHECK_EQUAL(o.vPartner[1].vMergedPart.size(), MAX_HOUSE_PLEDGE_PARTS);
        const COutPoint outNew = sc5.Topup(1, COIN, 20000);   // a new height: 129
        CValidationState s2;
        BOOST_CHECK(!sc5.Check(sc5.Merge({outM, outOld, outNew}), H + 5, OpPath::BLOCK, s2, o));
        BOOST_CHECK_EQUAL(Reason(s2), "bad-house-merge-parts-full");
    }
    // The block-start read: a same-block TOPUP's coin is on the record so far but not the block's start. The merge of
    // the block-start coins is valid and leaves it listed; a merge that takes it is not.
    {
        CHouse hStaged = sc.house;
        const COutPoint outNew(uint256S("ec2a03"), 0);
        sc.AddCoin(outNew, COIN, H);
        hStaged.vPartner.Edit(1).vOutPledge.push_back(outNew);
        std::sort(hStaged.vPartner.Edit(1).vOutPledge.begin(), hStaged.vPartner.Edit(1).vOutPledge.end());
        CValidationState s;
        CHouse o;
        BOOST_REQUIRE_MESSAGE(sc.Check(m, H, OpPath::BLOCK, s, o, &hStaged), Reason(s));
        BOOST_CHECK(std::count(o.vPartner[1].vOutPledge.begin(), o.vPartner[1].vOutPledge.end(), outNew) == 1);
        BOOST_CHECK_EQUAL(o.vPartner[1].vOutPledge.size(), 2U);
        std::vector<COutPoint> vWith = vAllB;
        vWith.push_back(outNew);
        BOOST_CHECK_EQUAL(Refusal(sc.Merge(vWith), OpPath::BLOCK, &hStaged), "bad-house-merge-not-listed");
    }
}

// Tail RECLAIM is the one other op that removes pledge entries: when it takes the merged coin, the parts go with it.
BOOST_AUTO_TEST_CASE(ec2_reclaim_clears_the_parts)
{
    Ec2Switch sw(0);
    const int H = 3000;
    PledgeScene sc;
    sc.house.status = HOUSE_STATUS_WOUNDDOWN;
    HousePartner& pB = sc.house.vPartner.Edit(1);
    pB.status = HOUSE_PARTNER_TAIL;
    pB.nTailUnlockHeight = H - 1;
    const COutPoint outM = sc.AddCoin(COutPoint(uint256S("ec2a01"), 0), 12 * COIN, 1200);
    pB.vOutPledge = {outM};
    pB.outMerged = outM;
    pB.amountMergedFounding = 10 * COIN;
    pB.vMergedPart = {CPledgePart(1000, 2 * COIN)};
    const COutPoint outT = sc.Topup(1, COIN, 1500);
    const auto Reclaim = [&](const std::vector<COutPoint>& vIn) {
        CMutableTransaction m;
        m.nVersion = TRANSACTION_HOUSE_VERSION;
        m.nHouseOp = HOUSE_OP_RECLAIM;
        CAmount nSum = 0;
        for (const COutPoint& out : vIn) {
            m.vin.push_back(CTxIn(out));
            nSum += sc.Value(out);
        }
        m.vout.push_back(CTxOut(nSum - 10000, Ec2Plain(9)));
        HouseReclaim rec;
        rec.nHouseID = sc.house.nHouseID;
        rec.nPartnerIndex = 1;
        m.vchHousePayload = Ec2Ser(rec);
        BOOST_REQUIRE(sc.vKey[1].Sign(HouseReclaimSigHash(CTransaction(m), sc.house.houseID), rec.vchSig));
        m.vchHousePayload = Ec2Ser(rec);
        return m;
    };
    {
        CValidationState state;
        CHouse out;
        BOOST_REQUIRE_MESSAGE(sc.Check(Reclaim({outT}), H, OpPath::BLOCK, state, out), Reason(state));
        BOOST_CHECK(out.vPartner[1].outMerged == outM);   // kept: the merged coin is still the partner's
        BOOST_CHECK_EQUAL(out.vPartner[1].vMergedPart.size(), 1U);
        CHouse r;
        BOOST_CHECK(DeserializeHousePartners(SerializeHousePartners(out), r));
    }
    {
        CValidationState state;
        CHouse out;
        BOOST_REQUIRE_MESSAGE(sc.Check(Reclaim({outM, outT}), H, OpPath::BLOCK, state, out), Reason(state));
        BOOST_CHECK(out.vPartner[1].vOutPledge.empty());
        BOOST_CHECK(out.vPartner[1].outMerged.IsNull());
        BOOST_CHECK_EQUAL(out.vPartner[1].amountMergedFounding, 0);
        BOOST_CHECK(out.vPartner[1].vMergedPart.empty());
        BOOST_CHECK_EQUAL((uint8_t)SerializeHousePartners(out)[0], HOUSE_PARTNERS_SER_VERSION_NO_PAR);
    }
}

// The tranche fold at a pledge MERGE: a partner's tranches 16 ramp periods clean fold into one at the first one's place
// (summed, at the latest start); capacity is unchanged; the decision reads the block-start record (a same-block protest
// changes nothing), and the fold stands aside with fewer than two, a tranche sum past amountPledge, a missing clock
// record, or a second gram-schedule entry.
namespace {
Readout<int64_t> HoleAt7(int nHeight)
{
    if (nHeight == 7) {
        DamageScope::Record("a test clock record");
        return Readout<int64_t>::Unknown();
    }
    return Readout<int64_t>::Known(nHeight);
}
} // namespace
BOOST_AUTO_TEST_CASE(ec2_tranche_fold)
{
    const uint32_t P = Params().GetConsensus().GramAt(1).nRampPeriodBlocks;
    BOOST_REQUIRE(P > 0);
    const int H = 100 + 16 * (int)P + 1000;
    PledgeScene sc;
    CHouse& h = sc.house;
    h.vPartner.Edit(1).amountPledge = 30 * COIN;
    h.vEscrowTranche.Edit().emplace_back(1, 10 * COIN, 100);              // 0: B, full
    h.vEscrowTranche.Edit().emplace_back(0, 10 * COIN, 100);              // 1: A, full (another partner's: stays)
    h.vEscrowTranche.Edit().emplace_back(1, 5 * COIN, 600);               // 2: B, full
    h.vEscrowTranche.Edit().emplace_back(1, 5 * COIN, (uint32_t)H - 10);  // 3: B, young
    const auto Capacity = [&](const CHouse& house) {
        const auto fnPrev = g_fnCapitalForChecksTestOverride;
        g_fnCapitalForChecksTestOverride = nullptr;
        CUnitsView units(nullptr);
        LOCK(cs_main);   // ReadViewScope asserts cs_main (D4-S1)
        ReadViewScope scope(&units);
        CHouseCapital cap;
        BOOST_REQUIRE(HouseCapitalForChecks(house, H, 0, cap));
        g_fnCapitalForChecksTestOverride = fnPrev;
        return cap.nCapacityMg;
    };
    {
        CHouse hOut = h;
        BOOST_REQUIRE(HouseFoldRampedTranches(h, hOut, 1, H));
        BOOST_REQUIRE_EQUAL(hOut.vEscrowTranche.size(), 3U);
        BOOST_CHECK_EQUAL(hOut.vEscrowTranche[0].nPartner, 1U);
        BOOST_CHECK_EQUAL(hOut.vEscrowTranche[0].amount, 15 * COIN);
        BOOST_CHECK_EQUAL(hOut.vEscrowTranche[0].nStartHeight, 600U);
        BOOST_CHECK_EQUAL(hOut.vEscrowTranche[1].nPartner, 0U);
        BOOST_CHECK_EQUAL(hOut.vEscrowTranche[2].nStartHeight, (uint32_t)H - 10);
        BOOST_CHECK_EQUAL(Capacity(hOut), Capacity(h));
        // A later protest resets every tranche alike: still the same capacity
        CHouse hP = h, hPOut = hOut;
        hP.nProtestHeight = hPOut.nProtestHeight = (uint32_t)H - 5;
        BOOST_CHECK_EQUAL(Capacity(hPOut), Capacity(hP));
    }
    {
        // A same-block protest (on the record so far only): the same tranches fold
        CHouse hStaged = h;
        hStaged.nProtestHeight = (uint32_t)H;
        BOOST_REQUIRE(HouseFoldRampedTranches(h, hStaged, 1, H));
        BOOST_CHECK_EQUAL(hStaged.vEscrowTranche.size(), 3U);
        // A protest at the block's start, recent: nothing is clean long enough
        CHouse hStart = h;
        hStart.nProtestHeight = (uint32_t)H - 100;
        CHouse hOut = hStart;
        BOOST_CHECK(!HouseFoldRampedTranches(hStart, hOut, 1, H));
        BOOST_CHECK_EQUAL(hOut.vEscrowTranche.size(), 4U);
    }
    {
        CHouse hOut = h;   // one full tranche only: nothing folds
        BOOST_CHECK(!HouseFoldRampedTranches(h, hOut, 0, H));
        CHouse hOver = h;   // the partner's tranches past its amountPledge
        hOver.vPartner.Edit(1).amountPledge = 19 * COIN;
        CHouse hOverOut = hOver;
        BOOST_CHECK(!HouseFoldRampedTranches(hOver, hOverOut, 1, H));
        CHouse hDiff = h;   // the record so far differs from the block's start where it would fold
        hDiff.vEscrowTranche.Edit()[2].amount += 1;
        BOOST_CHECK(!HouseFoldRampedTranches(h, hDiff, 1, H));
    }
    {
        // A missing clock record: no fold (the read recorded the damage)
        CHouse hHole = h;
        hHole.vEscrowTranche.Edit()[0].nStartHeight = 7;
        const ClockAtFn fnPrev = g_fnClockAt;
        g_fnClockAt = &HoleAt7;
        TestDamageWatch watch;
        CHouse hOut = hHole;
        BOOST_CHECK(!HouseFoldRampedTranches(hHole, hOut, 1, H));
        BOOST_CHECK(watch.Seen());
        g_fnClockAt = fnPrev;
    }
    {
        // A second gram-schedule entry stops the fold
        Consensus::Params& consensus = const_cast<Consensus::Params&>(Params().GetConsensus());
        Consensus::GramStep step = consensus.vGramSchedule.front();
        step.nHeight = 100000000;
        consensus.vGramSchedule.push_back(step);
        CHouse hOut = h;
        const bool fFolded = HouseFoldRampedTranches(h, hOut, 1, H);
        consensus.vGramSchedule.pop_back();
        BOOST_CHECK(!fFolded);
    }
}

BOOST_AUTO_TEST_SUITE_END()

// ---------------------------------------------------------------------------------------------------------------------
// On a chain (regtest, the switch on): HR2-8 and the same-block order with TOPUP's cap, D2-1's two merges in a block and
// in the pool, two partners' merges with a TOPUP in every order, the sweep, the HouseDB round trip, the undo, and a
// forged record on the block path.
// ---------------------------------------------------------------------------------------------------------------------
namespace {
struct Ec2ChainSetup : public TestChain100Setup {
    sidechain_test::RegtestFamilyScope family;
    sidechain_test::SideDBScope sideDBs;
    sidechain_test::BlockCheckedRecorder checked;
    CBasicKeyStore keystore;
    CKey keyPay;
    std::vector<CKey> vKey;
    CScript scriptPay;
    uint32_t nNext = 0;
    const int nFamilyBefore;
    CHouse house;

    Ec2ChainSetup() : nFamilyBefore(Params().GetConsensus().nFamilyRuleHeight)
    {
        keyPay.MakeNewKey(true);
        keystore.AddKey(keyPay);
        scriptPay = GetScriptForDestination(keyPay.GetPubKey().GetID());
        UpdateFamilyRuleHeight(0);
        Connect(Block({}));
        Connect(Block({}));
        house.nHouseID = 1;
        const std::string strClass = "ec2chain";
        house.houseID = Hash(strClass.begin(), strClass.end());
        house.txidRegister = uint256S("ec2f");
        house.nTier = HOUSE_TIER_MULTI_PARTNER;
        house.nThresholdM = 1;
        house.strClassID = strClass;
        house.nDenomMgGold = 1000;
        house.status = HOUSE_STATUS_OPEN;
        house.nRegisteredHeight = 1;
        house.nLastAttestHeight = Height();
        for (int j = 0; j < 2; j++) {
            vKey.emplace_back();
            vKey.back().MakeNewKey(true);
            HousePartner p;
            p.vchPubKey = Ec2Pub(vKey.back());
            p.status = HOUSE_PARTNER_ACTIVE;
            p.amountPledge = 10 * COIN;
            p.vOutPledge.push_back(Escrow(10 * COIN, COutPoint(house.txidRegister, j)));
            house.vPartner.Add(p);
        }
    }
    ~Ec2ChainSetup()
    {
        mempool.clear();
        UpdateFamilyRuleHeight(nFamilyBefore);
    }

    COutPoint NewOut() { return COutPoint(uint256S(strprintf("%x", 0xec200000 + ++nNext)), 0); }
    COutPoint Fund()
    {
        const COutPoint o = NewOut();
        LOCK(cs_main);
        pcoinsTip->AddCoin(o, Coin(CTxOut(COIN, scriptPay), 1, false, false, false, uint256()), false);
        return o;
    }
    COutPoint Escrow(CAmount v, COutPoint o = COutPoint())
    {
        if (o.IsNull())
            o = NewOut();
        Coin coin(CTxOut(v, HouseEscrowScript(house.houseID)), 1, false, false, false, uint256());
        coin.SetHouseEscrow(house.nHouseID);
        LOCK(cs_main);
        pcoinsTip->AddCoin(o, std::move(coin), false);
        return o;
    }
    /** Partner j's pledge list grown to n coins (each 0.2 coin). */
    void GrowPledges(size_t j, size_t n)
    {
        std::vector<COutPoint>& v = house.vPartner.Edit(j).vOutPledge;
        while (v.size() < n) {
            v.push_back(Escrow(COIN / 5));
            house.vPartner.Edit(j).amountPledge += COIN / 5;
        }
        std::sort(v.begin(), v.end());
    }
    void Write()
    {
        BOOST_REQUIRE(sidedb_test::WriteHouseRecord(*phousetree, house));
        BOOST_REQUIRE(phousetree->GetHouse(house.nHouseID, house));
    }
    CHouse Read()
    {
        CHouse h;
        BOOST_REQUIRE(phousetree->GetHouse(house.nHouseID, h));
        return h;
    }
    CAmount CoinValue(const COutPoint& out)
    {
        Coin coin;
        LOCK(cs_main);
        BOOST_REQUIRE(pcoinsTip->GetCoin(out, coin));
        return coin.out.nValue;
    }
    /** A pledge MERGE of partner j's listed coins (all of them unless vIn names some), fee from a fresh coin. */
    CTransactionRef Merge(size_t j, std::vector<COutPoint> vIn = {}, CAmount nFee = 100000)
    {
        if (vIn.empty())
            vIn = house.vPartner[j].vOutPledge;
        CMutableTransaction m;
        m.nVersion = TRANSACTION_HOUSE_VERSION;
        m.nHouseOp = HOUSE_OP_ESCROW_MERGE;
        CAmount nSum = 0;
        for (const COutPoint& out : vIn) {
            m.vin.push_back(CTxIn(out, CScript()));
            nSum += CoinValue(out);
        }
        m.vin.push_back(CTxIn(Fund()));
        m.vout.push_back(CTxOut(nSum, HouseEscrowScript(house.houseID)));
        m.vout.push_back(CTxOut(COIN - nFee, scriptPay));
        HouseEscrowMerge pay;
        pay.nHouseID = house.nHouseID;
        pay.nList = HOUSE_ESCROW_LIST_PLEDGE;
        m.vchHousePayload = Ec2Ser(pay);
        BOOST_REQUIRE(SignSignature(keystore, scriptPay, m, m.vin.size() - 1, COIN, SIGHASH_ALL));
        return MakeTransactionRef(std::move(m));
    }
    /** Partner j's TOPUP of v, a new tranche (the partner's newest isn't young). */
    CTransactionRef Topup(size_t j, CAmount v)
    {
        CMutableTransaction m;
        m.nVersion = TRANSACTION_HOUSE_VERSION;
        m.nHouseOp = HOUSE_OP_TOPUP;
        m.vin.push_back(CTxIn(Fund()));
        m.vout.push_back(CTxOut(v, HouseEscrowScript(house.houseID)));
        m.vout.push_back(CTxOut(COIN - v - 100000, scriptPay));
        HouseTopup t;
        t.nHouseID = house.nHouseID;
        t.nPartnerIndex = (uint32_t)j;
        m.vchHousePayload = Ec2Ser(t);
        BOOST_REQUIRE(vKey[j].Sign(HouseTopupSigHash(CTransaction(m), house.houseID), t.vchSig));
        m.vchHousePayload = Ec2Ser(t);
        BOOST_REQUIRE(SignSignature(keystore, scriptPay, m, 0, COIN, SIGHASH_ALL));
        return MakeTransactionRef(std::move(m));
    }
    /** A block on the tip: coinbase only from the template (nothing pooled), then vtx in this order. */
    std::shared_ptr<const CBlock> Block(const std::vector<CTransactionRef>& vtx)
    {
        BlockAssembler::Options opts;
        opts.blockMinFeeRate = CFeeRate(MAX_MONEY);
        CBlock block;
        std::string strError;
        BOOST_REQUIRE_MESSAGE(BlockAssembler(Params(), opts).GenerateBMMBlock(block, strError, nullptr,
            std::vector<CMutableTransaction>(), uint256(), CScript() << OP_TRUE), strError);
        BOOST_REQUIRE_EQUAL(block.vtx.size(), 1U);
        {
            LOCK(cs_main);
            block.nTime = chainActive.Tip()->GetMedianTimePast() + 1;
        }
        for (const CTransactionRef& tx : vtx)
            block.vtx.push_back(tx);
        block.hashMerkleRoot = BlockMerkleRoot(block);
        return std::make_shared<const CBlock>(block);
    }
    void Connect(const std::shared_ptr<const CBlock>& pblock)
    {
        sidechain_test::ProcessBlockWithoutMainchain(pblock);
        LOCK(cs_main);
        BOOST_REQUIRE_MESSAGE(chainActive.Tip()->GetBlockHash() == pblock->GetHash(),
                              "a block didn't connect: " + checked.Reason(pblock->GetHash()));
    }
    /** Mine vtx in this order: "" if it connected (and stays the tip). */
    std::string Mine(const std::vector<CTransactionRef>& vtx)
    {
        const std::shared_ptr<const CBlock> pblock = Block(vtx);
        sidechain_test::ProcessBlockWithoutMainchain(pblock);
        return checked.Reason(pblock->GetHash());
    }
    void Undo()
    {
        CValidationState state;
        LOCK(cs_main);
        CBlockIndex* pindex = chainActive.Tip();
        BOOST_REQUIRE_MESSAGE(InvalidateBlock(state, Params(), pindex), "InvalidateBlock: " + FormatStateMessage(state));
        BOOST_REQUIRE(chainActive.Tip() == pindex->pprev);
        mempool.clear();
    }
    int Height()
    {
        LOCK(cs_main);
        return chainActive.Height();
    }
    std::string Atmp(const CTransactionRef& tx)
    {
        CValidationState state;
        LOCK(cs_main);
        return AcceptToMemoryPool(mempool, state, tx, nullptr, nullptr, false, 0) ? "" : state.GetRejectReason();
    }
};
} // namespace

BOOST_FIXTURE_TEST_SUITE(ec2_pledge_merge_chain_tests, Ec2ChainSetup)

// HR2-8: partner B at 64 pledge coins has its TOPUP refused; a merge, and the TOPUP is valid - in the same block only
// after the merge. The merged record survives HouseDB (written and read back) and the undo restores the record whole.
// HR1-5 and R5-12: what CLOSE and the settle must spend is now one coin for B.
BOOST_AUTO_TEST_CASE(ec2_hr2_8_merge_then_topup)
{
    GrowPledges(1, MAX_HOUSE_PLEDGE_OUTPOINTS);
    Write();
    const std::string strMasterBefore = SerializeHouseMasterV15(Read());
    const std::string strPBefore = SerializeHousePartners(Read());
    const CTransactionRef txTopup = Topup(1, COIN / 2);
    BOOST_CHECK_EQUAL(Atmp(txTopup), "bad-house-topup-outpoint-cap");
    mempool.clear();
    const CTransactionRef txMerge = Merge(1);
    BOOST_CHECK_EQUAL(Mine({txTopup, txMerge}), "bad-house-topup-outpoint-cap");
    BOOST_REQUIRE_EQUAL(Mine({txMerge, txTopup}), "");
    const CHouse h = Read();
    const HousePartner& pB = h.vPartner[1];
    BOOST_CHECK_EQUAL(pB.vOutPledge.size(), 2U);   // the merged coin and the TOPUP's
    BOOST_CHECK(pB.outMerged == COutPoint(txMerge->GetHash(), 0));
    BOOST_CHECK_EQUAL(pB.amountMergedFounding, 10 * COIN);
    BOOST_REQUIRE_EQUAL(pB.vMergedPart.size(), 1U);   // the grown coins: all at height 1
    BOOST_CHECK_EQUAL(pB.vMergedPart[0].amount, (CAmount)(MAX_HOUSE_PLEDGE_OUTPOINTS - 1) * (COIN / 5));
    BOOST_CHECK_EQUAL((uint8_t)SerializeHousePartners(h)[0], HOUSE_PARTNERS_SER_VERSION_MERGED);
    BOOST_CHECK(SerializeHouseMasterV15(h).find("merged-pledge") != std::string::npos);
    size_t nPledgeB = 0;
    for (const COutPoint& out : HouseEscrowOutpoints(h))
        nPledgeB += std::count(pB.vOutPledge.begin(), pB.vOutPledge.end(), out);
    BOOST_CHECK_EQUAL(nPledgeB, 2U);
    // The undo: the record as it was, both encodings
    Undo();
    BOOST_CHECK(SerializeHousePartners(Read()) == strPBefore);
    BOOST_CHECK(SerializeHouseMasterV15(Read()) == strMasterBefore);
}

// D2-1: two pledge MERGEs of one partner share every input. In a block, either order is a double spend, never
// "-pledge-left". In the pool the second is a conflict: of eleven sent, one stays pooled, and the next template takes it.
BOOST_AUTO_TEST_CASE(ec2_d2_1_two_merges_of_one_partner)
{
    GrowPledges(1, 4);
    Write();
    const CTransactionRef a = Merge(1), b = Merge(1);
    BOOST_CHECK_EQUAL(Mine({a, b}), "bad-txns-inputs-missingorspent");
    BOOST_CHECK_EQUAL(Mine({b, a}), "bad-txns-inputs-missingorspent");
    size_t nPooled = 0;
    for (int k = 0; k < 11; k++) {
        const CTransactionRef tx = k == 0 ? a : Merge(1);
        const std::string r = Atmp(tx);
        BOOST_CHECK_MESSAGE(k == 0 ? r.empty() : !r.empty(), strprintf("merge %d: %s", k, r.empty() ? "pooled" : r));
        nPooled += mempool.exists(tx->GetHash());
    }
    BOOST_CHECK_EQUAL(nPooled, 1U);
    CBlock block;
    std::string strError;
    BOOST_REQUIRE_MESSAGE(BlockAssembler(Params()).GenerateBMMBlock(block, strError, nullptr,
        std::vector<CMutableTransaction>(), uint256(), CScript() << OP_TRUE), strError);
    BOOST_CHECK_EQUAL(block.vtx.size(), 2U);
    BOOST_CHECK(block.vtx.size() == 2 && block.vtx[1]->GetHash() == a->GetHash());
}

// Two partners' merges and a TOPUP of one of them in one block: valid in every order, with the same record.
BOOST_AUTO_TEST_CASE(ec2_two_partners_and_a_topup_in_every_order)
{
    GrowPledges(0, 3);
    GrowPledges(1, 3);
    Write();
    std::vector<CTransactionRef> v = {Merge(0), Merge(1), Topup(1, COIN / 2)};
    std::sort(v.begin(), v.end());
    std::string strFirst;
    int nOrders = 0;
    do {
        const std::string r = Mine(v);
        BOOST_CHECK_MESSAGE(r.empty(), "order " + std::to_string(nOrders) + ": " + r);
        if (r.empty()) {
            const std::string s = SerializeHousePartners(Read());
            if (strFirst.empty())
                strFirst = s;
            BOOST_CHECK_MESSAGE(s == strFirst, "order " + std::to_string(nOrders) + " left another record");
            Undo();
        }
        nOrders++;
    } while (std::next_permutation(v.begin(), v.end()));
    BOOST_CHECK_EQUAL(nOrders, 6);
}

// A pooled MERGE, then a TOPUP of that partner confirms: at the next tip the MERGE no longer spends every coin the
// partner holds, and the sweep evicts it.
BOOST_AUTO_TEST_CASE(ec2_sweep_evicts_a_merge_a_topup_outdated)
{
    GrowPledges(1, 3);
    Write();
    const CTransactionRef txMerge = Merge(1);
    BOOST_REQUIRE_EQUAL(Atmp(txMerge), "");
    BOOST_REQUIRE_EQUAL(Mine({Topup(1, COIN / 2)}), "");
    BOOST_CHECK(!mempool.exists(txMerge->GetHash()));
}

// A forged record whose merged coin's parts don't sum to it: the block with a pledge MERGE of that coin doesn't
// connect and is never marked invalid (the node aborts on the damaged read); the pool refuses the merge.
BOOST_AUTO_TEST_CASE(ec2_forged_parts_abort_the_block)
{
    const COutPoint outM = Escrow(15 * COIN);
    HousePartner& pB = house.vPartner.Edit(1);
    pB.vOutPledge.push_back(outM);
    std::sort(pB.vOutPledge.begin(), pB.vOutPledge.end());
    pB.outMerged = outM;
    pB.amountMergedFounding = 10 * COIN;
    pB.vMergedPart = {CPledgePart(1, 4 * COIN)};   // 14, the coin holds 15
    Write();
    const CTransactionRef tx = Merge(1);
    BOOST_CHECK(!Atmp(tx).empty());
    BOOST_CHECK(!mempool.exists(tx->GetHash()));
    uint256 hashParent;
    {
        LOCK(cs_main);
        hashParent = chainActive.Tip()->GetBlockHash();
    }
    const std::shared_ptr<const CBlock> pblock = Block({tx});
    sidechain_test::ProcessBlockWithoutMainchain(pblock);
    {
        LOCK(cs_main);
        BOOST_CHECK(chainActive.Tip()->GetBlockHash() == hashParent);
        const auto it = mapBlockIndex.find(pblock->GetHash());
        BOOST_REQUIRE(it != mapBlockIndex.end());
        BOOST_CHECK_MESSAGE(!(it->second->nStatus & BLOCK_FAILED_MASK), "the block was marked invalid");
    }
    BOOST_CHECK(GetWarnings("statusbar").find("Damaged database record") != std::string::npos);
    ClearTestShutdownRequest();
    SetMiscWarning("");
}

BOOST_AUTO_TEST_SUITE_END()
