// Copyright (c) 2026 The FreeBank developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// ===========================================================================
// testing (2026-12-05), HR3-2 (houses max pass 3 #2; security 12-04: Medium, "failure heights are scheduled and the
// top-up cures nothing, so the mover tops up in the last block with no risk"; houses batch, Michael
// 12-05 "Do the fixes"). A failed house's residual (pot less the senior tranche) is split by each partner's live pledge
// frozen at materialization, while the pot also holds non-pledge escrow (a DEFER's till lock, change, brassage, bill
// repayments). TOPUP is open at Stressed and Deferred on the partner's own signature, so a partner who tops up after the
// stress origin takes part of the co-partners' share of that non-pledge surplus; as the top-up grows, nearly all of it.
// Fix direction (security): split the surplus by weights frozen at the stress origin (or the DEFER, if earlier) and
// return later top-ups at par. freebankd 12-05: HouseResidualShares (note.h) is the split's one place; the late money
// is frozen in a new per-partner field read there.
//
// The rule, read only through the real paths (a real TOPUP mined in a block, MaterializeInsolvency, HouseResidualShares),
// compares the failed house with its twin that never got the top-up (the same record with partner B's pledge list and
// tranche as they stood before the TOPUP block):
//   - co-partner A gets at least what A gets in the twin (late money takes nothing from A);
//   - mover B gets at most its late money plus what B gets in the twin.
// House: partners A and B, 10 coins each since registration, 30 coins of non-pledge escrow, a protest live since S.
//   leg 1: B tops up 30 coins inside the cure window (Stressed); the house fails at the window's end.
//   leg 2 (security's condition (a)): B tops up early in a long cure window (set for the case), ~180 days of clock
//          pass, the house DEFERs, a recovery ATTEST lifts the suspension and re-arms the protest at R; the house fails
//          when the rest of the cure runs out. HouseStressOrigin is then R, more than L after the top-up, so only an
//          origin that keeps the raw nProtestHeight makes the top-up par. (The long span sits in the stressed window,
//          not the suspension: regtest caps a suspension at 400 clock blocks, far below L.)
//   leg 3 (security's condition (b), the lookback): B tops up at Open, inside L clock blocks before the stress origin
//          (L = ceil(swap deadline / 600) + HOUSE_CURE_SPACING_BLOCKS); then a fresh protest within the cure spacing of
//          the last episode's end fails the house at once (no cure). Par iff ClockSince(coin height, S) < L.
//   leg 4 (condition (c), the zero-weight fallback): every live pledge came in within L of the origin and none is a
//          REGISTER output (as when the founders' pledges are gone and only ADMIT or TOPUP money is left), so every
//          pledge is par and no weight is left; the rest of the residual is split by the par amounts. Passes on master
//          too (there the split by live pledge equals it); it guards the fix's fallback against a stuck surplus or a
//          division by zero.
//   leg 5 (the founding refinement, security OK 12-05): a house younger than L whose founding pledges are the
//          REGISTER's own outputs (COutPoint(txidRegister, i)), no clock jump; B tops up inside the cure window. The
//          founding money is never late, so it keeps its weight and only B's top-up is par. Without the refinement
//          every pledge is late and the zero-weight fallback splits by par: HR3-2's dilution again.
// The clock (unit tests count it in heights): block 1 lies GAP clock blocks before block 2, so the pledges seeded at
// height 1 are seasoned (older than L); every window from block 2 on counts as usual. Leg 4 seeds its pledges later.
// On master (no par tier) legs 1-3 fail both checks.
// ===========================================================================

#include <chainparams.h>
#include <coins.h>
#include <consensus/merkle.h>
#include <consensus/validation.h>
#include <house.h>
#include <key.h>
#include <keystore.h>
#include <miner.h>
#include <note.h>
#include <policy/policy.h>
#include <policy/rbf.h>
#include <pubkey.h>
#include <script/sign.h>
#include <script/standard.h>
#include <streams.h>
#include <test/sidechain_test_util.h>
#include <test/sidedb_test_access.h>
#include <test/test_bitcoin.h>
#include <txdb.h>
#include <txmempool.h>
#include <util.h>
#include <utilstrencodings.h>
#include <validation.h>

#include <boost/test/unit_test.hpp>

#include <functional>
#include <map>
#include <string>
#include <vector>

bool TipCoin(const COutPoint& out, Coin& coin);   // validation.cpp (UR3-9): ATMP's confirmed-coin resolver
bool MaterializeInsolvency(CHouse& house, int nHeight, const std::function<bool(const COutPoint&, Coin&)>& fnGetCoin,
                           OpPath path);   // validation_credit.cpp

namespace {

std::vector<unsigned char> Hr32V(const CPubKey& p) { return std::vector<unsigned char>(p.begin(), p.end()); }
CScript Hr32P2PKH(unsigned char c) { return CScript() << OP_DUP << OP_HASH160 << std::vector<unsigned char>(20, c) << OP_EQUALVERIFY << OP_CHECKSIG; }
template <typename T>
std::vector<unsigned char> Hr32Enc(const T& p)
{
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << p;
    return std::vector<unsigned char>(ss.begin(), ss.end());
}

const CAmount OP_FEE = 10000;   // the TOPUP's fee
const CAmount PLEDGE = 10 * COIN;   // each partner's registration pledge
const CAmount OTHER = 30 * COIN;    // non-pledge escrow in the pot (a change-list coin; leg 2: the DEFER's till lock)
const CAmount LATE = 30 * COIN;     // partner B's top-up after the stress origin

/** HOUSE_STRESSED_WINDOW for one case (a short cure, as regtest's -attestcadence gives gates); restored after. */
struct StressedWindowScope {
    const uint32_t nSaved;
    explicit StressedWindowScope(uint32_t n) : nSaved(HOUSE_STRESSED_WINDOW) { HOUSE_STRESSED_WINDOW = n; }
    ~StressedWindowScope() { HOUSE_STRESSED_WINDOW = nSaved; }
};

struct Hr32Setup : public TestChain100Setup {
    sidechain_test::RegtestFamilyScope family;
    sidechain_test::SideDBScope sideDBs;   // ATMP's contextual checks read the side DBs (TestingSetup makes none)
    sidechain_test::BlockCheckedRecorder checked;
    uint32_t nNext = 0;
    CBasicKeyStore keystore;
    std::map<COutPoint, CTxOut> mapOwned;
    CKey keyFund;
    CScript scriptFund;
    CKey keyA, keyB;   // partners 0 and 1

    const ClockAtFn fnClockPrev;
    static int s_nJumpAt;       // 0 = none; else s_nJump more clock blocks pass between blocks s_nJumpAt - 1 and s_nJumpAt
    static int64_t s_nJump;
    /** Block 1 is GAP clock blocks before block 2 (a house registered long ago); heights from 2 on count as usual, plus
     *  the case's own jump if it set one. */
    static Readout<int64_t> SeasonedClock(int nHeight)
    {
        static const int64_t GAP = (int64_t)HOUSE_CURE_SPACING_BLOCKS + 1000;   // past any L
        if (nHeight <= 1)
            return Readout<int64_t>::Known((int64_t)std::max(nHeight, 0));
        return Readout<int64_t>::Known((int64_t)nHeight + GAP + (s_nJumpAt != 0 && nHeight >= s_nJumpAt ? s_nJump : 0));
    }
    ~Hr32Setup()
    {
        g_fnClockAt = fnClockPrev;
        s_nJumpAt = 0;
        s_nJump = 0;
    }

    Hr32Setup() : fnClockPrev(g_fnClockAt)
    {
        s_nJumpAt = 0;
        s_nJump = 0;
        g_fnClockAt = &SeasonedClock;
        keyFund.MakeNewKey(true);
        keystore.AddKey(keyFund);
        scriptFund = GetScriptForDestination(keyFund.GetPubKey().GetID());
        MineEmpty(3);
    }

    /** n empty BMM blocks (each connect writes the side DBs' records too). cs_main not held. */
    void MineEmpty(int n)
    {
        for (int i = 0; i < n; i++) {
            CBlock block;
            std::string strError;
            BOOST_REQUIRE_MESSAGE(BlockAssembler(Params()).GenerateBMMBlock(block, strError, nullptr,
                std::vector<CMutableTransaction>(), uint256(), CScript() << OP_TRUE), strError);
            int nBefore = 0;
            {
                LOCK(cs_main);
                block.nTime = chainActive.Tip()->GetMedianTimePast() + 1;
                nBefore = chainActive.Height();
            }
            block.hashMerkleRoot = BlockMerkleRoot(block);
            sidechain_test::ProcessBlockWithoutMainchain(std::make_shared<const CBlock>(block));
            LOCK(cs_main);
            BOOST_REQUIRE_MESSAGE(chainActive.Height() == nBefore + 1, "setup: an empty block didn't connect");
        }
    }

    COutPoint NewOut() { return COutPoint(uint256S(strprintf("%x", 0x3b320000 + ++nNext)), 0); }
    COutPoint Fund(CAmount nValue = COIN)
    {
        const COutPoint o = NewOut();
        pcoinsTip->AddCoin(o, Coin(CTxOut(nValue, scriptFund), 1, false, false, false, uint256()), false);
        mapOwned[o] = CTxOut(nValue, scriptFund);
        return o;
    }
    COutPoint Escrow(uint32_t nHouseID, const uint256& houseID, CAmount nValue, uint32_t nCoinHeight = 1)
    {
        const COutPoint o = NewOut();
        Coin coin(CTxOut(nValue, HouseEscrowScript(houseID)), nCoinHeight, false, false, false, uint256());
        coin.SetHouseEscrow(nHouseID);
        pcoinsTip->AddCoin(o, std::move(coin), false);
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

    /** House nID, Open: partners A (0) and B (1), PLEDGE each, registered at nPledgeHeight (their coins and tranches); a
     *  1,000,000-unit book; OTHER coins of non-pledge escrow on the change list if fOther; nEpisodeEnd: the end of an
     *  earlier protest episode (0 = none). cs_main held. */
    void Seed(uint32_t nID, uint32_t nPledgeHeight, bool fOther, uint32_t nEpisodeEnd = 0, bool fRegisterOutputs = false)
    {
        keyA.MakeNewKey(true);
        keyB.MakeNewKey(true);
        CHouse h;
        h.nHouseID = nID;
        const std::string strClass = strprintf("hr32house%u", nID);
        h.houseID = Hash(strClass.begin(), strClass.end());
        h.nTier = HOUSE_TIER_MULTI_PARTNER;
        h.nThresholdM = 2;
        h.strClassID = strClass;
        h.nDenomMgGold = 1000;
        h.vchRedemptionDestPK = Hr32V(keyA.GetPubKey());
        h.status = HOUSE_STATUS_OPEN;
        h.nRegisteredHeight = nPledgeHeight;
        h.nLastAttestHeight = (uint32_t)chainActive.Height();
        h.nMintedUnits = 1000000;
        h.nEpisodeEndHeight = nEpisodeEnd;
        if (fRegisterOutputs) {   // the founding pledges are the REGISTER's own outputs (validation_house.cpp REGISTER)
            const std::string strReg = strprintf("hr32register%u", nID);
            h.txidRegister = Hash(strReg.begin(), strReg.end());
        }
        uint32_t i = 0;
        for (const CKey* k : {&keyA, &keyB}) {
            HousePartner p;
            p.vchPubKey = Hr32V(k->GetPubKey());
            p.status = HOUSE_PARTNER_ACTIVE;
            if (fRegisterOutputs) {
                const COutPoint o(h.txidRegister, i);
                Coin coin(CTxOut(PLEDGE, HouseEscrowScript(h.houseID)), nPledgeHeight, false, false, false, uint256());
                coin.SetHouseEscrow(nID);
                pcoinsTip->AddCoin(o, std::move(coin), false);
                p.vOutPledge.push_back(o);
            } else {
                p.vOutPledge.push_back(Escrow(nID, h.houseID, PLEDGE, nPledgeHeight));
            }
            p.amountPledge = PLEDGE;
            h.vPartner.Add(p);
            h.vEscrowTranche.Edit().emplace_back(i++, PLEDGE, nPledgeHeight);
        }
        if (fOther)
            h.EscrowListAdd(HOUSE_ESCROW_LIST_CHANGE, Escrow(nID, h.houseID, OTHER));
        BOOST_REQUIRE(SideDBTestAccess::WriteHouse(*phousetree, h));
        CHouse hRead;
        BOOST_REQUIRE(phousetree->GetHouse(nID, hRead));
        BOOST_REQUIRE_EQUAL(HouseEffectiveStatus(hRead, chainActive.Height() + 1), HOUSE_STATUS_OPEN);
    }

    /** A fresh protest at nHeight (the tip's block), as the protest ops write it (validation_note.cpp, the swap protest
     *  and NOTE_OP_PROTEST: HouseProtestEpisodeStart, then the open count and the heights). cs_main held. */
    CHouse Protest(uint32_t nID, uint32_t nHeight)
    {
        CHouse h;
        BOOST_REQUIRE(phousetree->GetHouse(nID, h));
        BOOST_REQUIRE_EQUAL(h.nProtestOpen, 0U);
        HouseProtestEpisodeStart(h, nHeight);
        h.nProtestOpen += 1;
        h.nProtestHeight = nHeight;
        h.nProtestDemandHeight = nHeight - 1;
        BOOST_REQUIRE(SideDBTestAccess::WriteHouse(*phousetree, h));
        CHouse hRead;
        BOOST_REQUIRE(phousetree->GetHouse(nID, hRead));
        return hRead;
    }

    CHouse Read(uint32_t nID)
    {
        LOCK(cs_main);
        CHouse h;
        BOOST_REQUIRE(phousetree->GetHouse(nID, h));
        return h;
    }
    int Tip()
    {
        LOCK(cs_main);
        return chainActive.Height();
    }

    /** The miner's own template on the tip (empty pool: coinbase only), then vtx; "" = connected. cs_main not held. */
    std::string MineTxs(const std::vector<CTransactionRef>& vtx)
    {
        CBlock block;
        std::string strError;
        BOOST_REQUIRE_MESSAGE(BlockAssembler(Params()).GenerateBMMBlock(block, strError, nullptr,
            std::vector<CMutableTransaction>(), uint256(), CScript() << OP_TRUE), strError);
        BOOST_REQUIRE_EQUAL(block.vtx.size(), 1U);
        {
            LOCK(cs_main);
            block.nTime = chainActive.Tip()->GetMedianTimePast() + 1;
        }
        for (const CTransactionRef& tx : vtx)
            block.vtx.push_back(tx);
        const int nCommit = GetWitnessCommitmentIndex(block);   // the template's commitment covers the coinbase alone
        if (nCommit != -1) {
            CMutableTransaction cb(*block.vtx[0]);
            cb.vout.erase(cb.vout.begin() + nCommit);
            block.vtx[0] = MakeTransactionRef(std::move(cb));
            LOCK(cs_main);
            GenerateCoinbaseCommitment(block, chainActive.Tip(), Params().GetConsensus());
        }
        block.hashMerkleRoot = BlockMerkleRoot(block);
        const std::shared_ptr<const CBlock> pblock = std::make_shared<const CBlock>(block);
        sidechain_test::ProcessBlockWithoutMainchain(pblock);
        return checked.Reason(pblock->GetHash());
    }

    /** Partner nPartner's signed TOPUP of nValue, mined in the next block; it merges into the partner's young tranche
     *  when the rules require it (as a wallet builds it). "" = connected. */
    std::string MineTopup(uint32_t nID, uint32_t nPartner, const CKey& key, CAmount nValue)
    {
        CMutableTransaction mtx;
        {
            LOCK(cs_main);
            CHouse h;
            BOOST_REQUIRE(phousetree->GetHouse(nID, h));
            HouseTopup t;
            t.nHouseID = nID;
            t.nPartnerIndex = nPartner;
            t.amountMergePrior = 0;
            t.nMergePriorStart = 0;
            size_t nNewest = 0;
            if (HouseTopupMergeRequired(h, nPartner, chainActive.Height() + 1, nNewest)) {
                t.amountMergePrior = h.vEscrowTranche[nNewest].amount;
                t.nMergePriorStart = h.vEscrowTranche[nNewest].nStartHeight;
            }
            mtx.nVersion = TRANSACTION_HOUSE_VERSION;
            mtx.nHouseOp = HOUSE_OP_TOPUP;
            mtx.vin.push_back(CTxIn(Fund(nValue + COIN)));
            mtx.vout.emplace_back(nValue, HouseEscrowScript(h.houseID));
            mtx.vout.emplace_back(COIN - OP_FEE, Hr32P2PKH(0x54));
            mtx.vchHousePayload = Hr32Enc(t);
            BOOST_REQUIRE(key.Sign(HouseTopupSigHash(CTransaction(mtx), h.houseID), t.vchSig));
            mtx.vchHousePayload = Hr32Enc(t);
            SignOwned(mtx);
        }
        return MineTxs({MakeTransactionRef(mtx)});
    }

    /** The house after the TOPUP with partner nPartner's entry and the tranches as they stood before it: the twin that
     *  never got the top-up (every other field, the stress and deferral history included, as now). */
    static CHouse WithoutTopup(const CHouse& hNow, const CHouse& hBefore, uint32_t nPartner)
    {
        CHouse h = hNow;
        h.vPartner.Edit(nPartner) = hBefore.vPartner[nPartner];
        h.vEscrowTranche = hBefore.vEscrowTranche;
        return h;
    }

    struct Split {
        CAmount pot = 0, senior = 0, residual = 0, a = 0, b = 0, sum = 0;
    };
    /** Materialize a copy at nHeight (as the first waterfall op does) and split its residual (HouseResidualShares). */
    Split SplitAt(CHouse h, int nHeight)
    {
        LOCK(cs_main);
        Split s;
        BOOST_REQUIRE(MaterializeInsolvency(h, nHeight, TipCoin, OpPath::BLOCK));
        s.pot = h.amountInsolventPot;
        s.senior = SeniorSatsReserved(h.nInsolventUnits + h.nInsolventDepositPrincipal, h.nInsolventGoldMg,
                                      h.amountInsolventPot, h.nInsolventSatsPerGram);
        s.residual = s.pot > s.senior ? s.pot - s.senior : 0;
        std::vector<std::pair<size_t, CAmount>> v;
        HouseResidualShares(h, s.residual, v, s.sum);
        for (const auto& e : v)
            (e.first == 0 ? s.a : s.b) += e.second;
        return s;
    }

    /** The two checks, with the numbers in the log. */
    void CheckSplit(const std::string& strLeg, const Split& w, const Split& o)
    {
        BOOST_TEST_MESSAGE(strprintf("HR3-2 %s: twin without the top-up: pot %d, senior %d, residual %d -> A %d, B %d; "
                                     "with B's late %d: pot %d, residual %d -> A %d, B %d", strLeg, o.pot, o.senior,
                                     o.residual, o.a, o.b, LATE, w.pot, w.residual, w.a, w.b));
        BOOST_REQUIRE_MESSAGE(w.pot == o.pot + LATE && w.senior == o.senior,
                              "HR3-2 " + strLeg + " setup: the top-up should add exactly its value to the pot");
        BOOST_REQUIRE_MESSAGE(o.residual > 2 * PLEDGE, "HR3-2 " + strLeg + " setup: the twin's surplus should exceed the "
                              "pledges (the non-pledge escrow HR3-2 is about)");
        BOOST_CHECK_MESSAGE(w.a >= o.a, strprintf("HR3-2 %s: co-partner A got %d with B's late top-up, %d without: the "
                            "late money took %d of A's share", strLeg, w.a, o.a, o.a - w.a));
        BOOST_CHECK_MESSAGE(w.b <= o.b + LATE, strprintf("HR3-2 %s: mover B got %d, more than its late %d plus its "
                            "twin's %d (by %d)", strLeg, w.b, LATE, o.b, w.b - o.b - LATE));
        BOOST_CHECK(w.sum <= w.residual);
    }
};
int Hr32Setup::s_nJumpAt = 0;
int64_t Hr32Setup::s_nJump = 0;

/** L, security's lookback (condition (b)): ceil(swap deadline / 600) at the origin's gram + the cure spacing. */
int64_t LookbackL(uint32_t nOrigin)
{
    return ((int64_t)Params().GetConsensus().GramAt((int)nOrigin).nSwapDeadlineSecs + 599) / 600 +
           (int64_t)HOUSE_CURE_SPACING_BLOCKS;
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(hr3_2_late_topup_split_tests, Hr32Setup)

BOOST_AUTO_TEST_CASE(hr3_2_a_topup_inside_the_cure_window_takes_nothing_from_the_co_partner)
{
    StressedWindowScope window(30);
    MineEmpty(5);
    const uint32_t S = (uint32_t)Tip();
    {
        LOCK(cs_main);
        Seed(321, 1, true);
        BOOST_REQUIRE_EQUAL(HouseEffectiveStatus(Protest(321, S), (int)S + 1), HOUSE_STATUS_STRESSED);
    }
    MineEmpty(9);
    const CHouse hBefore = Read(321);
    const std::string r = MineTopup(321, 1, keyB, LATE);   // block S + 10, Stressed
    BOOST_REQUIRE_MESSAGE(r.empty(), "HR3-2 setup: B's TOPUP inside the cure window was refused: " + r);
    const CHouse hNow = Read(321);
    BOOST_REQUIRE_EQUAL(hNow.vPartner[1].amountPledge, PLEDGE + LATE);
    MineEmpty(25);   // past S + 30
    const int nM = Tip() + 1;
    BOOST_REQUIRE_EQUAL(HouseEffectiveStatus(hNow, nM), HOUSE_STATUS_INSOLVENT);
    BOOST_REQUIRE_EQUAL(HouseInsolventSince(hNow, nM), S + 30);
    CheckSplit("leg 1 (Stressed)", SplitAt(hNow, nM), SplitAt(WithoutTopup(hNow, hBefore, 1), nM));
}

BOOST_AUTO_TEST_CASE(hr3_2_b_topup_stays_late_after_the_protest_re_arms_more_than_l_later)
{
    const int64_t J = (int64_t)HOUSE_CURE_SPACING_BLOCKS + 100;   // ~180 days of clock between the top-up and the DEFER
    StressedWindowScope window((uint32_t)(J + 40));                // long enough to still be Stressed at the DEFER
    MineEmpty(5);
    const uint32_t S = (uint32_t)Tip();
    {
        LOCK(cs_main);
        Seed(322, 1, false);
        BOOST_REQUIRE_EQUAL(HouseEffectiveStatus(Protest(322, S), (int)S + 1), HOUSE_STATUS_STRESSED);
    }
    MineEmpty(4);
    const CHouse hBefore = Read(322);
    const std::string r = MineTopup(322, 1, keyB, LATE);   // block S + 5, Stressed
    BOOST_REQUIRE_MESSAGE(r.empty(), "HR3-2 setup: B's TOPUP inside the cure window was refused: " + r);
    const uint32_t T = (uint32_t)Tip();
    s_nJumpAt = Tip() + 1;
    s_nJump = J;
    MineEmpty(5);
    const uint32_t D = (uint32_t)Tip();   // S + 10
    {
        // The DEFER of block D, as CheckHouseOperation writes it (validation_house.cpp, HOUSE_OP_DEFER: the invocation,
        // the episode's counters, the till lock on the reserve list).
        LOCK(cs_main);
        CHouse h;
        BOOST_REQUIRE(phousetree->GetHouse(322, h));
        BOOST_REQUIRE_EQUAL(HouseEffectiveStatus(h, (int)D), HOUSE_STATUS_STRESSED);   // DEFER needs Stressed
        h.nLastAttestHeight = D;   // the house attests in the same block (ATTEST at Stressed with no deferral moves only
                                   // this; without it the ~180 days of silence would fail a suspended house at once)
        h.nDeferInvokedHeight = D;
        h.nDeferRenewals = 0;
        h.nDeferActivations++;
        h.nDeferLastActivation = D;
        h.nEpisodeAnchor = h.nProtestHeight;
        h.nEpisodeDeferBlocks = 0;
        h.fEpisodeFloorUsed = 0;
        h.fDeferInEpisode = 1;
        h.EscrowListAdd(HOUSE_ESCROW_LIST_RESERVE, Escrow(322, h.houseID, OTHER));
        BOOST_REQUIRE(SideDBTestAccess::WriteHouse(*phousetree, h));
        CHouse hRead;
        BOOST_REQUIRE(phousetree->GetHouse(322, hRead));
        BOOST_REQUIRE_EQUAL(HouseEffectiveStatus(hRead, (int)D + 1), HOUSE_STATUS_DEFERRED);
    }
    MineEmpty(5);
    const uint32_t R = (uint32_t)Tip();
    {
        // The recovery ATTEST of block R, as CheckHouseOperation writes it (validation_house.cpp, ATTEST, "a RECOVERY
        // attestation ... LIFTS an invoked deferral"): the live protest re-arms with the cure time it had left.
        LOCK(cs_main);
        CHouse h;
        BOOST_REQUIRE(phousetree->GetHouse(322, h));
        const bool fEpisode = h.fDeferInEpisode && HouseEpisodeCountersCurrent(h);
        BOOST_REQUIRE(h.ProtestLive() && fEpisode && h.nDeferEndedHeight == 0);
        const int64_t nElapsed = ClockSince(h.nProtestHeight, (int)h.nDeferInvokedHeight).Value();
        const uint64_t nLeft = (int64_t)HOUSE_STRESSED_WINDOW > nElapsed ? HOUSE_STRESSED_WINDOW - (uint64_t)nElapsed : 0;
        const uint64_t nFloor = std::min<uint64_t>(144, HOUSE_STRESSED_WINDOW);
        if (nLeft < nFloor)
            h.fEpisodeFloorUsed = 1;
        h.nCureLeft = (uint32_t)std::max<uint64_t>(std::max(nLeft, nFloor), 1);
        h.nEpisodeDeferBlocks += (uint32_t)std::max<int64_t>(ClockSince(h.nDeferInvokedHeight, (int)R).Value(), 0);
        h.fDeferInEpisode = 0;
        h.nDeferCumBlocks += R - h.nDeferInvokedHeight;
        h.nDeferInvokedHeight = 0;
        h.nDeferRenewals = 0;
        h.nDeferEndedHeight = R;
        h.nStressSinceHeight = 0;
        h.nLastAttestHeight = R;
        BOOST_REQUIRE(SideDBTestAccess::WriteHouse(*phousetree, h));
        CHouse hRead;
        BOOST_REQUIRE(phousetree->GetHouse(322, hRead));
        BOOST_REQUIRE_EQUAL(HouseEffectiveStatus(hRead, (int)R + 1), HOUSE_STATUS_STRESSED);
        // The trap: the stress origin is now R, and the top-up lies more than L before it.
        BOOST_REQUIRE_EQUAL(HouseStressOrigin(hRead, (int)R + 1), R);
        BOOST_REQUIRE_MESSAGE(ClockSince(T, (int)R).Value() >= LookbackL(R), strprintf("HR3-2 leg 2 setup: the top-up should "
                              "lie at least L (%d) clock blocks before R, not %d", LookbackL(R), ClockSince(T, (int)R).Value()));
    }
    const CHouse hNow = Read(322);
    BOOST_REQUIRE_EQUAL(hNow.vPartner[1].amountPledge, PLEDGE + LATE);
    MineEmpty((int)hNow.nCureLeft + 1);
    const int nM = Tip() + 1;
    BOOST_REQUIRE_EQUAL(HouseEffectiveStatus(hNow, nM), HOUSE_STATUS_INSOLVENT);
    CheckSplit("leg 2 (re-armed more than L later)", SplitAt(hNow, nM), SplitAt(WithoutTopup(hNow, hBefore, 1), nM));
}

BOOST_AUTO_TEST_CASE(hr3_2_c_topup_at_open_inside_the_lookback_before_a_no_cure_protest)
{
    StressedWindowScope window(30);
    MineEmpty(5);
    const uint32_t X = (uint32_t)Tip();   // an earlier protest episode ended here
    {
        LOCK(cs_main);
        Seed(323, 1, true, X);
    }
    MineEmpty(15);
    const CHouse hBefore = Read(323);
    const std::string r = MineTopup(323, 1, keyB, LATE);   // block X + 16, Open
    BOOST_REQUIRE_MESSAGE(r.empty(), "HR3-2 setup: B's TOPUP at Open was refused: " + r);
    MineEmpty(4);
    const uint32_t S = (uint32_t)Tip();   // X + 20: the protest, 4 blocks after the top-up
    {
        LOCK(cs_main);
        const CHouse h = Protest(323, S);
        BOOST_REQUIRE_MESSAGE(h.nNoCureHeight == S + 1, "HR3-2 setup: a protest within the cure spacing of the last "
                              "episode's end should fail the house at the next block (no cure)");
    }
    MineEmpty(1);
    const CHouse hNow = Read(323);
    const int nM = Tip() + 1;
    BOOST_REQUIRE_EQUAL(HouseEffectiveStatus(hNow, nM), HOUSE_STATUS_INSOLVENT);
    BOOST_REQUIRE_EQUAL(HouseInsolventSince(hNow, nM), S + 1);
    CheckSplit("leg 3 (lookback, no cure)", SplitAt(hNow, nM), SplitAt(WithoutTopup(hNow, hBefore, 1), nM));
}

BOOST_AUTO_TEST_CASE(hr3_2_d_a_house_younger_than_the_lookback_splits_the_rest_by_par)
{
    StressedWindowScope window(30);
    MineEmpty(15);
    const uint32_t P = (uint32_t)Tip();   // registered here: every pledge is inside L of the stress origin
    {
        LOCK(cs_main);
        Seed(324, P, true);
    }
    MineEmpty(5);
    const uint32_t S = (uint32_t)Tip();
    {
        LOCK(cs_main);
        BOOST_REQUIRE_EQUAL(HouseEffectiveStatus(Protest(324, S), (int)S + 1), HOUSE_STATUS_STRESSED);
    }
    MineEmpty(4);
    const std::string r = MineTopup(324, 1, keyB, LATE);   // block S + 5, Stressed
    BOOST_REQUIRE_MESSAGE(r.empty(), "HR3-2 setup: B's TOPUP inside the cure window was refused: " + r);
    MineEmpty(30);
    const CHouse hNow = Read(324);
    const int nM = Tip() + 1;
    BOOST_REQUIRE_EQUAL(HouseEffectiveStatus(hNow, nM), HOUSE_STATUS_INSOLVENT);
    const Split w = SplitAt(hNow, nM);
    const CAmount amountParA = PLEDGE, amountParB = PLEDGE + LATE, amountParSum = amountParA + amountParB;
    BOOST_REQUIRE_MESSAGE(w.residual > amountParSum, "HR3-2 leg 4 setup: the residual should cover every par amount");
    const CAmount amountRest = w.residual - amountParSum;
    const CAmount amountWantA = amountParA + HouseResidualShare(amountParA, amountRest, amountParSum);
    BOOST_TEST_MESSAGE(strprintf("HR3-2 leg 4 (every pledge late): residual %d, par A %d B %d, rest %d -> A %d, B %d, "
                                 "paid %d", w.residual, amountParA, amountParB, amountRest, w.a, w.b, w.sum));
    BOOST_CHECK_MESSAGE(w.residual - w.sum <= 2, strprintf("HR3-2 leg 4: %d of the residual %d was left unpaid with every "
                        "weight 0 (the fallback should split it by the par amounts)", w.residual - w.sum, w.residual));
    BOOST_CHECK_MESSAGE(w.a >= amountParA && w.b >= amountParB, strprintf("HR3-2 leg 4: a partner got less than its "
                        "par: A %d (par %d), B %d (par %d)", w.a, amountParA, w.b, amountParB));
    BOOST_CHECK_MESSAGE(w.a >= amountWantA - 1 && w.a <= amountWantA + 1, strprintf("HR3-2 leg 4: A got %d, not its par "
                        "plus its par-weighted part of the rest (%d)", w.a, amountWantA));
}

BOOST_AUTO_TEST_CASE(hr3_2_e_founding_pledges_of_a_young_house_keep_their_weight)
{
    StressedWindowScope window(30);
    MineEmpty(15);
    const uint32_t P = (uint32_t)Tip();   // registered here, well inside L of the origin: a young house
    {
        LOCK(cs_main);
        Seed(325, P, true, 0, true);
    }
    MineEmpty(5);
    const uint32_t S = (uint32_t)Tip();
    {
        LOCK(cs_main);
        BOOST_REQUIRE_EQUAL(HouseEffectiveStatus(Protest(325, S), (int)S + 1), HOUSE_STATUS_STRESSED);
        BOOST_REQUIRE_MESSAGE(ClockSince(P, (int)S).Value() < LookbackL(S), "HR3-2 leg 5 setup: the house should be younger than L");
    }
    MineEmpty(4);
    const CHouse hBefore = Read(325);
    BOOST_REQUIRE(!hBefore.txidRegister.IsNull() && hBefore.vPartner[0].vOutPledge[0].hash == hBefore.txidRegister &&
                  hBefore.vPartner[1].vOutPledge[0].hash == hBefore.txidRegister);
    const std::string r = MineTopup(325, 1, keyB, LATE);   // block S + 5, Stressed
    BOOST_REQUIRE_MESSAGE(r.empty(), "HR3-2 setup: B's TOPUP inside the cure window was refused: " + r);
    MineEmpty(30);
    const CHouse hNow = Read(325);
    const int nM = Tip() + 1;
    BOOST_REQUIRE_EQUAL(HouseEffectiveStatus(hNow, nM), HOUSE_STATUS_INSOLVENT);
    CheckSplit("leg 5 (young house, founding pledges)", SplitAt(hNow, nM), SplitAt(WithoutTopup(hNow, hBefore, 1), nM));
}

BOOST_AUTO_TEST_SUITE_END()
