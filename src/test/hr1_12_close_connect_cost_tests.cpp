// Copyright (c) 2026 The FreeBank developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// ===========================================================================
// testing (2026-12-05), HR1-12 (houses max pass 1 #12, re-found by passes 2, 3 and 5; security 12-04 on pass 5: Medium;
// houses batch, Michael 12-05 "Do the fixes"). ConnectBlock's proof-coin resolvers (the house-op
// and note-op sites) find a coin already spent by scanning every input of every earlier tx in the block, so a CLOSE or
// settle walking a house's lists pays (dead entries x the block's earlier inputs): pass 5 measured 1.13 s for one
// settle with 4,096 dead pledges after ~16.6k one-input txs. A producer who wins one bid can put several such ops
// behind a filler and overpay the coinbase by 1 sat: every node runs the walks, then refuses the block, and it repeats.
// Fix (security): index the block's spends once per ConnectBlock.
// The case: a materialized failed house past its claim window (MG1-1's fixture) with 4,096 dead RESERVE entries.
//   block A: K one-input filler txs (OP_TRUE coins) alone;   block B: K more filler txs, then the house's CLOSE.
// Both connect. The rule: the CLOSE adds under 0.25 s to B's connect (B's time less A's). On master it adds about 1 s
// (4,096 x K prevout compares); with an index, a few ms.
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

#include <chrono>

#include <boost/test/unit_test.hpp>

#include <functional>
#include <map>
#include <string>
#include <vector>

bool TipCoin(const COutPoint& out, Coin& coin);   // validation.cpp (UR3-9): ATMP's confirmed-coin resolver
bool MaterializeInsolvency(CHouse& house, int nHeight, const std::function<bool(const COutPoint&, Coin&)>& fnGetCoin,
                           OpPath path);   // validation_credit.cpp

namespace {

std::vector<unsigned char> Hr112V(const CPubKey& p) { return std::vector<unsigned char>(p.begin(), p.end()); }
CScript Hr112P2PKH(unsigned char c) { return CScript() << OP_DUP << OP_HASH160 << std::vector<unsigned char>(20, c) << OP_EQUALVERIFY << OP_CHECKSIG; }
template <typename T>
std::vector<unsigned char> Hr112Enc(const T& p)
{
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << p;
    return std::vector<unsigned char>(ss.begin(), ss.end());
}

const CAmount OP_FEE = 10000;        // the CLOSE's fee

struct Hr112Setup : public TestChain100Setup {
    sidechain_test::RegtestFamilyScope family;
    sidechain_test::SideDBScope sideDBs;   // ATMP's contextual checks read the side DBs (TestingSetup makes none)
    sidechain_test::BlockCheckedRecorder checked;
    uint32_t nNext = 0;
    CBasicKeyStore keystore;
    std::map<COutPoint, CTxOut> mapOwned;
    CKey keyFund;
    CScript scriptFund;
    CKey keyPartner;

    Hr112Setup()
    {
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

    COutPoint NewOut() { return COutPoint(uint256S(strprintf("%x", 0x3b120000 + ++nNext)), 0); }
    COutPoint Fund(CAmount nValue = COIN)
    {
        const COutPoint o = NewOut();
        pcoinsTip->AddCoin(o, Coin(CTxOut(nValue, scriptFund), 1, false, false, false, uint256()), false);
        mapOwned[o] = CTxOut(nValue, scriptFund);
        return o;
    }
    COutPoint Escrow(uint32_t nHouseID, const uint256& houseID, CAmount nValue)
    {
        const COutPoint o = NewOut();
        Coin coin(CTxOut(nValue, HouseEscrowScript(houseID)), 1, false, false, false, uint256());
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

    /** House nID, insolvent by a no-cure protest at nNoCure, materialized (the snapshot written, as a first waterfall op
     *  would): one partner with one live 10-coin pledge, a 1,000,000-unit book, an empty loan book, and two live 1-coin
     *  change-list coins C1, C2, and nDead
     *  listed RESERVE entries whose coins were already spent. */
    CHouse SeedHouse(uint32_t nID, uint32_t nNoCure, COutPoint& outPledge, COutPoint& outC1, COutPoint& outC2, size_t nDead)
    {
        keyPartner.MakeNewKey(true);
        CHouse h;
        h.nHouseID = nID;
        const std::string strClass = strprintf("hr112house%u", nID);
        h.houseID = Hash(strClass.begin(), strClass.end());
        h.nTier = HOUSE_TIER_BONDED_SOLO;
        h.nThresholdM = 1;
        h.strClassID = strClass;
        h.nDenomMgGold = 1000;
        h.vchRedemptionDestPK = Hr112V(keyPartner.GetPubKey());
        h.status = HOUSE_STATUS_OPEN;
        h.nRegisteredHeight = 1;
        h.nLastAttestHeight = 1;
        h.nNoCureHeight = nNoCure;
        h.nMintedUnits = 1000000;
        HousePartner p;
        p.vchPubKey = Hr112V(keyPartner.GetPubKey());
        p.status = HOUSE_PARTNER_ACTIVE;
        outPledge = Escrow(nID, h.houseID, 10 * COIN);
        p.vOutPledge.push_back(outPledge);
        p.amountPledge = 10 * COIN;
        h.vEscrowTranche.Edit().emplace_back(0u, 10 * COIN, 1u);
        h.vPartner.Add(p);
        outC1 = Escrow(nID, h.houseID, COIN);
        outC2 = Escrow(nID, h.houseID, COIN);
        h.EscrowListAdd(HOUSE_ESCROW_LIST_CHANGE, outC1);
        h.EscrowListAdd(HOUSE_ESCROW_LIST_CHANGE, outC2);
        for (size_t d = 0; d < nDead; d++)   // listed, but spent before any block here (never in the coins)
            h.EscrowListAdd(HOUSE_ESCROW_LIST_RESERVE, NewOut());
        const int nSpend = chainActive.Height() + 1;
        BOOST_REQUIRE(MaterializeInsolvency(h, nSpend, TipCoin, OpPath::BLOCK));
        BOOST_REQUIRE_EQUAL(h.amountInsolventPot, 12 * COIN);
        BOOST_REQUIRE(SideDBTestAccess::WriteHouse(*phousetree, h));
        CHouse hRead;
        BOOST_REQUIRE(phousetree->GetHouse(nID, hRead));
        BOOST_REQUIRE_EQUAL(HouseEffectiveStatus(hRead, nSpend), HOUSE_STATUS_INSOLVENT);
        BOOST_REQUIRE(!HouseClosed(hRead) && HouseCollectionDone(hRead, nSpend) && hRead.nLoanBookFace == 0);
        return hRead;
    }

    /** The miner's own template on the tip (empty pool: coinbase only), then vtx; connected or refused, and the seconds
     *  ProcessNewBlock took. cs_main not held. */
    std::string MineTimed(const std::vector<CTransactionRef>& vtx, double& dSeconds)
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
        const auto t0 = std::chrono::steady_clock::now();
        sidechain_test::ProcessBlockWithoutMainchain(pblock);
        dSeconds = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
        return checked.Reason(pblock->GetHash());
    }
    /** n filler txs, each spending a fresh OP_TRUE coin back to OP_TRUE. cs_main held. */
    std::vector<CTransactionRef> Filler(size_t n)
    {
        std::vector<CTransactionRef> vtx;
        vtx.reserve(n);
        for (size_t f = 0; f < n; f++) {
            const COutPoint o = NewOut();
            pcoinsTip->AddCoin(o, Coin(CTxOut(COIN, CScript() << OP_TRUE), 1, false, false, false, uint256()), false);
            CMutableTransaction mtx;
            mtx.vin.push_back(CTxIn(o));
            mtx.vout.push_back(CTxOut(COIN, CScript() << OP_TRUE));
            vtx.push_back(MakeTransactionRef(std::move(mtx)));
        }
        return vtx;
    }
};

} // namespace

BOOST_FIXTURE_TEST_SUITE(hr1_12_close_connect_cost_tests, Hr112Setup)

BOOST_AUTO_TEST_CASE(hr1_12_a_close_after_a_filler_costs_its_lists_not_lists_times_inputs)
{
    const size_t nDead = 4096;     // MAX_HOUSE_PARTNERS x MAX_HOUSE_PLEDGE_OUTPOINTS: what pass 5 used (RESERVE is uncapped)
    const size_t nFiller = 15000;  // one-input txs; with the coinbase and the CLOSE, under the 4M weight limit
    const uint32_t nNoCure = 2;
    MineEmpty((int)(nNoCure + Params().GetConsensus().nInsolventClaimWindow) - chainActive.Height() + 2);
    std::vector<CTransactionRef> vA, vB;
    CMutableTransaction close;
    {
        LOCK(cs_main);
        COutPoint outPledge, outC1, outC2;
        const CHouse h = SeedHouse(1201, nNoCure, outPledge, outC1, outC2, nDead);
        const int nSpend = chainActive.Height() + 2;   // the CLOSE goes in the second block
        const uint32_t nCloses = HouseClaimWindowCloses(h, nSpend);
        BOOST_REQUIRE_MESSAGE(nCloses != 0 && (uint32_t)nSpend >= nCloses,
                              strprintf("HR1-12 setup: the claim window closes at %u, the CLOSE's block is %d", nCloses, nSpend));
        // The CLOSE's pinned outputs, as the CLOSE check computes them (MG1-1's case); the dead entries add nothing.
        const CAmount amountLive = 12 * COIN;
        const CAmount amountSenior = SeniorSatsReserved(h.nInsolventUnits + h.nInsolventDepositPrincipal, h.nInsolventGoldMg,
                                                        h.amountInsolventPot, h.nInsolventSatsPerGram);
        const CAmount amountResidual = h.amountInsolventPot > amountSenior ? h.amountInsolventPot - amountSenior : 0;
        const CAmount amountResidualPaid = std::min(amountResidual, amountLive);
        HouseClose cl;
        cl.nHouseID = h.nHouseID;
        close.nVersion = TRANSACTION_HOUSE_VERSION;
        close.nHouseOp = HOUSE_OP_CLOSE;
        close.vchHousePayload = Hr112Enc(cl);
        for (const COutPoint& o : {outPledge, outC1, outC2, Fund()})
            close.vin.push_back(CTxIn(o));
        std::vector<std::pair<size_t, CAmount>> vShare;
        CAmount amountShareSum = 0;
        HouseResidualShares(h, amountResidualPaid, vShare, amountShareSum);   // the consensus split (HR3-2's par tier too)
        for (const auto& sh : vShare)
            close.vout.emplace_back(sh.second, NoteScriptForPubKey(h.vPartner[sh.first].vchPubKey));
        if (amountLive - amountShareSum > 0)
            close.vout.emplace_back(amountLive - amountShareSum, MutualFundScript());
        close.vout.emplace_back(COIN - OP_FEE, Hr112P2PKH(0x43));
        SignOwned(close);
        vA = Filler(nFiller);
        vB = Filler(nFiller);
        vB.push_back(MakeTransactionRef(close));
    }

    double dA = 0, dB = 0;
    const std::string strA = MineTimed(vA, dA);
    BOOST_REQUIRE_MESSAGE(strA.empty(), "HR1-12 setup: the filler block was refused: " + strA);
    const std::string strB = MineTimed(vB, dB);
    BOOST_REQUIRE_MESSAGE(strB.empty(), "HR1-12 setup: the filler + CLOSE block was refused: " + strB);
    {
        LOCK(cs_main);
        CHouse hAfter;
        BOOST_REQUIRE(phousetree->GetHouse(1201, hAfter));
        BOOST_REQUIRE_MESSAGE(HouseClosed(hAfter), "HR1-12 setup: the CLOSE connected but the house is not closed");
    }
    const double dClose = dB - dA;
    BOOST_TEST_MESSAGE(strprintf("HR1-12: %u filler txs: %.3f s; %u filler txs + a CLOSE walking %u dead RESERVE entries: "
                                 "%.3f s; the CLOSE added %.3f s", (unsigned)nFiller, dA, (unsigned)nFiller, (unsigned)nDead, dB,
                                 dClose));
    BOOST_CHECK_MESSAGE(dClose < 0.25, strprintf("HR1-12: one CLOSE behind %u one-input txs added %.3f s to the block's "
                        "connect (%u dead entries x %u earlier inputs scanned): the proof-coin resolver scans the block "
                        "per dead entry", (unsigned)nFiller, dClose, (unsigned)nDead, (unsigned)nFiller));
}

BOOST_AUTO_TEST_SUITE_END()
