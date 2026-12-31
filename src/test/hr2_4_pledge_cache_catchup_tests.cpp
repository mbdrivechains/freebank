// Copyright (c) 2026 The FreeBank developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// ===========================================================================
// testing (2026-12-05), HR2-4 (houses max pass 2 #4; security 12-05: Low, the trigger is the partner's own settle during
// a catch-up; houses batch, Michael 12-05 "Do the fixes"). After an unclean stop the side DBs can
// stand ahead of the coins tip while the reconnects replay. An admission walk of a house's pledges (HousePledgesAt,
// fMempool) at such a tip finds a pledge the record lists but the coins don't hold yet, marks it spent, and carries that
// spent set to every later tip, so the node undercounts the house's live escrow (its honest CLOSEs and settles refused)
// until a restart. Fix (freebankd, security's direction): while the side DBs are ahead (g_fSideDBsAheadOfCoins, set at
// start-up from the shared marker, cleared when the tip reaches it) the cache neither stores nor carries a spent set.
// The case (MG1-1's fixture: a materialized failed house, pledge P, change-list coins C1, C2; then a second pledge P2
// listed with no coin yet):
//   1. the shared marker names a block other than the tip; start-up's check sets the flag;
//   2. at that tip, an admission walk of a CLOSE-shaped tx (P, P2, C1, C2): P2 isn't live (no coin);
//   3. P2's coin arrives and one block connects (the replay reaching the side DBs' block): the flag clears;
//   4. the rule: at the new tip the walk counts P2 live (the pot P + P2 + C1 + C2). On master (no flag) P2 stays dead.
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
#include <pool.h>              // PoolCreate (validation_credit.h needs it)
#include <validation_credit.h>   // HouseTxSpendsEveryLiveEscrow

#include <atomic>

#include <boost/test/unit_test.hpp>

#include <functional>
#include <map>
#include <string>
#include <vector>

bool TipCoin(const COutPoint& out, Coin& coin);   // validation.cpp (UR3-9): ATMP's confirmed-coin resolver
// HR2-4's fix (validation.h on mb/houses-batch): the start-up flag and its setter. Declared here too so the case reads the
// same before and after; on master the case was run against a no-op stub of both (testing, 12-05), see the commit.
extern std::atomic<bool> g_fSideDBsAheadOfCoins;
void NoteSideDBsAheadOfCoins();
bool MaterializeInsolvency(CHouse& house, int nHeight, const std::function<bool(const COutPoint&, Coin&)>& fnGetCoin,
                           OpPath path);   // validation_credit.cpp

namespace {

std::vector<unsigned char> Hr24V(const CPubKey& p) { return std::vector<unsigned char>(p.begin(), p.end()); }
CScript Hr24P2PKH(unsigned char c) { return CScript() << OP_DUP << OP_HASH160 << std::vector<unsigned char>(20, c) << OP_EQUALVERIFY << OP_CHECKSIG; }
template <typename T>
std::vector<unsigned char> Hr24Enc(const T& p)
{
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << p;
    return std::vector<unsigned char>(ss.begin(), ss.end());
}


struct Hr24Setup : public TestChain100Setup {
    sidechain_test::RegtestFamilyScope family;
    sidechain_test::SideDBScope sideDBs;   // ATMP's contextual checks read the side DBs (TestingSetup makes none)
    uint32_t nNext = 0;
    CBasicKeyStore keystore;
    std::map<COutPoint, CTxOut> mapOwned;
    CKey keyFund;
    CScript scriptFund;
    CKey keyPartner;

    Hr24Setup()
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

    COutPoint NewOut() { return COutPoint(uint256S(strprintf("%x", 0x3b240000 + ++nNext)), 0); }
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
     *  change-list coins C1, C2. */
    CHouse SeedHouse(uint32_t nID, uint32_t nNoCure, COutPoint& outPledge, COutPoint& outC1, COutPoint& outC2)
    {
        keyPartner.MakeNewKey(true);
        CHouse h;
        h.nHouseID = nID;
        const std::string strClass = strprintf("hr24house%u", nID);
        h.houseID = Hash(strClass.begin(), strClass.end());
        h.nTier = HOUSE_TIER_BONDED_SOLO;
        h.nThresholdM = 1;
        h.strClassID = strClass;
        h.nDenomMgGold = 1000;
        h.vchRedemptionDestPK = Hr24V(keyPartner.GetPubKey());
        h.status = HOUSE_STATUS_OPEN;
        h.nRegisteredHeight = 1;
        h.nLastAttestHeight = 1;
        h.nNoCureHeight = nNoCure;
        h.nMintedUnits = 1000000;
        HousePartner p;
        p.vchPubKey = Hr24V(keyPartner.GetPubKey());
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
};

} // namespace

BOOST_FIXTURE_TEST_SUITE(hr2_4_pledge_cache_catchup_tests, Hr24Setup)

BOOST_AUTO_TEST_CASE(hr2_4_no_spent_set_carried_from_a_tip_behind_the_side_dbs)
{
    const CAmount nP2 = 5 * COIN;
    COutPoint outPledge, outC1, outC2;
    const COutPoint outP2 = NewOut();   // listed by the record, its coin not yet in the coins tip
    CMutableTransaction mtx;            // CLOSE-shaped: the walk reads only its inputs
    mtx.nVersion = TRANSACTION_HOUSE_VERSION;
    mtx.nHouseOp = HOUSE_OP_CLOSE;
    {
        LOCK(cs_main);
        CHouse h = SeedHouse(241, (uint32_t)chainActive.Height(), outPledge, outC1, outC2);
        h.vPartner.Edit(0).vOutPledge.push_back(outP2);
        BOOST_REQUIRE(SideDBTestAccess::WriteHouse(*phousetree, h));
        for (const COutPoint& o : {outPledge, outP2, outC1, outC2})
            mtx.vin.push_back(CTxIn(o));

        // 1. the side DBs ahead of the coins tip, as an unclean stop leaves them
        BOOST_REQUIRE(psidedbroot);
        BOOST_REQUIRE(WriteSharedSideDBMarker(*psidedbroot, uint256S("5ade0b2a4ead")));
        NoteSideDBsAheadOfCoins();
        BOOST_CHECK_MESSAGE(g_fSideDBsAheadOfCoins, "HR2-4: start-up's check left the flag clear with the side DBs' marker "
                            "ahead of the tip");

        // 2. the walk at this tip: P2 has no coin, so it isn't live
        CHouse hRead;
        BOOST_REQUIRE(phousetree->GetHouse(241, hRead));
        CAmount amountLive = 0;
        std::string strReject;
        BOOST_REQUIRE_MESSAGE(HouseTxSpendsEveryLiveEscrow(hRead, CTransaction(mtx), TipCoin, amountLive, strReject, true, OpPath::ATMP),
                              "HR2-4 setup: the walk at the tip behind the side DBs refused: " + strReject);
        BOOST_REQUIRE_EQUAL(amountLive, 12 * COIN);   // P (10) + C1 + C2; P2 not live here

        // 3. P2's coin arrives
        Coin coin(CTxOut(nP2, HouseEscrowScript(hRead.houseID)), 1, false, false, false, uint256());
        coin.SetHouseEscrow(241);
        pcoinsTip->AddCoin(outP2, std::move(coin), false);
    }
    MineEmpty(1);   // the replay reaches the side DBs' block (the connect writes the marker at the new tip)
    {
        LOCK(cs_main);
        BOOST_CHECK_MESSAGE(!g_fSideDBsAheadOfCoins, "HR2-4: the flag stayed set after the tip reached the side DBs' block");
        // 4. the rule: P2 is live at the new tip
        CHouse hRead;
        BOOST_REQUIRE(phousetree->GetHouse(241, hRead));
        CAmount amountLive = 0;
        std::string strReject;
        BOOST_REQUIRE_MESSAGE(HouseTxSpendsEveryLiveEscrow(hRead, CTransaction(mtx), TipCoin, amountLive, strReject, true, OpPath::ATMP),
                              "HR2-4: the walk at the new tip refused: " + strReject);
        BOOST_CHECK_MESSAGE(amountLive == 12 * COIN + nP2,
                            strprintf("HR2-4: at the new tip the walk counted %d live, not %d: the pledge whose coin was "
                                      "missing at the tip behind the side DBs was carried as spent", amountLive, 12 * COIN + nP2));
    }
}

BOOST_AUTO_TEST_SUITE_END()
