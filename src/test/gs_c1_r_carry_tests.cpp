// Copyright (c) 2026 The FreeBank developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// GS-C1-R (security 12-02, Low; the follow-up after RF-6): the admission pledge cache (validation_credit.cpp,
// HousePledgesAt) carries a house's spent-pledge set from any ancestor of the tip, not only the parent, so a prober
// who skipped blocks looks up only the pledges that were live; after a reorg (the entry's tip off the tip's chain) it
// walks them all again. Counted by the coin reads of the house's pledge outpoints.

#include <arith_uint256.h>
#include <chainparams.h>
#include <coins.h>
#include <consensus/merkle.h>
#include <consensus/validation.h>
#include <house.h>
#include <miner.h>
#include <pool.h>   // validation_credit.h names PoolCreate and includes nothing
#include <primitives/transaction.h>
#include <test/sidechain_test_util.h>
#include <test/test_bitcoin.h>
#include <validation.h>
#include <validation_credit.h>

#include <boost/test/unit_test.hpp>

#include <set>

namespace {
/** An escrow-list source with empty lists and a fixed write generation: the record reads as HouseDB's. */
struct EmptyEscrowSource : public HouseEscrowListSource {
    bool IsEscrowListed(uint32_t, uint8_t, const COutPoint&) const override { return false; }
    std::vector<COutPoint> GetEscrowList(uint32_t, uint8_t) const override { return {}; }
    bool ForEachEscrowListed(uint32_t, uint8_t, const std::function<bool(const COutPoint&)>&) const override { return true; }
    uint64_t WriteGeneration() const override { return 7; }
};

/** One empty BMM block on the tip (rf6_claim_probe_tests' MineEmpty: this fixture has no L1), its coinbase paying
 *  scriptCoinbase (a different one makes a sibling block). Returns the new tip. cs_main not held. */
const CBlockIndex* MineOne(const CScript& scriptCoinbase)
{
    CBlock block;
    std::string strError;
    BOOST_REQUIRE_MESSAGE(BlockAssembler(Params()).GenerateBMMBlock(block, strError, nullptr,
        std::vector<CMutableTransaction>(), uint256(), scriptCoinbase), strError);
    int nBefore = 0;
    {
        LOCK(cs_main);
        block.nTime = chainActive.Tip()->GetMedianTimePast() + 1;
        nBefore = chainActive.Height();
    }
    block.hashMerkleRoot = BlockMerkleRoot(block);
    sidechain_test::ProcessBlockWithoutMainchain(std::make_shared<const CBlock>(block));
    LOCK(cs_main);
    BOOST_REQUIRE_EQUAL(chainActive.Height(), nBefore + 1);
    BOOST_REQUIRE(chainActive.Tip()->GetBlockHash() == block.GetHash());
    return chainActive.Tip();
}
} // namespace

/** rf6_claim_probe_tests' fixture without its keys: blocks connect only with the side DBs present. */
struct GsC1RSetup : public TestChain100Setup {
    sidechain_test::RegtestFamilyScope family;
    sidechain_test::SideDBScope sideDBs;
};

BOOST_FIXTURE_TEST_SUITE(gs_c1_r_carry_tests, GsC1RSetup)

BOOST_AUTO_TEST_CASE(spent_pledges_carried_from_any_ancestor)
{
    static const uint32_t nHouseID = 0x7c1e0001;   // a house no other case uses (the cache is process-wide)
    static const int N = 40, DEAD = 30;
    EmptyEscrowSource source;
    CHouse house;
    house.nHouseID = nHouseID;
    house.pEscrowSource = &source;
    HousePartner partner;
    partner.amountPledge = N * COIN;
    partner.status = HOUSE_PARTNER_ACTIVE;
    std::set<COutPoint> setDead;
    for (int i = 0; i < N; i++) {
        const COutPoint out(ArithToUint256(arith_uint256(0xc1e000 + i)), 0);
        partner.vOutPledge.push_back(out);
        if (i < DEAD)
            setDead.insert(out);   // spent: no coin
    }
    house.vPartner.Add(partner);

    int nReads = 0;
    const auto fnGetCoin = [&](const COutPoint& out, Coin& coin) {
        nReads++;
        if (setDead.count(out))
            return false;
        coin = Coin(CTxOut(COIN, CScript() << OP_TRUE), 1, false, false, false, uint256());
        coin.SetHouseEscrow(nHouseID);
        return true;
    };
    const CTransaction tx{CMutableTransaction()};   // spends nothing: refused "incomplete" after the pledge lookup
    auto Probe = [&]() {
        LOCK(cs_main);   // as every admission caller (HousePledgesAt asserts it)
        nReads = 0;
        CAmount amountLive = 0;
        std::string strReject;
        BOOST_CHECK(!HouseTxSpendsEveryLiveEscrow(house, tx, fnGetCoin, amountLive, strReject, true, OpPath::ATMP));
        BOOST_CHECK_EQUAL(strReject, "incomplete");
        return nReads;
    };

    // The first probe at a tip walks every pledge; the next at the same tip reads none
    MineOne(CScript() << OP_TRUE);
    BOOST_CHECK_EQUAL(Probe(), N);
    BOOST_CHECK_EQUAL(Probe(), 0);

    // Two blocks later (the entry's tip is the grandparent): only the live ones are read. Before, only a parent's set
    // was carried, so this walked all N.
    MineOne(CScript() << OP_TRUE);
    MineOne(CScript() << OP_TRUE);
    BOOST_CHECK_EQUAL(Probe(), N - DEAD);
    // ... and the parent case still carries
    const CBlockIndex* pindexOld = MineOne(CScript() << OP_TRUE);
    BOOST_CHECK_EQUAL(Probe(), N - DEAD);

    // A reorg: the entry's tip leaves the chain, so nothing is carried and every pledge is read again
    {
        CValidationState state;
        bool fInvalidated;
        {
            LOCK(cs_main);   // InvalidateBlock asserts it (as the invalidateblock RPC holds it)
            fInvalidated = InvalidateBlock(state, Params(), const_cast<CBlockIndex*>(pindexOld));
        }
        BOOST_REQUIRE(fInvalidated);
        const CBlockIndex* pindexNew = MineOne(CScript() << OP_2);
        BOOST_CHECK(pindexNew != pindexOld);
        BOOST_CHECK_EQUAL(pindexNew->nHeight, pindexOld->nHeight);
    }
    BOOST_CHECK_EQUAL(Probe(), N);

    // Connect (fMempool false) never uses the cache
    LOCK(cs_main);
    nReads = 0;
    CAmount amountLive = 0;
    std::string strReject;
    BOOST_CHECK(!HouseTxSpendsEveryLiveEscrow(house, tx, fnGetCoin, amountLive, strReject, true, OpPath::BLOCK));
    BOOST_CHECK_EQUAL(nReads, N);
}

BOOST_AUTO_TEST_SUITE_END()
