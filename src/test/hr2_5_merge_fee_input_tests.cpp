// Copyright (c) 2026 The FreeBank developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// ===========================================================================
// testing (2026-12-05), HR2-5 (houses max pass 2 #5, re-found by passes 3 and 6; security 12-04: Medium;
// houses batch, Michael 12-05 "Do the fixes"). S1X-18's free MERGE-yield (validation.cpp, ATMP's conflict loop)
// lets any non-MERGE incomer replace a pooled ESCROW_MERGE for free when they share ANY input, the MERGE's plain fee coin
// included. So the MERGE's author relays a MERGE (up to standard weight) to every node, then spends the fee coin
// elsewhere at a lower fee with no replacement signal, and every node drops the MERGE for nothing (no BIP125 fee or
// size accounting), cycle after cycle. Fix (security): yield only on a conflict at the MERGE's escrow inputs.
// One house past its claim window (MG1-1's fixture: a materialized failed house, a pledge, change-list coins C1, C2):
//   the rule:    the MERGE of C1 + C2 + fee coin F is pooled (fee 0.01, final sequences); a plain tx spending only F at
//                a hundredth of that fee, final sequences, must be refused, and the MERGE stays (BIP125: the pooled
//                tx opts out, and the incomer pays less). Master accepts it and drops the MERGE.
//   the control: the designed yield, before and after the fix: a CLOSE (protective, no signature) spending the pledge,
//                C1 and C2 at that lower fee, final sequences, is accepted and the MERGE leaves the pool.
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

std::vector<unsigned char> Hr25V(const CPubKey& p) { return std::vector<unsigned char>(p.begin(), p.end()); }
CScript Hr25P2PKH(unsigned char c) { return CScript() << OP_DUP << OP_HASH160 << std::vector<unsigned char>(20, c) << OP_EQUALVERIFY << OP_CHECKSIG; }
template <typename T>
std::vector<unsigned char> Hr25Enc(const T& p)
{
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << p;
    return std::vector<unsigned char>(ss.begin(), ss.end());
}

const CAmount OP_FEE = 10000;        // the CLOSE's and the fee-coin conflict's fee
const CAmount MERGE_FEE = 1000000;   // the MERGE's: 100 x

struct Hr25Setup : public TestChain100Setup {
    sidechain_test::RegtestFamilyScope family;
    sidechain_test::SideDBScope sideDBs;   // ATMP's contextual checks read the side DBs (TestingSetup makes none)
    uint32_t nNext = 0;
    CBasicKeyStore keystore;
    std::map<COutPoint, CTxOut> mapOwned;
    CKey keyFund;
    CScript scriptFund;
    CKey keyPartner;

    Hr25Setup()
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

    COutPoint NewOut() { return COutPoint(uint256S(strprintf("%x", 0x3b250000 + ++nNext)), 0); }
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
        const std::string strClass = strprintf("hr25house%u", nID);
        h.houseID = Hash(strClass.begin(), strClass.end());
        h.nTier = HOUSE_TIER_BONDED_SOLO;
        h.nThresholdM = 1;
        h.strClassID = strClass;
        h.nDenomMgGold = 1000;
        h.vchRedemptionDestPK = Hr25V(keyPartner.GetPubKey());
        h.status = HOUSE_STATUS_OPEN;
        h.nRegisteredHeight = 1;
        h.nLastAttestHeight = 1;
        h.nNoCureHeight = nNoCure;
        h.nMintedUnits = 1000000;
        HousePartner p;
        p.vchPubKey = Hr25V(keyPartner.GetPubKey());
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

    /** The MERGE of C1 + C2 (change list) with a fresh fee coin: anyone may send one (no signature). */
    CMutableTransaction Merge(const CHouse& h, const COutPoint& outC1, const COutPoint& outC2)
    {
        HouseEscrowMerge m;
        m.nHouseID = h.nHouseID;
        m.nList = HOUSE_ESCROW_LIST_CHANGE;
        CMutableTransaction mtx;
        mtx.nVersion = TRANSACTION_HOUSE_VERSION;
        mtx.nHouseOp = HOUSE_OP_ESCROW_MERGE;
        mtx.vchHousePayload = Hr25Enc(m);
        mtx.vin.push_back(CTxIn(outC1));
        mtx.vin.push_back(CTxIn(outC2));
        mtx.vin.push_back(CTxIn(Fund()));
        mtx.vout.emplace_back(2 * COIN, HouseEscrowScript(h.houseID));
        mtx.vout.emplace_back(COIN - MERGE_FEE, Hr25P2PKH(0x4d));
        SignOwned(mtx);
        return mtx;
    }

    struct Verdict {
        bool fAccepted = false;
        std::string strReason;
    };
    Verdict Atmp(const CMutableTransaction& mtx)
    {
        Verdict v;
        CValidationState state;
        bool fMissing = false;
        v.fAccepted = AcceptToMemoryPool(mempool, state, MakeTransactionRef(mtx), &fMissing, nullptr, false, 0);
        v.strReason = v.fAccepted ? "accepted" : (fMissing ? "missing-inputs" : state.GetRejectReason() +
                      (state.GetDebugMessage().empty() ? "" : " (" + state.GetDebugMessage() + ")"));
        return v;
    }
    void Remove(const CMutableTransaction& mtx)
    {
        mempool.removeRecursive(CTransaction(mtx), MemPoolRemovalReason::CONFLICT);
        BOOST_REQUIRE(!mempool.exists(mtx.GetHash()));
    }
};

} // namespace

BOOST_FIXTURE_TEST_SUITE(hr2_5_merge_fee_input_tests, Hr25Setup)

BOOST_AUTO_TEST_CASE(hr2_5_a_merge_yields_only_at_its_escrow_inputs)
{
    const uint32_t nNoCure = 2;
    MineEmpty((int)(nNoCure + Params().GetConsensus().nInsolventClaimWindow) - chainActive.Height() + 2);
    LOCK(cs_main);
    COutPoint outPledge, outC1, outC2;
    const CHouse h = SeedHouse(251, nNoCure, outPledge, outC1, outC2);
    const int nSpend = chainActive.Height() + 1;
    const uint32_t nCloses = HouseClaimWindowCloses(h, nSpend);
    BOOST_REQUIRE_MESSAGE(nCloses != 0 && (uint32_t)nSpend >= nCloses,
                          strprintf("HR2-5 setup: the claim window closes at %u, the next block is %d", nCloses, nSpend));

    // --- the rule: a plain spend of the MERGE's fee coin goes through BIP125 like any conflict ---
    const CMutableTransaction M = Merge(h, outC1, outC2);
    BOOST_REQUIRE_EQUAL(M.vin.size(), 3u);
    const COutPoint outFee = M.vin[2].prevout;   // Merge(): C1, C2, then the fee coin
    {
        const Verdict v = Atmp(M);
        BOOST_REQUIRE_MESSAGE(v.fAccepted, "HR2-5 setup: the MERGE was refused: " + v.strReason);
    }
    CMutableTransaction spendFee;
    spendFee.vin.push_back(CTxIn(outFee));   // final sequence: no replacement signal
    spendFee.vout.emplace_back(COIN - OP_FEE, Hr25P2PKH(0x46));
    SignOwned(spendFee);
    {
        const Verdict v = Atmp(spendFee);
        const bool fMergePooled = mempool.exists(M.GetHash());
        BOOST_TEST_MESSAGE(strprintf("HR2-5: a plain tx spending only the MERGE's fee coin at fee %d (the MERGE's %d), "
                                     "final sequences: %s; the MERGE %s", (int)OP_FEE, (int)MERGE_FEE, v.strReason,
                                     fMergePooled ? "still pooled" : "EVICTED"));
        BOOST_CHECK_MESSAGE(!v.fAccepted, "HR2-5: a plain conflict on the MERGE's fee coin, paying a hundredth of its fee "
                            "with no replacement signal, was accepted (a free eviction: no BIP125 fee or size accounting)");
        BOOST_CHECK_MESSAGE(fMergePooled, "HR2-5: the MERGE left the pool for a conflict on its plain fee coin");
        if (v.fAccepted)
            Remove(spendFee);
        if (!fMergePooled) {
            const Verdict vBack = Atmp(M);
            BOOST_REQUIRE_MESSAGE(vBack.fAccepted, "HR2-5: the MERGE could not be pooled again: " + vBack.strReason);
        }
    }

    // --- the control: a CLOSE spending the MERGE's escrow coins still replaces it for free ---
    const CAmount amountLive = 12 * COIN;
    const CAmount amountSenior = SeniorSatsReserved(h.nInsolventUnits + h.nInsolventDepositPrincipal, h.nInsolventGoldMg,
                                                    h.amountInsolventPot, h.nInsolventSatsPerGram);
    const CAmount amountResidual = h.amountInsolventPot > amountSenior ? h.amountInsolventPot - amountSenior : 0;
    const CAmount amountResidualPaid = std::min(amountResidual, amountLive);
    HouseClose cl;
    cl.nHouseID = h.nHouseID;
    CMutableTransaction close;
    close.nVersion = TRANSACTION_HOUSE_VERSION;
    close.nHouseOp = HOUSE_OP_CLOSE;
    close.vchHousePayload = Hr25Enc(cl);
    for (const COutPoint& o : {outPledge, outC1, outC2, Fund()})
        close.vin.push_back(CTxIn(o));   // final sequences
    std::vector<std::pair<size_t, CAmount>> vShare;
    CAmount amountShareSum = 0;
    HouseResidualShares(h, amountResidualPaid, vShare, amountShareSum);   // the consensus split (HR3-2's par tier too)
    for (const auto& sh : vShare)
        close.vout.emplace_back(sh.second, NoteScriptForPubKey(h.vPartner[sh.first].vchPubKey));
    if (amountLive - amountShareSum > 0)
        close.vout.emplace_back(amountLive - amountShareSum, MutualFundScript());
    close.vout.emplace_back(COIN - OP_FEE, Hr25P2PKH(0x43));
    SignOwned(close);
    {
        const Verdict v = Atmp(close);
        const bool fMergePooled = mempool.exists(M.GetHash());
        BOOST_TEST_MESSAGE(strprintf("HR2-5 control: a CLOSE spending the MERGE's escrow coins at fee %d, final sequences: "
                                     "%s; the MERGE %s", (int)OP_FEE, v.strReason, fMergePooled ? "still pooled" : "evicted"));
        BOOST_CHECK_MESSAGE(v.fAccepted, "HR2-5 control: a CLOSE needing the pooled MERGE's escrow coins was refused (the "
                            "MERGE must still yield at its escrow inputs, S1X-18): " + v.strReason);
        BOOST_CHECK_MESSAGE(!fMergePooled, "HR2-5 control: the MERGE stayed pooled beside a CLOSE spending its coins");
    }
}

// ===========================================================================
// testing (2026-12-10), MP1-4 (mempool max pass 1 #4, re-found by passes 2-4; security 12-07: Medium, HR2-5's
// mechanism; mempool batch, Michael 12-10 "Lets just do the fixes now"). The free yields (the slot guard,
// validation.cpp:2776; the per-bill guard 2417; the swap guard 2599; the MERGE yield 1816, added by pass 4) evict a
// pooled op for an incoming protective op with no BIP125 accounting, and nothing asks whether the incomer itself can
// be replaced. So its author evicts the house's op for free, then replaces their own incomer away through BIP125 (it
// signals), and does it again every round. Fix (security): refuse an RBF-signalling incomer, or one with an
// RBF-signalling in-pool ancestor, at every free yield. This fixture's protective incomer is the failed house's CLOSE
// (no signature; its fee coin is the author's own), so it reaches two of the sites:
//   the MERGE yield:  the MERGE of C1 + C2 is pooled; a CLOSE spending them whose fee input signals (nSequence
//                     0xfffffffd) must be refused, and the MERGE stays. Master accepts it, and the CLOSE's author then
//                     replaces the CLOSE with a plain spend of the fee coin: the MERGE is gone for one relay fee.
//   the slot guard:   a non-protective op on the house's slot (an ATTEST, pooled directly) and the same signalling
//                     CLOSE: refused, the ATTEST stays. Control: the CLOSE with final sequences still takes the slot
//                     (the designed yield) and the ATTEST leaves.
// ===========================================================================
namespace {
CMutableTransaction Mp14Close(Hr25Setup& f, const CHouse& h, const COutPoint& outPledge, const COutPoint& outC1,
                              const COutPoint& outC2, uint32_t nSequenceFee, COutPoint& outFee)
{
    const CAmount amountLive = 12 * COIN;
    const CAmount amountSenior = SeniorSatsReserved(h.nInsolventUnits + h.nInsolventDepositPrincipal, h.nInsolventGoldMg,
                                                    h.amountInsolventPot, h.nInsolventSatsPerGram);
    const CAmount amountResidual = h.amountInsolventPot > amountSenior ? h.amountInsolventPot - amountSenior : 0;
    const CAmount amountResidualPaid = std::min(amountResidual, amountLive);
    HouseClose cl;
    cl.nHouseID = h.nHouseID;
    CMutableTransaction close;
    close.nVersion = TRANSACTION_HOUSE_VERSION;
    close.nHouseOp = HOUSE_OP_CLOSE;
    close.vchHousePayload = Hr25Enc(cl);
    outFee = f.Fund();
    for (const COutPoint& o : {outPledge, outC1, outC2, outFee})
        close.vin.push_back(CTxIn(o));
    close.vin[3].nSequence = nSequenceFee;   // the author's own fee coin
    std::vector<std::pair<size_t, CAmount>> vShare;
    CAmount amountShareSum = 0;
    HouseResidualShares(h, amountResidualPaid, vShare, amountShareSum);
    for (const auto& sh : vShare)
        close.vout.emplace_back(sh.second, NoteScriptForPubKey(h.vPartner[sh.first].vchPubKey));
    if (amountLive - amountShareSum > 0)
        close.vout.emplace_back(amountLive - amountShareSum, MutualFundScript());
    close.vout.emplace_back(COIN - OP_FEE, Hr25P2PKH(0x43));
    f.SignOwned(close);
    return close;
}
const uint32_t MP14_SIGNALS = 0xfffffffd;   // BIP125: any input below 0xfffffffe opts in
} // namespace

BOOST_AUTO_TEST_CASE(mp1_4_merge_yield_refuses_a_replaceable_incomer)
{
    const uint32_t nNoCure = 2;
    MineEmpty((int)(nNoCure + Params().GetConsensus().nInsolventClaimWindow) - chainActive.Height() + 2);
    LOCK(cs_main);
    COutPoint outPledge, outC1, outC2;
    const CHouse h = SeedHouse(252, nNoCure, outPledge, outC1, outC2);
    const CMutableTransaction M = Merge(h, outC1, outC2);
    {
        const Verdict v = Atmp(M);
        BOOST_REQUIRE_MESSAGE(v.fAccepted, "MP1-4 setup: the MERGE was refused: " + v.strReason);
    }
    COutPoint outFee;
    const CMutableTransaction close = Mp14Close(*this, h, outPledge, outC1, outC2, MP14_SIGNALS, outFee);
    BOOST_REQUIRE(SignalsOptInRBF(CTransaction(close)));
    const Verdict v = Atmp(close);
    const bool fMergePooled = mempool.exists(M.GetHash());
    BOOST_TEST_MESSAGE("MP1-4 (MERGE yield): a CLOSE on the MERGE's escrow coins whose fee input signals BIP125: "
                       << v.strReason << "; the MERGE " << (fMergePooled ? "still pooled" : "EVICTED"));
    BOOST_CHECK_MESSAGE(!v.fAccepted, "MP1-4: a replaceable CLOSE took the MERGE's yield (free, and its author can "
                        "replace it away next)");
    BOOST_CHECK_MESSAGE(fMergePooled, "MP1-4: the MERGE left the pool for a replaceable incomer");
    if (v.fAccepted) {
        // The attack's second half, for the record: the author replaces the CLOSE with a plain spend of the fee coin
        CMutableTransaction spendFee;
        spendFee.vin.push_back(CTxIn(outFee));
        spendFee.vout.emplace_back(COIN - 2 * OP_FEE, Hr25P2PKH(0x46));
        SignOwned(spendFee);
        const Verdict vR = Atmp(spendFee);
        BOOST_TEST_MESSAGE("MP1-4: then a plain spend of the CLOSE's fee coin: " << vR.strReason << "; CLOSE "
                           << (mempool.exists(close.GetHash()) ? "pooled" : "gone") << ", MERGE "
                           << (mempool.exists(M.GetHash()) ? "pooled" : "gone"));
    }
}

BOOST_AUTO_TEST_CASE(mp1_4_slot_guard_yield_refuses_a_replaceable_incomer)
{
    const uint32_t nNoCure = 2;
    MineEmpty((int)(nNoCure + Params().GetConsensus().nInsolventClaimWindow) - chainActive.Height() + 2);
    LOCK(cs_main);
    COutPoint outPledge, outC1, outC2;
    const CHouse h = SeedHouse(253, nNoCure, outPledge, outC1, outC2);
    // A non-protective op on the house's slot, pooled directly (the guard reads only its keys)
    auto fnPoolAttest = [&](int n) {
        HouseAttest att;
        att.nHouseID = h.nHouseID;
        att.nSchemaVersion = 1;
        att.nAsOfHeight = 1;
        att.vApproverIndex = {0};
        att.vApproverSig = {std::vector<unsigned char>(71, 0x30)};
        CMutableTransaction mtx;
        mtx.nVersion = TRANSACTION_HOUSE_VERSION;
        mtx.nHouseOp = HOUSE_OP_ATTEST;
        mtx.nLockTime = (uint32_t)n;
        mtx.vin.push_back(CTxIn(Fund()));
        mtx.vout.emplace_back(COIN - OP_FEE, Hr25P2PKH(0x41));
        mtx.vchHousePayload = Hr25Enc(att);
        const CTransaction tx(mtx);
        TestMemPoolEntryHelper entry;
        mempool.addUnchecked(tx.GetHash(), entry.Fee(OP_FEE).FromTx(tx));
        BOOST_REQUIRE(mempool.exists(tx.GetHash()));
        return tx.GetHash();
    };
    const uint256 hashAttest = fnPoolAttest(1);
    {
        BOOST_REQUIRE(!IsHouseSlotProtective(*mempool.get(hashAttest), chainActive.Height() + 1));
        COutPoint outFee;
        const CMutableTransaction close = Mp14Close(*this, h, outPledge, outC1, outC2, MP14_SIGNALS, outFee);
        BOOST_REQUIRE(IsHouseSlotProtective(CTransaction(close), chainActive.Height() + 1));
        const Verdict v = Atmp(close);
        const bool fAttestPooled = mempool.exists(hashAttest);
        BOOST_TEST_MESSAGE("MP1-4 (slot guard): a CLOSE whose fee input signals BIP125, against the house's pooled ATTEST: "
                           << v.strReason << "; the ATTEST " << (fAttestPooled ? "still pooled" : "EVICTED"));
        BOOST_CHECK_MESSAGE(!v.fAccepted, "MP1-4: a replaceable protective incomer took the slot guard's free yield");
        BOOST_CHECK_MESSAGE(fAttestPooled, "MP1-4: the house's ATTEST left the pool for a replaceable incomer");
        if (v.fAccepted)
            Remove(close);
    }
    // The control: the same CLOSE with final sequences still takes the slot for free (the designed yield)
    const uint256 hashAttest2 = mempool.exists(hashAttest) ? hashAttest : fnPoolAttest(2);
    COutPoint outFee2;
    const CMutableTransaction closeFinal = Mp14Close(*this, h, outPledge, outC1, outC2, CTxIn::SEQUENCE_FINAL, outFee2);
    BOOST_REQUIRE(!SignalsOptInRBF(CTransaction(closeFinal)));
    const Verdict v = Atmp(closeFinal);
    BOOST_CHECK_MESSAGE(v.fAccepted, "MP1-4 control: a final CLOSE was refused (the slot guard's yield must stand): " + v.strReason);
    BOOST_CHECK_MESSAGE(!mempool.exists(hashAttest2), "MP1-4 control: the ATTEST stayed pooled beside the CLOSE");
}

BOOST_AUTO_TEST_SUITE_END()
