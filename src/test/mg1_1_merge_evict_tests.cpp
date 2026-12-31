// Copyright (c) 2026 The FreeBank developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// ===========================================================================
// testing (2026-12-02), MG1-1 (security, Low): MG-1's fix (D-2026-12-02-1) took ESCROW_MERGE out of
// the house slot, so a MERGE no longer meets TG-3's protective-op rule ("a non-protective incomer never displaces a
// pooled protective op", validation.cpp, the house-slot arm). It still spends listed escrow coins, so against a pooled
// CLOSE or note CLAIM spending those coins it is an INPUT conflict, settled by BIP125 alone: when the pooled op signals
// replaceability, a MERGE (no signature: anyone may send one) that pays more evicts it.
// Each case, at a house whose CLOSE (or a holder's CLAIM) is valid and spends two change-list coins C1, C2:
//   control 1: the MERGE of C1 + C2 alone is accepted (it is valid), then removed;
//   control 2: the op with final sequences (no BIP125 signal) is accepted; the MERGE is refused; the op stays;
//   the case:  the op signalling BIP125 is accepted; the MERGE, at 100 x its fee, must be refused and the op must stay.
// Expected to FAIL on mb/rf-6 bb3630a1 (MG1-1 unfixed): the MERGE accepted and the op evicted.
// ===========================================================================

#include <chainparams.h>
#include <coins.h>
#include <consensus/merkle.h>
#include <consensus/validation.h>
#include <damage.h>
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
bool CheckHouseOperation(const CTransaction& tx, CValidationState& state, int nHeight,
                         const std::function<bool(uint32_t, CHouse&)>& fnGetHouse,
                         const std::function<bool(const uint256&)>& fnHaveHouseHash,
                         const std::function<bool(const std::string&)>& fnHaveClassID,
                         const std::function<bool(const COutPoint&, Coin&)>& fnGetProofCoin,
                         const std::function<bool(uint32_t, uint256&)>& fnGetBlockHash,
                         CHouse& houseOut, OpPath path, size_t* pnPinnedPayouts = nullptr);

namespace {

std::vector<unsigned char> Mg11V(const CPubKey& p) { return std::vector<unsigned char>(p.begin(), p.end()); }
CScript Mg11P2PKH(unsigned char c) { return CScript() << OP_DUP << OP_HASH160 << std::vector<unsigned char>(20, c) << OP_EQUALVERIFY << OP_CHECKSIG; }
template <typename T>
std::vector<unsigned char> Mg11Enc(const T& p)
{
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << p;
    return std::vector<unsigned char>(ss.begin(), ss.end());
}

const CAmount OP_FEE = 10000;        // the pooled CLOSE's or CLAIM's fee
const CAmount MERGE_FEE = 1000000;   // the MERGE's: 100 x

struct Mg11Setup : public TestChain100Setup {
    sidechain_test::RegtestFamilyScope family;
    sidechain_test::SideDBScope sideDBs;   // ATMP's contextual checks read the side DBs (TestingSetup makes none)
    uint32_t nNext = 0;
    CBasicKeyStore keystore;
    std::map<COutPoint, CTxOut> mapOwned;
    CKey keyFund;
    CScript scriptFund;
    CKey keyPartner;

    Mg11Setup()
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

    COutPoint NewOut() { return COutPoint(uint256S(strprintf("%x", 0x3b110000 + ++nNext)), 0); }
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
        const std::string strClass = strprintf("mg11house%u", nID);
        h.houseID = Hash(strClass.begin(), strClass.end());
        h.nTier = HOUSE_TIER_BONDED_SOLO;
        h.nThresholdM = 1;
        h.strClassID = strClass;
        h.nDenomMgGold = 1000;
        h.vchRedemptionDestPK = Mg11V(keyPartner.GetPubKey());
        h.status = HOUSE_STATUS_OPEN;
        h.nRegisteredHeight = 1;
        h.nLastAttestHeight = 1;
        h.nNoCureHeight = nNoCure;
        h.nMintedUnits = 1000000;
        HousePartner p;
        p.vchPubKey = Mg11V(keyPartner.GetPubKey());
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
        mtx.vchHousePayload = Mg11Enc(m);
        mtx.vin.push_back(CTxIn(outC1));
        mtx.vin.push_back(CTxIn(outC2));
        mtx.vin.push_back(CTxIn(Fund()));
        mtx.vout.emplace_back(2 * COIN, HouseEscrowScript(h.houseID));
        mtx.vout.emplace_back(COIN - MERGE_FEE, Mg11P2PKH(0x4d));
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

    /** The three steps for a pooled op built by fnOp(nSequence). */
    void RunCase(const std::string& strOp, const std::function<CMutableTransaction(uint32_t)>& fnOp, const CHouse& h,
                 const COutPoint& outC1, const COutPoint& outC2)
    {
        const CMutableTransaction M = Merge(h, outC1, outC2);
        // control 1: the MERGE alone is valid
        {
            const Verdict v = Atmp(M);
            BOOST_REQUIRE_MESSAGE(v.fAccepted, "MG1-1 control 1 (" + strOp + "): the MERGE alone was refused: " + v.strReason);
            Remove(M);
        }
        // control 2: an opt-out op (final sequences) keeps the MERGE out at BIP125's opt-out test
        {
            const CMutableTransaction op = fnOp(CTxIn::SEQUENCE_FINAL);
            const Verdict vOp = Atmp(op);
            BOOST_REQUIRE_MESSAGE(vOp.fAccepted, "MG1-1 control 2: the opt-out " + strOp + " was refused: " + vOp.strReason);
            const Verdict v = Atmp(M);
            BOOST_TEST_MESSAGE("MG1-1 control 2 (" + strOp + ", final sequences): the MERGE: " + v.strReason);
            BOOST_CHECK_MESSAGE(!v.fAccepted, "MG1-1 control 2: a MERGE replaced an opt-out " + strOp);
            BOOST_CHECK_MESSAGE(mempool.exists(op.GetHash()), "MG1-1 control 2: the opt-out " + strOp + " left the pool");
            Remove(op);
            if (v.fAccepted)
                Remove(M);
        }
        // the case: a BIP125-signalling op; the MERGE at 100 x its fee must be refused and the op stay
        const CMutableTransaction op = fnOp(MAX_BIP125_RBF_SEQUENCE);
        const Verdict vOp = Atmp(op);
        BOOST_REQUIRE_MESSAGE(vOp.fAccepted, "MG1-1: the signalling " + strOp + " was refused: " + vOp.strReason);
        const Verdict v = Atmp(M);
        const bool fOpPooled = mempool.exists(op.GetHash());
        const bool fMergePooled = mempool.exists(M.GetHash());
        BOOST_TEST_MESSAGE(strprintf("MG1-1 (%s, BIP125-signalling, fee %d; the MERGE's fee %d): the MERGE %s; the %s %s; "
                                     "the MERGE %s",
                                     strOp, (int)OP_FEE, (int)MERGE_FEE, v.strReason, strOp,
                                     fOpPooled ? "still pooled" : "EVICTED", fMergePooled ? "pooled" : "not pooled"));
        BOOST_CHECK_MESSAGE(!v.fAccepted, "MG1-1: a MERGE (no signature, anyone) paying more was accepted against a pooled "
                            "BIP125-signalling " + strOp + " spending its coins");
        BOOST_CHECK_MESSAGE(fOpPooled, "MG1-1: the pooled " + strOp + " was evicted by the MERGE");
    }
};

} // namespace

BOOST_FIXTURE_TEST_SUITE(mg1_1_merge_evict_tests, Mg11Setup)

// A CLOSE (no signature; protective, TG-3) at a house past its claim window: it spends the pledge, C1, C2 and a fee coin,
// pays the partner's residual share (if any) and the mutual fund exactly, and the fee coin's change.
BOOST_AUTO_TEST_CASE(mg1_1_merge_must_not_evict_a_pooled_close)
{
    const uint32_t nNoCure = 2;
    MineEmpty((int)(nNoCure + Params().GetConsensus().nInsolventClaimWindow) - chainActive.Height() + 2);
    LOCK(cs_main);
    COutPoint outPledge, outC1, outC2;
    const CHouse h = SeedHouse(201, nNoCure, outPledge, outC1, outC2);
    const int nSpend = chainActive.Height() + 1;
    const uint32_t nCloses = HouseClaimWindowCloses(h, nSpend);
    BOOST_REQUIRE_MESSAGE(nCloses != 0 && (uint32_t)nSpend >= nCloses,
                          strprintf("MG1-1: the claim window closes at %u, the next block is %d", nCloses, nSpend));

    // The pinned outputs, as the CLOSE check computes them (validation_house.cpp, HOUSE_OP_CLOSE).
    const CAmount amountLive = 12 * COIN;
    const CAmount amountSenior = SeniorSatsReserved(h.nInsolventUnits + h.nInsolventDepositPrincipal, h.nInsolventGoldMg,
                                                    h.amountInsolventPot, h.nInsolventSatsPerGram);
    const CAmount amountResidual = h.amountInsolventPot > amountSenior ? h.amountInsolventPot - amountSenior : 0;
    const CAmount amountResidualPaid = std::min(amountResidual, amountLive);
    std::vector<CTxOut> vPinned;
    std::vector<std::pair<size_t, CAmount>> vShare;
    CAmount amountShareSum = 0;
    HouseResidualShares(h, amountResidualPaid, vShare, amountShareSum);   // the consensus split (HR3-2's par tier too)
    for (const auto& sh : vShare)
        vPinned.emplace_back(sh.second, NoteScriptForPubKey(h.vPartner[sh.first].vchPubKey));
    if (amountLive - amountShareSum > 0)
        vPinned.emplace_back(amountLive - amountShareSum, MutualFundScript());
    BOOST_TEST_MESSAGE(strprintf("MG1-1 CLOSE: pot %d, senior %d, residual %d, partner shares %d, fund %d", h.amountInsolventPot,
                                 amountSenior, amountResidual, amountShareSum, amountLive - amountShareSum));

    auto fnClose = [&](uint32_t nSequence) {
        HouseClose cl;
        cl.nHouseID = h.nHouseID;
        CMutableTransaction mtx;
        mtx.nVersion = TRANSACTION_HOUSE_VERSION;
        mtx.nHouseOp = HOUSE_OP_CLOSE;
        mtx.vchHousePayload = Mg11Enc(cl);
        for (const COutPoint& o : {outPledge, outC1, outC2, Fund()})
            mtx.vin.push_back(CTxIn(o, CScript(), nSequence));
        mtx.vout = vPinned;
        mtx.vout.emplace_back(COIN - OP_FEE, Mg11P2PKH(0x43));
        SignOwned(mtx);
        return mtx;
    };
    RunCase("CLOSE", fnClose, h, outC1, outC2);
}

// A holder's note CLAIM (protective, TG-3) of 500,000 units (1 sat each at this snapshot): it spends C1, C2, the holder's note and a fee coin, pays its
// entitlement to the holder (vout[0]), returns the rest of C1 + C2 as escrow change (vout[1]), and the fee coin's change.
BOOST_AUTO_TEST_CASE(mg1_1_merge_must_not_evict_a_pooled_claim)
{
    LOCK(cs_main);
    COutPoint outPledge, outC1, outC2;
    const CHouse h = SeedHouse(202, (uint32_t)chainActive.Height(), outPledge, outC1, outC2);
    const uint64_t nUnits = 500000;
    const CAmount amountEntitlement = ClaimSatsEntitlement(nUnits, 0, h.amountInsolventPot, h.nInsolventUnits,
                                                           h.nInsolventSatsPerGram);
    const CAmount amountTake = std::min(amountEntitlement, COIN);   // of C1 + C2 (2 coins): the rest is escrow change
    BOOST_TEST_MESSAGE(strprintf("MG1-1 CLAIM: %u units, entitlement %d, taken %d, escrow change %d", (unsigned)nUnits,
                                 amountEntitlement, amountTake, 2 * COIN - amountTake));
    BOOST_REQUIRE_MESSAGE(amountTake >= 100000, "MG1-1 CLAIM setup: the entitlement is too small to pay out");

    CKey keyHolder;
    keyHolder.MakeNewKey(true);
    keystore.AddKey(keyHolder);
    const CPubKey pubHolder = keyHolder.GetPubKey();
    const CScript scriptNote = NoteScriptForPubKey(Mg11V(pubHolder));
    const COutPoint outNote = NewOut();
    {
        Coin coin(CTxOut(NOTE_DUST_VALUE, scriptNote), 1, false, false, false, uint256());
        coin.SetNote(h.nHouseID, nUnits);
        pcoinsTip->AddCoin(outNote, std::move(coin), false);
    }
    mapOwned[outNote] = CTxOut(NOTE_DUST_VALUE, scriptNote);

    auto fnClaim = [&](uint32_t nSequence) {
        NoteClaim c;
        c.nHouseID = h.nHouseID;
        c.fEscrowChange = 1;
        c.vchHolderPubKey = Mg11V(pubHolder);
        CMutableTransaction mtx;
        mtx.nVersion = TRANSACTION_NOTE_VERSION;
        mtx.nNoteOp = NOTE_OP_CLAIM;
        for (const COutPoint& o : {outC1, outC2, outNote, Fund()})
            mtx.vin.push_back(CTxIn(o, CScript(), nSequence));
        mtx.vout.emplace_back(amountTake, GetScriptForDestination(pubHolder.GetID()));   // the payout
        mtx.vout.emplace_back(2 * COIN - amountTake, HouseEscrowScript(h.houseID));      // the escrow change
        mtx.vout.emplace_back(COIN + NOTE_DUST_VALUE - OP_FEE, Mg11P2PKH(0x43));
        mtx.vchNotePayload = Mg11Enc(c);   // Stage 0 C1: the holder signs the finished tx
        BOOST_REQUIRE(keyHolder.Sign(NoteClaimSigHash(CTransaction(mtx)), c.vchHolderSig));
        mtx.vchNotePayload = Mg11Enc(c);
        SignOwned(mtx);
        return mtx;
    };
    RunCase("CLAIM", fnClaim, h, outC1, outC2);
}

// Step L1b (lifecycle.md 3.3): ESCROW_MERGE takes no slot, so it must leave the failure clock's inputs and every
// partner's split (HousePartnerLiveSplit's older and late money) as they were, at every episode start S that turns the
// pledge coin late or not. Today it merges only the change and reserve lists, so both hold trivially; a pledge MERGE
// (optable EC-2) must keep them by carrying each coin's money age.
BOOST_AUTO_TEST_CASE(l1b_merge_keeps_the_clock_inputs_and_the_split)
{
    LOCK(cs_main);
    COutPoint outPledge, outC1, outC2;
    const CHouse h = SeedHouse(203, (uint32_t)chainActive.Height(), outPledge, outC1, outC2);
    const CMutableTransaction M = Merge(h, outC1, outC2);
    const int nHeight = chainActive.Height() + 1;
    CValidationState state;
    CHouse houseOut;
    bool fOk = false;
    {
        DamageScope scope(DamagePath::Block);
        fOk = CheckHouseOperation(CTransaction(M), state, nHeight,
            [&h](uint32_t nID, CHouse& out) { if (nID != h.nHouseID) return false; out = h; return true; },
            [](const uint256&) { return false; }, [](const std::string&) { return false; }, TipCoin,
            [](uint32_t, uint256&) { return false; }, houseOut, OpPath::BLOCK);
        BOOST_REQUIRE(!scope.Damaged());
    }
    BOOST_REQUIRE_MESSAGE(fOk, "the MERGE was refused: " + state.GetRejectReason());
    BOOST_CHECK(HouseClockInputsOf(houseOut) == HouseClockInputsOf(h));
    Coin coin;
    BOOST_REQUIRE(TipCoin(outPledge, coin));
    const uint32_t nCoin = coin.nHeight;
    const uint32_t L = (uint32_t)HouseLateMoneyLookback((uint32_t)nHeight);
    for (uint32_t S : {0U, nCoin, nCoin + 1, nCoin + L - 1, nCoin + L, nCoin + L + 1, (uint32_t)nHeight}) {
        for (size_t i = 0; i < h.vPartner.size(); i++) {
            CAmount w0 = 0, p0 = 0, w1 = 0, p1 = 0;
            HousePartnerLiveSplit(h, h.vPartner[i], S, TipCoin, w0, p0);
            HousePartnerLiveSplit(houseOut, houseOut.vPartner[i], S, TipCoin, w1, p1);
            BOOST_CHECK_MESSAGE(w0 == w1 && p0 == p1, strprintf("partner %u's split at S=%u moved under the MERGE",
                                                                 (unsigned)i, S));
        }
    }
}

BOOST_AUTO_TEST_SUITE_END()
