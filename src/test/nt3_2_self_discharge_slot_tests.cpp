// Copyright (c) 2026 The FreeBank developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// ===========================================================================
// testing (2026-12-19), NT3-2 (notes max pass 3 #2; security 12-19: High, docs/security/reviews/2026-12-19-notes-run3-
// ratings.md). A pre-auth discharge is protective (validation.cpp IsHouseSlotProtective), and in ATMP a pooled protective
// op refuses every non-protective incomer for the house's slot whatever its fee, while a protective incomer evicts a pooled
// non-protective op for free (validation.cpp:2896-2918). Anyone can build a discharge: the custody script needs no
// signature, the entry's pre-auth signature is the holder's standing one from its DEMAND, and a discharge may burn one
// coin of a demand (validation_note.cpp:514-518). So a holder that splits notes into 1 mg coins under its own pre-auth
// demands, and pays itself one coin's floor each block from its own confirmed coin (no RBF signal, no in-pool parent:
// MP1-4 and SEC-12-10-4 don't apply), keeps the house's ATTEST out of every mempool. At a suspended house that runs the
// silence clock out (Insolvent ~4,321 clock blocks after the last ATTEST on main); at an Open house it freezes the
// house's non-protective ops. The design bound at validation.cpp:2876-2882 ("protective ops are bounded by real
// obligations") fails because the holder makes its own obligations.
// Fix direction (security's suggestion; the shape is freebankd's): a discharge is protective only when the house
// authorises it; anyone else's stays valid but meets the house's ops by fee.
// The cases drive AcceptToMemoryPool with a Deferred house in the house DB (and an Open one), the holder's custody coins
// at the tip, real pre-auth signatures and a valid zero-reserve ATTEST (family_a_cost_house_tests.cpp's), every fee coin
// signed. They FAIL on master b352b3ac:
//   (1) a pooled self-discharge, then the house's ATTEST at ten times its fee: refused house-slot-op-in-mempool on master;
//       it must be accepted (and the self-discharge leave the pool), at a Deferred house and at an Open one;
//   (2) the house's ATTEST pooled first, then a self-discharge at a tenth of its fee: accepted on master, evicting the
//       ATTEST for free; it must be refused, and the ATTEST stay.
// The controls (each op alone is accepted) pass on master. Left to freebankd's fix tests, which need the fix's form of
// house authorisation (security's list): the house's own discharge against a pooled protest still goes by fee; a MINT at
// an Open house against a pooled self-discharge goes by fee; the never-mined (full blocks) case; and a block-level case
// that the house reaches its silence deadline not Insolvent.
// ===========================================================================

#include <chainparams.h>
#include <coins.h>
#include <consensus/merkle.h>
#include <consensus/validation.h>
#include <house.h>
#include <houserate.h>
#include <key.h>
#include <keystore.h>
#include <miner.h>
#include <note.h>
#include <policy/policy.h>
#include <pubkey.h>
#include <script/sign.h>
#include <script/standard.h>
#include <streams.h>
#include <test/sidechain_test_util.h>
#include <test/sidedb_test_access.h>
#include <test/test_bitcoin.h>
#include <txdb.h>
#include <txmempool.h>
#include <units.h>
#include <util.h>
#include <utilstrencodings.h>
#include <validation.h>

#include <boost/test/unit_test.hpp>

#include <map>
#include <string>
#include <vector>

namespace {

std::vector<unsigned char> Nt32V(const CPubKey& p) { return std::vector<unsigned char>(p.begin(), p.end()); }

template <typename T>
std::vector<unsigned char> Nt32Ser(const T& x)
{
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << x;
    return std::vector<unsigned char>(ss.begin(), ss.end());
}

const CAmount SELF_FEE = 20000;            // the holder's discharge fee
const CAmount ATTEST_FEE = 10 * SELF_FEE;  // the house's ATTEST: ten times it
const uint64_t COIN_MG = 1;                // one custody coin: 1 mg
const CAmount PAYOUT = 1000;               // the holder pays itself well over the floor (1 mg at the unit tests' rate)

struct Nt32Setup : public TestChain100Setup {
    sidechain_test::RegtestFamilyScope family;
    sidechain_test::SideDBScope sideDBs;   // ATMP's contextual checks read the side DBs (TestingSetup makes none)
    int nNext = 0;
    CKey keyFund;
    CBasicKeyStore keystore;
    CScript scriptFund;
    std::map<COutPoint, CTxOut> mapOwned;
    CKey keyHolder;                        // the holder K: its own funds and its own demand's key
    std::vector<unsigned char> vchHolder;

    /** As family_a_cost_house_tests.cpp: three empty blocks, so an ATTEST's as-of (the tip) is above the house's last
     *  attestation and below the next block. */
    Nt32Setup()
    {
        for (int i = 0; i < 3; i++) {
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
        keyFund.MakeNewKey(true);
        keystore.AddKey(keyFund);
        scriptFund = GetScriptForDestination(keyFund.GetPubKey().GetID());
        keyHolder.MakeNewKey(true);
        vchHolder = Nt32V(keyHolder.GetPubKey());
    }

    /** A confirmed P2PKH coin of the test's key, signed by SignOwned. */
    COutPoint Fund(CAmount nValue = COIN)
    {
        const COutPoint o(uint256S(strprintf("%x", 0x32f00000 + ++nNext)), 0);
        pcoinsTip->AddCoin(o, Coin(CTxOut(nValue, scriptFund), 1, false, false, false, uint256()), false);
        mapOwned[o] = CTxOut(nValue, scriptFund);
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
    COutPoint FreshOut() { return COutPoint(uint256S(strprintf("%x", 0x32e00000 + ++nNext)), 0); }

    /** A house in the DB (family A's SeedHouse), fully reserved so a discharge owes no spread; Deferred if fDeferred. */
    CHouse SeedHouse(uint32_t nID, const std::string& strClass, const std::vector<CKey>& vKey, bool fDeferred)
    {
        int nTip = 0;
        {
            LOCK(cs_main);
            nTip = chainActive.Height();
        }
        CHouse h;
        h.nHouseID = nID;
        h.houseID = Hash(strClass.begin(), strClass.end());
        h.nTier = vKey.size() > 1 ? HOUSE_TIER_MULTI_PARTNER : HOUSE_TIER_BONDED_SOLO;
        h.nThresholdM = (uint32_t)vKey.size();
        h.strClassID = strClass;
        h.nDenomMgGold = 1000;
        h.vchRedemptionDestPK = Nt32V(vKey[0].GetPubKey());
        h.status = HOUSE_STATUS_OPEN;
        h.nRegisteredHeight = 1;
        h.nLastAttestHeight = (uint32_t)nTip - 2;   // fresh: the silence clock has not started
        h.nMintedUnits = 1000000;
        h.amountLastAttestReserves = 100 * COIN;   // far above the till floor: no brassage spread
        for (size_t i = 0; i < vKey.size(); i++) {
            HousePartner p;
            p.vchPubKey = Nt32V(vKey[i].GetPubKey());
            p.status = HOUSE_PARTNER_ACTIVE;
            p.vOutPledge.push_back(FreshOut());
            p.amountPledge += HOUSE_MIN_PLEDGE;
            h.vEscrowTranche.Edit().emplace_back((uint32_t)i, HOUSE_MIN_PLEDGE, 1u);
            h.vPartner.Add(p);
        }
        if (fDeferred)
            h.nDeferInvokedHeight = (uint32_t)nTip - 1;
        BOOST_REQUIRE(SideDBTestAccess::WriteHouse(*phousetree, h));
        return h;
    }

    /** A valid zero-reserve ATTEST of house h at as-of the tip, approved by every key, paying nFee from a signed fund. */
    CMutableTransaction Attest(const CHouse& h, const std::vector<CKey>& vKey, CAmount nFee)
    {
        HouseAttest att;
        att.nHouseID = h.nHouseID;
        att.nSchemaVersion = 1;
        {
            LOCK(cs_main);
            att.nAsOfHeight = (uint32_t)chainActive.Height();
        }
        att.nPrevLastAttestHeight = h.nLastAttestHeight;
        att.nPrevStressSince = h.nStressSinceHeight;
        att.amountPrevReserves = h.amountLastAttestReserves;
        att.nPrevDeferInvokedHeight = h.nDeferInvokedHeight;
        att.nPrevDeferRenewals = h.nDeferRenewals;
        att.nPrevDeferCumBlocks = h.nDeferCumBlocks;
        att.nPrevDeferEndedHeight = h.nDeferEndedHeight;
        att.nPrevCureLeft = h.nCureLeft;
        att.nPrevEpisodeDeferBlocks = h.nEpisodeDeferBlocks;
        att.nPrevEpisodeFloorUsed = h.fEpisodeFloorUsed;
        att.nPrevDeferInEpisode = h.fDeferInEpisode;
        att.amountReserves = 0;
        CMutableTransaction mtx;
        mtx.nVersion = TRANSACTION_HOUSE_VERSION;
        mtx.nHouseOp = HOUSE_OP_ATTEST;
        mtx.vin.push_back(CTxIn(Fund()));
        mtx.vout.emplace_back(COIN - nFee, scriptFund);
        mtx.vchHousePayload = Nt32Ser(att);
        const uint256 sighash = HouseAttestSigHash(CTransaction(mtx), h.houseID);
        for (uint32_t i = 0; i < h.nThresholdM; i++) {
            std::vector<unsigned char> vSig;
            BOOST_REQUIRE(vKey[i].Sign(sighash, vSig));
            att.vApproverIndex.push_back(i);
            att.vApproverSig.push_back(vSig);
        }
        mtx.vchHousePayload = Nt32Ser(att);
        SignOwned(mtx);
        return mtx;
    }

    /** The holder's formal demand at house nHouse: nCoins custody coins of COIN_MG each at the tip, tagged pre-auth at a
     *  recent demand height (inside its window: the floor is the units alone). Returns the coins; id is the demand's. */
    std::vector<COutPoint> HolderDemand(uint32_t nHouse, const uint256& id, size_t nCoins, uint32_t& nDemandH)
    {
        {
            LOCK(cs_main);
            nDemandH = (uint32_t)chainActive.Height() - 2;
        }
        std::vector<COutPoint> v;
        for (size_t i = 0; i < nCoins; i++) {
            const COutPoint o(uint256S(strprintf("%x", 0x32d00000 + ++nNext)), 0);
            Coin c(CTxOut(NOTE_DUST_VALUE, NoteDemandCustodyScript(vchHolder, id)), (int)nDemandH, false, false, false, uint256());
            c.SetNote(nHouse, COIN_MG, NoteDemandTag(nDemandH, NOTE_DEMAND_MODE_PREAUTH));
            pcoinsTip->AddCoin(o, std::move(c), false);
            v.push_back(o);
        }
        return v;
    }

    /** The holder's own discharge of ONE coin of its demand (the standing signature over the whole vector), paying its
     *  own script PAYOUT and the fee from its own confirmed coin, final sequences (no RBF signal). */
    CMutableTransaction SelfDischarge(uint32_t nHouse, const uint256& id, size_t nCoins, const COutPoint& coin, CAmount nFee)
    {
        const CScript scriptPay = GetScriptForDestination(keyHolder.GetPubKey().GetID());
        NoteDischargeEntry e;
        e.demandId = id;
        e.vchHolderPubKey = vchHolder;
        e.vPreAuthUnits.assign(nCoins, COIN_MG);
        e.vchPayoutScript.assign(scriptPay.begin(), scriptPay.end());
        BOOST_REQUIRE(keyHolder.Sign(NotePreAuthSigHash(nHouse, e.vPreAuthUnits, e.vchPayoutScript, id), e.vchPreAuthSig));
        NoteRedeem r;
        r.nHouseID = nHouse;
        r.fPreAuthDischarge = 1;
        r.vDischarge.push_back(e);
        CMutableTransaction mtx;
        mtx.nVersion = TRANSACTION_NOTE_VERSION;
        mtx.nNoteOp = NOTE_OP_REDEEM;
        mtx.vin.push_back(CTxIn(coin));
        mtx.vin.push_back(CTxIn(Fund()));
        mtx.vout.push_back(CTxOut(PAYOUT, scriptPay));                                    // the entry's payout (vout 0)
        mtx.vout.push_back(CTxOut(COIN + NOTE_DUST_VALUE - PAYOUT - nFee, scriptFund));   // change
        mtx.vchNotePayload = Nt32Ser(r);
        SignOwned(mtx);
        return mtx;
    }

    // ---- freebankd (2026-12-19), the fix's helpers: the house's authorisation, a protest, a MINT, a block ----

    /** The house's rate key in the units DB, as a SETKEY leaves it: the key a discharge's house authorisation names. */
    void SetRateKey(uint32_t nHouse, const CKey& key)
    {
        CUnitsView v(punitsdb.get());
        v.Put(RateKeyKey(nHouse), Nt32V(key.GetPubKey()));
        std::map<UnitsKey, UnitsSlot> mapChange, mapBefore;
        v.GetChanges(mapChange, mapBefore);
        BOOST_REQUIRE(SideDBTestAccess::WriteBlock(*punitsdb, mapChange, mapBefore, chainActive.Tip()->GetBlockHash()));
    }

    /** The house's own discharge of ONE coin of the holder's demand, as the wallet builds it: the rate key in the holder
     *  fields (bound, so the inputs sign over it), then its signature over the finished transaction (stripped from the
     *  binding, so the input signatures stay valid). */
    CMutableTransaction HouseDischarge(const CHouse& h, const CKey& keyRate, const uint256& id, size_t nCoins,
                                       const COutPoint& coin, CAmount nFee)
    {
        CMutableTransaction mtx = SelfDischarge(h.nHouseID, id, nCoins, coin, nFee);
        NoteRedeem r;
        BOOST_REQUIRE(DecodeNotePayload(mtx.vchNotePayload, r));
        r.vchHolderPubKey = Nt32V(keyRate.GetPubKey());
        mtx.vchNotePayload = Nt32Ser(r);
        SignOwned(mtx);
        BOOST_REQUIRE(keyRate.Sign(NoteDischargeHouseSigHash(CTransaction(mtx), h.houseID), r.vchHolderSig));
        mtx.vchNotePayload = Nt32Ser(r);
        return mtx;
    }

    /** One custody coin of COIN_MG of the holder's formal demand at nDemandH, at the tip. */
    COutPoint DemandCoinAt(uint32_t nHouse, const uint256& id, uint32_t nDemandH)
    {
        const COutPoint o(uint256S(strprintf("%x", 0x32c00000 + ++nNext)), 0);
        Coin c(CTxOut(NOTE_DUST_VALUE, NoteDemandCustodyScript(vchHolder, id)), (int)nDemandH, false, false, false, uint256());
        c.SetNote(nHouse, COIN_MG, NoteDemandTag(nDemandH, NOTE_DEMAND_MODE_PREAUTH));
        pcoinsTip->AddCoin(o, std::move(c), false);
        return o;
    }

    /** The holder's PROTEST of that coin once its week has run (re-issued to its custody script), the fee from its own
     *  confirmed coin. */
    CMutableTransaction Protest(const CHouse& h, const uint256& id, const COutPoint& coin, uint32_t nDemandH, CAmount nFee)
    {
        NoteProtest p;
        p.nHouseID = h.nHouseID;
        p.vUnits = {COIN_MG};
        p.vchHolderPubKey = vchHolder;
        p.nDemandTag = NoteDemandTag(nDemandH, NOTE_DEMAND_MODE_PREAUTH) | NOTE_DEMAND_PROTESTED_BIT;
        p.nPrevProtestOpen = h.nProtestOpen;
        p.nPrevProtestHeight = h.nProtestHeight;
        p.nPrevProtestDemandHeight = h.nProtestDemandHeight;
        CMutableTransaction mtx;
        mtx.nVersion = TRANSACTION_NOTE_VERSION;
        mtx.nNoteOp = NOTE_OP_PROTEST;
        mtx.vin.push_back(CTxIn(coin));
        mtx.vin.push_back(CTxIn(Fund()));
        mtx.vout.push_back(CTxOut(NOTE_DUST_VALUE, NoteDemandCustodyScript(vchHolder, id)));
        mtx.vout.push_back(CTxOut(COIN - nFee, scriptFund));
        mtx.vchNotePayload = Nt32Ser(p);
        BOOST_REQUIRE(keyHolder.Sign(NoteProtestSigHash(CTransaction(mtx)), p.vchHolderSig));
        mtx.vchNotePayload = Nt32Ser(p);
        SignOwned(mtx);
        return mtx;
    }

    /** The house's MINT of 1 g to the holder, approved by every key (the unit tests' caps: no reserve proof needed). */
    CMutableTransaction Mint(const CHouse& h, const std::vector<CKey>& vKey, CAmount nFee)
    {
        NoteMint mint;
        mint.nHouseID = h.nHouseID;
        mint.vUnits.push_back(1000);
        CMutableTransaction mtx;
        mtx.nVersion = TRANSACTION_NOTE_VERSION;
        mtx.nNoteOp = NOTE_OP_MINT;
        mtx.vin.push_back(CTxIn(Fund()));
        mtx.vout.push_back(CTxOut(NOTE_DUST_VALUE, NoteScriptForPubKey(vchHolder)));
        mtx.vout.push_back(CTxOut(COIN - NOTE_DUST_VALUE - nFee, scriptFund));
        mtx.vchNotePayload = Nt32Ser(mint);
        const uint256 sighash = NoteMintSigHash(CTransaction(mtx), h.houseID);
        for (uint32_t a = 0; a < h.nThresholdM; a++) {
            std::vector<unsigned char> vSig;
            BOOST_REQUIRE(vKey[a].Sign(sighash, vSig));
            mint.vApproverIndex.push_back(a);
            mint.vApproverSig.push_back(vSig);
        }
        mtx.vchNotePayload = Nt32Ser(mint);
        SignOwned(mtx);
        return mtx;
    }

    /** Connects the next block from the mempool's template (a minimum fee rate above zero leaves cheaper txs out, as
     *  full blocks do). Call without cs_main. */
    void MineBlock(CAmount nMinFeeRatePerKB = 0)
    {
        BlockAssembler::Options opts;
        opts.blockMinFeeRate = CFeeRate(nMinFeeRatePerKB);
        CBlock block;
        std::string strError;
        BOOST_REQUIRE_MESSAGE(BlockAssembler(Params(), opts).GenerateBMMBlock(block, strError, nullptr,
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
        BOOST_REQUIRE_MESSAGE(chainActive.Height() == nBefore + 1, "a block didn't connect");
    }
    /** Empty blocks up to nHeight (the fixture's chain is short; a lapsed week or a silence deadline needs more). */
    void MineTo(int nHeight)
    {
        while (true) {
            {
                LOCK(cs_main);
                if (chainActive.Height() >= nHeight)
                    return;
            }
            MineBlock();
        }
    }
    bool InTipBlock(const CMutableTransaction& mtx)
    {
        CBlock block;
        {
            LOCK(cs_main);
            BOOST_REQUIRE(ReadBlockFromDisk(block, chainActive.Tip(), Params().GetConsensus()));
        }
        for (const CTransactionRef& tx : block.vtx)
            if (tx->GetHash() == mtx.GetHash())
                return true;
        return false;
    }
    CHouse HouseNow(uint32_t nID)
    {
        CHouse h;
        BOOST_REQUIRE(phousetree->GetHouse(nID, h));
        return h;
    }

    struct Verdict {
        bool fAccepted = false;
        std::string strReason;
    };
    Verdict Atmp(const CMutableTransaction& mtx)
    {
        Verdict v;
        CValidationState state;
        v.fAccepted = AcceptToMemoryPool(mempool, state, MakeTransactionRef(mtx), nullptr, nullptr, false, 0);
        v.strReason = v.fAccepted ? "accepted" : state.GetRejectReason();
        return v;
    }
    bool Pooled(const CMutableTransaction& mtx)
    {
        LOCK(mempool.cs);
        return mempool.exists(mtx.GetHash());
    }
};

} // namespace

BOOST_FIXTURE_TEST_SUITE(nt3_2_self_discharge_slot_tests, Nt32Setup)

// Controls (pass on master): each op alone is valid and accepted, so the cases below differ only in what is pooled.
BOOST_AUTO_TEST_CASE(nt3_2_control_each_op_alone_is_accepted)
{
    LOCK(cs_main);
    const std::vector<CKey> vKey = {[] { CKey k; k.MakeNewKey(true); return k; }()};
    const CHouse h = SeedHouse(3201, "nt32ctl", vKey, true);
    BOOST_REQUIRE_EQUAL(HouseEffectiveStatus(h, chainActive.Height() + 1), HOUSE_STATUS_DEFERRED);
    const Verdict vA = Atmp(Attest(h, vKey, ATTEST_FEE));
    BOOST_CHECK_MESSAGE(vA.fAccepted, "control: the Deferred house's ATTEST alone was refused: " + vA.strReason);
    mempool.clear();
    const uint256 id = uint256S("32a1");
    uint32_t nDemandH = 0;
    const std::vector<COutPoint> vCoin = HolderDemand(h.nHouseID, id, 5, nDemandH);
    const Verdict vD = Atmp(SelfDischarge(h.nHouseID, id, 5, vCoin[0], SELF_FEE));
    BOOST_CHECK_MESSAGE(vD.fAccepted, "control: the holder's one-coin self-discharge alone was refused: " + vD.strReason);
}

// (1) The self-discharge is pooled first; the house's ATTEST at ten times its fee must take the slot. FAILS on master
// (refused house-slot-op-in-mempool: "no fee displaces it"). At a Deferred house (the silence clock) and an Open one.
BOOST_AUTO_TEST_CASE(nt3_2_attest_outbids_a_pooled_self_discharge)
{
    LOCK(cs_main);
    for (const bool fDeferred : {true, false}) {
        const std::string strHouse = fDeferred ? "Deferred" : "Open";
        mempool.clear();
        const std::vector<CKey> vKey = {[] { CKey k; k.MakeNewKey(true); return k; }()};
        const CHouse h = SeedHouse(fDeferred ? 3202 : 3203, fDeferred ? "nt32def" : "nt32open", vKey, fDeferred);
        BOOST_REQUIRE_EQUAL(HouseEffectiveStatus(h, chainActive.Height() + 1),
                            fDeferred ? HOUSE_STATUS_DEFERRED : HOUSE_STATUS_OPEN);
        const uint256 id = uint256S(fDeferred ? "32b1" : "32b2");
        uint32_t nDemandH = 0;
        const std::vector<COutPoint> vCoin = HolderDemand(h.nHouseID, id, 5, nDemandH);
        const CMutableTransaction self = SelfDischarge(h.nHouseID, id, 5, vCoin[0], SELF_FEE);
        const Verdict vD = Atmp(self);
        BOOST_REQUIRE_MESSAGE(vD.fAccepted, "setup (" + strHouse + "): the self-discharge was refused: " + vD.strReason);
        const CMutableTransaction att = Attest(h, vKey, ATTEST_FEE);
        const Verdict vA = Atmp(att);
        BOOST_CHECK_MESSAGE(vA.fAccepted, "NT3-2 (" + strHouse + "): the house's ATTEST at ten times the fee was refused (" +
                            vA.strReason + ") against the holder's pooled one-coin self-discharge");
        BOOST_CHECK_MESSAGE(!Pooled(self) || !vA.fAccepted, "NT3-2 (" + strHouse + "): both ops are pooled on one house slot");
    }
}

// (2) The house's ATTEST is pooled first; the holder's self-discharge at a tenth of its fee must not take the slot. FAILS
// on master (accepted, evicting the ATTEST for free).
BOOST_AUTO_TEST_CASE(nt3_2_a_self_discharge_does_not_evict_a_pooled_attest)
{
    LOCK(cs_main);
    const std::vector<CKey> vKey = {[] { CKey k; k.MakeNewKey(true); return k; }()};
    const CHouse h = SeedHouse(3204, "nt32evict", vKey, true);
    BOOST_REQUIRE_EQUAL(HouseEffectiveStatus(h, chainActive.Height() + 1), HOUSE_STATUS_DEFERRED);
    const CMutableTransaction att = Attest(h, vKey, ATTEST_FEE);
    const Verdict vA = Atmp(att);
    BOOST_REQUIRE_MESSAGE(vA.fAccepted, "setup: the ATTEST was refused: " + vA.strReason);
    const uint256 id = uint256S("32c1");
    uint32_t nDemandH = 0;
    const std::vector<COutPoint> vCoin = HolderDemand(h.nHouseID, id, 5, nDemandH);
    const Verdict vD = Atmp(SelfDischarge(h.nHouseID, id, 5, vCoin[0], SELF_FEE));
    BOOST_CHECK_MESSAGE(!vD.fAccepted, "NT3-2: the holder's self-discharge at a tenth of the fee was accepted against the "
                        "house's pooled ATTEST");
    BOOST_CHECK_MESSAGE(Pooled(att), "NT3-2: the house's pooled ATTEST was evicted by the holder's self-discharge");
}

// ===========================================================================
// freebankd (2026-12-19), the fix's tests (security's list in the ratings, testing's note): a discharge is protective
// only with the house's authorisation (its rate key and signature in the holder fields). The house's own discharge keeps
// the slot against anyone's non-protective op, meets a pooled protest by fee (NT1-1's property), and a MINT at an Open
// house meets a pooled self-discharge by fee. A self-discharge left unmined (full blocks) holds nothing, and a Deferred
// house whose ATTEST is mined reaches its silence deadline not Insolvent.
// ===========================================================================

namespace {
CKey Nt32NewKey()
{
    CKey k;
    k.MakeNewKey(true);
    return k;
}
/** HOUSE_ATTEST_CADENCE for one test (it only spaces attestations and par clearing), so a silence deadline is reachable
 *  from the fixture's tip. */
struct Nt32CadenceScope {
    uint32_t nPrev;
    explicit Nt32CadenceScope(uint32_t n) : nPrev(HOUSE_ATTEST_CADENCE) { HOUSE_ATTEST_CADENCE = n; }
    ~Nt32CadenceScope() { HOUSE_ATTEST_CADENCE = nPrev; }
};
} // namespace

// The house's authorised discharge is protective: it takes the slot from a pooled self-discharge at a tenth of its fee,
// and a self-discharge at ten times its fee can't displace it. The house discharges another coin of the same demand.
BOOST_AUTO_TEST_CASE(nt3_2_the_houses_authorised_discharge_holds_the_slot)
{
    LOCK(cs_main);
    for (const bool fHouseFirst : {false, true}) {
        mempool.clear();
        const std::vector<CKey> vKey = {Nt32NewKey()};
        const CKey keyRate = Nt32NewKey();
        const CHouse h = SeedHouse(fHouseFirst ? 3206 : 3205, fHouseFirst ? "nt32auth2" : "nt32auth1", vKey, true);
        SetRateKey(h.nHouseID, keyRate);
        const uint256 id = uint256S(fHouseFirst ? "32d2" : "32d1");
        uint32_t nDemandH = 0;
        const std::vector<COutPoint> vCoin = HolderDemand(h.nHouseID, id, 5, nDemandH);
        const CMutableTransaction self = SelfDischarge(h.nHouseID, id, 5, vCoin[0], fHouseFirst ? 10 * SELF_FEE : SELF_FEE);
        const CMutableTransaction house = HouseDischarge(h, keyRate, id, 5, vCoin[1], fHouseFirst ? SELF_FEE : SELF_FEE / 10);
        if (!fHouseFirst) {
            BOOST_REQUIRE_MESSAGE(Atmp(self).fAccepted, "setup: the self-discharge was refused");
            const Verdict v = Atmp(house);
            BOOST_CHECK_MESSAGE(v.fAccepted, "the house's authorised discharge at a tenth of the fee was refused (" +
                                v.strReason + ") against a pooled self-discharge");
            BOOST_CHECK(!Pooled(self));
        } else {
            const Verdict vH = Atmp(house);
            BOOST_REQUIRE_MESSAGE(vH.fAccepted, "setup: the house's authorised discharge was refused: " + vH.strReason);
            const Verdict v = Atmp(self);
            BOOST_CHECK_MESSAGE(!v.fAccepted, "a self-discharge at ten times the fee displaced the house's authorised one");
            BOOST_CHECK_EQUAL(v.strReason, "house-slot-op-in-mempool");
            BOOST_CHECK(Pooled(house));
        }
    }
}

// NT1-1's property (security's regression): the house's own discharge against a holder's pooled protest goes by fee -
// refused below the protest's fee, accepted (the protest leaves the pool) above it. Open house; the protested demand's
// week has run (the unit tests' clock is the height).
BOOST_AUTO_TEST_CASE(nt3_2_the_houses_discharge_meets_a_pooled_protest_by_fee)
{
    MineTo((int)Params().GetConsensus().nDemandWindow + 5);
    LOCK(cs_main);
    const std::vector<CKey> vKey = {Nt32NewKey()};
    const CKey keyRate = Nt32NewKey();
    const CHouse h = SeedHouse(3207, "nt32pro", vKey, false);
    SetRateKey(h.nHouseID, keyRate);
    const uint32_t nLapsedH = (uint32_t)chainActive.Height() + 1 - Params().GetConsensus().nDemandWindow - 2;
    const uint256 idLapsed = uint256S("32e1");
    const CMutableTransaction pro = Protest(h, idLapsed, DemandCoinAt(h.nHouseID, idLapsed, nLapsedH), nLapsedH, SELF_FEE);
    const Verdict vP = Atmp(pro);
    BOOST_REQUIRE_MESSAGE(vP.fAccepted, "setup: the protest was refused: " + vP.strReason);
    const uint256 id = uint256S("32e2");
    uint32_t nDemandH = 0;
    const std::vector<COutPoint> vCoin = HolderDemand(h.nHouseID, id, 5, nDemandH);
    const Verdict vLow = Atmp(HouseDischarge(h, keyRate, id, 5, vCoin[0], SELF_FEE / 2));
    BOOST_CHECK_MESSAGE(!vLow.fAccepted, "the house's discharge below the protest's fee displaced it");
    BOOST_CHECK(Pooled(pro));
    const CMutableTransaction house = HouseDischarge(h, keyRate, id, 5, vCoin[1], 10 * SELF_FEE);
    const Verdict vHigh = Atmp(house);
    BOOST_CHECK_MESSAGE(vHigh.fAccepted, "the house's discharge at ten times the protest's fee was refused: " + vHigh.strReason);
    BOOST_CHECK(!Pooled(pro));
}

// An Open house's MINT meets a pooled self-discharge by fee (MP1-4's design: holding the slot costs its holder every
// block): refused at a tenth of its fee, accepted at ten times it.
BOOST_AUTO_TEST_CASE(nt3_2_a_mint_meets_a_pooled_self_discharge_by_fee)
{
    LOCK(cs_main);
    const std::vector<CKey> vKey = {Nt32NewKey()};
    const CHouse h = SeedHouse(3208, "nt32mint", vKey, false);
    BOOST_REQUIRE_EQUAL(HouseEffectiveStatus(h, chainActive.Height() + 1), HOUSE_STATUS_OPEN);
    const uint256 id = uint256S("32f1");
    uint32_t nDemandH = 0;
    const std::vector<COutPoint> vCoin = HolderDemand(h.nHouseID, id, 5, nDemandH);
    const CMutableTransaction self = SelfDischarge(h.nHouseID, id, 5, vCoin[0], SELF_FEE);
    BOOST_REQUIRE_MESSAGE(Atmp(self).fAccepted, "setup: the self-discharge was refused");
    const Verdict vLow = Atmp(Mint(h, vKey, SELF_FEE / 10));
    BOOST_CHECK_MESSAGE(!vLow.fAccepted, "a MINT at a tenth of the fee displaced the pooled self-discharge");
    BOOST_CHECK(Pooled(self));
    const Verdict vHigh = Atmp(Mint(h, vKey, 10 * SELF_FEE));
    BOOST_CHECK_MESSAGE(vHigh.fAccepted, "a MINT at ten times the fee was refused: " + vHigh.strReason);
    BOOST_CHECK(!Pooled(self));
}

// Full blocks (security): a self-discharge left out of two blocks for its fee rate stays pooled at no cost to its sender,
// and still holds nothing: the house's ATTEST outbids it and is mined in the next block.
BOOST_AUTO_TEST_CASE(nt3_2_a_self_discharge_never_mined_holds_nothing)
{
    const std::vector<CKey> vKey = {Nt32NewKey()};
    CMutableTransaction self;
    {
        LOCK(cs_main);
        const CHouse h = SeedHouse(3209, "nt32full", vKey, true);
        const uint256 id = uint256S("3201a1");
        uint32_t nDemandH = 0;
        const std::vector<COutPoint> vCoin = HolderDemand(h.nHouseID, id, 5, nDemandH);
        self = SelfDischarge(h.nHouseID, id, 5, vCoin[0], SELF_FEE);
        BOOST_REQUIRE_MESSAGE(Atmp(self).fAccepted, "setup: the self-discharge was refused");
    }
    const CAmount nFullRate = 10 * CFeeRate(SELF_FEE, ::GetSerializeSize(self, SER_NETWORK, PROTOCOL_VERSION)).GetFeePerK();
    MineBlock(nFullRate);
    MineBlock(nFullRate);
    CMutableTransaction att;
    {
        LOCK(cs_main);
        BOOST_REQUIRE_MESSAGE(Pooled(self), "setup: the self-discharge left the pool");
        const CHouse h = HouseNow(3209);
        BOOST_REQUIRE_EQUAL(HouseEffectiveStatus(h, chainActive.Height() + 1), HOUSE_STATUS_DEFERRED);
        att = Attest(h, vKey, ATTEST_FEE);
        const Verdict vA = Atmp(att);
        BOOST_CHECK_MESSAGE(vA.fAccepted, "the ATTEST was refused (" + vA.strReason + ") against an unmined self-discharge");
        BOOST_CHECK(!Pooled(self));
    }
    MineBlock();
    BOOST_CHECK_MESSAGE(InTipBlock(att), "the ATTEST was not mined");
    LOCK(cs_main);
    BOOST_CHECK_EQUAL(HouseNow(3209).nLastAttestHeight, (uint32_t)chainActive.Height());   // attested at its block
}

// The block level (security): a Deferred house two blocks before its silence deadline, the holder's self-discharge
// pooled. The house's ATTEST takes the slot and is mined, so at the old deadline the house is not Insolvent (without it,
// Insolvent: the control on the seeded record).
BOOST_AUTO_TEST_CASE(nt3_2_a_deferred_house_attests_before_its_silence_deadline)
{
    Nt32CadenceScope cadence(10);
    const std::vector<CKey> vKey = {Nt32NewKey()};
    const uint32_t nSpan = HOUSE_ATTEST_MISS_N * HOUSE_ATTEST_CADENCE + 1 + Params().GetConsensus().nDeferSilenceWindow;
    uint32_t nDeadline = 0;
    CMutableTransaction self, att;
    MineTo((int)nSpan + 2);
    {
        LOCK(cs_main);
        CHouse h = SeedHouse(3210, "nt32silent", vKey, true);
        nDeadline = (uint32_t)chainActive.Height() + 2;
        h.nLastAttestHeight = nDeadline - nSpan;
        BOOST_REQUIRE(SideDBTestAccess::WriteHouse(*phousetree, h));
        BOOST_REQUIRE_EQUAL(HouseDeferSilenceInsolventHeight(h, (int)nDeadline), nDeadline);
        BOOST_REQUIRE_EQUAL(HouseEffectiveStatus(h, (int)nDeadline - 1), HOUSE_STATUS_DEFERRED);
        BOOST_REQUIRE_EQUAL(HouseEffectiveStatus(h, (int)nDeadline), HOUSE_STATUS_INSOLVENT);   // the control
        const uint256 id = uint256S("3201b1");
        uint32_t nDemandH = 0;
        const std::vector<COutPoint> vCoin = HolderDemand(h.nHouseID, id, 5, nDemandH);
        self = SelfDischarge(h.nHouseID, id, 5, vCoin[0], SELF_FEE);
        BOOST_REQUIRE_MESSAGE(Atmp(self).fAccepted, "setup: the self-discharge was refused");
        att = Attest(h, vKey, ATTEST_FEE);
        const Verdict vA = Atmp(att);
        BOOST_CHECK_MESSAGE(vA.fAccepted, "the ATTEST was refused (" + vA.strReason + ") against the pooled self-discharge");
    }
    MineBlock();   // nDeadline - 1
    BOOST_CHECK_MESSAGE(InTipBlock(att), "the ATTEST was not mined before the silence deadline");
    MineBlock();   // nDeadline
    LOCK(cs_main);
    BOOST_REQUIRE_EQUAL((uint32_t)chainActive.Height(), nDeadline);
    const CHouse h = HouseNow(3210);
    BOOST_CHECK_EQUAL(h.nLastAttestHeight, nDeadline - 1);   // attested at its block
    // Not Insolvent at or after the old deadline (this zero-reserve ATTEST also ends the suspension under the unit tests'
    // caps, so the house is Open; either way the silence clock restarted from its block).
    for (const int n : {(int)nDeadline, (int)nDeadline + 1}) {
        const char ch = HouseEffectiveStatus(h, n);
        BOOST_CHECK_MESSAGE(ch != HOUSE_STATUS_INSOLVENT, strprintf("the house is Insolvent at %d, its old silence deadline "
                            "or after, though its ATTEST was mined", n));
    }
}

BOOST_AUTO_TEST_SUITE_END()
