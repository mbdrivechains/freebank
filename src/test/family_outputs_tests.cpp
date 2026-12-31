// Copyright (c) 2026 The FreeBank developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// Family refactor step OP-1 (gateway docs/freebank/fr1/optable.md §3.0, §3.1a, §4a): the switch's stray-output rule
// (CheckFamilyOutputs: every output of a v11-v18 tx on a family script carries its family's tag), its wrapper
// (CheckSwitchByteRules: true below FamilyRulesOn), its mempool call (score 0) and block call (score 100), and the
// crossing arm (EvictAtFamilySwitch).
//
// - the rule alone, and policy ⊇ consensus (test 4): whatever CheckFamilyOutputs refuses, IsStandardTx or
//   AreFreeBankOutputsStandard refuses too;
// - in blocks: a family tx with an untagged family output connects below the switch and is refused at it (100);
// - in the mempool: accepted below the switch (standardness off), refused at it (0); with standardness on, policy's
//   reason first, as today;
// - the crossing (test 6), standardness off and on: the pool's stray-output txs (and their descendants) leave at the
//   first tip whose next block is at the switch; a disconnect back below re-arms it; a disconnect whose final tip is
//   above the switch while the pool still holds txs from below it sweeps too (the reorg call site);
// - the tag pass's place (test 5, S11-FO-2 (a)-(c)): a zero-fee family tx and coinless probes on escrow coins with 255
//   stray outputs are refused before it runs (the pass counter doesn't move);
// - its cost (S11-FO-1, S11-FO-3), recorded: the rule against AddCoins' own tagging of the same tx, ConnectBlock with
//   the switch on and off (RULE-A S11: the block level; OP-1c: ConnectBlock reads the tags UpdateCoins writes, no tag
//   pass of its own, the line asserted on a quiet box), and the crossing arm over a pool of 256-output family txs;
// - per op, for the ops that sign CreditTxSigHash over every output (so no gate can append a stray to them): the
//   holder's SWAP (NT1-9) and REDEEM, note CLAIM and SWAP_CLAIM (NT3-13), each built with a stray family output:
//   connects below the switch, refused at it in a block (100) and in the mempool (0).
//
// S11-FO-2 (d), (e) (the coinless REDEEM discharge and token POOL_SWAP, test 5a) pass only after steps OP-3 and RULE-A
// S7, so they are not here.

#include <asset.h>
#include <bill.h>
#include <chainparams.h>
#include <coins.h>
#include <consensus/family_outputs.h>
#include <consensus_ops.h>
#include <consensus/merkle.h>
#include <consensus/validation.h>
#include <deposit.h>
#include <house.h>
#include <houserate.h>
#include <issued.h>
#include <key.h>
#include <keystore.h>
#include <miner.h>
#include <note.h>
#include <policy/policy.h>
#include <pool.h>
#include <script/sign.h>
#include <script/standard.h>
#include <streams.h>
#include <test/fa_stage_util.h>
#include <test/sidechain_test_util.h>
#include <test/sidedb_test_access.h>
#include <test/test_bitcoin.h>
#include <token.h>
#include <txmempool.h>
#include <units.h>
#include <util.h>
#include <utiltime.h>
#include <validation.h>
#include <validation_credit.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <functional>
#include <tuple>

using namespace sidechain_test;

void EvictAtFamilySwitch();   // validation.cpp: the crossing arm (cs_main held)
bool TipCoin(const COutPoint& out, Coin& coin);   // validation.cpp: ATMP's confirmed-coin resolver

namespace {

typedef std::vector<unsigned char> Bytes;

const CAmount FEE = 20000;
const std::string UNTAGGED = "bad-txns-family-output-untagged";
const std::string POLICY_UNTAGGED = "freebank-untagged-family-output";
const uint64_t NOTE_MG = 10000;       // a holder's note coin in the per-op cases: 10 g, the swap minimum
const uint64_t SWAP_CHAIN = 1;        // the open house's charter token (house_failure_model_tests' figures)

template <typename T>
Bytes Ser(const T& x)
{
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << x;
    return Bytes(ss.begin(), ss.end());
}

Bytes Key33(unsigned char c) { Bytes v(33, c); v[0] = 0x02; return v; }

/** Every ConnectBlock verdict with its score, per block hash. */
struct VerdictRecorder : public CValidationInterface {
    std::map<uint256, std::pair<std::string, int>> mapVerdict;
    VerdictRecorder() { RegisterValidationInterface(this); }
    ~VerdictRecorder()
    {
        UnregisterValidationInterface(this);
        SyncWithValidationInterfaceQueue();
    }
protected:
    void BlockChecked(const CBlock& block, const CValidationState& state) override
    {
        int nDoS = 0;
        state.IsInvalid(nDoS);
        mapVerdict[block.GetHash()] = {state.IsValid() ? "" : state.GetRejectReason(), nDoS};
    }
};

/** The switch, the creation fee and standardness for one test, put back however it ends. */
struct FoScope {
    const int nFamilyBefore;
    const bool fStandardBefore;
    FoScope(int nSwitch, bool fStandard)
        : nFamilyBefore(Params().GetConsensus().nFamilyRuleHeight), fStandardBefore(fRequireStandard)
    {
        UpdateFamilyRuleHeight(nSwitch);
        UpdateCreateFeeForTest(0);
        fRequireStandard = fStandard;
    }
    ~FoScope()
    {
        UpdateFamilyRuleHeight(nFamilyBefore);
        UpdateCreateFeeForTest(Consensus::GramParams().nCreateFeeSats);
        fRequireStandard = fStandardBefore;
    }
};

struct FoSetup : public TestChain100Setup {
    RegtestFamilyScope family;
    SideDBScope sideDBs;
    VerdictRecorder verdicts;
    CBasicKeyStore keystore;
    CKey keyPay, keyIssuer, keyFreeze, keyHolder;
    CScript scriptPay;
    Bytes vchHolder;
    uint32_t nNext = 0;

    FoSetup()
    {
        for (CKey* k : {&keyPay, &keyIssuer, &keyFreeze, &keyHolder})
            k->MakeNewKey(true);
        keystore.AddKey(keyPay);
        keystore.AddKey(keyHolder);
        scriptPay = GetScriptForDestination(keyPay.GetPubKey().GetID());
        vchHolder = ToByteVector(keyHolder.GetPubKey());
    }
    ~FoSetup() { mempool.clear(); }

    COutPoint NewOut() { return COutPoint(ArithToUint256(arith_uint256(0xf0100000 + ++nNext)), 0); }
    /** A P2PKH coin of keyPay's in the chainstate (this chain's coinbases pay only fees). */
    COutPoint Fund(CAmount nValue = COIN)
    {
        const COutPoint o = NewOut();
        LOCK(cs_main);
        pcoinsTip->AddCoin(o, Coin(CTxOut(nValue, scriptPay), 1, false, false, false, uint256()), false);
        return o;
    }
    COutPoint Escrow(uint32_t nHouseID, const uint256& houseID, CAmount nValue)
    {
        const COutPoint o = NewOut();
        Coin coin(CTxOut(nValue, HouseEscrowScript(houseID)), 1, false, false, false, uint256());
        coin.SetHouseEscrow(nHouseID);
        LOCK(cs_main);
        pcoinsTip->AddCoin(o, std::move(coin), false);
        return o;
    }
    COutPoint PoolEscrowCoin(uint32_t nPoolID, CAmount nValue)
    {
        const COutPoint o = NewOut();
        Coin coin(CTxOut(nValue, PoolEscrowScript(nPoolID)), 1, false, false, false, uint256());
        coin.SetPoolEscrow(nPoolID);
        LOCK(cs_main);
        pcoinsTip->AddCoin(o, std::move(coin), false);
        return o;
    }

    /** A v1 token CREATE (USD cents) from one fresh coin: vout[0] the wallet's coin, then vStray, then the change,
     *  paying nFee. Valid at every height on regtest (the native switch is NEVER there). */
    CMutableTransaction Create(const std::vector<CTxOut>& vStray = {}, CAmount nFee = FEE)
    {
        CMutableTransaction m;
        m.nVersion = TRANSACTION_TOKEN_VERSION;
        m.nIssuedOp = ISSUED_OP_CREATE;
        m.vin.push_back(CTxIn(Fund()));
        m.vout.emplace_back(ISSUED_COIN_VALUE, scriptPay);
        CAmount nOut = ISSUED_COIN_VALUE;
        for (const CTxOut& o : vStray) {
            m.vout.push_back(o);
            nOut += o.nValue;
        }
        m.vout.emplace_back(COIN - nOut - nFee, scriptPay);
        IssuedCreate x;
        x.nKind = ISSUED_KIND_USD_CENTS;
        x.strTicker = "FOUSD";
        x.vchIssuerKey = ToByteVector(keyIssuer.GetPubKey());
        x.vchFreezeKey = ToByteVector(keyFreeze.GetPubKey());
        x.vchBackingContract = Bytes(20, 0xaa);
        x.vchBackingAddress = Bytes(20, 0xb5);
        x.strUpstream = "op-1";
        m.vchIssuedPayload = Ser(x);
        BOOST_REQUIRE(keyIssuer.Sign(IssuedSigHash(CTransaction(m)), x.vchIssuerSig));
        m.vchIssuedPayload = Ser(x);
        BOOST_REQUIRE(SignSignature(keystore, scriptPay, m, 0, COIN, SIGHASH_ALL));
        return m;
    }
    /** Create() with one stray output on another house's escrow script (an untagged anyone-can-spend coin). */
    CMutableTransaction Stray() { return Create({CTxOut(ISSUED_COIN_VALUE, HouseEscrowScript(GetRandHash()))}); }
    /** A plain spend of tx's change (its last output): a pooled descendant. */
    CMutableTransaction Child(const CMutableTransaction& parent)
    {
        const uint32_t n = parent.vout.size() - 1;
        CMutableTransaction m;
        m.nVersion = 2;
        m.vin.push_back(CTxIn(COutPoint(parent.GetHash(), n)));
        m.vout.emplace_back(parent.vout[n].nValue - FEE, scriptPay);
        BOOST_REQUIRE(SignSignature(keystore, scriptPay, m, 0, parent.vout[n].nValue, SIGHASH_ALL));
        return m;
    }
    /** A v10 genesis from one fresh coin with the headline given: the control coin, the supply (1,000,000 units), the
     *  change. */
    CMutableTransaction Genesis(const std::string& strHeadline)
    {
        CMutableTransaction m;
        m.nVersion = TRANSACTION_BITASSET_CREATE_VERSION;
        m.vin.push_back(CTxIn(Fund()));
        m.vout.emplace_back(ASSET_CONTROL_VALUE, scriptPay);
        m.vout.emplace_back(1000000, scriptPay);
        m.vout.emplace_back(COIN - ASSET_CONTROL_VALUE - 1000000 - FEE, scriptPay);
        m.ticker = "FOHL";
        m.headline = strHeadline;
        m.nDecimals = 0;
        BOOST_REQUIRE(SignSignature(keystore, scriptPay, m, 0, COIN, SIGHASH_ALL));
        return m;
    }

    struct Verdict {
        bool fAccepted = false;
        std::string strReason;
        int nDoS = 0;
        unsigned int nCode = 0;
    };
    Verdict Atmp(const CMutableTransaction& mtx)
    {
        Verdict v;
        CValidationState state;
        LOCK(cs_main);
        v.fAccepted = AcceptToMemoryPool(mempool, state, MakeTransactionRef(mtx), nullptr, nullptr, false, 0);
        v.strReason = v.fAccepted ? "accepted" : state.GetRejectReason();
        state.IsInvalid(v.nDoS);
        v.nCode = state.GetRejectCode();
        return v;
    }
    bool Pooled(const CMutableTransaction& mtx) { return mempool.exists(mtx.GetHash()); }

    /** The next block from a coinbase-only template (the minimum fee rate leaves every pooled tx out), vtx appended;
     *  nDistinct moves its time so a sibling of a disconnected block gets another hash. */
    std::shared_ptr<const CBlock> Block(const std::vector<CMutableTransaction>& vtx, int nDistinct = 0)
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
            block.nTime = chainActive.Tip()->GetMedianTimePast() + 1 + nDistinct;
        }
        for (const CMutableTransaction& m : vtx)
            block.vtx.push_back(MakeTransactionRef(m));
        // Once segwit is active (past regtest's BIP9 window), the template's commitment covers the coinbase alone:
        // commit again over the txs appended (hr1_12_close_connect_cost_tests does the same).
        const int nCommit = GetWitnessCommitmentIndex(block);
        if (nCommit != -1 && block.vtx.size() > 1) {
            CMutableTransaction cb(*block.vtx[0]);
            cb.vout.erase(cb.vout.begin() + nCommit);
            block.vtx[0] = MakeTransactionRef(std::move(cb));
            LOCK(cs_main);
            GenerateCoinbaseCommitment(block, chainActive.Tip(), Params().GetConsensus());
        }
        block.hashMerkleRoot = BlockMerkleRoot(block);
        return std::make_shared<const CBlock>(block);
    }
    /** "" = connected and the tip; else the block's reason (its score in *pnDoS), the tip unchanged. */
    std::string Mine(const std::vector<CMutableTransaction>& vtx = {}, int nDistinct = 0, int* pnDoS = nullptr)
    {
        const std::shared_ptr<const CBlock> pblock = Block(vtx, nDistinct);
        ProcessBlockWithoutMainchain(pblock);
        const auto it = verdicts.mapVerdict.find(pblock->GetHash());
        BOOST_REQUIRE_MESSAGE(it != verdicts.mapVerdict.end(), "the block was never checked");
        if (pnDoS)
            *pnDoS = it->second.second;
        if (it->second.first.empty())
            BOOST_REQUIRE(TipForTest()->GetBlockHash() == pblock->GetHash());
        else
            BOOST_REQUIRE(TipForTest()->GetBlockHash() == pblock->hashPrevBlock);
        return it->second.first;
    }
    void Invalidate()
    {
        CValidationState state;
        LOCK(cs_main);
        CBlockIndex* pindex = chainActive.Tip();
        BOOST_REQUIRE_MESSAGE(InvalidateBlock(state, Params(), pindex), "InvalidateBlock: " + FormatStateMessage(state));
        BOOST_REQUIRE(chainActive.Tip() == pindex->pprev);
    }
    int Height() { return TipForTest()->nHeight; }

    /** A house record of its own (open, one partner: pKeyPartner's key, or a placeholder), written to the side DB: two
     *  1-coin escrow coins, the partner's pledges (fOnChangeList false) or the change list's (true, no tranche). */
    CHouse SeedHouse(uint32_t nID, COutPoint& outA, COutPoint& outB, bool fOnChangeList, const CKey* pKeyPartner = nullptr)
    {
        CHouse h;
        h.nHouseID = nID;
        const std::string strClass = strprintf("fohouse%u", nID);
        h.houseID = Hash(strClass.begin(), strClass.end());
        h.nTier = HOUSE_TIER_BONDED_SOLO;
        h.nThresholdM = 1;
        h.strClassID = strClass;
        h.nDenomMgGold = 1000;
        h.vchRedemptionDestPK = Key33(0x31);
        h.status = HOUSE_STATUS_OPEN;
        h.nRegisteredHeight = 1;
        h.nLastAttestHeight = 1;
        HousePartner p;
        p.vchPubKey = pKeyPartner ? ToByteVector(pKeyPartner->GetPubKey()) : Key33(0x32);
        p.status = HOUSE_PARTNER_ACTIVE;
        outA = Escrow(nID, h.houseID, COIN);
        outB = Escrow(nID, h.houseID, COIN);
        if (fOnChangeList) {
            h.EscrowListAdd(HOUSE_ESCROW_LIST_CHANGE, outA);
            h.EscrowListAdd(HOUSE_ESCROW_LIST_CHANGE, outB);
        } else {
            p.vOutPledge = {outA, outB};
            p.amountPledge = 2 * COIN;
            h.vEscrowTranche.Edit().emplace_back(0u, 2 * COIN, 1u);
        }
        h.vPartner.Add(p);
        BOOST_REQUIRE(SideDBTestAccess::WriteHouse(*phousetree, h));
        return h;
    }
    /** A TOPUP of house h by its partner (keyPartner), 2 coins to vout[0], then vStray, then the change. */
    CMutableTransaction Topup(const CHouse& h, const CKey& keyPartner, const std::vector<CTxOut>& vStray)
    {
        HouseTopup x;
        x.nHouseID = h.nHouseID;
        CMutableTransaction m;
        m.nVersion = TRANSACTION_HOUSE_VERSION;
        m.nHouseOp = HOUSE_OP_TOPUP;
        m.vin.push_back(CTxIn(Fund(3 * COIN)));
        m.vout.emplace_back(2 * COIN, HouseEscrowScript(h.houseID));
        CAmount nOut = 2 * COIN;
        for (const CTxOut& o : vStray) {
            m.vout.push_back(o);
            nOut += o.nValue;
        }
        m.vout.emplace_back(3 * COIN - nOut - FEE, scriptPay);
        m.vchHousePayload = Ser(x);
        BOOST_REQUIRE(keyPartner.Sign(HouseTopupSigHash(CTransaction(m), h.houseID), x.vchSig));
        m.vchHousePayload = Ser(x);
        BOOST_REQUIRE(SignSignature(keystore, scriptPay, m, 0, 3 * COIN, SIGHASH_ALL));
        return m;
    }

    // ---- the per-op cases (NT1-9, NT3-13) ----

    /** Another house's escrow script: the stray of the per-op cases (no house tags it, so its coin would be untracked). */
    CScript OtherEscrow() { return HouseEscrowScript(uint256S("f0e5c0")); }
    /** A swap's hash lock. */
    uint256 Lock(int n) { return uint256S(strprintf("f05a%04x", n)); }
    /** Changes to the units DB, written as the tip's block's (the charter, a swap record, a ledger). cs_main held. */
    void WriteUnits(const std::function<void(CUnitsView&)>& fn)
    {
        CUnitsView v(punitsdb.get());
        fn(v);
        std::map<UnitsKey, UnitsSlot> mapChange, mapBefore;
        v.GetChanges(mapChange, mapBefore);
        BOOST_REQUIRE(SideDBTestAccess::WriteBlock(*punitsdb, mapChange, mapBefore, chainActive.Tip()->GetBlockHash()));
    }
    /** An undemanded note coin of keyHolder's at house nID. */
    COutPoint HolderNote(uint32_t nID, uint64_t nUnits)
    {
        const COutPoint o = NewOut();
        Coin coin(CTxOut(NOTE_DUST_VALUE, NoteScriptForPubKey(vchHolder)), 1, false, false, false, uint256());
        coin.SetNote(nID, nUnits);
        LOCK(cs_main);
        pcoinsTip->AddCoin(o, std::move(coin), false);
        return o;
    }
    /** keyHolder's note input at nNote and keyPay's 1-coin fee input at nFee, signed over the finished tx. */
    void SignHolderAndFee(CMutableTransaction& m, int nNote, int nFee)
    {
        if (nNote >= 0)
            BOOST_REQUIRE(SignSignature(keystore, NoteScriptForPubKey(vchHolder), m, nNote, NOTE_DUST_VALUE, SIGHASH_ALL));
        BOOST_REQUIRE(SignSignature(keystore, scriptPay, m, nFee, COIN, SIGHASH_ALL));
    }
    /** An open house for the holder's REDEEM and SWAP: attested at the tip with 10 coins of reserves (no spread owed),
     *  one partner with a 2-coin pledge, a book covering the holder's notes, and a charter token for swaps (SWAP_CHAIN).
     *  cs_main held. */
    CHouse SeedOpen(uint32_t nID)
    {
        CHouse h;
        h.nHouseID = nID;
        const std::string strClass = strprintf("foopen%u", nID);
        h.houseID = Hash(strClass.begin(), strClass.end());
        h.nTier = HOUSE_TIER_BONDED_SOLO;
        h.nThresholdM = 1;
        h.strClassID = strClass;
        h.nDenomMgGold = 1000;
        h.vchRedemptionDestPK = Key33(0x31);
        h.status = HOUSE_STATUS_OPEN;
        h.nRegisteredHeight = 1;
        h.nLastAttestHeight = (uint32_t)chainActive.Height();
        h.amountLastAttestReserves = 10 * COIN;
        h.nMintedUnits = 1000000 + 4 * NOTE_MG;
        HousePartner p;
        p.vchPubKey = Key33(0x32);
        p.status = HOUSE_PARTNER_ACTIVE;
        p.vOutPledge = {Escrow(nID, h.houseID, COIN), Escrow(nID, h.houseID, COIN)};
        p.amountPledge = 2 * COIN;
        h.vEscrowTranche.Edit().emplace_back(0u, 2 * COIN, 1u);
        h.vPartner.Add(p);
        BOOST_REQUIRE(SideDBTestAccess::WriteHouse(*phousetree, h));
        WriteUnits([&](CUnitsView& v) {
            CHouseCharter charter;
            CCharterToken tok;
            tok.nChainID = SWAP_CHAIN;
            tok.vchContract = Bytes(20, 0xc0);
            tok.nDecimals = 18;
            tok.nGramsNum = 1;
            tok.nGramsDen = 1;
            tok.nAddedTime = 1;
            charter.vToken.push_back(tok);
            v.Put(HouseCharterKey(nID), charter);
        });
        BOOST_REQUIRE_EQUAL(HouseEffectiveStatus(h, chainActive.Height() + 1), HOUSE_STATUS_OPEN);
        return h;
    }
    /** House nID, insolvent by a no-cure protest at nNoCure and materialized (as a first waterfall op would leave it):
     *  one partner (keyPartner) with a 10-coin pledge, a 1,000,000-unit book, an empty loan book (collection done), and
     *  two 1-coin change-list coins C1, C2 (mg1_1_merge_evict_tests' house). cs_main held. */
    CHouse SeedInsolvent(uint32_t nID, uint32_t nNoCure, const CKey& keyPartner, COutPoint& outPledge, COutPoint& outC1,
                         COutPoint& outC2)
    {
        CHouse h;
        h.nHouseID = nID;
        const std::string strClass = strprintf("foinsolvent%u", nID);
        h.houseID = Hash(strClass.begin(), strClass.end());
        h.nTier = HOUSE_TIER_BONDED_SOLO;
        h.nThresholdM = 1;
        h.strClassID = strClass;
        h.nDenomMgGold = 1000;
        h.vchRedemptionDestPK = ToByteVector(keyPartner.GetPubKey());
        h.status = HOUSE_STATUS_OPEN;
        h.nRegisteredHeight = 1;
        h.nLastAttestHeight = 1;
        h.nNoCureHeight = nNoCure;
        h.nMintedUnits = 1000000;
        HousePartner p;
        p.vchPubKey = ToByteVector(keyPartner.GetPubKey());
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
        BOOST_REQUIRE(SideDBTestAccess::WriteHouse(*phousetree, h));
        BOOST_REQUIRE_EQUAL(HouseEffectiveStatus(h, nSpend), HOUSE_STATUS_INSOLVENT);
        BOOST_REQUIRE(!HouseClosed(h) && HouseCollectionDone(h, nSpend));
        return h;
    }
    /** keyHolder's SWAP of its note coin outNote (all of it) at the open house h: vStray, then the change. */
    CMutableTransaction Swap(const CHouse& h, const COutPoint& outNote, const uint256& hashLock,
                             const std::vector<CTxOut>& vStray)
    {
        NoteSwap sw;
        sw.nHouseID = h.nHouseID;
        sw.nUnits = NOTE_MG;
        sw.vchHolderPubKey = vchHolder;
        sw.nChainID = SWAP_CHAIN;
        sw.vchContract = Bytes(20, 0xc0);
        sw.vchEthAddress = Bytes(20, 0xe7);
        sw.hashLock = hashLock;
        sw.nRateNamed = 0;   // the unit tests' rate override names the bid
        sw.vchPayoutScript = ToByteVector(scriptPay);
        CMutableTransaction m;
        m.nVersion = TRANSACTION_NOTE_VERSION;
        m.nNoteOp = NOTE_OP_SWAP;
        m.vin.push_back(CTxIn(outNote));
        m.vin.push_back(CTxIn(Fund()));
        CAmount nOut = 0;
        for (const CTxOut& o : vStray) {
            m.vout.push_back(o);
            nOut += o.nValue;
        }
        m.vout.emplace_back(COIN + NOTE_DUST_VALUE - nOut - FEE, scriptPay);
        m.vchNotePayload = Ser(sw);
        BOOST_REQUIRE(keyHolder.Sign(NoteSwapSigHash(CTransaction(m)), sw.vchHolderSig));
        m.vchNotePayload = Ser(sw);
        SignHolderAndFee(m, 0, 1);
        return m;
    }
    /** keyHolder's plain REDEEM of outNote at the open house h, which pays it NOTE_MG sats (vout[0]) from a fee coin of
     *  its own: then vStray, then the change. */
    CMutableTransaction Redeem(const CHouse& h, const COutPoint& outNote, const std::vector<CTxOut>& vStray)
    {
        NoteRedeem r;
        r.nHouseID = h.nHouseID;
        r.vchHolderPubKey = vchHolder;
        CMutableTransaction m;
        m.nVersion = TRANSACTION_NOTE_VERSION;
        m.nNoteOp = NOTE_OP_REDEEM;
        m.vin.push_back(CTxIn(outNote));
        m.vin.push_back(CTxIn(Fund()));
        m.vout.emplace_back((CAmount)NOTE_MG, NoteScriptForPubKey(vchHolder));
        CAmount nOut = (CAmount)NOTE_MG;
        for (const CTxOut& o : vStray) {
            m.vout.push_back(o);
            nOut += o.nValue;
        }
        m.vout.emplace_back(COIN + NOTE_DUST_VALUE - nOut - FEE, scriptPay);
        m.vchNotePayload = Ser(r);
        BOOST_REQUIRE(keyHolder.Sign(NoteRedeemSigHash(CTransaction(m)), r.vchHolderSig));
        m.vchNotePayload = Ser(r);
        SignHolderAndFee(m, 0, 1);
        return m;
    }
};

/** n zero-value outputs on note pre-auth scripts that nothing tags (the strays of S11-FO-2). */
std::vector<CTxOut> NoteStrays(size_t n)
{
    std::vector<CTxOut> v;
    for (size_t i = 0; i < n; i++)
        v.emplace_back(1000, NotePreAuthScript(Key33((unsigned char)(0x40 + i % 64))));
    return v;
}

/** A house REGISTER whose payload names nPledges partners, so AddCoins tags vout[0..nPledges-1] as escrow; vout holds
 *  nPledges escrow outputs, then nPlain plain ones. Not valid (no signatures): for the rule and the tag pass only. */
CMutableTransaction Register(size_t nPledges, size_t nPlain, const uint256& houseID)
{
    HouseRegister reg;
    reg.nTier = HOUSE_TIER_BONDED_SOLO;
    reg.strClassID = "fo-register";
    reg.nDenomMgGold = 1000;
    reg.vchRedemptionDestPK = Key33(0x21);
    for (size_t i = 0; i < nPledges; i++) {
        reg.vPartnerPubKey.push_back(Key33((unsigned char)(i & 0xff)));
        reg.vPledgeAmount.push_back(COIN);
        reg.vPartnerSig.push_back(Bytes(72, 0x30));
    }
    CMutableTransaction m;
    m.nVersion = TRANSACTION_HOUSE_VERSION;
    m.nHouseOp = HOUSE_OP_REGISTER;
    m.vchHousePayload = Ser(reg);
    m.vin.push_back(CTxIn(COutPoint(uint256S("0f01"), 0)));
    for (size_t i = 0; i < nPledges; i++)
        m.vout.emplace_back(COIN, HouseEscrowScript(houseID));
    const CScript scriptPlain = GetScriptForDestination(CKeyID(uint160(Bytes(20, 0x13))));
    for (size_t i = 0; i < nPlain; i++)
        m.vout.emplace_back(1000, scriptPlain);
    return m;
}

int64_t MinMicros(const std::function<void()>& fn, int nRuns)
{
    int64_t nMin = std::numeric_limits<int64_t>::max();
    for (int i = 0; i < nRuns; i++) {
        const int64_t t0 = GetTimeMicros();
        fn();
        nMin = std::min(nMin, GetTimeMicros() - t0);
    }
    return nMin;
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(family_outputs_tests, FoSetup)

// The rule alone, and test 4 (policy ⊇ consensus): each case's consensus verdict, and policy refusing whatever
// consensus refuses.
BOOST_AUTO_TEST_CASE(op1_rule_and_policy_superset)
{
    const uint256 houseID = uint256S("f0aa11");
    const CScript scriptEscrow = HouseEscrowScript(houseID);
    const CScript scriptPlain = GetScriptForDestination(CKeyID(uint160(Bytes(20, 0x11))));

    CMutableTransaction topup;
    topup.nVersion = TRANSACTION_HOUSE_VERSION;
    topup.nHouseOp = HOUSE_OP_TOPUP;
    topup.vin.push_back(CTxIn(COutPoint(uint256S("0f02"), 0)));
    topup.vout.emplace_back(COIN, scriptEscrow);
    topup.vout.emplace_back(COIN, scriptPlain);

    struct Case {
        std::string strWhat;
        CMutableTransaction m;
        bool fConsensus;   // CheckFamilyOutputs passes
    };
    std::vector<Case> vCase;
    vCase.push_back({"TOPUP, its escrow at vout[0] (tagged)", topup, true});
    {
        CMutableTransaction m = topup;
        std::swap(m.vout[0], m.vout[1]);
        vCase.push_back({"TOPUP, the escrow script at vout[1] (untagged)", m, false});
    }
    {
        CMutableTransaction m = topup;
        m.vout[0].scriptPubKey = NotePreAuthScript(Key33(0x02));
        vCase.push_back({"TOPUP, a note pre-auth script where escrow is tagged (another family's tag)", m, false});
        m.vout[0].scriptPubKey = TokenPoolScript(uint256S("bb22"));
        vCase.push_back({"TOPUP, a token pool script where escrow is tagged", m, false});
        m.vout[0].scriptPubKey = PoolEscrowScript(7);
        vCase.push_back({"TOPUP, a pool-escrow script where escrow is tagged (one shape, any escrow tag)", m, true});
    }
    {
        CMutableTransaction m;
        m.nVersion = 2;
        m.vin.push_back(CTxIn(COutPoint(uint256S("0f03"), 0)));
        m.vout.emplace_back(COIN, scriptEscrow);
        vCase.push_back({"a plain v2 tx paying an escrow script (not a family version)", m, true});
        m.nVersion = TRANSACTION_BITASSET_CREATE_VERSION;
        vCase.push_back({"a v10 tx paying an escrow script (not a family version)", m, true});
    }
    vCase.push_back({"REGISTER, 3 pledges tagged", Register(3, 1, houseID), true});
    {
        CMutableTransaction m = Register(3, 0, houseID);
        m.vout.emplace_back(COIN, scriptEscrow);
        vCase.push_back({"REGISTER, 3 pledges and a fourth escrow output (untagged)", m, false});
    }
    vCase.push_back({"token CREATE, no family output", Create(), true});
    vCase.push_back({"token CREATE, a stray escrow output", Stray(), false});
    vCase.push_back({"token CREATE, a stray note pre-auth output", Create({CTxOut(1000, NotePreAuthScript(Key33(3)))}), false});

    for (const Case& c : vCase) {
        const CTransaction tx(c.m);
        std::string strReject;
        const bool fConsensus = CheckFamilyOutputs(tx, strReject);
        BOOST_CHECK_MESSAGE(fConsensus == c.fConsensus, c.strWhat + ": the rule " + (fConsensus ? "passes" : "refuses"));
        if (!fConsensus)
            BOOST_CHECK_MESSAGE(strReject == UNTAGGED, c.strWhat + ": reason " + strReject);
        std::string strPolicy;
        const bool fPolicy = IsStandardTx(tx, strPolicy, true) && AreFreeBankOutputsStandard(tx, strPolicy);
        BOOST_CHECK_MESSAGE(fConsensus || !fPolicy, c.strWhat + ": consensus refuses and policy takes it");
    }

    // The early return: a family tx with no family-script output runs no tag pass; one with any does, once.
    const uint64_t nBefore = FamilyOutputTagPasses();
    std::string strReject;
    BOOST_CHECK(CheckFamilyOutputs(CTransaction(Create()), strReject));
    BOOST_CHECK_EQUAL(FamilyOutputTagPasses(), nBefore);
    BOOST_CHECK(CheckFamilyOutputs(CTransaction(topup), strReject));
    BOOST_CHECK_EQUAL(FamilyOutputTagPasses(), nBefore + 1);
}

// In blocks: below the switch a stray output connects (today's rule); at the switch it is refused, 100, and the same
// op without it connects. In the mempool at the switch: 0, consensus's reason (standardness off), policy's (on).
BOOST_AUTO_TEST_CASE(op1_switch_in_blocks_and_mempool)
{
    for (const bool fStandard : {false, true}) {
        FoScope scope(Height() + 2, fStandard);
        const std::string strStd = fStandard ? " (standardness on)" : " (standardness off)";
        BOOST_CHECK_MESSAGE(Mine({Stray()}).empty(), "below the switch: a stray output was refused in a block" + strStd);
        int nDoS = 0;
        const std::string r = Mine({Stray()}, 0, &nDoS);
        BOOST_CHECK_MESSAGE(r == UNTAGGED && nDoS == 100, "at the switch, the block: " + r + strprintf(" (%d)", nDoS) + strStd);
        BOOST_CHECK_MESSAGE(Mine({Create()}).empty(), "at the switch: the control was refused" + strStd);

        const Verdict v = Atmp(Stray());
        BOOST_CHECK_MESSAGE(!v.fAccepted && v.nDoS == 0, "above the switch, the mempool: " + v.strReason + strStd);
        BOOST_CHECK_EQUAL(v.strReason, fStandard ? POLICY_UNTAGGED : UNTAGGED);
        BOOST_CHECK_EQUAL(v.nCode, fStandard ? (unsigned)REJECT_NONSTANDARD : (unsigned)REJECT_INVALID);
        const Verdict vOk = Atmp(Create());
        BOOST_CHECK_MESSAGE(vOk.fAccepted, "above the switch, the mempool's control: " + vOk.strReason + strStd);
        mempool.clear();
    }
}

// A real house op, TOPUP (its own escrow at vout[0], tagged), with a stray family-script output after it: another
// house's escrow script, a note pre-auth script or a token pool script. Today (below the switch) each connects; at the
// switch each is refused, 100 in a block and 0 in the mempool, and the TOPUP without it connects.
BOOST_AUTO_TEST_CASE(op1_house_topup_strays)
{
    FoScope scope(Height() + 4, false);
    CKey keyPartner;
    keyPartner.MakeNewKey(true);
    uint32_t nHouse = 60;
    auto House = [&]() {
        COutPoint a, b;
        return SeedHouse(++nHouse, a, b, true, &keyPartner);
    };
    const std::vector<std::pair<std::string, CScript>> vStray = {
        {"another house's escrow script", HouseEscrowScript(GetRandHash())},
        {"a note pre-auth script", NotePreAuthScript(Key33(0x36))},
        {"a token pool script", TokenPoolScript(GetRandHash())},
    };
    // Below the switch: all three in one block (each TOPUP at its own house).
    std::vector<CMutableTransaction> vBelow;
    for (const auto& st : vStray)
        vBelow.push_back(Topup(House(), keyPartner, {CTxOut(1000, st.second)}));
    BOOST_CHECK_MESSAGE(Mine(vBelow).empty(), "below the switch: a TOPUP with a stray output was refused");
    BOOST_REQUIRE(Mine().empty());
    BOOST_REQUIRE(Mine().empty());   // the next block is at the switch
    for (const auto& st : vStray) {
        int nDoS = 0;
        const std::string r = Mine({Topup(House(), keyPartner, {CTxOut(1000, st.second)})}, 0, &nDoS);
        BOOST_CHECK_MESSAGE(r == UNTAGGED && nDoS == 100, "at the switch, a TOPUP with " + st.first + ": " + r);
        const Verdict v = Atmp(Topup(House(), keyPartner, {CTxOut(1000, st.second)}));
        BOOST_CHECK_MESSAGE(!v.fAccepted && v.strReason == UNTAGGED && v.nDoS == 0,
                            "at the switch, the mempool, a TOPUP with " + st.first + ": " + v.strReason);
    }
    BOOST_CHECK_MESSAGE(Mine({Topup(House(), keyPartner, {})}).empty(), "at the switch: the control TOPUP was refused");
}

// The rule over every live op of every family (a rule-level sweep): a family-script output at vout[3], where no op's
// tagger tags one when the payload is empty (bill ISSUE tags its escrow at vout[1] and the token pool ops their custody
// at vout[0] and vout[1] by position alone), is refused; the same tx with a plain vout[3] passes.
BOOST_AUTO_TEST_CASE(op1_rule_every_live_op)
{
    const CScript scriptPlain = GetScriptForDestination(CKeyID(uint160(Bytes(20, 0x17))));
    const std::vector<CScript> vFamily = {HouseEscrowScript(GetRandHash()), BillEscrowScript(GetRandHash()),
                                          PoolEscrowScript(9), NotePreAuthScript(Key33(0x37)),
                                          TokenPoolScript(GetRandHash())};
    int nOps = 0;
    for (const OpFamilyRule& f : GetOpFamilies()) {
        for (unsigned i = 0; i < f.nRows; i++) {
            const OpRule& r = f.pRows[i];
            if (r.status != OpStatus::LIVE)
                continue;
            nOps++;
            CMutableTransaction m;
            m.nVersion = f.nVersion;
            switch (f.nVersion) {
            case TRANSACTION_BILL_VERSION: m.nBillOp = r.nOp; break;
            case TRANSACTION_HOUSE_VERSION: m.nHouseOp = r.nOp; break;
            case TRANSACTION_NOTE_VERSION: m.nNoteOp = r.nOp; break;
            case TRANSACTION_DEPOSIT_VERSION: m.nDepositOp = r.nOp; break;
            case TRANSACTION_POOL_VERSION: m.nPoolOp = r.nOp; break;
            case TRANSACTION_SETTLE_VERSION: m.nSettleOp = r.nOp; break;
            case TRANSACTION_TOKEN_VERSION: m.nIssuedOp = r.nOp; break;
            }
            m.vin.push_back(CTxIn(COutPoint(uint256S("0f05"), 0)));
            for (int o = 0; o < 4; o++)
                m.vout.emplace_back(COIN, scriptPlain);
            const std::string strWhere = strprintf("v%d op %d (%s)", f.nVersion, r.nOp, r.pszName);
            std::string strReject;
            BOOST_CHECK_MESSAGE(CheckFamilyOutputs(CTransaction(m), strReject), strWhere + ", plain outputs: " + strReject);
            for (const CScript& script : vFamily) {
                m.vout[3].scriptPubKey = script;
                strReject.clear();
                const bool fOk = CheckFamilyOutputs(CTransaction(m), strReject);
                BOOST_CHECK_MESSAGE(!fOk && strReject == UNTAGGED, strWhere + ", a family script at vout[3]: " +
                                    (fOk ? "passes" : strReject));
            }
        }
    }
    BOOST_TEST_MESSAGE("the rule over " << nOps << " live ops");
    BOOST_CHECK(nOps > 50);
}

// Test 6, the crossing: standardness off, the pool holds stray-output txs admitted below the switch, and they leave
// (with a descendant) at the first tip whose next block is at the switch; the control stays. Disconnecting back below
// re-arms the sweep, and the next crossing sweeps again. Standardness on: policy kept them out all along.
BOOST_AUTO_TEST_CASE(op1_crossing)
{
    for (const bool fStandard : {false, true}) {
        const std::string strStd = fStandard ? " (standardness on)" : " (standardness off)";
        FoScope scope(Height() + 3, fStandard);
        const CMutableTransaction C = Create(), S = Stray();
        BOOST_REQUIRE(Atmp(C).fAccepted);
        const Verdict vS = Atmp(S);
        CMutableTransaction K;
        if (fStandard) {
            BOOST_CHECK_MESSAGE(!vS.fAccepted && vS.strReason == POLICY_UNTAGGED && vS.nDoS == 0,
                                "below the switch, standardness on: " + vS.strReason);
        } else {
            BOOST_REQUIRE_MESSAGE(vS.fAccepted, "below the switch: " + vS.strReason);
            K = Child(S);
            const Verdict vK = Atmp(K);
            BOOST_REQUIRE_MESSAGE(vK.fAccepted, "below the switch, the child: " + vK.strReason);
        }
        BOOST_REQUIRE(Mine().empty());   // the next block is still below the switch: nothing leaves
        BOOST_CHECK(Pooled(C));
        BOOST_CHECK_EQUAL(Pooled(S), !fStandard);
        BOOST_REQUIRE(Mine().empty());   // the next block is at the switch
        BOOST_CHECK_MESSAGE(Pooled(C), "the crossing evicted the control" + strStd);
        BOOST_CHECK_MESSAGE(!Pooled(S), "the crossing kept a stray-output tx" + strStd);
        if (!fStandard)
            BOOST_CHECK_MESSAGE(!Pooled(K), "the crossing kept the stray-output tx's child");

        // Back below: the sweep is armed again, and the next crossing runs it.
        Invalidate();
        const Verdict vAgain = Atmp(S);
        BOOST_CHECK_EQUAL(vAgain.fAccepted, !fStandard);
        BOOST_REQUIRE(Mine({}, 1).empty());
        BOOST_CHECK_MESSAGE(!Pooled(S), "the second crossing kept a stray-output tx" + strStd);
        BOOST_CHECK(Pooled(C));
        mempool.clear();
    }
}

// The reorg call site: a disconnect whose final tip is above the switch while the pool still holds a tx admitted
// below it (what a reorg that jumps from below the switch to well above it in one step leaves). This fixture can't
// reconnect more than one block (each block's BMM is checked against an L1 it doesn't have), so the switch is moved
// under the pool instead: the last sweep ran below it, so the arm is armed, and UpdateMempoolForReorg's sweep runs it.
BOOST_AUTO_TEST_CASE(op1_crossing_at_the_reorg_sweep)
{
    FoScope scope(Height() + 10, false);
    BOOST_REQUIRE(Mine().empty());
    BOOST_REQUIRE(Mine().empty());
    const CMutableTransaction C = Create(), S = Stray();
    BOOST_REQUIRE(Atmp(C).fAccepted);
    BOOST_REQUIRE(Atmp(S).fAccepted);
    UpdateFamilyRuleHeight(Height());   // the tip's own height: after the disconnect the next block is at the switch
    Invalidate();
    BOOST_CHECK_MESSAGE(!Pooled(S), "the reorg sweep kept a stray-output tx above the switch");
    BOOST_CHECK(Pooled(C));
}

// TK1-5 (family refactor OP-3): the headline table is the switch's second byte rule, beside the stray-output rule. A
// genesis whose headline holds U+00A0 connects below the switch and is refused from it, 100 in a block and 0 in the
// mempool; pooled below the switch, it leaves the pool at the crossing (a genesis's outputs aren't spent unconfirmed,
// so it has no pooled child), and again after a reorg back below and up.
BOOST_AUTO_TEST_CASE(op3_tk1_5_headline_table_in_blocks_mempool_and_crossing)
{
    const std::string HEADLINE_TABLE = "bad-asset-genesis-headline-table";
    const std::string strNbsp = "1\xC2\xA0unit", strPlain = "1 unit";
    for (const bool fStandard : {false, true}) {
        FoScope scope(Height() + 2, fStandard);
        const std::string strStd = fStandard ? " (standardness on)" : " (standardness off)";
        BOOST_CHECK_MESSAGE(Mine({Genesis(strNbsp)}).empty(), "below the switch: refused in a block" + strStd);
        int nDoS = 0;
        const std::string r = Mine({Genesis(strNbsp)}, 0, &nDoS);
        BOOST_CHECK_MESSAGE(r == HEADLINE_TABLE && nDoS == 100, "at the switch, the block: " + r + strprintf(" (%d)", nDoS) + strStd);
        BOOST_CHECK_MESSAGE(Mine({Genesis(strPlain)}).empty(), "at the switch: the control was refused" + strStd);
        const Verdict v = Atmp(Genesis(strNbsp));
        BOOST_CHECK_MESSAGE(!v.fAccepted && v.strReason == HEADLINE_TABLE && v.nDoS == 0,
                            "above the switch, the mempool: " + v.strReason + strprintf(" (%d)", v.nDoS) + strStd);
        const Verdict vOk = Atmp(Genesis(strPlain));
        BOOST_CHECK_MESSAGE(vOk.fAccepted, "above the switch, the mempool's control: " + vOk.strReason + strStd);
        mempool.clear();
    }
    {
        FoScope scope(Height() + 3, false);
        const CMutableTransaction C = Genesis(strPlain), G = Genesis(strNbsp);
        BOOST_REQUIRE(Atmp(C).fAccepted);
        const Verdict vG = Atmp(G);
        BOOST_REQUIRE_MESSAGE(vG.fAccepted, "below the switch: " + vG.strReason);
        BOOST_REQUIRE(Mine().empty());   // the next block is still below the switch: nothing leaves
        BOOST_CHECK(Pooled(G));
        BOOST_REQUIRE(Mine().empty());   // the next block is at the switch
        BOOST_CHECK_MESSAGE(Pooled(C), "the crossing evicted the control");
        BOOST_CHECK_MESSAGE(!Pooled(G), "the crossing kept the genesis");
        Invalidate();   // back below: the arm re-arms, and the next crossing runs it
        BOOST_REQUIRE(Atmp(G).fAccepted);
        BOOST_REQUIRE(Mine({}, 1).empty());
        BOOST_CHECK_MESSAGE(!Pooled(G), "the second crossing kept the genesis");
        BOOST_CHECK(Pooled(C));
        mempool.clear();
    }
}

// OP-3 part 4b, security's crossing case (note 2026-12-25-from-security-op3-discharge-crossing-case). An old build's
// discharge pays each entry its floor alone; from the family rules' switch a payout also carries the sats its entry burns
// (R6-G part 2). Pooled below the switch, a floor-only note discharge and a floor-only deposit DISCHARGE leave the pool
// when the tip's next block is the switch (the stale sweep re-runs CheckNoteOperation and CheckDepositOperation at that
// height), so no template at the switch carries either, and a block there refuses each. The same discharges carrying the
// burned sats stay pooled, the template takes them, and a block at the switch connects them. After a reorg back below
// the switch the floor-only ones are taken again, and the next crossing evicts them again.
BOOST_AUTO_TEST_CASE(op3_p4b_floor_only_discharges_leave_at_the_crossing)
{
    // This chain starts at its genesis: a demand needs a height above 0, and a receipt matured before it.
    while (Height() < 30)
        BOOST_REQUIRE(Mine().empty());
    const int T = Height();
    const int nSwitch = T + 3;
    FoScope scope(nSwitch, false);
    const uint64_t U = 100000, P = 100000;
    const uint32_t R = 500, ORIG = (uint32_t)T - 20, MAT = (uint32_t)T - 10;
    // Four Open houses, freshly attested: an old build's note discharge at 71 and a new build's at 72, the same for
    // deposits at 73 and 74 (a discharge takes its house's slot, so each has a house of its own).
    std::map<uint32_t, CHouse> mapHouse;
    for (const uint32_t id : {71u, 72u, 73u, 74u}) {
        CHouse h;
        h.nHouseID = id;
        const std::string strClass = strprintf("p4bhouse%u", id);
        h.houseID = Hash(strClass.begin(), strClass.end());
        h.nTier = HOUSE_TIER_MULTI_PARTNER;
        h.nThresholdM = 1;
        h.strClassID = strClass;
        h.nDenomMgGold = 1000;
        h.status = HOUSE_STATUS_OPEN;
        h.nRegisteredHeight = 1;
        h.nMintedUnits = 2 * U;
        h.nDepositUnits = 2 * P;
        h.SetDepositWtMaturity((unsigned __int128)2 * P * TermClockMaturity(ORIG, MAT).Value());
        h.nLastAttestHeight = (uint32_t)T;
        h.amountLastAttestReserves = (CAmount)(2 * U);
        HousePartner p;
        p.vchPubKey = Key33(0x32);
        p.amountPledge = 100 * COIN;
        p.status = HOUSE_PARTNER_ACTIVE;
        h.vPartner.Add(p);
        LOCK(cs_main);
        BOOST_REQUIRE(SideDBTestAccess::WriteHouse(*phousetree, h));
        mapHouse[id] = h;
    }
    // Each demand's custody coin, demanded at T in the pre-auth mode, on keyHolder's custody script with its own id.
    const uint32_t nTag = NoteDemandTag((uint32_t)T, NOTE_DEMAND_MODE_PREAUTH);
    const auto fnCustody = [&](uint32_t nHouse, const uint256& id, bool fNote) {
        const COutPoint o = NewOut();
        Coin c(CTxOut(fNote ? NOTE_DUST_VALUE : DEPOSIT_DUST_VALUE, NoteDemandCustodyScript(vchHolder, id)), T, false,
               false, false, uint256());
        if (fNote) {
            c.SetNote(nHouse, U, nTag);
        } else {
            c.SetDeposit(nHouse, P, R, MAT, ORIG);
            c.nDemandHeight = nTag;
        }
        LOCK(cs_main);
        pcoinsTip->AddCoin(o, std::move(c), false);
        return o;
    };
    // A discharge of that one demand (form 1, as the wallet builds one), paying nPayout to the holder's script; a fresh
    // coin of keyPay's funds it.
    const auto fnNoteDischarge = [&](uint32_t nHouse, const uint256& id, CAmount nPayout) {
        NoteRedeem r;
        r.nHouseID = nHouse;
        r.fPreAuthDischarge = NOTE_DISCHARGE_PREAUTH;
        NoteDischargeEntry e;
        e.demandId = id;
        e.vchHolderPubKey = vchHolder;
        e.vPreAuthUnits = {U};
        const CScript scriptOut = NoteScriptForPubKey(vchHolder);
        e.vchPayoutScript.assign(scriptOut.begin(), scriptOut.end());
        BOOST_REQUIRE(keyHolder.Sign(NotePreAuthSigHash(nHouse, e.vPreAuthUnits, e.vchPayoutScript, id), e.vchPreAuthSig));
        r.vDischarge.push_back(e);
        CMutableTransaction m;
        m.nVersion = TRANSACTION_NOTE_VERSION;
        m.nNoteOp = NOTE_OP_REDEEM;
        m.vchNotePayload = Ser(r);
        m.vin = {CTxIn(fnCustody(nHouse, id, true)), CTxIn(Fund())};
        m.vout.emplace_back(nPayout, scriptOut);
        m.vout.emplace_back(COIN + NOTE_DUST_VALUE - nPayout - FEE, scriptPay);
        BOOST_REQUIRE(SignSignature(keystore, scriptPay, m, 1, COIN, SIGHASH_ALL));
        return m;
    };
    const auto fnDepositDischarge = [&](uint32_t nHouse, const uint256& id, CAmount nPayout) {
        DepositDischarge dc;
        dc.nHouseID = nHouse;
        DepositDischargeEntry e;
        e.vchHolderPubKey = vchHolder;
        const CScript scriptOut = DepositScriptForPubKey(vchHolder);
        e.vchPayoutScript.assign(scriptOut.begin(), scriptOut.end());
        BOOST_REQUIRE(keyHolder.Sign(DepositPreAuthSigHash(nHouse, P, R, MAT, ORIG, e.vchPayoutScript, id), e.vchPreAuthSig));
        dc.vEntries.push_back(e);
        CMutableTransaction m;
        m.nVersion = TRANSACTION_DEPOSIT_VERSION;
        m.nDepositOp = DEPOSIT_OP_DISCHARGE;
        m.vchDepositPayload = Ser(dc);
        m.vin = {CTxIn(fnCustody(nHouse, id, false)), CTxIn(Fund())};
        m.vout.emplace_back(nPayout, scriptOut);
        m.vout.emplace_back(COIN + DEPOSIT_DUST_VALUE - nPayout - FEE, scriptPay);
        BOOST_REQUIRE(SignSignature(keystore, scriptPay, m, 1, COIN, SIGHASH_ALL));
        return m;
    };
    // The floors at the switch height, so the burned sats are all a floor-only build lacks there (a note inside its demand
    // window is owed par; a deposit's interest runs on, and below the switch its floor is lower).
    const CAmount nNoteFloor = (CAmount)U + NoteDemandInterest(mapHouse[71], nTag, U, (uint32_t)nSwitch,
                                                               Params().GetConsensus());
    const uint32_t nSinceOrig = (uint32_t)ClockSince(ORIG, nSwitch).Value();
    const CAmount nDepositFloor = (CAmount)P + DepositMaturityInterest(P, nSinceOrig, R,
                                                                       /*fUp=*/true);   // A2's, as both builds pay it
    const CMutableTransaction noteOld = fnNoteDischarge(71, uint256S("4b71"), nNoteFloor);
    const CMutableTransaction noteNew = fnNoteDischarge(72, uint256S("4b72"), nNoteFloor + NOTE_DUST_VALUE);
    const CMutableTransaction depOld = fnDepositDischarge(73, uint256S("4b73"), nDepositFloor);
    const CMutableTransaction depNew = fnDepositDischarge(74, uint256S("4b74"), nDepositFloor + DEPOSIT_DUST_VALUE);
    const std::vector<std::pair<std::string, const CMutableTransaction*>> vAll{
        {"the floor-only note discharge", &noteOld}, {"the note discharge with the burned sats", &noteNew},
        {"the floor-only deposit DISCHARGE", &depOld}, {"the deposit DISCHARGE with the receipt's sats", &depNew}};
    for (const auto& p : vAll) {
        const Verdict v = Atmp(*p.second);
        BOOST_REQUIRE_MESSAGE(v.fAccepted, "below the switch, " + p.first + ": " + v.strReason);
    }
    // Every removal from the pool, with its reason: the stale sweep's is EXPIRY, a failed template's drop UNKNOWN.
    std::map<uint256, MemPoolRemovalReason> mapRemoved;
    boost::signals2::scoped_connection conn(mempool.NotifyEntryRemoved.connect(
        [&mapRemoved](CTransactionRef ptx, MemPoolRemovalReason reason) { mapRemoved[ptx->GetHash()] = reason; }));
    BOOST_REQUIRE(Mine().empty());   // the next block is still below the switch: nothing leaves
    for (const auto& p : vAll)
        BOOST_CHECK_MESSAGE(Pooled(*p.second), "a block below the switch evicted " + p.first);
    BOOST_CHECK(mapRemoved.empty());
    BOOST_REQUIRE(Mine().empty());   // the next block is the switch
    BOOST_REQUIRE_EQUAL(Height() + 1, nSwitch);
    BOOST_CHECK_MESSAGE(!Pooled(noteOld), "the crossing kept the floor-only note discharge");
    BOOST_CHECK_MESSAGE(!Pooled(depOld), "the crossing kept the floor-only deposit DISCHARGE");
    BOOST_CHECK_MESSAGE(Pooled(noteNew), "the crossing evicted the note discharge with the burned sats");
    BOOST_CHECK_MESSAGE(Pooled(depNew), "the crossing evicted the deposit DISCHARGE with the receipt's sats");
    BOOST_CHECK_EQUAL(mapRemoved.size(), 2U);
    BOOST_CHECK(mapRemoved.count(noteOld.GetHash()) && mapRemoved[noteOld.GetHash()] == MemPoolRemovalReason::EXPIRY);
    BOOST_CHECK(mapRemoved.count(depOld.GetHash()) && mapRemoved[depOld.GetHash()] == MemPoolRemovalReason::EXPIRY);

    // The template at the switch: the new builds, neither floor-only one, and no drop on the way (it never had to blame
    // a transaction and build again).
    {
        CBlock block;
        std::string strError;
        BOOST_REQUIRE_MESSAGE(BlockAssembler(Params()).GenerateBMMBlock(block, strError, nullptr,
            std::vector<CMutableTransaction>(), uint256(), CScript() << OP_TRUE), strError);
        std::set<uint256> setIn;
        for (const CTransactionRef& ptx : block.vtx)
            setIn.insert(ptx->GetHash());
        BOOST_CHECK(!setIn.count(noteOld.GetHash()) && !setIn.count(depOld.GetHash()));
        BOOST_CHECK_MESSAGE(setIn.count(noteNew.GetHash()) && setIn.count(depNew.GetHash()),
                            "the template at the switch left out a discharge with the burned sats");
        BOOST_CHECK_MESSAGE(mapRemoved.size() == 2U, "the template at the switch dropped a transaction");
    }
    // A block at the switch refuses each floor-only build, with its reason's score: 100 for both, since a block's score
    // comes from the reason's class (STATE: 100). The deposit's check gives 10 (its floor rises each block), which the
    // block path no longer reads.
    int nDoS = 0;
    std::string r = Mine({noteOld}, 0, &nDoS);
    BOOST_CHECK_MESSAGE(r == "bad-note-redeem-interest-short" && nDoS == 100, "the floor-only note discharge in a block "
                        "at the switch: " + r + strprintf(" (%d)", nDoS));
    r = Mine({depOld}, 0, &nDoS);
    BOOST_CHECK_MESSAGE(r == "bad-deposit-discharge-underpaid" && nDoS == 100, "the floor-only deposit DISCHARGE in a "
                        "block at the switch: " + r + strprintf(" (%d)", nDoS));

    // Back below: the floor-only builds are taken again, and the next crossing evicts them again.
    Invalidate();
    BOOST_REQUIRE_EQUAL(Height() + 1, nSwitch - 1);
    BOOST_CHECK(Pooled(noteNew) && Pooled(depNew));
    for (const CMutableTransaction* m : {&noteOld, &depOld}) {
        const Verdict v = Atmp(*m);
        BOOST_CHECK_MESSAGE(v.fAccepted, "below the switch again: " + v.strReason);
    }
    BOOST_REQUIRE(Mine({}, 1).empty());
    BOOST_REQUIRE_EQUAL(Height() + 1, nSwitch);
    BOOST_CHECK_MESSAGE(!Pooled(noteOld), "the second crossing kept the floor-only note discharge");
    BOOST_CHECK_MESSAGE(!Pooled(depOld), "the second crossing kept the floor-only deposit DISCHARGE");
    BOOST_CHECK(Pooled(noteNew) && Pooled(depNew));

    // The block at the switch connects the new builds.
    BOOST_CHECK_EQUAL(Mine({noteNew, depNew}), "");
    BOOST_CHECK_EQUAL(Height(), nSwitch);
    BOOST_CHECK(!Pooled(noteNew) && !Pooled(depNew));
    mempool.clear();
}

// Test 5 and S11-FO-2 (a)-(c): the tag pass runs after every checker and the fee floors, so a zero-fee family tx at the
// output cap, and coinless probes on escrow coins with 255 stray outputs, are refused before it runs.
BOOST_AUTO_TEST_CASE(op1_tag_pass_after_the_checkers)
{
    FoScope scope(0, false);
    const uint64_t nBefore = FamilyOutputTagPasses();
    std::vector<std::pair<std::string, CMutableTransaction>> vProbe;

    // (a) zero fee, 256 outputs, 254 of them strays the rule would refuse if the fee floors didn't come first (a
    // REGISTER can't carry 256 tagged pledges: its payload is capped at 64 partners)
    vProbe.emplace_back("(a) a zero-fee token CREATE with 254 stray outputs",
                        Create(NoteStrays(MAX_STANDARD_FREEBANK_OUTPUTS - 2), 0));
    // (b) a coinless ESCROW_MERGE over two of a partner's pledges (on no list), the floors paid from them
    {
        COutPoint a, b;
        const CHouse h = SeedHouse(41, a, b, false);
        HouseEscrowMerge x;
        x.nHouseID = h.nHouseID;
        CMutableTransaction m;
        m.nVersion = TRANSACTION_HOUSE_VERSION;
        m.nHouseOp = HOUSE_OP_ESCROW_MERGE;
        m.vchHousePayload = Ser(x);
        m.vin = {CTxIn(a), CTxIn(b)};
        const std::vector<CTxOut> vStray = NoteStrays(MAX_STANDARD_FREEBANK_OUTPUTS - 1);
        m.vout.emplace_back(2 * COIN - FEE - 1000 * (CAmount)vStray.size(), HouseEscrowScript(h.houseID));
        m.vout.insert(m.vout.end(), vStray.begin(), vStray.end());
        vProbe.emplace_back("(b) a coinless MERGE over pledges", m);
    }
    // (b') the same over two change-list coins, vout[0] short of their sum by the floors
    {
        COutPoint a, b;
        const CHouse h = SeedHouse(42, a, b, true);
        HouseEscrowMerge x;
        x.nHouseID = h.nHouseID;
        CMutableTransaction m;
        m.nVersion = TRANSACTION_HOUSE_VERSION;
        m.nHouseOp = HOUSE_OP_ESCROW_MERGE;
        m.vchHousePayload = Ser(x);
        m.vin = {CTxIn(a), CTxIn(b)};
        const std::vector<CTxOut> vStray = NoteStrays(MAX_STANDARD_FREEBANK_OUTPUTS - 1);
        m.vout.emplace_back(2 * COIN - FEE - 1000 * (CAmount)vStray.size(), HouseEscrowScript(h.houseID));
        m.vout.insert(m.vout.end(), vStray.begin(), vStray.end());
        vProbe.emplace_back("(b') a coinless MERGE over change-list coins, short of their sum", m);
    }
    // (c) a note CLAIM drawing two escrow coins with no note input
    {
        COutPoint a, b;
        const CHouse h = SeedHouse(43, a, b, true);
        NoteClaim x;
        x.nHouseID = h.nHouseID;
        x.vchHolderPubKey = Key33(0x33);
        CMutableTransaction m;
        m.nVersion = TRANSACTION_NOTE_VERSION;
        m.nNoteOp = NOTE_OP_CLAIM;
        m.vchNotePayload = Ser(x);
        m.vin = {CTxIn(a), CTxIn(b)};
        const std::vector<CTxOut> vStray = NoteStrays(MAX_STANDARD_FREEBANK_OUTPUTS - 1);
        m.vout.emplace_back(2 * COIN - FEE - 1000 * (CAmount)vStray.size(), scriptPay);
        m.vout.insert(m.vout.end(), vStray.begin(), vStray.end());
        vProbe.emplace_back("(c) a coinless note CLAIM on escrow coins", m);
    }
    // (c) a pool SWAP spending two pool-escrow coins of a pool with no record
    {
        PoolSwap x;
        x.nPoolID = 44;
        x.nDirection = 0;
        x.nAmountIn = 1000;
        x.vchTraderPubKey = Key33(0x34);
        CMutableTransaction m;
        m.nVersion = TRANSACTION_POOL_VERSION;
        m.nPoolOp = POOL_OP_SWAP;
        m.vchPoolPayload = Ser(x);
        m.vin = {CTxIn(PoolEscrowCoin(44, COIN)), CTxIn(PoolEscrowCoin(44, COIN))};
        const std::vector<CTxOut> vStray = NoteStrays(MAX_STANDARD_FREEBANK_OUTPUTS - 2);
        m.vout.emplace_back(COIN, PoolEscrowScript(44));
        m.vout.emplace_back(COIN - FEE - 1000 * (CAmount)vStray.size(), PoolEscrowScript(44));
        m.vout.insert(m.vout.end(), vStray.begin(), vStray.end());
        vProbe.emplace_back("(c) a coinless pool SWAP on pool-escrow coins", m);
    }

    for (const auto& p : vProbe) {
        const Verdict v = Atmp(p.second);
        BOOST_TEST_MESSAGE("S11-FO-2 " << p.first << ": " << v.strReason << " (" << v.nDoS << ")");
        BOOST_CHECK_MESSAGE(!v.fAccepted, p.first + ": accepted");
        BOOST_CHECK_MESSAGE(v.strReason != UNTAGGED, p.first + ": refused by the stray-output rule, not before it");
        BOOST_CHECK_MESSAGE(FamilyOutputTagPasses() == nBefore, p.first + ": the tag pass ran");
    }
    BOOST_CHECK_EQUAL(Atmp(vProbe[0].second).strReason, "min relay fee not met");
    BOOST_CHECK_EQUAL(Atmp(vProbe[1].second).strReason, "bad-house-merge-not-listed");
    BOOST_CHECK_EQUAL(Atmp(vProbe[2].second).strReason, "bad-house-merge-output");

    // Control: a family tx that passes its checker reaches the tag pass (one pass, then refused by the rule).
    const Verdict v = Atmp(Stray());
    BOOST_CHECK_EQUAL(v.strReason, UNTAGGED);
    BOOST_CHECK_EQUAL(FamilyOutputTagPasses(), nBefore + 1);
}

// S11-FO-1, the function level (the block level: s11_fo1_connect_block_switch_on_and_off): the rule's work against AddCoins'
// own tagging of the same tx (FamilyOutputTags is AddCoins on a scratch view), for (a) a family tx at 256 tagged family
// outputs and (b) one family tx near the block weight limit (no output cap in consensus), its one family output last.
BOOST_AUTO_TEST_CASE(op1_cost_against_addcoins)
{
    const CTransaction txA(Register(MAX_STANDARD_FREEBANK_OUTPUTS, 0, uint256S("f0aa13")));
    CMutableTransaction mB = Register(0, (MAX_BLOCK_WEIGHT / 4 - 1000) / 34, uint256S("f0aa14"));
    mB.nHouseOp = HOUSE_OP_TOPUP;   // TOPUP tags vout[0]: the escrow output at vout[0], the scan runs to the end
    mB.vout[0].scriptPubKey = HouseEscrowScript(uint256S("f0aa14"));
    const CTransaction txB(mB);
    for (const CTransaction* p : {&txA, &txB}) {
        std::string strReject;
        BOOST_REQUIRE_MESSAGE(CheckFamilyOutputs(*p, strReject), strReject);
        const int64_t nTag = MinMicros([&] { FamilyOutputTags(*p); }, 5);
        const int64_t nRule = MinMicros([&] { std::string s; CheckFamilyOutputs(*p, s); }, 5);
        BOOST_TEST_MESSAGE("S11-FO-1: " << p->vout.size() << " outputs, " << GetTransactionWeight(*p) / 4
                           << " vbytes: AddCoins' tagging " << nTag << " us, the rule " << nRule << " us");
        // The rule is one AddCoins tagging plus a scan of the outputs: well within twice the tagging (slack for load).
        BOOST_CHECK_MESSAGE(nRule <= 2 * nTag + 2000, strprintf("the rule %d us against the tagging %d us", nRule, nTag));
    }

    // EC-1's list writer on one ADD op at the weight limit (EC1-1): a DEFER whose locked till is vout[0], then as many
    // plain outputs as fit. ApplyEscrowLists tags only the outputs an ADD op's escrow can sit at (ESC_ADD_VOUTS), so
    // its work doesn't grow with the output count: it lists the till alone, well under a tenth of one whole tag pass.
    CMutableTransaction mC = Register(0, (MAX_BLOCK_WEIGHT / 4 - 1000) / 34, uint256S("f0aa15"));
    mC.nHouseOp = HOUSE_OP_DEFER;
    mC.vout[0].scriptPubKey = HouseEscrowScript(uint256S("f0aa15"));
    const CTransaction txC(mC);
    CHouse house;
    house.nHouseID = 9;
    house.houseID = uint256S("f0aa15");
    {
        CHouse h = house;
        CValidationState state;
        BOOST_REQUIRE_MESSAGE(ApplyEscrowLists(h, txC, 1000, state), state.GetRejectReason());
        BOOST_CHECK_EQUAL(h.EscrowListCount(HOUSE_ESCROW_LIST_RESERVE), 1u);
        BOOST_CHECK(h.EscrowListed(HOUSE_ESCROW_LIST_RESERVE, COutPoint(txC.GetHash(), 0)));
        BOOST_CHECK_EQUAL(h.EscrowListCount(HOUSE_ESCROW_LIST_CHANGE), 0u);
    }
    const int64_t nTag = MinMicros([&] { FamilyOutputTags(txC); }, 5);
    const int64_t nApply = MinMicros([&] {
        CHouse h = house;
        CValidationState state;
        ApplyEscrowLists(h, txC, 1000, state);
    }, 5);
    BOOST_TEST_MESSAGE("S11-FO-1, EC-1's list writer: " << txC.vout.size() << " outputs, "
                       << GetTransactionWeight(txC) / 4 << " vbytes: AddCoins' tagging " << nTag
                       << " us, ApplyEscrowLists " << nApply << " us");
    BOOST_CHECK_MESSAGE(nApply * 10 <= nTag + 200,
                        strprintf("ApplyEscrowLists %d us against one tag pass %d us", nApply, nTag));

    // The same at vout[1], on the CHANGE list: a note CLAIM whose escrow change is vout[1] (fEscrowChange), its payout
    // vout[0], then as many plain outputs as fit. It lists the change alone, at the same small cost.
    {
        NoteClaim c;
        c.nHouseID = house.nHouseID;
        c.fEscrowChange = 1;
        CMutableTransaction mD;
        mD.nVersion = TRANSACTION_NOTE_VERSION;
        mD.nNoteOp = NOTE_OP_CLAIM;
        mD.vchNotePayload = Ser(c);
        mD.vin.push_back(CTxIn(COutPoint(uint256S("f0aa16"), 0)));
        mD.vout.emplace_back(COIN, scriptPay);
        mD.vout.emplace_back(5000, HouseEscrowScript(house.houseID));
        const CScript scriptPlain = GetScriptForDestination(CScriptID(CScript() << OP_TRUE));   // 32-byte outputs
        mD.vout.insert(mD.vout.end(), (MAX_BLOCK_WEIGHT / 4 - 1000) / 32, CTxOut(1000, scriptPlain));
        const CTransaction txD(mD);
        BOOST_REQUIRE(GetTransactionWeight(txD) <= MAX_BLOCK_WEIGHT);
        {
            CHouse h = house;
            CValidationState state;
            BOOST_REQUIRE_MESSAGE(ApplyEscrowLists(h, txD, 1000, state), state.GetRejectReason());
            BOOST_CHECK_EQUAL(h.EscrowListCount(HOUSE_ESCROW_LIST_CHANGE), 1u);
            BOOST_CHECK(h.EscrowListed(HOUSE_ESCROW_LIST_CHANGE, COutPoint(txD.GetHash(), 1)));
            BOOST_CHECK_EQUAL(h.EscrowListCount(HOUSE_ESCROW_LIST_RESERVE), 0u);
        }
        const int64_t nTagD = MinMicros([&] { FamilyOutputTags(txD); }, 5);
        const int64_t nApplyD = MinMicros([&] {
            CHouse h = house;
            CValidationState state;
            ApplyEscrowLists(h, txD, 1000, state);
        }, 5);
        BOOST_TEST_MESSAGE("S11-FO-1, EC-1's list writer at vout[1]: " << txD.vout.size() << " outputs, "
                           << GetTransactionWeight(txD) / 4 << " vbytes: AddCoins' tagging " << nTagD
                           << " us, ApplyEscrowLists " << nApplyD << " us");
        BOOST_CHECK_MESSAGE(nApplyD * 10 <= nTagD + 200,
                            strprintf("ApplyEscrowLists (vout[1]) %d us against one tag pass %d us", nApplyD, nTagD));
    }
}

// S11-FO-1, the block level (FR-1 RULE-A S11): ConnectBlock (TestBlockValidity, which runs it with fJustCheck) of the
// same block with the family switch off and on, so OP-1's per-function cost gets a block-level number. (a) A block of
// TOPUPs, each at its own house and each at MAX_STANDARD_FREEBANK_OUTPUTS outputs: its escrow at vout[0], the rest plain
// P2SH (one family-script output was enough for a tag pass over every output); (b) one TOPUP at the block weight limit
// (no output cap in consensus). The pass line (optable.md S11-FO-1): the rule's added time, on less off, is at most
// AddCoins' own tagging of the same txs (FamilyOutputTags, summed). The least of several alternating runs after a warm
// run of each (the script and coins caches then serve both alike), more rounds while over the line; asserted under
// FaCostEnforced (a quiet box), reported otherwise. Its first reading (miner3, 12-25) missed the line for (a), the rule
// adding 14.2 ms to a 38.2 ms connect against 10.3 ms of tagging, and (b) read 16.7 against 14.9 ms: the rule ran its
// own tag pass (a scratch AddCoins, the coins copied out, the output scan) on top of the block's. ConnectBlock now runs
// the rule's tag half on the tags UpdateCoins writes (optable §7's remedy), so the rule adds the script scan alone.
// Hard: with the switch on, the tag half runs once per tx and the tag-pass counter never moves (no second tagging); with
// it off, neither moves.
BOOST_AUTO_TEST_CASE(s11_fo1_connect_block_switch_on_and_off)
{
    FoScope scope(Consensus::FAMILY_RULE_HEIGHT_NEVER, false);
    CKey keyPartner;
    keyPartner.MakeNewKey(true);
    // P2SH: no family script, and no legacy sigops (a block of P2PKH outputs this size would pass the sigop limit)
    const CScript scriptPlain = GetScriptForDestination(CScriptID(CScript() << OP_TRUE));
    const int64_t nRoom = MAX_BLOCK_WEIGHT - 80000;   // the coinbase and the header, with room to spare
    uint32_t nHouse = 3000;
    auto House = [&]() {
        COutPoint a, b;
        return SeedHouse(++nHouse, a, b, true, &keyPartner);
    };
    // (a): Topup() adds its escrow and its change around the plain outputs
    std::vector<CMutableTransaction> vA;
    {
        const std::vector<CTxOut> vPlain(MAX_STANDARD_FREEBANK_OUTPUTS - 2, CTxOut(1000, scriptPlain));
        int64_t nWeight = 0;
        while (true) {
            CMutableTransaction m = Topup(House(), keyPartner, vPlain);
            const int64_t n = GetTransactionWeight(CTransaction(m));
            if (nWeight + n > nRoom)
                break;
            nWeight += n;
            BOOST_REQUIRE_EQUAL(m.vout.size(), MAX_STANDARD_FREEBANK_OUTPUTS);
            vA.push_back(m);
        }
    }
    // (b): one TOPUP filling the block
    std::vector<CMutableTransaction> vB;
    {
        const size_t nPlain = (size_t)(nRoom / WITNESS_SCALE_FACTOR - 1000) / 32;   // 8 + 1 + 23 bytes each
        vB.push_back(Topup(House(), keyPartner, std::vector<CTxOut>(nPlain, CTxOut(1000, scriptPlain))));
        BOOST_REQUIRE(GetTransactionWeight(CTransaction(vB[0])) <= nRoom);
    }
    const std::vector<std::pair<std::string, const std::vector<CMutableTransaction>*>> vShape = {
        {"(a) TOPUPs at 256 outputs each", &vA},
        {"(b) one TOPUP at the block weight limit", &vB},
    };
    for (const auto& sh : vShape) {
        const std::vector<CMutableTransaction>& vtx = *sh.second;
        const std::shared_ptr<const CBlock> pblock = Block(vtx);
        size_t nOutputs = 0;
        int64_t nTag = 0;
        for (size_t i = 1; i < pblock->vtx.size(); i++) {
            const CTransaction& tx = *pblock->vtx[i];
            nOutputs += tx.vout.size();
            nTag += MinMicros([&] { FamilyOutputTags(tx); }, 3);
        }
        int64_t nOff = std::numeric_limits<int64_t>::max(), nOn = nOff;
        uint64_t nPassesOff = 0, nPassesOn = 0, nChecksOff = 0, nChecksOn = 0;
        int nRounds = 0;
        {
            LOCK(cs_main);
            auto Run = [&](bool fOn) -> int64_t {
                UpdateFamilyRuleHeight(fOn ? chainActive.Height() + 1 : Consensus::FAMILY_RULE_HEIGHT_NEVER);
                CValidationState state;
                const uint64_t nPasses = FamilyOutputTagPasses(), nChecks = FamilyOutputTagChecks();
                const int64_t t0 = GetTimeMicros();
                const bool fValid = TestBlockValidity(state, Params(), *pblock, chainActive.Tip(), true, false);
                const int64_t t = GetTimeMicros() - t0;
                BOOST_REQUIRE_MESSAGE(fValid, sh.first << ", the switch " << (fOn ? "on" : "off") << ": "
                                      << FormatStateMessage(state));
                (fOn ? nPassesOn : nPassesOff) = FamilyOutputTagPasses() - nPasses;
                (fOn ? nChecksOn : nChecksOff) = FamilyOutputTagChecks() - nChecks;
                return t;
            };
            Run(false);
            Run(true);
            nRounds = FaRounds([&] {
                for (int i = 0; i < 5; i++) {
                    nOff = std::min(nOff, Run(false));
                    nOn = std::min(nOn, Run(true));
                }
            }, [&] { return nOn - nOff > nTag + 2000; });
            UpdateFamilyRuleHeight(Consensus::FAMILY_RULE_HEIGHT_NEVER);
        }
        BOOST_CHECK_EQUAL(nChecksOn, (uint64_t)vtx.size());
        BOOST_CHECK_EQUAL(nPassesOn, 0U);
        BOOST_CHECK_EQUAL(nChecksOff, 0U);
        BOOST_CHECK_EQUAL(nPassesOff, 0U);
        const int64_t nAdded = nOn - nOff;
        BOOST_TEST_MESSAGE("S11-FO-1 (block): " << sh.first << ": " << vtx.size() << " txs, " << nOutputs
                           << " outputs, " << GetBlockWeight(*pblock) / WITNESS_SCALE_FACTOR << " vbytes: ConnectBlock "
                           << nOff << " us with the switch off, " << nOn << " us on (the rule adds " << nAdded
                           << " us); AddCoins' tagging of the same txs " << nTag << " us; " << nRounds << " round(s)");
        if (FaCostEnforced())
            BOOST_CHECK_MESSAGE(nAdded <= nTag + 2000, strprintf("S11-FO-1 (block) over its line: %s: the rule adds %d us "
                                "to ConnectBlock, against AddCoins' tagging of the same txs at %d us", sh.first, nAdded,
                                nTag));
    }
}

// The mutual-fund half (PACKAGE1 §4 item 1, D-2026-12-24-3): optable.md §3.1a tests 1-3 and design check 12.
// The column is set on house CLOSE and RECLAIM only; one sample per family version paying the fund is refused by the
// rule ("bad-txns-family-output-fund") and a CLOSE or RECLAIM with its fund output passes it; a plain tx paying the
// fund is outside the rule. In a chain: a token CREATE paying the fund connects below the switch and is refused at it,
// 100 in a block and 0 in the mempool; a plain tx paying the fund connects above it.
BOOST_AUTO_TEST_CASE(op1_fund_half)
{
    for (const OpFamilyRule& f : GetOpFamilies()) {
        BOOST_CHECK_MESSAGE(!f.pDefault->fFundOut, strprintf("v%d: the default row allows a fund output", f.nVersion));
        for (unsigned i = 0; i < f.nRows; i++) {
            const OpRule& r = f.pRows[i];
            const bool fWant = f.nVersion == TRANSACTION_HOUSE_VERSION &&
                               (r.nOp == HOUSE_OP_CLOSE || r.nOp == HOUSE_OP_RECLAIM);
            BOOST_CHECK_MESSAGE(r.fFundOut == fWant, strprintf("v%d op %d (%s): fFundOut %d", f.nVersion, r.nOp,
                                                               r.pszName, r.fFundOut));
        }
    }

    const CScript scriptFund = MutualFundScript();
    const CScript scriptPlain = GetScriptForDestination(CKeyID(uint160(Bytes(20, 0x16))));
    auto Sample = [&](int nVersion, uint8_t nOp) {
        CMutableTransaction m;
        m.nVersion = nVersion;
        switch (nVersion) {
        case TRANSACTION_BILL_VERSION: m.nBillOp = nOp; break;
        case TRANSACTION_HOUSE_VERSION: m.nHouseOp = nOp; break;
        case TRANSACTION_NOTE_VERSION: m.nNoteOp = nOp; break;
        case TRANSACTION_DEPOSIT_VERSION: m.nDepositOp = nOp; break;
        case TRANSACTION_POOL_VERSION: m.nPoolOp = nOp; break;
        case TRANSACTION_SETTLE_VERSION: m.nSettleOp = nOp; break;
        case TRANSACTION_TOKEN_VERSION: m.nIssuedOp = nOp; break;
        }
        m.vin.push_back(CTxIn(COutPoint(uint256S("0f04"), 0)));
        m.vout.emplace_back(COIN, scriptPlain);
        m.vout.emplace_back(COIN, scriptFund);
        return m;
    };
    for (const OpFamilyRule& f : GetOpFamilies()) {
        for (unsigned i = 0; i < f.nRows; i++) {
            const OpRule& r = f.pRows[i];
            if (r.status != OpStatus::LIVE)
                continue;
            const CTransaction tx(Sample(f.nVersion, r.nOp));
            std::string strReject;
            const bool fOk = CheckFamilyOutputs(tx, strReject);
            const std::string strWhere = strprintf("v%d op %d (%s) paying the fund", f.nVersion, r.nOp, r.pszName);
            BOOST_CHECK_MESSAGE(fOk == r.fFundOut, strWhere + ": " + (fOk ? "passes" : strReject));
            if (!fOk)
                BOOST_CHECK_EQUAL(strReject, "bad-txns-family-output-fund");
            // policy ⊇ consensus here too
            std::string strPolicy;
            const bool fPolicy = IsStandardTx(tx, strPolicy, true) && AreFreeBankOutputsStandard(tx, strPolicy, 2);
            BOOST_CHECK_MESSAGE(fOk || !fPolicy, strWhere + ": consensus refuses and policy takes it");
        }
    }
    // A second fund output on a CLOSE is the old hand rule's (bad-house-close-stray), not this one's.
    {
        CMutableTransaction m = Sample(TRANSACTION_HOUSE_VERSION, HOUSE_OP_CLOSE);
        m.vout.emplace_back(COIN, scriptFund);
        std::string strReject;
        BOOST_CHECK(CheckFamilyOutputs(CTransaction(m), strReject));
    }
    // Test 3: a plain v1 or v2 tx paying the fund is outside the rule.
    for (const int nVersion : {1, 2}) {
        CMutableTransaction m = Sample(TRANSACTION_HOUSE_VERSION, HOUSE_OP_CLOSE);
        m.nVersion = nVersion;
        m.nHouseOp = 0;
        std::string strReject;
        BOOST_CHECK_MESSAGE(CheckFamilyOutputs(CTransaction(m), strReject), strprintf("v%d paying the fund", nVersion));
    }

    // In a chain (standardness off: policy refuses a fund output outside CLOSE and RECLAIM, "scriptpubkey").
    FoScope scope(Height() + 2, false);
    const CTxOut outFund(ISSUED_COIN_VALUE, scriptFund);
    CKey keyPartner;
    keyPartner.MakeNewKey(true);
    COutPoint a, b;
    const CHouse h1 = SeedHouse(91, a, b, true, &keyPartner), h2 = SeedHouse(92, a, b, true, &keyPartner);
    BOOST_CHECK_MESSAGE(Mine({Create({outFund}), Topup(h1, keyPartner, {outFund})}).empty(),
                        "below the switch: a CREATE or a TOPUP paying the fund was refused");
    int nDoS = 0;
    const std::string r = Mine({Create({outFund})}, 0, &nDoS);
    BOOST_CHECK_MESSAGE(r == "bad-txns-family-output-fund" && nDoS == 100, "at the switch, the block: " + r);
    const std::string rTopup = Mine({Topup(h2, keyPartner, {outFund})}, 0, &nDoS);
    BOOST_CHECK_MESSAGE(rTopup == "bad-txns-family-output-fund" && nDoS == 100, "at the switch, a TOPUP paying the fund: " +
                        rTopup);
    const Verdict v = Atmp(Create({outFund}));
    BOOST_CHECK_MESSAGE(!v.fAccepted && v.strReason == "bad-txns-family-output-fund" && v.nDoS == 0,
                        "above the switch, the mempool: " + v.strReason);
    CMutableTransaction plain;
    plain.nVersion = 2;
    plain.vin.push_back(CTxIn(Fund()));
    plain.vout.emplace_back(COIN / 2, scriptFund);
    plain.vout.emplace_back(COIN / 2 - FEE, scriptPay);
    BOOST_REQUIRE(SignSignature(keystore, scriptPay, plain, 0, COIN, SIGHASH_ALL));
    BOOST_CHECK_MESSAGE(Mine({plain}).empty(), "above the switch: a plain tx paying the fund was refused");
}

// The fund half across the switch (the crossing test's fund output, optable.md §3.0): standardness off, a CREATE paying
// the fund is pooled below the switch and leaves at the crossing, and the control stays; standardness on, policy keeps
// it out ("scriptpubkey"), as today.
BOOST_AUTO_TEST_CASE(op1_fund_crossing)
{
    const CTxOut outFund(ISSUED_COIN_VALUE, MutualFundScript());
    for (const bool fStandard : {false, true}) {
        const std::string strStd = fStandard ? " (standardness on)" : " (standardness off)";
        FoScope scope(Height() + 2, fStandard);
        const CMutableTransaction C = Create(), F = Create({outFund});
        BOOST_REQUIRE(Atmp(C).fAccepted);
        const Verdict v = Atmp(F);
        if (fStandard)
            BOOST_CHECK_MESSAGE(!v.fAccepted && v.strReason == "scriptpubkey", "below the switch, standardness on: " +
                                v.strReason);
        else
            BOOST_REQUIRE_MESSAGE(v.fAccepted, "below the switch: " + v.strReason);
        BOOST_REQUIRE(Mine().empty());   // the next block is at the switch
        BOOST_CHECK_MESSAGE(!Pooled(F), "the crossing kept a tx paying the fund" + strStd);
        BOOST_CHECK_MESSAGE(Pooled(C), "the crossing evicted the control" + strStd);
        mempool.clear();
    }
}

// Test 2's CLOSE: a real CLOSE at an insolvent house past its claim window, paying the partner's share and the mutual
// fund exactly (consensus pins both), is taken by the mempool and connects in a block above the switch.
BOOST_AUTO_TEST_CASE(op1_fund_close_above_the_switch)
{
    const uint32_t nNoCure = 2;
    FoScope scope(Height() + 3, false);
    const int nTarget = (int)(nNoCure + Params().GetConsensus().nInsolventClaimWindow) + 2;
    while (Height() < nTarget)
        BOOST_REQUIRE(Mine().empty());
    CKey keyPartner;
    keyPartner.MakeNewKey(true);
    CMutableTransaction close;
    bool fFundPaid = false;
    {
        LOCK(cs_main);
        COutPoint outPledge, outC1, outC2;
        const CHouse h = SeedInsolvent(301, nNoCure, keyPartner, outPledge, outC1, outC2);
        const int nSpend = chainActive.Height() + 1;
        const uint32_t nCloses = HouseClaimWindowCloses(h, nSpend);
        BOOST_REQUIRE_MESSAGE(nCloses != 0 && (uint32_t)nSpend >= nCloses, strprintf("claims close at %u, next block %d",
                                                                                     nCloses, nSpend));
        // The pinned outputs, as the CLOSE check computes them (validation_house.cpp, HOUSE_OP_CLOSE).
        const CAmount amountLive = 12 * COIN;
        const CAmount amountSenior = SeniorSatsReserved(h.nInsolventUnits + h.nInsolventDepositPrincipal,
                                                        h.nInsolventGoldMg, h.amountInsolventPot, h.nInsolventSatsPerGram);
        const CAmount amountResidual = h.amountInsolventPot > amountSenior ? h.amountInsolventPot - amountSenior : 0;
        std::vector<std::pair<size_t, CAmount>> vShare;
        CAmount amountShareSum = 0;
        HouseResidualShares(h, std::min(amountResidual, amountLive), vShare, amountShareSum);
        HouseClose cl;
        cl.nHouseID = h.nHouseID;
        close.nVersion = TRANSACTION_HOUSE_VERSION;
        close.nHouseOp = HOUSE_OP_CLOSE;
        close.vchHousePayload = Ser(cl);
        for (const COutPoint& o : {outPledge, outC1, outC2})
            close.vin.push_back(CTxIn(o));
        for (const auto& sh : vShare)
            close.vout.emplace_back(sh.second, NoteScriptForPubKey(h.vPartner[sh.first].vchPubKey));
        if (amountLive - amountShareSum > 0) {
            close.vout.emplace_back(amountLive - amountShareSum, MutualFundScript());
            fFundPaid = true;
        }
    }
    close.vin.push_back(CTxIn(Fund()));
    close.vout.emplace_back(COIN - FEE, scriptPay);
    BOOST_REQUIRE(SignSignature(keystore, scriptPay, close, close.vin.size() - 1, COIN, SIGHASH_ALL));
    BOOST_REQUIRE_MESSAGE(fFundPaid, "setup: this CLOSE pays no fund output");
    std::string strReject;
    BOOST_CHECK_MESSAGE(CheckFamilyOutputs(CTransaction(close), strReject), "the rule refuses the CLOSE: " + strReject);
    const Verdict v = Atmp(close);
    BOOST_CHECK_MESSAGE(v.fAccepted, "above the switch, the mempool refused the CLOSE paying the fund: " + v.strReason);
    int nDoS = 0;
    const std::string r = Mine({close}, 0, &nDoS);
    BOOST_CHECK_MESSAGE(r.empty(), "above the switch, a block with the CLOSE paying the fund was refused: " + r);
}

// The per-op cases. Each op below signs CreditTxSigHash over every output (issued.cpp, CreditTxSigHash), so no gate can
// append a stray output to it: only a unit test, building the tx itself, reaches it. tx carries one stray family
// output. At the switch it is refused for the stray in a block (100; ConnectBlock runs the rule after the tx's
// contextual checks, so that reason means the op passed every one of them first) and in the mempool (0); below the
// switch the same tx connects.
static void StrayAtAndBelow(FoSetup& f, const CMutableTransaction& tx, const std::string& strOp)
{
    UpdateFamilyRuleHeight(f.Height() + 1);
    int nDoS = 0;
    const std::string rAt = f.Mine({tx}, 0, &nDoS);
    BOOST_CHECK_MESSAGE(rAt == UNTAGGED && nDoS == 100, strprintf("%s, at the switch in a block: want %s (100), got '%s' (%d)",
                                                                  strOp, UNTAGGED, rAt, nDoS));
    const FoSetup::Verdict v = f.Atmp(tx);
    BOOST_CHECK_MESSAGE(!v.fAccepted && v.strReason == UNTAGGED && v.nDoS == 0,
                        strprintf("%s, at the switch in the mempool: want %s (0), got %s (%d)", strOp, UNTAGGED,
                                  v.strReason, v.nDoS));
    mempool.clear();
    UpdateFamilyRuleHeight(f.Height() + 2);
    const std::string rBelow = f.Mine({tx}, 1);
    BOOST_CHECK_MESSAGE(rBelow.empty(), strprintf("%s, below the switch in a block: refused '%s'", strOp, rBelow));
}

// NT1-9: the holder's SWAP (op 13), which the old swap loop (tx_verify.cpp, DONE/PAY/PROTEST/EXPIRE) leaves out, with a
// stray on its own house's escrow script and, in a second SWAP, on another house's.
BOOST_AUTO_TEST_CASE(op1_per_op_swap)
{
    FoScope scope(Consensus::FAMILY_RULE_HEIGHT_NEVER, false);
    while (Height() < 3)
        BOOST_REQUIRE(Mine().empty());
    CHouse h;
    {
        LOCK(cs_main);
        h = SeedOpen(311);
    }
    const CTxOut outOwn(10000, HouseEscrowScript(h.houseID)), outOther(10000, OtherEscrow());
    StrayAtAndBelow(*this, Swap(h, HolderNote(311, NOTE_MG), Lock(1), {outOwn}), "SWAP, a stray on its own house's escrow");
    StrayAtAndBelow(*this, Swap(h, HolderNote(311, NOTE_MG), Lock(2), {outOther}),
                    "SWAP, a stray on another house's escrow");
}

// NT3-13: the holder's plain REDEEM at an open house, a stray on another house's escrow script (its own loop,
// validation_note.cpp, checks only its own house's).
BOOST_AUTO_TEST_CASE(op1_per_op_redeem)
{
    FoScope scope(Consensus::FAMILY_RULE_HEIGHT_NEVER, false);
    while (Height() < 3)
        BOOST_REQUIRE(Mine().empty());
    CHouse h;
    {
        LOCK(cs_main);
        h = SeedOpen(312);
    }
    StrayAtAndBelow(*this, Redeem(h, HolderNote(312, NOTE_MG), {CTxOut(10000, OtherEscrow())}),
                    "REDEEM, a stray on another house's escrow");
}

// NT3-13: the holder's note CLAIM at an insolvent house (its escrow change at vout[1], as mg1_1's), a stray on another
// house's escrow script.
BOOST_AUTO_TEST_CASE(op1_per_op_claim)
{
    FoScope scope(Consensus::FAMILY_RULE_HEIGHT_NEVER, false);
    while (Height() < 3)
        BOOST_REQUIRE(Mine().empty());
    CKey keyPartner;
    keyPartner.MakeNewKey(true);
    CMutableTransaction m;
    {
        LOCK(cs_main);
        COutPoint outPledge, outC1, outC2;
        const CHouse h = SeedInsolvent(313, (uint32_t)chainActive.Height(), keyPartner, outPledge, outC1, outC2);
        const uint64_t nUnits = 500000;
        const CAmount amountTake = std::min(ClaimSatsEntitlement(nUnits, 0, h.amountInsolventPot, h.nInsolventUnits,
                                                                 h.nInsolventSatsPerGram), COIN);
        BOOST_REQUIRE_MESSAGE(amountTake >= 100000, "setup: the CLAIM's entitlement is too small to pay out");
        NoteClaim c;
        c.nHouseID = h.nHouseID;
        c.fEscrowChange = 1;
        c.vchHolderPubKey = vchHolder;
        m.nVersion = TRANSACTION_NOTE_VERSION;
        m.nNoteOp = NOTE_OP_CLAIM;
        for (const COutPoint& o : {outC1, outC2, HolderNote(h.nHouseID, nUnits), Fund()})
            m.vin.push_back(CTxIn(o));
        m.vout.emplace_back(amountTake, GetScriptForDestination(keyHolder.GetPubKey().GetID()));   // the payout
        m.vout.emplace_back(2 * COIN - amountTake, HouseEscrowScript(h.houseID));                // the escrow change
        m.vout.emplace_back(10000, OtherEscrow());                                               // the stray
        m.vout.emplace_back(COIN + NOTE_DUST_VALUE - 10000 - FEE, scriptPay);
        m.vchNotePayload = Ser(c);
        BOOST_REQUIRE(keyHolder.Sign(NoteClaimSigHash(CTransaction(m)), c.vchHolderSig));
        m.vchNotePayload = Ser(c);
        SignHolderAndFee(m, 2, 3);
    }
    // From the switch a failed house's claims take two steps (D-2026-12-24-4): the one-step CLAIM is refused by its
    // contextual check (-two-step) before the family-output rule is reached, in a block and in the mempool. Below the
    // switch the same tx connects, as before. In a block it scores by its class (STATE: 100), not the check's own 10.
    const std::string strOp = "note CLAIM, a stray on another house's escrow";
    UpdateFamilyRuleHeight(Height() + 1);
    int nDoS = 0;
    const std::string rAt = Mine({m}, 0, &nDoS);
    BOOST_CHECK_MESSAGE(rAt == "bad-note-claim-two-step" && nDoS == 100,
                        strprintf("%s, at the switch in a block: want bad-note-claim-two-step (100), got '%s' (%d)", strOp,
                                  rAt, nDoS));
    const Verdict v = Atmp(m);
    BOOST_CHECK_MESSAGE(!v.fAccepted && v.strReason == "bad-note-claim-two-step" && v.nDoS == 0,
                        strprintf("%s, at the switch in the mempool: want bad-note-claim-two-step (0), got %s (%d)", strOp,
                                  v.strReason, v.nDoS));
    mempool.clear();
    UpdateFamilyRuleHeight(Height() + 2);
    const std::string rBelow = Mine({m}, 1);
    BOOST_CHECK_MESSAGE(rBelow.empty(), strprintf("%s, below the switch in a block: refused '%s'", strOp, rBelow));
}

// NT3-13: a SWAP_CLAIM at an insolvent house of a swap it paid short within the lapse before it failed (gs_c4's
// record and ledger), from an escrow coin worth exactly the entitlement, a stray on another house's escrow script.
BOOST_AUTO_TEST_CASE(op1_per_op_swap_claim)
{
    FoScope scope(Consensus::FAMILY_RULE_HEIGHT_NEVER, false);
    while (Height() < 3)
        BOOST_REQUIRE(Mine().empty());
    CKey keyPartner;
    keyPartner.MakeNewKey(true);
    CMutableTransaction m;
    {
        LOCK(cs_main);
        COutPoint outPledge, outC1, outC2;
        const CHouse h = SeedInsolvent(314, (uint32_t)chainActive.Height(), keyPartner, outPledge, outC1, outC2);
        const int nSpend = chainActive.Height() + 1;
        const int64_t nClockE = ClockAtHeight((int)HouseInsolventSince(h, nSpend)).ValueOr(CLOCK_IF_UNKNOWN);
        const uint256 lock = Lock(3);
        const CScript scriptPayout = GetScriptForDestination(keyHolder.GetPubKey().GetID());
        WriteUnits([&](CUnitsView& v) {
            CSwapRecord r;
            r.nHouseID = h.nHouseID;
            r.nUnits = NOTE_MG;
            r.vchPayoutScript = ToByteVector(scriptPayout);
            r.nBid0 = 1000;
            r.nStatus = SWAP_PAID;
            r.nShortfallMg = NOTE_MG;
            r.nSettleClock = nClockE;
            v.Put(SwapKey(lock), r);
            CShortfallLedger led;
            led.vEntry.emplace_back(nClockE, NOTE_MG);
            v.Put(ShortfallLedgerKey(h.nHouseID), led);
        });
        const CAmount amountEntitlement = ClaimSatsEntitlement(NOTE_MG, 0, h.amountInsolventPot, h.nInsolventUnits,
                                                               h.nInsolventSatsPerGram);
        BOOST_REQUIRE_MESSAGE(amountEntitlement > 0, "setup: the SWAP_CLAIM's entitlement is 0");
        NoteSwapClaim c;
        c.nHouseID = h.nHouseID;
        c.hashLock = lock;
        c.fEscrowChange = 0;
        m.nVersion = TRANSACTION_NOTE_VERSION;
        m.nNoteOp = NOTE_OP_SWAP_CLAIM;
        m.vin.push_back(CTxIn(Escrow(h.nHouseID, h.houseID, amountEntitlement)));
        m.vin.push_back(CTxIn(Fund()));
        m.vout.emplace_back(amountEntitlement, scriptPayout);   // the payout
        m.vout.emplace_back(10000, OtherEscrow());             // the stray
        m.vout.emplace_back(COIN - 10000 - FEE, scriptPay);
        m.vchNotePayload = Ser(c);
        SignHolderAndFee(m, -1, 1);
    }
    StrayAtAndBelow(*this, m, "SWAP_CLAIM, a stray on another house's escrow");
}

// R7-15: house REGISTER and ADMIT, which have no output loop of their own (TOPUP is op1_house_topup_strays), each real
// and signed, with one stray output after its pledge at vout[0]: another house's escrow script, a note pre-auth script,
// a token pool script (each untagged), or the mutual fund. Below the switch each connects; at the switch each is
// refused, 100 in a block and 0 in the mempool, for the stray; the same op with nothing appended connects at the switch.
static void HouseStrayAtAndBelow(FoSetup& f, const std::function<CMutableTransaction(const std::vector<CTxOut>&)>& fnOp,
                                 const std::string& strOp)
{
    const std::vector<std::tuple<std::string, CScript, std::string>> vStray = {
        {"another house's escrow script", HouseEscrowScript(GetRandHash()), UNTAGGED},
        {"a note pre-auth script", NotePreAuthScript(Key33(0x38)), UNTAGGED},
        {"a token pool script", TokenPoolScript(GetRandHash()), UNTAGGED},
        {"the mutual fund", MutualFundScript(), "bad-txns-family-output-fund"},
    };
    for (const auto& st : vStray) {
        const std::string strWhat = strOp + " with " + std::get<0>(st);
        const CMutableTransaction m = fnOp({CTxOut(1000, std::get<1>(st))});
        BOOST_REQUIRE(m.vout.size() == 3 && m.vout[1].scriptPubKey == std::get<1>(st));
        UpdateFamilyRuleHeight(f.Height() + 1);   // the next block is at the switch
        int nDoS = 0;
        const std::string rAt = f.Mine({m}, 0, &nDoS);
        BOOST_CHECK_MESSAGE(rAt == std::get<2>(st) && nDoS == 100, strprintf("%s, at the switch in a block: want %s (100), "
                                                                       "got '%s' (%d)", strWhat, std::get<2>(st), rAt, nDoS));
        const FoSetup::Verdict v = f.Atmp(m);
        BOOST_CHECK_MESSAGE(!v.fAccepted && v.strReason == std::get<2>(st) && v.nDoS == 0,
                            strprintf("%s, at the switch in the mempool: want %s (0), got %s (%d)", strWhat,
                                      std::get<2>(st), v.strReason, v.nDoS));
        mempool.clear();
        UpdateFamilyRuleHeight(f.Height() + 2);   // the next block is below it
        const std::string rBelow = f.Mine({m}, 1);
        BOOST_CHECK_MESSAGE(rBelow.empty(), strprintf("%s, below the switch in a block: refused '%s'", strWhat, rBelow));
    }
    UpdateFamilyRuleHeight(f.Height() + 1);
    const std::string rControl = f.Mine({fnOp({})});
    BOOST_CHECK_MESSAGE(rControl.empty(), strOp + ", nothing appended, at the switch: refused '" + rControl + "'");
}

BOOST_AUTO_TEST_CASE(op1_house_register_and_admit_strays)
{
    FoScope scope(Consensus::FAMILY_RULE_HEIGHT_NEVER, false);
    while (Height() < 3)
        BOOST_REQUIRE(Mine().empty());
    CKey keyPartner, keyPartner2;
    keyPartner.MakeNewKey(true);
    keyPartner2.MakeNewKey(true);

    // REGISTER: a bonded solo house of keyPartner's (a fresh class id each time), its pledge at vout[0], then vStray,
    // then the change, from one of keyPay's coins.
    uint32_t nClass = 0;
    auto Register = [&](const std::vector<CTxOut>& vStray) {
        HouseRegister reg;
        reg.nTier = HOUSE_TIER_BONDED_SOLO;
        reg.nThresholdM = 1;
        reg.strClassID = strprintf("foreg%u", ++nClass);
        reg.nDenomMgGold = 1000;
        reg.vchRedemptionDestPK = ToByteVector(keyPartner.GetPubKey());
        reg.vPartnerPubKey.push_back(ToByteVector(keyPartner.GetPubKey()));
        reg.vPledgeAmount.push_back(HOUSE_MIN_PLEDGE);
        Bytes vchSig;
        BOOST_REQUIRE(keyPartner.Sign(HouseRegisterSigHash(HouseDeclarationDigest(reg), 0, HOUSE_MIN_PLEDGE), vchSig));
        reg.vPartnerSig.push_back(vchSig);
        CMutableTransaction m;
        m.nVersion = TRANSACTION_HOUSE_VERSION;
        m.nHouseOp = HOUSE_OP_REGISTER;
        m.vchHousePayload = Ser(reg);
        m.vin.push_back(CTxIn(Fund()));
        m.vout.emplace_back(HOUSE_MIN_PLEDGE, HouseEscrowScript(HouseIDFromDeclaration(reg)));
        CAmount nOut = HOUSE_MIN_PLEDGE;
        for (const CTxOut& o : vStray) {
            m.vout.push_back(o);
            nOut += o.nValue;
        }
        m.vout.emplace_back(COIN - nOut - FEE, scriptPay);
        BOOST_REQUIRE(SignSignature(keystore, scriptPay, m, 0, COIN, SIGHASH_ALL));
        return m;
    };
    HouseStrayAtAndBelow(*this, Register, "REGISTER");

    // ADMIT: a new partner's pledge at vout[0] of a multi-partner house (partners keyPartner and keyPartner2, M = 2,
    // attested at the tip; a fresh house each time), approved by both, then vStray, then the change.
    uint32_t nHouse = 80;
    auto Admit = [&](const std::vector<CTxOut>& vStray) {
        COutPoint a, b;
        CHouse h = SeedHouse(++nHouse, a, b, false, &keyPartner);
        h.nTier = HOUSE_TIER_MULTI_PARTNER;
        h.nThresholdM = 2;
        h.nLastAttestHeight = (uint32_t)Height();
        HousePartner p2;
        p2.vchPubKey = ToByteVector(keyPartner2.GetPubKey());
        p2.status = HOUSE_PARTNER_ACTIVE;
        h.vPartner.Add(p2);
        BOOST_REQUIRE(SideDBTestAccess::WriteHouse(*phousetree, h));
        CKey keyNew;
        keyNew.MakeNewKey(true);
        HouseAdmit x;
        x.nHouseID = h.nHouseID;
        x.vchNewPubKey = ToByteVector(keyNew.GetPubKey());
        x.nExpiryHeight = (uint32_t)Height() + 100;
        const uint256 sighash = HouseAdmitSigHash(h.houseID, x.vchNewPubKey, HOUSE_MIN_PLEDGE, x.nExpiryHeight);
        BOOST_REQUIRE(keyNew.Sign(sighash, x.vchNewSig));
        for (uint32_t i = 0; i < 2; i++) {
            Bytes vchSig;
            BOOST_REQUIRE((i == 0 ? keyPartner : keyPartner2).Sign(sighash, vchSig));
            x.vApproverIndex.push_back(i);
            x.vApproverSig.push_back(vchSig);
        }
        CMutableTransaction m;
        m.nVersion = TRANSACTION_HOUSE_VERSION;
        m.nHouseOp = HOUSE_OP_ADMIT;
        m.vchHousePayload = Ser(x);
        m.vin.push_back(CTxIn(Fund()));
        m.vout.emplace_back(HOUSE_MIN_PLEDGE, HouseEscrowScript(h.houseID));
        CAmount nOut = HOUSE_MIN_PLEDGE;
        for (const CTxOut& o : vStray) {
            m.vout.push_back(o);
            nOut += o.nValue;
        }
        m.vout.emplace_back(COIN - nOut - FEE, scriptPay);
        BOOST_REQUIRE(SignSignature(keystore, scriptPay, m, 0, COIN, SIGHASH_ALL));
        return m;
    };
    HouseStrayAtAndBelow(*this, Admit, "ADMIT");
}

// S11-FO-3: the crossing arm's one pass under cs_main over a full default pool (300 MB) of family txs at 256 family
// outputs each, pass mark 250 ms; and the same over a full pool of small family txs (the most entries). The arm reads
// each entry's admission verdict (the fallback this row names: re-running the rule is recorded too, and misses by far).
// The all-failing pool (standardness off only: policy refuses every stray elsewhere) evicts every entry; recorded.
BOOST_AUTO_TEST_CASE(op1_crossing_arm_cost)
{
    FoScope scope(Consensus::FAMILY_RULE_HEIGHT_NEVER, false);
    const size_t nPoolBytes = DEFAULT_MAX_MEMPOOL_SIZE * 1000000;
    const CMutableTransaction mBig = Register(MAX_STANDARD_FREEBANK_OUTPUTS, 0, uint256S("f0aa15"));
    CMutableTransaction mSmall = Create();
    mSmall.vout.resize(2);
    mSmall.vout[1] = CTxOut(1000, NotePreAuthScript(Key33(0x35)));
    struct Shape {
        std::string strWhat;
        const CMutableTransaction* pm;
        bool fFails;
        bool fAssert;
    };
    const std::vector<Shape> vShape = {
        {"256 tagged family outputs each, all passing", &mBig, false, true},
        {"small family txs (one family output each), all passing", &mSmall, false, true},
        {"small family txs, every one failing (all evicted)", &mSmall, true, false},
    };
    for (const Shape& sh : vShape) {
        std::vector<CTransactionRef> vtx;
        {
            TestMemPoolEntryHelper helper;
            CMutableTransaction m = *sh.pm;
            uint32_t n = 0;
            LOCK2(cs_main, mempool.cs);
            mempool.clear();
            while (mempool.DynamicMemoryUsage() < nPoolBytes) {
                m.vin[0].prevout = COutPoint(uint256S("0f0f"), n++);
                const CTransactionRef ptx = MakeTransactionRef(m);
                CTxMemPoolEntry e = helper.Fee(FEE).Time(GetTime()).FromTx(*ptx);
                e.SetFailsAtFamilySwitch(sh.fFails);
                mempool.addUnchecked(ptx->GetHash(), e);
                vtx.push_back(ptx);
            }
        }
        int64_t nArm = 0;
        {
            LOCK(cs_main);
            UpdateFamilyRuleHeight(chainActive.Height() + 2);
            EvictAtFamilySwitch();   // below the switch: armed
            UpdateFamilyRuleHeight(chainActive.Height() + 1);
            const int64_t t0 = GetTimeMicros();
            EvictAtFamilySwitch();
            nArm = GetTimeMicros() - t0;
        }
        BOOST_CHECK_EQUAL(mempool.size(), sh.fFails ? 0U : vtx.size());
        // Re-running the rule over the same txs instead (what the arm would cost without the admission bit)
        const size_t nRerun = std::min<size_t>(vtx.size(), 2000);
        const int64_t t0 = GetTimeMicros();
        for (size_t i = 0; i < nRerun; i++) {
            std::string strReject;
            CheckFamilyOutputs(*vtx[i], strReject);
        }
        const int64_t nRerunAll = (GetTimeMicros() - t0) * (int64_t)vtx.size() / (int64_t)nRerun;
        BOOST_TEST_MESSAGE("S11-FO-3: " << sh.strWhat << ": " << vtx.size() << " txs in " << nPoolBytes / 1000000
                           << " MB: the arm " << nArm / 1000 << " ms; re-running the rule instead ~" << nRerunAll / 1000
                           << " ms");
        if (sh.fAssert)
            BOOST_CHECK_MESSAGE(nArm <= 250000, strprintf("the arm took %d ms over a full pool", nArm / 1000));
        mempool.clear();
    }
}

// The block template at a full change list. From the switch, two claims of one insolvent house sit in the pool one
// short of its CHANGE list's cap (HOUSE_ESCROW_LIST_MAX), each adding its escrow change: each alone fits, together they
// pass the cap by one. The pool's house slot never holds two (addUnchecked puts them past it). The template takes one
// and skips the other: no template fails and nothing leaves the pool. Once the list is full the other is stale and the
// tip change's sweep evicts it; a merge makes room and the template mines it; then a claim spending a listed coin is
// mined at the full list (its prune comes before its add). From the switch a failed house's claims take two steps, so
// each claim here is a COLLECT paying one registration of keyHolder's notes, the registrations mined first.
BOOST_AUTO_TEST_CASE(fo_template_one_list_add_per_house)
{
    FoScope scope(Height() + 1, false);
    const uint64_t MAX = HOUSE_ESCROW_LIST_MAX;
    CKey keyPartner;
    keyPartner.MakeNewKey(true);
    COutPoint outPledge, outC1, outC2;
    CHouse h;
    {
        LOCK(cs_main);
        // The no-cure protest at the next block, so E is a height: the registration and the COLLECT read E, as the
        // token claims do
        h = SeedInsolvent(331, (uint32_t)chainActive.Height() + 1, keyPartner, outPledge, outC1, outC2);
        for (uint32_t i = 0; h.EscrowListCount(HOUSE_ESCROW_LIST_CHANGE) < MAX - 1; i++)
            h.EscrowListAdd(HOUSE_ESCROW_LIST_CHANGE, COutPoint(uint256S("f0ca9"), i));   // no coins: the count alone
        BOOST_REQUIRE(SideDBTestAccess::WriteHouse(*phousetree, h));
    }
    const auto fnCount = [&]() {
        LOCK(cs_main);
        CHouse hNow;
        BOOST_REQUIRE(phousetree->GetHouse(h.nHouseID, hNow));
        return hNow.EscrowListCount(HOUSE_ESCROW_LIST_CHANGE);
    };
    BOOST_REQUIRE_EQUAL(fnCount(), MAX - 1);
    // keyHolder's registration of a note coin of nUnits (all of it), paid to scriptPay: the burn at vout[0], then the
    // fee coin's change
    const uint64_t nUnits = 100000;
    const auto fnRegister = [&](const COutPoint& outNote) {
        FailedClaimRegister r;
        r.nHouseID = h.nHouseID;
        r.vchHolderPubKey = vchHolder;
        r.vchPayoutScript = ToByteVector(scriptPay);
        CMutableTransaction m;
        m.nVersion = TRANSACTION_NOTE_VERSION;
        m.nNoteOp = NOTE_OP_CLAIM_REGISTER;
        m.vin.push_back(CTxIn(outNote));
        m.vin.push_back(CTxIn(Fund()));
        m.vout.emplace_back(FAILED_CLAIM_REGISTER_BURN, CScript() << OP_RETURN);
        m.vout.emplace_back(COIN + NOTE_DUST_VALUE - FAILED_CLAIM_REGISTER_BURN - FEE, scriptPay);
        m.vchNotePayload = Ser(r);
        BOOST_REQUIRE(keyHolder.Sign(NoteClaimRegisterSigHash(CTransaction(m)), r.vchHolderSig));
        m.vchNotePayload = Ser(r);
        SignHolderAndFee(m, 0, 1);
        return m;
    };
    // The COLLECT of the registration keyed outNote from escrow coin outEscrow (nEscrow): its escrow change at vout[0],
    // the claim's payout, then the fee coin's change
    const auto fnClaim = [&](const COutPoint& outNote, const COutPoint& outEscrow, CAmount nEscrow) {
        CAmount amountDue = 0;
        {
            LOCK(cs_main);
            CHouse hNow;
            CFailedClaim rec;
            BOOST_REQUIRE(phousetree->GetHouse(h.nHouseID, hNow));
            BOOST_REQUIRE(phousetree->GetFailedClaim(h.nHouseID, outNote, rec));
            amountDue = FailedClaimEntitlement(hNow, rec);
        }
        BOOST_REQUIRE_MESSAGE(amountDue >= 10000 && amountDue < nEscrow,
                              "setup: the claim's entitlement doesn't fit the escrow coin");
        FailedClaimCollect c;
        c.nHouseID = h.nHouseID;
        c.fEscrowChange = 1;
        c.vClaim.push_back(outNote);
        CMutableTransaction m;
        m.nVersion = TRANSACTION_NOTE_VERSION;
        m.nNoteOp = NOTE_OP_CLAIM_COLLECT;
        m.vin.push_back(CTxIn(outEscrow));
        m.vin.push_back(CTxIn(Fund()));
        m.vout.emplace_back(nEscrow - amountDue, HouseEscrowScript(h.houseID));
        m.vout.emplace_back(amountDue, scriptPay);
        m.vout.emplace_back(COIN - FEE, scriptPay);
        m.vchNotePayload = Ser(c);
        SignHolderAndFee(m, -1, 1);
        return m;
    };
    const auto fnInBlock = [](const CBlock& block, const CMutableTransaction& m) {
        for (const CTransactionRef& ptx : block.vtx)
            if (ptx->GetHash() == m.GetHash())
                return true;
        return false;
    };
    // The next block from a full template, connected
    const auto fnTemplate = [&]() {
        CBlock block;
        std::string strError;
        BOOST_REQUIRE_MESSAGE(BlockAssembler(Params()).GenerateBMMBlock(block, strError, nullptr,
            std::vector<CMutableTransaction>(), uint256(), CScript() << OP_TRUE), strError);
        {
            LOCK(cs_main);
            block.nTime = chainActive.Tip()->GetMedianTimePast() + 1;
        }
        const int nBefore = Height();
        ProcessBlockWithoutMainchain(std::make_shared<const CBlock>(block));
        BOOST_REQUIRE_EQUAL(Height(), nBefore + 1);
        return block;
    };

    // The three registrations, mined (a COLLECT reads confirmed records only); they touch no list
    std::vector<COutPoint> vNote;
    {
        std::vector<CMutableTransaction> vReg;
        for (int i = 0; i < 3; i++) {
            vNote.push_back(HolderNote(h.nHouseID, nUnits));
            vReg.push_back(fnRegister(vNote.back()));
            BOOST_REQUIRE_EQUAL(Atmp(vReg.back()).strReason, "accepted");
        }
        const CBlock blockReg = fnTemplate();
        for (const CMutableTransaction& m : vReg)
            BOOST_REQUIRE(fnInBlock(blockReg, m));
        BOOST_REQUIRE_EQUAL(fnCount(), MAX - 1);
    }

    const CMutableTransaction mA = fnClaim(vNote[0], Escrow(h.nHouseID, h.houseID, 2 * COIN), 2 * COIN);
    const CMutableTransaction mB = fnClaim(vNote[1], Escrow(h.nHouseID, h.houseID, 2 * COIN), 2 * COIN);
    BOOST_CHECK_EQUAL(Atmp(mA).strReason, "accepted");
    BOOST_CHECK_MESSAGE(!Atmp(mB).fAccepted, "the pool took a second claim of one house");
    {
        LOCK2(cs_main, mempool.cs);
        TestMemPoolEntryHelper entry;
        mempool.addUnchecked(mB.GetHash(), entry.Fee(FEE).FromTx(mB));
    }
    BOOST_REQUIRE(Pooled(mA) && Pooled(mB));
    std::map<uint256, MemPoolRemovalReason> mapRemoved;
    boost::signals2::scoped_connection conn(mempool.NotifyEntryRemoved.connect(
        [&mapRemoved](CTransactionRef ptx, MemPoolRemovalReason reason) {
            mapRemoved.emplace(ptx->GetHash(), reason);
        }));
    {   // the template alone: one of the two, both still pooled
        CBlock block;
        std::string strError;
        BOOST_REQUIRE_MESSAGE(BlockAssembler(Params()).GenerateBMMBlock(block, strError, nullptr,
            std::vector<CMutableTransaction>(), uint256(), CScript() << OP_TRUE), strError);
        BOOST_CHECK_MESSAGE(fnInBlock(block, mA) != fnInBlock(block, mB), "the template took both claims, or neither");
        BOOST_CHECK_MESSAGE(Pooled(mA) && Pooled(mB) && mapRemoved.empty(), "the template dropped a claim");
    }
    const CBlock block1 = fnTemplate();
    const bool fATaken = fnInBlock(block1, mA);
    const CMutableTransaction& mTaken = fATaken ? mA : mB;
    const CMutableTransaction& mLeft = fATaken ? mB : mA;
    BOOST_REQUIRE(fnInBlock(block1, mTaken) && !fnInBlock(block1, mLeft));
    BOOST_CHECK_EQUAL(fnCount(), MAX);
    // full now: the other is stale at the new tip, so the sweep took it out (EXPIRY, never a template's drop);
    // resent, the pool refuses it
    BOOST_CHECK_MESSAGE(!Pooled(mLeft), "a claim over the list's cap stayed in the pool");
    BOOST_CHECK(mapRemoved.count(mLeft.GetHash()) && mapRemoved[mLeft.GetHash()] == MemPoolRemovalReason::EXPIRY);
    BOOST_CHECK_EQUAL(Atmp(mLeft).strReason, "bad-escrow-list-full");

    // A merge of C1 and C2 (anyone's) makes room: the claim is taken and mined.
    HouseEscrowMerge em;
    em.nHouseID = h.nHouseID;
    em.nList = HOUSE_ESCROW_LIST_CHANGE;
    CMutableTransaction mMerge;
    mMerge.nVersion = TRANSACTION_HOUSE_VERSION;
    mMerge.nHouseOp = HOUSE_OP_ESCROW_MERGE;
    mMerge.vchHousePayload = Ser(em);
    mMerge.vin = {CTxIn(outC1), CTxIn(outC2), CTxIn(Fund())};
    mMerge.vout.emplace_back(2 * COIN, HouseEscrowScript(h.houseID));
    mMerge.vout.emplace_back(COIN - FEE, scriptPay);
    BOOST_REQUIRE(SignSignature(keystore, scriptPay, mMerge, 2, COIN, SIGHASH_ALL));
    BOOST_REQUIRE_EQUAL(Atmp(mMerge).strReason, "accepted");
    BOOST_REQUIRE(fnInBlock(fnTemplate(), mMerge));
    BOOST_CHECK_EQUAL(fnCount(), MAX - 1);
    BOOST_REQUIRE_EQUAL(Atmp(mLeft).strReason, "accepted");
    BOOST_CHECK(fnInBlock(fnTemplate(), mLeft));
    BOOST_CHECK_EQUAL(fnCount(), MAX);

    // At the full list, a claim spending a listed coin (the merged one): its prune makes the room its change takes.
    const CMutableTransaction mListed = fnClaim(vNote[2], COutPoint(mMerge.GetHash(), 0), 2 * COIN);
    BOOST_REQUIRE_EQUAL(Atmp(mListed).strReason, "accepted");
    BOOST_CHECK(fnInBlock(fnTemplate(), mListed));
    BOOST_CHECK_EQUAL(fnCount(), MAX);
    mempool.clear();
}

BOOST_AUTO_TEST_SUITE_END()
