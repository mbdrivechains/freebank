// Copyright (c) 2026 The FreeBank developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// FR-1 package 1, step B6 (gateway docs/freebank/fr1/binding_arith.md §3.3): from the family rules' switch, an input
// that spends a family OP_TRUE coin (a house, bill or pool escrow, a note pre-auth or custody coin, a token pool, the
// mutual fund) has an empty scriptSig (FamilyOpTrueScriptSigsEmpty, "bad-txns-optrue-scriptsig"). Such a coin needs no
// signature, so a push there is anyone's: a new txid with the same effects, which orphans the op's children.
//
// - which scripts: the rule's set (IsGoldUnpayableScript and not unspendable) holds every script IsFreeBankFamilyScript
//   accepts, and the mutual fund's, which that predicate leaves out on purpose; so the two can't drift;
// - the predicate on each kind: an empty scriptSig passes, a push or a non-push fails, a plain coin's scriptSig is not
//   its business;
// - per tagged kind, a tx of a non-family version spending it is refused by CheckTxInputs' spend guards: a tagged
//   family OP_TRUE coin is spent only by family ops (an untagged one, a stray, by any version: the crossing below);
// - an escrow-only op (ESCROW_MERGE) with a push in an escrow input's scriptSig: connects below the switch; at it, the
//   block is refused (100) and the mempool refuses it (0), standardness on and off; the untouched merge connects;
// - policy refuses it below the switch either way: a push fails CLEANSTACK, a non-push isn't push-only;
// - the crossing (standardness off), by the entry's bit (ATMP records the rule's verdict at the switch below it; the
//   crossing arm, EvictAtFamilySwitch, reads it): a merge with a non-push scriptSig, pooled below the switch, stays
//   until the tip whose next block is the switch and leaves then; the untouched merge stays;
// - the same for a plain v2 tx spending an untagged family-script coin with a non-push scriptSig, which no family's
//   sweep reaches: its bit is set again when a reorg back below the switch re-adds it, it leaves at the crossing, and
//   the template at the switch passes TestBlockValidity with the control in it.

#include <coins.h>
#include <consensus/family_outputs.h>
#include <consensus/merkle.h>
#include <consensus/tx_verify.h>
#include <consensus/validation.h>
#include <bill.h>
#include <house.h>
#include <issued.h>
#include <key.h>
#include <keystore.h>
#include <miner.h>
#include <note.h>
#include <pool.h>
#include <random.h>
#include <script/sign.h>
#include <script/standard.h>
#include <streams.h>
#include <test/sidechain_test_util.h>
#include <test/sidedb_test_access.h>
#include <test/test_bitcoin.h>
#include <txmempool.h>
#include <util.h>
#include <utilstrencodings.h>
#include <validation.h>

#include <boost/test/unit_test.hpp>

#include <functional>

using namespace sidechain_test;

namespace {

typedef std::vector<unsigned char> Bytes;

const CAmount FEE = 20000;
const std::string OPTRUE = "bad-txns-optrue-scriptsig";

template <typename T>
Bytes Ser(const T& x)
{
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << x;
    return Bytes(ss.begin(), ss.end());
}

Bytes Key33(unsigned char c) { Bytes v(33, c); v[0] = 0x02; return v; }

/** The rule's set of scripts, as binding_arith.md §3.3 defines it. */
bool InRuleSet(const CScript& s) { return IsGoldUnpayableScript(s) && !s.IsUnspendable(); }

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

/** The switch and standardness for one test, put back however it ends. */
struct SwitchScope {
    const int nFamilyBefore;
    const bool fStandardBefore;
    SwitchScope(int nSwitch, bool fStandard)
        : nFamilyBefore(Params().GetConsensus().nFamilyRuleHeight), fStandardBefore(fRequireStandard)
    {
        UpdateFamilyRuleHeight(nSwitch);
        fRequireStandard = fStandard;
    }
    ~SwitchScope()
    {
        UpdateFamilyRuleHeight(nFamilyBefore);
        fRequireStandard = fStandardBefore;
    }
};

struct OtSetup : public TestChain100Setup {
    RegtestFamilyScope family;
    SideDBScope sideDBs;
    VerdictRecorder verdicts;
    CBasicKeyStore keystore;
    CKey keyPay;
    CScript scriptPay;
    uint32_t nNext = 0;

    OtSetup()
    {
        keyPay.MakeNewKey(true);
        keystore.AddKey(keyPay);
        scriptPay = GetScriptForDestination(keyPay.GetPubKey().GetID());
    }
    ~OtSetup() { mempool.clear(); }

    COutPoint NewOut() { return COutPoint(ArithToUint256(arith_uint256(0xb6000000 + ++nNext)), 0); }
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
    /** An open house of its own with two 1-coin escrow coins on its change list (A, B), written to the side DB. */
    CHouse SeedHouse(uint32_t nID, COutPoint& outA, COutPoint& outB)
    {
        CHouse h;
        h.nHouseID = nID;
        const std::string strClass = strprintf("b6house%u", nID);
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
        p.vchPubKey = Key33(0x32);
        p.status = HOUSE_PARTNER_ACTIVE;
        h.vPartner.Add(p);
        outA = Escrow(nID, h.houseID, COIN);
        outB = Escrow(nID, h.houseID, COIN);
        h.EscrowListAdd(HOUSE_ESCROW_LIST_CHANGE, outA);
        h.EscrowListAdd(HOUSE_ESCROW_LIST_CHANGE, outB);
        BOOST_REQUIRE(SideDBTestAccess::WriteHouse(*phousetree, h));
        return h;
    }
    /** House nID's ESCROW_MERGE of its two change-list coins (vin 0, 1) into one escrow coin, the fee from keyPay's
     *  coin (vin 2, signed SIGHASH_ALL). Then vin[0]'s scriptSig is set to scriptSig0, as a third party could: the fee
     *  input's signature doesn't cover another input's scriptSig. */
    CMutableTransaction Merge(uint32_t nID, const CScript& scriptSig0 = CScript())
    {
        COutPoint a, b;
        const CHouse h = SeedHouse(nID, a, b);
        HouseEscrowMerge x;
        x.nHouseID = h.nHouseID;
        CMutableTransaction m;
        m.nVersion = TRANSACTION_HOUSE_VERSION;
        m.nHouseOp = HOUSE_OP_ESCROW_MERGE;
        m.vchHousePayload = Ser(x);
        m.vin = {CTxIn(a), CTxIn(b), CTxIn(Fund())};
        m.vout.emplace_back(2 * COIN, HouseEscrowScript(h.houseID));
        m.vout.emplace_back(COIN - FEE, scriptPay);
        BOOST_REQUIRE(SignSignature(keystore, scriptPay, m, 2, COIN, SIGHASH_ALL));
        m.vin[0].scriptSig = scriptSig0;
        return m;
    }

    struct Verdict {
        bool fAccepted = false;
        std::string strReason;
        int nDoS = 0;
    };
    Verdict Atmp(const CMutableTransaction& mtx)
    {
        Verdict v;
        CValidationState state;
        LOCK(cs_main);
        v.fAccepted = AcceptToMemoryPool(mempool, state, MakeTransactionRef(mtx), nullptr, nullptr, false, 0);
        v.strReason = v.fAccepted ? "accepted" : state.GetRejectReason();
        state.IsInvalid(v.nDoS);
        return v;
    }
    bool Pooled(const CMutableTransaction& mtx) { return mempool.exists(mtx.GetHash()); }
    /** The pooled entry's verdict at the switch (CTxMemPoolEntry::FailsAtFamilySwitch). */
    bool FailsAtSwitch(const CMutableTransaction& mtx)
    {
        LOCK(mempool.cs);
        const auto it = mempool.mapTx.find(mtx.GetHash());
        BOOST_REQUIRE_MESSAGE(it != mempool.mapTx.end(), "not pooled: " + mtx.GetHash().ToString());
        return it->FailsAtFamilySwitch();
    }
    /** An untagged coin on a family script (a stray: what a family op paid below the switch with no tag, or a plain tx
     *  paid at any height), in the chainstate. */
    COutPoint Stray(const CScript& script, CAmount nValue = COIN)
    {
        const COutPoint o = NewOut();
        LOCK(cs_main);
        pcoinsTip->AddCoin(o, Coin(CTxOut(nValue, script), 1, false, false, false, uint256()), false);
        return o;
    }
    /** A plain v2 tx spending a stray (no signature: the script is OP_TRUE) with scriptSig, paying keyPay. */
    CMutableTransaction StraySpend(const CScript& scriptStray, const CScript& scriptSig)
    {
        CMutableTransaction m;
        m.nVersion = 2;
        m.vin.push_back(CTxIn(Stray(scriptStray)));
        m.vin[0].scriptSig = scriptSig;
        m.vout.emplace_back(COIN - FEE, scriptPay);
        return m;
    }

    /** The next block from a coinbase-only template (the minimum fee rate leaves every pooled tx out), vtx appended. */
    std::shared_ptr<const CBlock> Block(const std::vector<CMutableTransaction>& vtx)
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
        for (const CMutableTransaction& m : vtx)
            block.vtx.push_back(MakeTransactionRef(m));
        // Once segwit is active, the template's commitment covers the coinbase alone: commit again over the txs.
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
    std::string Mine(const std::vector<CMutableTransaction>& vtx = {}, int* pnDoS = nullptr)
    {
        const std::shared_ptr<const CBlock> pblock = Block(vtx);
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
    int Height() { return TipForTest()->nHeight; }
};

/** A push of 32 bytes, and a non-push (OP_NOP: CLEANSTACK holds, IsStandardTx's push-only rule doesn't). */
CScript PushSig() { return CScript() << Bytes(32, 0xb6); }
CScript NopSig() { return CScript() << OP_NOP; }

} // namespace

BOOST_FIXTURE_TEST_SUITE(optrue_scriptsig_tests, OtSetup)

// The rule's set holds every script IsFreeBankFamilyScript accepts, and the mutual fund's: each builder's script, and
// a structured random sweep over `<push> OP_DROP [<push> OP_DROP] OP_TRUE` (every family shape is one of these), which
// must hit each shape at least once.
BOOST_AUTO_TEST_CASE(b6_rule_set_holds_every_family_script)
{
    const Bytes vchKey = Key33(0x21);
    std::vector<std::pair<std::string, CScript>> vBuilt = {
        {"house escrow", HouseEscrowScript(GetRandHash())},
        {"bill escrow", BillEscrowScript(GetRandHash())},
        {"pool escrow", PoolEscrowScript(7)},
        {"note pre-auth", NotePreAuthScript(vchKey)},
        {"note custody", NoteDemandCustodyScript(vchKey, GetRandHash())},
        {"token pool", TokenPoolScript(GetRandHash())},
    };
    for (const auto& b : vBuilt) {
        BOOST_CHECK_MESSAGE(IsFreeBankFamilyScript(b.second), b.first + ": not a family script");
        BOOST_CHECK_MESSAGE(InRuleSet(b.second), b.first + ": outside the rule's set");
    }
    const CScript scriptFund = MutualFundScript();
    BOOST_CHECK_MESSAGE(!IsFreeBankFamilyScript(scriptFund), "the fund became a family script: revisit the rule's set");
    BOOST_CHECK_MESSAGE(InRuleSet(scriptFund), "the mutual fund: outside the rule's set");
    // Not in it: a plain P2PKH, an OP_TRUE alone, an unspendable script
    BOOST_CHECK(!InRuleSet(scriptPay));
    BOOST_CHECK(!InRuleSet(CScript() << OP_TRUE));
    BOOST_CHECK(!InRuleSet(CScript() << OP_RETURN << Bytes(32, 1)));

    int nFamily = 0, n20 = 0, n32 = 0, nToken = 0, nCustody = 0;
    FastRandomContext rng(true);
    for (int i = 0; i < 20000; i++) {
        const int nLen = rng.randrange(41);
        Bytes v(nLen);
        for (unsigned char& c : v)
            c = rng.randbits(8);
        if (nLen == 36 && rng.randbool()) {   // the token pool's tag, half the time at its length
            const CScript t = TokenPoolScript(uint256());
            std::copy(t.begin() + 1, t.begin() + 5, v.begin());
        }
        CScript s = CScript() << v << OP_DROP;
        if (rng.randbool()) {
            Bytes w(rng.randbool() ? 32 : rng.randrange(41));
            for (unsigned char& c : w)
                c = rng.randbits(8);
            s << w << OP_DROP;
        }
        s << OP_TRUE;
        if (!IsFreeBankFamilyScript(s))
            continue;
        nFamily++;
        if (IsHouseEscrowScript(s))
            n32++;
        else if (IsTokenPoolScript(s))
            nToken++;
        else if (IsNoteDemandCustodyScript(s))
            nCustody++;
        else if (IsNotePreAuthScript(s))
            n20++;
        BOOST_CHECK_MESSAGE(InRuleSet(s), "a family script outside the rule's set: " + HexStr(s));
    }
    BOOST_TEST_MESSAGE(strprintf("family scripts drawn: %d (32-byte %d, 20-byte %d, custody %d, token pool %d)",
                                 nFamily, n32, n20, nCustody, nToken));
    BOOST_CHECK(n32 > 0 && n20 > 0 && nCustody > 0 && nToken > 0);
}

// The predicate alone, over a view holding one coin of each kind (tags don't matter to it: the script does).
BOOST_AUTO_TEST_CASE(b6_predicate_per_kind)
{
    const Bytes vchKey = Key33(0x22);
    const std::vector<std::pair<std::string, CScript>> vKinds = {
        {"house escrow", HouseEscrowScript(GetRandHash())},
        {"bill escrow", BillEscrowScript(GetRandHash())},
        {"pool escrow", PoolEscrowScript(9)},
        {"note pre-auth", NotePreAuthScript(vchKey)},
        {"note custody", NoteDemandCustodyScript(vchKey, GetRandHash())},
        {"token pool", TokenPoolScript(GetRandHash())},
        {"mutual fund", MutualFundScript()},
    };
    CCoinsView viewEmpty;
    CCoinsViewCache view(&viewEmpty);
    const COutPoint outPlain = NewOut();
    view.AddCoin(outPlain, Coin(CTxOut(COIN, scriptPay), 1, false, false, false, uint256()), false);
    for (const auto& k : vKinds) {
        const COutPoint o = NewOut();
        view.AddCoin(o, Coin(CTxOut(COIN, k.second), 1, false, false, false, uint256()), false);
        CMutableTransaction m;
        m.nVersion = 2;
        m.vin = {CTxIn(outPlain), CTxIn(o)};
        m.vin[0].scriptSig = PushSig();   // the plain coin's scriptSig: not the rule's business
        m.vout.emplace_back(COIN, scriptPay);
        BOOST_CHECK_MESSAGE(FamilyOpTrueScriptSigsEmpty(CTransaction(m), view), k.first + ": empty scriptSig refused");
        for (const CScript& sig : {PushSig(), NopSig(), CScript() << OP_0}) {
            m.vin[1].scriptSig = sig;
            BOOST_CHECK_MESSAGE(!FamilyOpTrueScriptSigsEmpty(CTransaction(m), view),
                                k.first + ": scriptSig " + HexStr(sig) + " passes");
        }
    }
}

// Every tagged family OP_TRUE coin is refused to a non-family spender (v1, v2) by CheckTxInputs' spend guards, so its
// spenders are swept families' ops only. (An UNTAGGED coin on a family script, a stray, is anyone's: the rule reaches
// its spenders in blocks and at ATMP, and policy refuses to spend one, AreInputsStandard.)
BOOST_AUTO_TEST_CASE(b6_non_family_spenders_refused_per_kind)
{
    const Bytes vchKey = Key33(0x23);
    struct Kind {
        std::string strName;
        CScript script;
        std::function<void(Coin&)> fnTag;
        std::string strReason;
    };
    const std::vector<Kind> vKinds = {
        {"house escrow", HouseEscrowScript(GetRandHash()), [](Coin& c) { c.SetHouseEscrow(7); },
         "bad-txns-spend-house-coin"},
        {"bill escrow", BillEscrowScript(GetRandHash()), [](Coin& c) { c.SetBill(true, 7); },
         "bad-txns-spend-bill-coin"},
        {"pool escrow (sats side)", PoolEscrowScript(7), [](Coin& c) { c.SetPoolEscrow(7); },
         "bad-txns-spend-pool-coin"},
        {"pool escrow (note side)", PoolEscrowScript(7), [](Coin& c) { c.SetPoolEscrow(7); c.SetNote(7, 1000); },
         "bad-txns-spend-pool-coin"},
        {"demanded note (pre-auth)", NotePreAuthScript(vchKey),
         [](Coin& c) { c.SetNote(7, 1000, 150 | NOTE_DEMAND_PREAUTH_BIT); }, "bad-txns-spend-note-coin"},
        {"demanded note (custody)", NoteDemandCustodyScript(vchKey, GetRandHash()),
         [](Coin& c) { c.SetNote(7, 1000, 150 | NOTE_DEMAND_PREAUTH_BIT); }, "bad-txns-spend-note-coin"},
        {"demanded receipt (custody)", NoteDemandCustodyScript(vchKey, GetRandHash()),
         [](Coin& c) { c.SetDeposit(7, 100000, 500, 300, 100); c.nDemandHeight = 150 | NOTE_DEMAND_PREAUTH_BIT; },
         "bad-txns-spend-deposit-coin"},
        {"token pool custody", TokenPoolScript(GetRandHash()), [](Coin& c) { c.SetCustody(); },
         "bad-txns-spend-pool-custody"},
        {"mutual fund", MutualFundScript(), [](Coin&) {}, "bad-txns-spend-mutual-fund"},
    };
    for (const Kind& k : vKinds) {
        BOOST_REQUIRE_MESSAGE(InRuleSet(k.script), k.strName + ": outside the rule's set");
        for (const int nVersion : {1, 2}) {
            CCoinsView viewEmpty;
            CCoinsViewCache view(&viewEmpty);
            const COutPoint o = NewOut();
            Coin coin(CTxOut(COIN, k.script), 1, false, false, false, uint256());
            k.fnTag(coin);
            view.AddCoin(o, std::move(coin), false);
            CMutableTransaction m;
            m.nVersion = nVersion;
            m.vin = {CTxIn(o)};
            m.vout.emplace_back(COIN - FEE, scriptPay);
            CValidationState state;
            CAmount nFee = 0;
            const bool fOk = Consensus::CheckTxInputs(CTransaction(m), state, view, Height() + 1, nFee);
            BOOST_CHECK_MESSAGE(!fOk && state.GetRejectReason() == k.strReason,
                                strprintf("v%d spending %s: %s", nVersion, k.strName,
                                          fOk ? "accepted" : state.GetRejectReason()));
        }
    }
}

// An escrow-only op with a push in an escrow input's scriptSig: valid below the switch; at it, refused in a block (100)
// and in the mempool (0), standardness on and off; the same merge untouched connects at it.
BOOST_AUTO_TEST_CASE(b6_merge_in_blocks_and_mempool)
{
    SwitchScope scope(Height() + 3, false);
    BOOST_CHECK_MESSAGE(Mine({Merge(61, PushSig())}).empty(), "below the switch: the merge with a push was refused");
    BOOST_CHECK_MESSAGE(Mine({Merge(62, NopSig())}).empty(), "below the switch: the merge with a non-push was refused");
    BOOST_REQUIRE(FamilyRulesOn(Height() + 1));

    int nDoS = 0;
    std::string r = Mine({Merge(63, PushSig())}, &nDoS);
    BOOST_CHECK_MESSAGE(r == OPTRUE && nDoS == 100, strprintf("at the switch, a push: %s (%d)", r, nDoS));
    r = Mine({Merge(64, NopSig())}, &nDoS);
    BOOST_CHECK_MESSAGE(r == OPTRUE && nDoS == 100, strprintf("at the switch, a non-push: %s (%d)", r, nDoS));

    for (const bool fStandard : {false, true}) {
        fRequireStandard = fStandard;
        const std::string strStd = fStandard ? " (standardness on)" : " (standardness off)";
        Verdict v = Atmp(Merge(fStandard ? 66 : 65, PushSig()));
        BOOST_CHECK_MESSAGE(!v.fAccepted && v.strReason == OPTRUE && v.nDoS == 0,
                            strprintf("above the switch, the mempool, a push%s: %s (%d)", strStd, v.strReason, v.nDoS));
        v = Atmp(Merge(fStandard ? 68 : 67, NopSig()));
        // Standardness on, the push-only rule (IsStandardTx, before the inputs are read) refuses it first, as today
        const std::string strWant = fStandard ? "scriptsig-not-pushonly" : OPTRUE;
        BOOST_CHECK_MESSAGE(!v.fAccepted && v.strReason == strWant && v.nDoS == 0,
                            strprintf("above the switch, the mempool, a non-push%s: %s (%d)", strStd, v.strReason,
                                      v.nDoS));
    }
    fRequireStandard = false;
    const CMutableTransaction control = Merge(69);
    BOOST_CHECK_MESSAGE(Atmp(control).fAccepted, "above the switch: the mempool refused the untouched merge");
    r = Mine({control}, &nDoS);
    BOOST_CHECK_MESSAGE(r.empty(), "above the switch: a block with the untouched merge was refused: " + r);
}

// Policy, below the switch, standardness on: a push in an escrow scriptSig fails CLEANSTACK (two items left), a
// non-push fails IsStandardTx's push-only rule. Both score 0. Standardness off, the non-push is taken (the crossing's
// case below) and the push still fails CLEANSTACK (the mempool's script flags are the standard ones either way).
BOOST_AUTO_TEST_CASE(b6_policy_below_the_switch)
{
    SwitchScope scope(Height() + 10, true);
    Verdict v = Atmp(Merge(71, PushSig()));
    const std::string strCleanStack = "non-mandatory-script-verify-flag (Extra items left on stack after execution)";
    BOOST_CHECK_MESSAGE(!v.fAccepted && v.nDoS == 0 && v.strReason == strCleanStack,
                        "standardness on, a push: " + v.strReason);
    v = Atmp(Merge(72, NopSig()));
    BOOST_CHECK_MESSAGE(!v.fAccepted && v.nDoS == 0 && v.strReason == "scriptsig-not-pushonly",
                        "standardness on, a non-push: " + v.strReason);
    fRequireStandard = false;
    v = Atmp(Merge(73, PushSig()));
    BOOST_CHECK_MESSAGE(!v.fAccepted && v.nDoS == 0 && v.strReason == strCleanStack,
                        "standardness off, a push: " + v.strReason);
    const CMutableTransaction nop = Merge(74, NopSig());
    v = Atmp(nop);
    BOOST_CHECK_MESSAGE(v.fAccepted, "standardness off, below the switch, a non-push was refused: " + v.strReason);
    BOOST_CHECK(Atmp(Merge(75)).fAccepted);
}

// The crossing, standardness off: a merge with a non-push escrow scriptSig, pooled two blocks below the switch, stays
// while the next block is below it and leaves at the tip whose next block is the switch (the crossing arm, from the
// entry's bit); the untouched merge stays and connects at the switch.
BOOST_AUTO_TEST_CASE(b6_crossing)
{
    SwitchScope scope(Height() + 3, false);
    const CMutableTransaction bad = Merge(81, NopSig()), good = Merge(82);
    BOOST_REQUIRE(Atmp(bad).fAccepted);
    BOOST_REQUIRE(Atmp(good).fAccepted);
    BOOST_CHECK_MESSAGE(FailsAtSwitch(bad), "the merge with a non-push escrow scriptSig was pooled with its bit clear");
    BOOST_CHECK_MESSAGE(!FailsAtSwitch(good), "the untouched merge was pooled with its bit set");
    BOOST_REQUIRE(Mine().empty());   // next block: the switch - 1
    BOOST_CHECK_MESSAGE(Pooled(bad), "the merge left before the crossing");
    BOOST_REQUIRE(Mine().empty());   // next block: the switch
    BOOST_REQUIRE(FamilyRulesOn(Height() + 1) && !FamilyRulesOn(Height()));
    BOOST_CHECK_MESSAGE(!Pooled(bad), "the crossing kept the merge with a non-push escrow scriptSig");
    BOOST_CHECK_MESSAGE(Pooled(good), "the crossing evicted the untouched merge");
    int nDoS = 0;
    const std::string r = Mine({good}, &nDoS);
    BOOST_CHECK_MESSAGE(r.empty(), "at the switch, the untouched merge was refused: " + r);
}

// A plain v2 tx spending an untagged family-script coin with a non-push scriptSig (standardness off: CLEANSTACK holds,
// the push-only rule is policy's), which no family's sweep reaches, and a control spending another with an empty one.
// Below the switch it is pooled with its bit set, and mined; a reorg from above the switch back below it re-adds it,
// bit set again; it leaves at the crossing, the control stays, and the template at the switch (the pool's txs in it)
// passes TestBlockValidity and connects.
BOOST_AUTO_TEST_CASE(b6_crossing_any_version_and_reorg)
{
    const int nTip = Height();
    SwitchScope scope(nTip + 3, false);
    const CMutableTransaction bad = StraySpend(HouseEscrowScript(GetRandHash()), NopSig());
    const CMutableTransaction good = StraySpend(NotePreAuthScript(Key33(0x24)), CScript());
    Verdict v = Atmp(bad);
    BOOST_REQUIRE_MESSAGE(v.fAccepted, "below the switch, the stray's spend (a non-push) was refused: " + v.strReason);
    v = Atmp(good);
    BOOST_REQUIRE_MESSAGE(v.fAccepted, "below the switch, the control was refused: " + v.strReason);
    BOOST_CHECK_MESSAGE(FailsAtSwitch(bad), "the stray's spend was pooled with its bit clear");
    BOOST_CHECK_MESSAGE(!FailsAtSwitch(good), "the control was pooled with its bit set");

    // Mined below the switch (the rule is off there), then the chain crosses and goes above it
    BOOST_REQUIRE(Mine({bad}).empty());   // nTip + 1
    BOOST_CHECK(!Pooled(bad));
    CBlockIndex* pindexBad;
    {
        LOCK(cs_main);
        pindexBad = chainActive.Tip();
    }
    BOOST_REQUIRE(Mine().empty());   // nTip + 2: the next block is the switch
    BOOST_REQUIRE(Mine().empty());   // nTip + 3: the switch
    BOOST_REQUIRE(FamilyRulesOn(Height()));
    BOOST_CHECK_MESSAGE(Pooled(good), "the control left at the crossing");

    // The reorg back below the switch: the stray's spend comes back, its bit set again
    {
        CValidationState state;
        LOCK(cs_main);
        BOOST_REQUIRE_MESSAGE(InvalidateBlock(state, Params(), pindexBad),
                              "InvalidateBlock: " + FormatStateMessage(state));
        BOOST_REQUIRE(chainActive.Tip() == pindexBad->pprev);
    }
    BOOST_REQUIRE_EQUAL(Height(), nTip);
    BOOST_REQUIRE_MESSAGE(Pooled(bad), "the reorg didn't re-add the stray's spend");
    BOOST_CHECK_MESSAGE(FailsAtSwitch(bad), "the reorg re-added the stray's spend with its bit clear");
    BOOST_CHECK_MESSAGE(Pooled(good) && !FailsAtSwitch(good), "the control changed in the reorg");

    BOOST_REQUIRE(Mine().empty());   // nTip + 1 again: the next block is below the switch
    BOOST_CHECK_MESSAGE(Pooled(bad), "the stray's spend left before the crossing");
    BOOST_REQUIRE(Mine().empty());   // nTip + 2: the next block is the switch
    BOOST_CHECK_MESSAGE(!Pooled(bad), "the crossing kept the stray's spend with a non-push scriptSig");
    BOOST_CHECK_MESSAGE(Pooled(good), "the crossing evicted the control");

    // The template at the switch, from the pool
    CBlock block;
    std::string strError;
    BOOST_REQUIRE_MESSAGE(BlockAssembler(Params()).GenerateBMMBlock(block, strError, nullptr,
        std::vector<CMutableTransaction>(), uint256(), CScript() << OP_TRUE), strError);
    {
        // The template's time is the clock's; a tip that recent latches IBD off for every later test in the process
        // (pegbind_tests' bundle cases): keep this chain's own past times. The header field isn't in the merkle root.
        LOCK(cs_main);
        block.nTime = chainActive.Tip()->GetMedianTimePast() + 1;
    }
    bool fHasGood = false;
    for (const CTransactionRef& ptx : block.vtx)
        fHasGood |= ptx->GetHash() == good.GetHash();
    BOOST_CHECK_MESSAGE(fHasGood, "the template at the switch left the control out");
    {
        CValidationState state;
        LOCK(cs_main);
        BOOST_CHECK_MESSAGE(TestBlockValidity(state, Params(), block, chainActive.Tip(), false, false, false),
                            "the template at the switch fails TestBlockValidity: " + FormatStateMessage(state));
    }
    const auto pblock = std::make_shared<const CBlock>(block);
    ProcessBlockWithoutMainchain(pblock);
    const auto it = verdicts.mapVerdict.find(pblock->GetHash());
    BOOST_CHECK_MESSAGE(it != verdicts.mapVerdict.end() && it->second.first.empty(),
                        "the template at the switch didn't connect: " +
                        (it == verdicts.mapVerdict.end() ? std::string("never checked") : it->second.first));
    BOOST_CHECK(FamilyRulesOn(Height()) && Height() == nTip + 3);
}

BOOST_AUTO_TEST_SUITE_END()
