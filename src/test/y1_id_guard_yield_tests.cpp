// Copyright (c) 2026 The FreeBank developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// ===========================================================================
// Family refactor Y-1 (optable.md 3.2): one protect column for every id guard, and a yield column for their holders.
// The id guards (a bill id, a swap lock, a token slot) read the op table: a protective incomer (protect != NO) displaces,
// free, pooled holders whose rows yield (fIdGuardYields); any other holder keeps first-seen. The trim leaves room for
// what the incomer displaces. Policy only: the mempool, never a block.
//   S1X-58:   a RECOURSE is protective at the bill id: a pooled ENDORSE of the bill yields to it (was bill-op-in-mempool).
//   RS-W1 bills #2: so does a pooled TITLE_RELEASE of a DEFAULTED bill (row 12 yields).
//   GU1-P2-a: a ROTATE_FREEZE (signed by the issuer key and the freeze key together) is protective at the token's
//             issuer slot: a pooled MINT or FREEZE yields to it; a pooled ROTATE_ISSUER doesn't, and ROTATE_ISSUER
//             itself stays first-seen (Q6). The freeze key outranks nothing of the issuer's.
//   MP3-10a:  the pool full, a protective incomer that displaces more than its own bytes trims nothing unrelated; one
//             the trim takes evicts nothing. -checkmempool throughout.
//   MP6-16:   rule 1 stands (no exemption): a protective op with a pooled parent is refused at DoS 0, the reorg re-add
//             path too, and admitted once its parent confirms.
// ===========================================================================

#include <amount.h>
#include <arith_uint256.h>
#include <bill.h>
#include <chainparams.h>
#include <coins.h>
#include <consensus/merkle.h>
#include <consensus/validation.h>
#include <consensus_ops.h>
#include <issued.h>
#include <key.h>
#include <keystore.h>
#include <miner.h>
#include <note.h>
#include <policy/policy.h>
#include <pool.h>   // validation_credit.h reads it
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
#include <validation_credit.h>   // MgToSats

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <functional>
#include <map>
#include <set>
#include <string>
#include <vector>

namespace {

std::vector<unsigned char> Y1V(const CPubKey& p) { return std::vector<unsigned char>(p.begin(), p.end()); }
CScript Y1P2PKH(unsigned char c) { return CScript() << OP_DUP << OP_HASH160 << std::vector<unsigned char>(20, c) << OP_EQUALVERIFY << OP_CHECKSIG; }
template <typename T>
std::vector<unsigned char> Y1Enc(const T& p)
{
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << p;
    return std::vector<unsigned char>(ss.begin(), ss.end());
}

struct Y1Setup : public TestChain100Setup {
    sidechain_test::RegtestFamilyScope family;
    sidechain_test::SideDBScope sideDBs;   // ATMP's contextual checks read the side DBs (TestingSetup makes none)
    const int nNativeBefore;
    const int64_t nMaxBytesBefore;
    uint32_t nNext = 0;
    CBasicKeyStore keystore;
    std::map<COutPoint, CTxOut> mapOwned;
    CKey keyFund;
    CScript scriptFund;

    Y1Setup() : nNativeBefore(Params().GetConsensus().nNativeTokenHeight), nMaxBytesBefore(g_nMaxMempoolBytesOverride)
    {
        keyFund.MakeNewKey(true);
        keystore.AddKey(keyFund);
        scriptFund = GetScriptForDestination(keyFund.GetPubKey().GetID());
        UpdateNativeTokenHeight(0);   // the token ops and their rotations are live
        MineEmpty(5);                 // a bill's term runs out by height 4 (NewBill)
        mempool.setSanityCheck(1.0);
    }
    ~Y1Setup()
    {
        mempool.setSanityCheck(0.0);
        g_nMaxMempoolBytesOverride = nMaxBytesBefore;
        UpdateNativeTokenHeight(nNativeBefore);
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
    COutPoint NewOut() { return COutPoint(uint256S(strprintf("%x", 0x71e10000 + ++nNext)), 0); }
    COutPoint Fund(CAmount nValue = COIN)
    {
        LOCK(cs_main);
        const COutPoint o = NewOut();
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
    /** "accepted", or the refusal's reason with its score. */
    std::string Atmp(const CMutableTransaction& mtx, bool fBypassLimits = false)
    {
        LOCK(cs_main);
        CValidationState state;
        bool fMissing = false;
        const bool fOk = AcceptToMemoryPool(mempool, state, MakeTransactionRef(mtx), &fMissing, nullptr, fBypassLimits, 0);
        mempool.check(pcoinsTip.get());
        if (fOk)
            return "accepted";
        if (fMissing)
            return "missing-inputs";
        int nDoS = -1;
        state.IsInvalid(nDoS);
        return strprintf("%s %d", state.GetRejectReason(), nDoS);
    }
    bool Pooled(const CMutableTransaction& mtx) { return mempool.exists(mtx.GetHash()); }
    void Clear()
    {
        LOCK(cs_main);
        mempool.clear();
    }

    // ---- tokens -------------------------------------------------------------------------------------------------
    struct Token {
        uint256 id;
        CKey issuer, freeze;
    };
    /** A token record as CREATE_V2 leaves one, with an issuer and a freeze key, in the units DB at the tip. */
    Token NewToken()
    {
        Token tk;
        tk.issuer.MakeNewKey(true);
        tk.freeze.MakeNewKey(true);
        CIssuedToken t;
        t.tokenID = ArithToUint256(arith_uint256(0x71a0000 + ++nNext));
        t.nKind = ISSUED_KIND_GOLD_MG;
        t.strTicker = "YGT";
        t.vchIssuerKey = Y1V(tk.issuer.GetPubKey());
        t.vchFreezeKey = Y1V(tk.freeze.GetPubKey());
        t.nBackingForm = ISSUED_BACKING_OFFCHAIN;
        t.strBackingStatement = "Vault 7, held by Example AG";
        t.nBurnForms = ISSUED_BURN_OFFCHAIN;
        t.nBurnMinUnits = 100;
        t.strUpstream = "example";
        t.nSupply = 1000000;
        LOCK(cs_main);
        CUnitsView v(punitsdb.get());
        v.Put(IssuedTokenKey(t.tokenID), t);
        std::map<UnitsKey, UnitsSlot> mapChange, mapBefore;
        v.GetChanges(mapChange, mapBefore);
        BOOST_REQUIRE(sidedb_test::WriteUnitsChanges(*punitsdb, mapChange, mapBefore, chainActive.Tip()->GetBlockHash()));
        tk.id = t.tokenID;
        return tk;
    }
    /** A confirmed coin of the token, nUnits of it, none frozen. */
    COutPoint TokenCoin(const Token& tk, uint64_t nUnits)
    {
        LOCK(cs_main);
        const COutPoint o = NewOut();
        Coin c(CTxOut(ISSUED_COIN_VALUE, Y1P2PKH(0x7c)), 1, false, false, false, uint256());
        c.SetIssued(tk.id, nUnits, 0);
        pcoinsTip->AddCoin(o, std::move(c), false);
        return o;
    }
    /** A token op paid from in (a fresh fee coin by default), its change to a plain script; fnSign signs the payload over
     *  IssuedSigHash, then the fee coin is signed. */
    template <typename P>
    CMutableTransaction TokenOp(uint8_t nOp, P p, CAmount nFee, const std::function<void(const uint256&, P&)>& fnSign,
                                const COutPoint* pIn = nullptr, CAmount nInValue = COIN)
    {
        CMutableTransaction mtx;
        mtx.nVersion = TRANSACTION_TOKEN_VERSION;
        mtx.nIssuedOp = nOp;
        mtx.vin.push_back(CTxIn(pIn ? *pIn : Fund()));
        mtx.vout.emplace_back(nInValue - nFee, Y1P2PKH(0x7d));
        mtx.vchIssuedPayload = Y1Enc(p);
        fnSign(IssuedSigHash(CTransaction(mtx)), p);
        mtx.vchIssuedPayload = Y1Enc(p);
        SignOwned(mtx);
        return mtx;
    }
    CMutableTransaction Freeze(const Token& tk, const std::vector<COutPoint>& vTarget, CAmount nFee = 100000)
    {
        IssuedFreeze f;
        f.tokenID = tk.id;
        f.vOutpoint = vTarget;
        f.vFrozen.assign(vTarget.size(), 1);
        return TokenOp<IssuedFreeze>(ISSUED_OP_FREEZE, f, nFee, [&](const uint256& h, IssuedFreeze& x) {
            BOOST_REQUIRE(tk.freeze.Sign(h, x.vchFreezeSig));
        });
    }
    CMutableTransaction Mint(const Token& tk, uint64_t nUnits, CAmount nFee = 100000)
    {
        IssuedMint m;
        m.tokenID = tk.id;
        m.nUnits = nUnits;
        CMutableTransaction mtx;
        mtx.nVersion = TRANSACTION_TOKEN_VERSION;
        mtx.nIssuedOp = ISSUED_OP_MINT;
        mtx.vin.push_back(CTxIn(Fund()));
        mtx.vout.emplace_back(ISSUED_COIN_VALUE, Y1P2PKH(0x7e));
        mtx.vout.emplace_back(COIN - ISSUED_COIN_VALUE - nFee, Y1P2PKH(0x7d));
        CIssuedOut o;
        o.nOut = 0;
        o.tokenID = tk.id;
        o.nUnits = nUnits;
        mtx.vIssuedOut.push_back(o);
        mtx.vchIssuedPayload = Y1Enc(m);
        BOOST_REQUIRE(tk.issuer.Sign(IssuedSigHash(CTransaction(mtx)), m.vchIssuerSig));
        mtx.vchIssuedPayload = Y1Enc(m);
        SignOwned(mtx);
        return mtx;
    }
    CMutableTransaction RotateFreeze(const Token& tk, CAmount nFee = 50000, const COutPoint* pIn = nullptr,
                                     CAmount nInValue = COIN)
    {
        CKey keyNew;
        keyNew.MakeNewKey(true);
        IssuedRotateFreeze r;
        r.tokenID = tk.id;
        r.vchNewKey = Y1V(keyNew.GetPubKey());
        return TokenOp<IssuedRotateFreeze>(ISSUED_OP_ROTATE_FREEZE, r, nFee, [&](const uint256& h, IssuedRotateFreeze& x) {
            BOOST_REQUIRE(tk.issuer.Sign(h, x.vchIssuerSig));
            BOOST_REQUIRE(tk.freeze.Sign(h, x.vchFreezeSig));
            BOOST_REQUIRE(keyNew.Sign(h, x.vchNewKeySig));
        }, pIn, nInValue);
    }
    CMutableTransaction RotateIssuer(const Token& tk, CAmount nFee = 50000)
    {
        CKey keyNew;
        keyNew.MakeNewKey(true);
        IssuedRotateIssuer r;
        r.tokenID = tk.id;
        r.vchNewKey = Y1V(keyNew.GetPubKey());
        return TokenOp<IssuedRotateIssuer>(ISSUED_OP_ROTATE_ISSUER, r, nFee, [&](const uint256& h, IssuedRotateIssuer& x) {
            BOOST_REQUIRE(tk.issuer.Sign(h, x.vchIssuerSig));
            BOOST_REQUIRE(keyNew.Sign(h, x.vchNewKeySig));
        });
    }

    // ---- bills --------------------------------------------------------------------------------------------------
    struct Bill {
        CBill bill;
        CKey drawer, acceptor, a, holder;
        COutPoint outTitle;   // the holder's title coin
    };
    /** An active bill past its deadline (RECOURSE is open), no house holding it, held by `holder` through the chain
     *  drawer -> a -> holder, in the bill DB. */
    Bill NewBill()
    {
        Bill b;
        b.drawer.MakeNewKey(true);
        b.acceptor.MakeNewKey(true);
        b.a.MakeNewKey(true);
        b.holder.MakeNewKey(true);
        LOCK(cs_main);
        const uint32_t nTip = (uint32_t)chainActive.Height();
        b.bill.nBillID = 7100 + ++nNext;
        b.bill.billID = ArithToUint256(arith_uint256(0xb1110000 + nNext));
        b.bill.amount = 20000;   // mg: 20,000 sats at the unit tests' rate (1,000 sats a gram)
        b.bill.amountEscrow = 5000;
        b.bill.nIssuedHeight = 1;
        b.bill.nMaturityHeight = 2;
        b.bill.nGraceBlocks = 1;
        b.bill.vchDrawerPubKey = Y1V(b.drawer.GetPubKey());
        b.bill.vchAcceptorPubKey = Y1V(b.acceptor.GetPubKey());
        b.bill.vchHolderPubKey = Y1V(b.holder.GetPubKey());
        b.bill.status = BILL_STATUS_ACTIVE;
        b.bill.nOwnerHouseID = 0;
        BillEndorsement e1, e2;
        e1.vchFrom = Y1V(b.drawer.GetPubKey());
        e1.vchTo = Y1V(b.a.GetPubKey());
        e1.nAtHeight = 1;
        e2.vchFrom = Y1V(b.a.GetPubKey());
        e2.vchTo = Y1V(b.holder.GetPubKey());
        e2.nAtHeight = std::min<uint32_t>(nTip, 2);
        b.bill.vEndorsement = {e1, e2};
        BOOST_REQUIRE(SideDBTestAccess::WriteBills(*pbilltree, {b.bill}));
        keystore.AddKey(b.holder);
        b.outTitle = NewOut();
        const CTxOut outTitle(BILL_TITLE_VALUE, BillScriptForPubKey(b.bill.vchHolderPubKey));
        Coin c(outTitle, 1, false, false, false, uint256());
        c.SetBill(false, b.bill.nBillID);
        pcoinsTip->AddCoin(b.outTitle, std::move(c), false);
        mapOwned[b.outTitle] = outTitle;
        return b;
    }
    /** The holder's ENDORSE of the bill to a fresh key: it spends the title coin, the fee from a plain coin. */
    CMutableTransaction Endorse(const Bill& b, CAmount nFee = 200000)
    {
        CKey keyTo;
        keyTo.MakeNewKey(true);
        BillEndorse e;
        e.nBillID = b.bill.nBillID;
        e.endorsement.vchFrom = b.bill.vchHolderPubKey;
        e.endorsement.vchTo = Y1V(keyTo.GetPubKey());
        {
            LOCK(cs_main);
            e.endorsement.nAtHeight = (uint32_t)chainActive.Height();
        }
        BOOST_REQUIRE(b.holder.Sign(BillEndorseSigHash(b.bill.billID, e.endorsement.vchFrom, e.endorsement.vchTo,
                                                       e.endorsement.nAtHeight, (uint32_t)b.bill.vEndorsement.size()),
                                    e.endorsement.vchSig));
        BOOST_REQUIRE(nFee >= BillEndorseFeeFloor(b.bill.vEndorsement.size() + 1));
        CMutableTransaction mtx;
        mtx.nVersion = TRANSACTION_BILL_VERSION;
        mtx.nBillOp = BILL_OP_ENDORSE;
        mtx.vin.push_back(CTxIn(b.outTitle));
        mtx.vin.push_back(CTxIn(Fund()));
        mtx.vout.emplace_back(BILL_TITLE_VALUE, BillScriptForPubKey(e.endorsement.vchTo));
        mtx.vout.emplace_back(COIN - nFee, Y1P2PKH(0x5e));
        mtx.vchBillPayload = Y1Enc(e);
        SignOwned(mtx);
        return mtx;
    }
    /** a's RECOURSE (an endorser before the holder pays the holder the floor and takes the bill), naming no house. */
    CMutableTransaction Recourse(const Bill& b, CAmount nFee = 100000)
    {
        BillRecourse r;
        r.nBillID = b.bill.nBillID;
        r.vchPayerPubKey = Y1V(b.a.GetPubKey());
        r.vchPrevHolderPubKey = b.bill.vchHolderPubKey;
        r.nPrevStatus = (uint8_t)b.bill.status;
        r.amountPrevEscrow = b.bill.amountEscrow;
        const CAmount nFloor = std::max<CAmount>(MgToSats((uint64_t)b.bill.amount, 1000), b.bill.amountEscrow);
        CMutableTransaction mtx;
        mtx.nVersion = TRANSACTION_BILL_VERSION;
        mtx.nBillOp = BILL_OP_RECOURSE;
        mtx.vin.push_back(CTxIn(Fund()));
        mtx.vout.emplace_back(nFloor, BillScriptForPubKey(b.bill.vchHolderPubKey));
        mtx.vout.emplace_back(COIN - nFloor - nFee, Y1P2PKH(0x5f));
        mtx.vchBillPayload = Y1Enc(r);
        BOOST_REQUIRE(b.a.Sign(BillRecourseSigHash(CTransaction(mtx), b.bill.billID), r.vchPayerSig));
        mtx.vchBillPayload = Y1Enc(r);
        SignOwned(mtx);
        return mtx;
    }
    /** The holder's TITLE_RELEASE (op 12) of an ended bill's title: it spends the title coin to a plain output. No house
     *  holds the title (nHClaimHouseID 0). */
    CMutableTransaction TitleRelease(const Bill& b, CAmount nFee = 2000)
    {
        BillTitleRelease r;
        r.nBillID = b.bill.nBillID;
        CMutableTransaction mtx;
        mtx.nVersion = TRANSACTION_BILL_VERSION;
        mtx.nBillOp = BILL_OP_TITLE_RELEASE;
        mtx.vin.push_back(CTxIn(b.outTitle));
        mtx.vout.emplace_back(BILL_TITLE_VALUE - nFee, Y1P2PKH(0x60));
        mtx.vchBillPayload = Y1Enc(r);
        SignOwned(mtx);
        return mtx;
    }
    /** The bill as the holder's CLAIM leaves it: DEFAULTED, the bond taken. A RECOURSE still buys the shortfall (face -
     *  bond), so it is open; so is the title's release. */
    void Default(Bill& b)
    {
        b.bill.status = BILL_STATUS_DEFAULTED;
        BOOST_REQUIRE(SideDBTestAccess::WriteBills(*pbilltree, {b.bill}));
    }
};

} // namespace

BOOST_FIXTURE_TEST_SUITE(y1_id_guard_yield_tests, Y1Setup)

// The two columns as the design sets them: the yielders, and the three rows that went from NO to YES.
BOOST_AUTO_TEST_CASE(y1_columns)
{
    const std::set<std::pair<int, int>> setYield = {
        {TRANSACTION_BILL_VERSION, BILL_OP_ENDORSE}, {TRANSACTION_BILL_VERSION, BILL_OP_DISCOUNT},
        {TRANSACTION_BILL_VERSION, BILL_OP_TITLE_RELEASE},
        {TRANSACTION_NOTE_VERSION, NOTE_OP_SWAP_EXPIRE}, {TRANSACTION_TOKEN_VERSION, ISSUED_OP_MINT},
        {TRANSACTION_TOKEN_VERSION, ISSUED_OP_FREEZE}, {TRANSACTION_TOKEN_VERSION, ISSUED_OP_UNFREEZE}};
    for (int v = 0; v <= 20; v++)
        for (int op = 0; op < 256; op++)
            BOOST_CHECK_MESSAGE(GetOpRule(v, (uint8_t)op).fIdGuardYields == (setYield.count({v, op}) > 0),
                                strprintf("v%d op %d: fIdGuardYields", v, op));
    BOOST_CHECK(GetOpRule(TRANSACTION_BILL_VERSION, BILL_OP_RETIRE).protect == OpProtect::YES);
    BOOST_CHECK(GetOpRule(TRANSACTION_BILL_VERSION, BILL_OP_CLAIM).protect == OpProtect::YES);
    BOOST_CHECK(GetOpRule(TRANSACTION_BILL_VERSION, BILL_OP_RECOURSE).protect == OpProtect::RECOURSE_NAMES_HOUSE);
    BOOST_CHECK(GetOpRule(TRANSACTION_TOKEN_VERSION, ISSUED_OP_ROTATE_FREEZE).protect == OpProtect::YES);
    BOOST_CHECK(GetOpRule(TRANSACTION_TOKEN_VERSION, ISSUED_OP_ROTATE_ISSUER).protect == OpProtect::NO);   // Q6
    BOOST_CHECK(GetOpRule(TRANSACTION_BILL_VERSION, BILL_OP_TITLE_RELEASE).protect == OpProtect::NO);
}

// S1X-58: a RECOURSE (naming no house: it takes no house slot) is protective at the bill id. A pooled ENDORSE of the bill
// yields to it and leaves; before Y-1 the RECOURSE was refused bill-op-in-mempool. A pooled RECOURSE doesn't yield, to
// an ENDORSE or to a second RECOURSE.
BOOST_AUTO_TEST_CASE(y1_s1x58_recourse_displaces_a_pooled_endorse)
{
    {
        const Bill b = NewBill();
        const CMutableTransaction endorse = Endorse(b), recourse = Recourse(b);
        BOOST_REQUIRE_EQUAL(Atmp(endorse), "accepted");
        BOOST_CHECK_EQUAL(Atmp(recourse), "accepted");
        BOOST_CHECK(Pooled(recourse));
        BOOST_CHECK_MESSAGE(!Pooled(endorse), "the ENDORSE yields the bill id and leaves");
        Clear();
    }
    {
        const Bill b = NewBill();
        const CMutableTransaction endorse = Endorse(b), recourse = Recourse(b);
        BOOST_REQUIRE_EQUAL(Atmp(recourse), "accepted");
        BOOST_CHECK_EQUAL(Atmp(endorse), "bill-op-in-mempool 0");
        BOOST_CHECK(Pooled(recourse));
        Clear();
    }
    {
        const Bill b = NewBill();
        const CMutableTransaction r1 = Recourse(b), r2 = Recourse(b);
        BOOST_REQUIRE_EQUAL(Atmp(r1), "accepted");
        BOOST_CHECK_EQUAL(Atmp(r2), "bill-op-in-mempool 0");
        BOOST_CHECK(Pooled(r1));
        Clear();
    }
}

// RS-W1 bills #2 (rs wave 1 pass 1, bills slice #2, 2026-12-30; security: Low, fixed now at Michael's yes 12-30). On a
// DEFAULTED bill both the holder's TITLE_RELEASE (op 12) and an endorser's RECOURSE are valid. RECOURSE is protective at
// the bill id, but row 12 isn't OP_YIELD, so a pooled release holds the bill id against it (bill-op-in-mempool) and the
// endorser's cure waits on whatever the release does. A pooled RECOURSE keeps the id against a release either way.
BOOST_AUTO_TEST_CASE(rsw1_bills2_recourse_displaces_a_pooled_title_release)
{
    {
        Bill b = NewBill();
        Default(b);
        const CMutableTransaction release = TitleRelease(b), recourse = Recourse(b);
        BOOST_REQUIRE_EQUAL(Atmp(release), "accepted");
        BOOST_CHECK_EQUAL(Atmp(recourse), "accepted");
        BOOST_CHECK_MESSAGE(Pooled(recourse), "RS-W1 bills #2: the protective RECOURSE is refused while a TITLE_RELEASE of the "
                                              "defaulted bill is pooled");
        BOOST_CHECK_MESSAGE(!Pooled(release), "the TITLE_RELEASE yields the bill id and leaves");
        Clear();
    }
    {
        Bill b = NewBill();
        Default(b);
        const CMutableTransaction release = TitleRelease(b), recourse = Recourse(b);
        BOOST_REQUIRE_EQUAL(Atmp(recourse), "accepted");
        BOOST_CHECK_EQUAL(Atmp(release), "bill-op-in-mempool 0");
        BOOST_CHECK(Pooled(recourse));
        Clear();
    }
}

// GU1-P2-a: a ROTATE_FREEZE (the issuer's and the freeze key's signatures together) is protective at the token's issuer
// slot. A pooled FREEZE or MINT yields to it and leaves; a pooled ROTATE_ISSUER, the issuer's alone, doesn't.
// ROTATE_ISSUER is no protective incomer (Q6), a pooled ROTATE_FREEZE keeps the slot, and yielders stay first-seen
// against each other. -nativetokenheight 0 (the fixture).
BOOST_AUTO_TEST_CASE(y1_gu1_p2a_rotate_freeze_displaces_a_pooled_freeze)
{
    {
        const Token tk = NewToken();
        const CMutableTransaction freeze = Freeze(tk, {TokenCoin(tk, 50)}), rotate = RotateFreeze(tk);
        BOOST_REQUIRE_EQUAL(Atmp(freeze), "accepted");
        BOOST_CHECK_EQUAL(Atmp(rotate), "accepted");
        BOOST_CHECK(Pooled(rotate));
        BOOST_CHECK_MESSAGE(!Pooled(freeze), "the FREEZE yields the slot and leaves");
        Clear();
    }
    {
        const Token tk = NewToken();
        const CMutableTransaction mint = Mint(tk, 100), rotate = RotateFreeze(tk);
        BOOST_REQUIRE_EQUAL(Atmp(mint), "accepted");
        BOOST_CHECK_EQUAL(Atmp(rotate), "accepted");
        BOOST_CHECK_MESSAGE(!Pooled(mint), "the MINT yields the slot and leaves");
        Clear();
    }
    {
        const Token tk = NewToken();
        const CMutableTransaction rotIssuer = RotateIssuer(tk), rotate = RotateFreeze(tk);
        BOOST_REQUIRE_EQUAL(Atmp(rotIssuer), "accepted");
        BOOST_CHECK_EQUAL(Atmp(rotate), "token-slot-pending 0");
        BOOST_CHECK(Pooled(rotIssuer));
        Clear();
    }
    {
        const Token tk = NewToken();
        const CMutableTransaction freeze = Freeze(tk, {TokenCoin(tk, 50)}), rotIssuer = RotateIssuer(tk);
        BOOST_REQUIRE_EQUAL(Atmp(freeze), "accepted");
        BOOST_CHECK_EQUAL(Atmp(rotIssuer), "token-slot-pending 0");   // Q6: ROTATE_ISSUER stays first-seen
        BOOST_CHECK(Pooled(freeze));
        Clear();
    }
    {
        const Token tk = NewToken();
        const CMutableTransaction rotate = RotateFreeze(tk), freeze = Freeze(tk, {TokenCoin(tk, 50)});
        BOOST_REQUIRE_EQUAL(Atmp(rotate), "accepted");
        BOOST_CHECK_EQUAL(Atmp(freeze), "token-slot-pending 0");
        BOOST_CHECK(Pooled(rotate));
        Clear();
    }
    {
        const Token tk = NewToken();
        const CMutableTransaction f1 = Freeze(tk, {TokenCoin(tk, 50)}), f2 = Freeze(tk, {TokenCoin(tk, 60)});
        BOOST_REQUIRE_EQUAL(Atmp(f1), "accepted");
        BOOST_CHECK_EQUAL(Atmp(f2), "token-slot-pending 0");
        BOOST_CHECK(Pooled(f1));
        Clear();
    }
}

// MP3-10a: the trim leaves room for what a protective incomer displaces. The pool at its limit holds a large FREEZE (64
// targets) and an unrelated plain tx at the lowest feerate. A ROTATE_FREEZE that displaces the FREEZE is kept, the FREEZE
// leaves, and the unrelated tx is not trimmed for bytes about to go (before Y-1 the trim to the plain limit took it). Then
// a ROTATE_FREEZE the trim takes (the lowest feerate, the pool over its limit by more than the room) evicts nothing.
BOOST_AUTO_TEST_CASE(y1_mp3_10a_trim_leaves_room_for_the_displaced)
{
    std::vector<COutPoint> vTarget;
    {
        const Token tk = NewToken();
        for (size_t i = 0; i < MAX_ISSUED_FREEZE_OUTPOINTS; i++)
            vTarget.push_back(TokenCoin(tk, 10 + i));
        const CMutableTransaction freeze = Freeze(tk, vTarget, 400000), rotate = RotateFreeze(tk, 100000);
        CMutableTransaction plain;
        plain.vin.push_back(CTxIn(Fund()));
        plain.vout.emplace_back(COIN - 3000, Y1P2PKH(0x91));
        SignOwned(plain);
        BOOST_REQUIRE_EQUAL(Atmp(freeze), "accepted");
        BOOST_REQUIRE_EQUAL(Atmp(plain), "accepted");
        BOOST_REQUIRE(::GetSerializeSize(rotate, SER_NETWORK, PROTOCOL_VERSION) * 4 <
                      ::GetSerializeSize(freeze, SER_NETWORK, PROTOCOL_VERSION));
        g_nMaxMempoolBytesOverride = (int64_t)mempool.DynamicMemoryUsage();   // full
        BOOST_CHECK_EQUAL(Atmp(rotate), "accepted");
        BOOST_CHECK(Pooled(rotate));
        BOOST_CHECK_MESSAGE(!Pooled(freeze), "the FREEZE yields and leaves");
        BOOST_CHECK_MESSAGE(Pooled(plain), "the unrelated tx was trimmed to make room for bytes the FREEZE frees");
        BOOST_CHECK((int64_t)mempool.DynamicMemoryUsage() <= g_nMaxMempoolBytesOverride);
        g_nMaxMempoolBytesOverride = 0;
        Clear();
    }
    {
        const Token tk = NewToken();
        vTarget.clear();
        for (size_t i = 0; i < MAX_ISSUED_FREEZE_OUTPOINTS; i++)
            vTarget.push_back(TokenCoin(tk, 10 + i));
        const CMutableTransaction freeze = Freeze(tk, vTarget, 400000), rotate = RotateFreeze(tk, 1000);
        CMutableTransaction plain;
        plain.vin.push_back(CTxIn(Fund()));
        plain.vout.emplace_back(COIN - 3000, Y1P2PKH(0x92));
        SignOwned(plain);
        BOOST_REQUIRE_EQUAL(Atmp(freeze), "accepted");
        BOOST_REQUIRE_EQUAL(Atmp(plain), "accepted");
        CTxMemPool::setEntries setFreeze;
        size_t nFreezeUsage = 0;
        {
            LOCK(mempool.cs);
            setFreeze.insert(mempool.mapTx.find(freeze.GetHash()));
            nFreezeUsage = mempool.EntriesUsage(setFreeze);
        }
        // Over the limit by the FREEZE's room and more: the incomer (the lowest feerate) can't stay.
        g_nMaxMempoolBytesOverride = (int64_t)mempool.DynamicMemoryUsage() - (int64_t)nFreezeUsage;
        BOOST_CHECK_EQUAL(Atmp(rotate), "mempool full 0");
        BOOST_CHECK(!Pooled(rotate));
        BOOST_CHECK_MESSAGE(Pooled(freeze), "the FREEZE left: a trimmed incomer evicts nothing, and the trim leaves its room");
        BOOST_CHECK(Pooled(plain));
        g_nMaxMempoolBytesOverride = 0;
        Clear();
    }
}

// MP6-16: no exemption from rule 1. A ROTATE_FREEZE funded from a pooled parent, meeting a pooled FREEZE, is refused at
// DoS 0 (free-yield-incomer-replaceable), on the reorg re-add path (bypass_limits) too; once the parent confirms it is
// admitted and the FREEZE leaves.
BOOST_AUTO_TEST_CASE(y1_mp6_16_free_yield_with_a_pooled_parent_waits_for_it)
{
    const Token tk = NewToken();
    const CMutableTransaction freeze = Freeze(tk, {TokenCoin(tk, 50)});
    CMutableTransaction parent;
    parent.vin.push_back(CTxIn(Fund()));
    parent.vout.emplace_back(COIN - 10000, scriptFund);
    SignOwned(parent);
    const COutPoint outParent(parent.GetHash(), 0);
    mapOwned[outParent] = parent.vout[0];
    const CMutableTransaction rotate = RotateFreeze(tk, 50000, &outParent, parent.vout[0].nValue);
    BOOST_REQUIRE_EQUAL(Atmp(freeze), "accepted");
    BOOST_REQUIRE_EQUAL(Atmp(parent), "accepted");
    BOOST_CHECK_EQUAL(Atmp(rotate), "free-yield-incomer-replaceable 0");
    BOOST_CHECK_EQUAL(Atmp(rotate, true /* bypass_limits: the reorg re-add */), "free-yield-incomer-replaceable 0");
    BOOST_CHECK(Pooled(freeze) && Pooled(parent) && !Pooled(rotate));
    // The parent confirms: out of the pool, its output in the coins view (as a block connect leaves them).
    {
        LOCK(cs_main);
        const CTransactionRef ptxParent = MakeTransactionRef(parent);
        mempool.removeForBlock({ptxParent}, (unsigned int)chainActive.Height() + 1);
        AddCoins(*pcoinsTip, *ptxParent, chainActive.Height() + 1);
    }
    BOOST_REQUIRE(!Pooled(parent) && Pooled(freeze));
    BOOST_CHECK_EQUAL(Atmp(rotate), "accepted");
    BOOST_CHECK_MESSAGE(!Pooled(freeze), "the FREEZE yields and leaves");
    Clear();
}

BOOST_AUTO_TEST_SUITE_END()
