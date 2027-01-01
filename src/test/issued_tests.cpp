// Copyright (c) 2026 The FreeBank developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// Issued tokens (tx v18, gram-notes release, docs-local/GOLD_USD_SCOPE.md step 2): the annex's shape, units conserved
// per token, the issuer and freeze keys, frozen units that follow the annex, and the annex bound by every input
// signature.

#include <issued.h>
#include <house.h>   // HOUSE_OP_TILL, HOUSE_OP_CLOSE, MutualFundScript (the vault-freeze test)

#include <chainparams.h>
#include <pool.h>

#include <coins.h>
#include <consensus/validation.h>
#include <creditbind.h>
#include <key.h>
#include <policy/policy.h>   // AreFreeBankOutputsStandard, GetDustThreshold (MP1-12)
#include <script/standard.h>
#include <streams.h>
#include <arith_uint256.h>
#include <hash.h>
#include <test/family_rule_scope.h>
#include <test/test_bitcoin.h>
#include <units.h>
#include <validation.h>   // NativeTokensOn
#include <version.h>

#include <boost/test/unit_test.hpp>

namespace {

template <typename T>
std::vector<unsigned char> Enc(const T& payload)
{
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << payload;
    return std::vector<unsigned char>(ss.begin(), ss.end());
}

CScript P2PKH(const CKey& key) { return GetScriptForDestination(key.GetPubKey().GetID()); }

std::string ShapeReason(const CMutableTransaction& mtx)
{
    std::string strReason;
    CheckIssuedShape(CTransaction(mtx), strReason);
    return strReason;
}

std::string FlowReason(const CMutableTransaction& mtx, const std::vector<Coin>& vCoin)
{
    std::vector<const Coin*> vSpent;
    for (const Coin& c : vCoin)
        vSpent.push_back(&c);
    std::string strReason;
    CheckIssuedFlow(CTransaction(mtx), vSpent, strReason);
    return strReason;
}

Coin IssuedCoin(const uint256& token, uint64_t nUnits, uint64_t nFrozen = 0, int nHeight = 5)
{
    Coin c(CTxOut(ISSUED_COIN_VALUE, CScript() << OP_TRUE), nHeight, false, false, false, uint256());
    c.SetIssued(token, nUnits, nFrozen);
    return c;
}

CMutableTransaction TokenTx(uint8_t nOp, size_t nIn, size_t nOut)
{
    CMutableTransaction mtx;
    mtx.nVersion = TRANSACTION_TOKEN_VERSION;
    mtx.nIssuedOp = nOp;
    for (size_t i = 0; i < nIn; i++)
        mtx.vin.emplace_back(COutPoint(uint256S(strprintf("%02x", (int)i + 1)), 0));
    for (size_t i = 0; i < nOut; i++)
        mtx.vout.emplace_back(ISSUED_COIN_VALUE, CScript() << OP_TRUE);
    return mtx;
}

CIssuedOut Out(uint32_t n, const uint256& token, uint64_t nUnits, uint64_t nFrozen = 0)
{
    CIssuedOut o;
    o.nOut = n;
    o.tokenID = token;
    o.nUnits = nUnits;
    o.nFrozen = nFrozen;
    return o;
}

/** A coins view with the given coins at the token tx's prevouts (vin[i] spends vCoin[i]). */
struct Inputs {
    CCoinsView base;
    CCoinsViewCache view{&base};
    Inputs(const CMutableTransaction& mtx, const std::vector<Coin>& vCoin)
    {
        for (size_t i = 0; i < vCoin.size(); i++)
            view.AddCoin(mtx.vin[i].prevout, Coin(vCoin[i]), false);
    }
};

/** UF4-1 / S2X-3 / S2X-5: the refusal and its peer score, on the block path (fMempool false) or ATMP's (true). */
std::pair<std::string, int> ConnectVerdict(const CMutableTransaction& mtx, const CCoinsViewCache& view, CUnitsView& units,
                                           int nHeight, bool fMempool)
{
    CValidationState state;
    if (ConnectIssuedTx(CTransaction(mtx), view, units, nHeight, state, fMempool ? OpPath::ATMP : OpPath::BLOCK))
        return {"", 0};
    int nDoS = -1;
    state.IsInvalid(nDoS);
    return {state.GetRejectReason(), nDoS};
}

std::string ConnectReason(const CMutableTransaction& mtx, const CCoinsViewCache& view, CUnitsView& units, int nHeight = 10)
{
    CValidationState state;
    if (ConnectIssuedTx(CTransaction(mtx), view, units, nHeight, state, OpPath::BLOCK))
        return "";
    return state.GetRejectReason();
}

IssuedCreate MakeCreate(const CKey& issuer, const CKey* pFreeze)
{
    IssuedCreate c;
    c.nKind = ISSUED_KIND_USD_CENTS;   // Gold B: no gold kind
    c.strTicker = "GOLDA";
    c.vchIssuerKey = ToByteVector(issuer.GetPubKey());
    if (pFreeze)
        c.vchFreezeKey = ToByteVector(pFreeze->GetPubKey());
    c.vchBackingContract = std::vector<unsigned char>(20, 0xaa);
    c.vchBackingAddress = std::vector<unsigned char>(20, 0xbb);
    static uint32_t nAddr = 0;   // one token per backing address (review round 1, G1g): a fresh one per token
    nAddr++;
    c.vchBackingAddress[0] = (unsigned char)(nAddr >> 8);
    c.vchBackingAddress[1] = (unsigned char)nAddr;
    c.strUpstream = "acme-gold";
    return c;
}

/** CREATE a token into `units`; returns its id. */
uint256 CreateToken(CUnitsView& units, const CKey& issuer, const CKey* pFreeze)
{
    CMutableTransaction mtx = TokenTx(ISSUED_OP_CREATE, 1, 1);
    IssuedCreate c = MakeCreate(issuer, pFreeze);
    mtx.vchIssuedPayload = Enc(c);
    BOOST_REQUIRE(issuer.Sign(IssuedSigHash(CTransaction(mtx)), c.vchIssuerSig));
    mtx.vchIssuedPayload = Enc(c);
    BOOST_REQUIRE_EQUAL(ShapeReason(mtx), "");
    Inputs in(mtx, {});
    BOOST_REQUIRE_EQUAL(ConnectReason(mtx, in.view, units), "");
    return CTransaction(mtx).GetHash();
}

} // namespace

// D-2026-11-04-1 (3b): a token or pool creation burns 1 g at the payout price; these tests have no price feed, so they
// turn the burn off (issued_create_needs_a_price checks it on).
struct IssuedTestingSetup : public CsMainTestingSetup {
    IssuedTestingSetup() { UpdateCreateFeeForTest(0); }
    ~IssuedTestingSetup() { UpdateCreateFeeForTest(Consensus::GramParams().nCreateFeeSats); }
};

BOOST_FIXTURE_TEST_SUITE(issued_tests, IssuedTestingSetup)

BOOST_AUTO_TEST_CASE(issued_annex_roundtrips_and_binds)
{
    const uint256 token = uint256S("aa");
    CMutableTransaction mtx = TokenTx(ISSUED_OP_TRANSFER, 1, 2);
    mtx.vIssuedOut = {Out(0, token, 700), Out(1, token, 300, 300)};
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << CTransaction(mtx);
    CMutableTransaction back;
    ss >> back;
    BOOST_CHECK(back.vIssuedOut == mtx.vIssuedOut);
    BOOST_CHECK_EQUAL(back.nIssuedOp, ISSUED_OP_TRANSFER);
    BOOST_CHECK(CTransaction(back).GetHash() == CTransaction(mtx).GetHash());

    // Every input signature binds the annex: moving units between outputs changes the binding hash.
    BOOST_CHECK(IsCreditBindingVersion(TRANSACTION_TOKEN_VERSION));
    const uint256 h = CreditBindingHash(CTransaction(mtx));
    mtx.vIssuedOut = {Out(0, token, 300), Out(1, token, 700, 300)};
    BOOST_CHECK(CreditBindingHash(CTransaction(mtx)) != h);

    // A plain transaction carries no annex on the wire.
    CMutableTransaction plain;
    plain.nVersion = 2;
    plain.vin.emplace_back(COutPoint(uint256S("01"), 0));
    plain.vout.emplace_back(1000, CScript() << OP_TRUE);
    CDataStream ss2(SER_NETWORK, PROTOCOL_VERSION);
    ss2 << CTransaction(plain);
    CMutableTransaction plainBack;
    ss2 >> plainBack;
    BOOST_CHECK(plainBack.vIssuedOut.empty() && ss2.empty());
}

BOOST_AUTO_TEST_CASE(issued_annex_shape)
{
    const uint256 token = uint256S("aa");
    CMutableTransaction mtx = TokenTx(ISSUED_OP_TRANSFER, 1, 3);
    mtx.vIssuedOut = {Out(0, token, 5), Out(2, token, 5)};
    BOOST_CHECK_EQUAL(ShapeReason(mtx), "");

    CMutableTransaction m = mtx;
    m.vIssuedOut = {Out(2, token, 5), Out(0, token, 5)};
    BOOST_CHECK_EQUAL(ShapeReason(m), "bad-issued-annex-order");
    m.vIssuedOut = {Out(0, token, 5), Out(0, token, 5)};
    BOOST_CHECK_EQUAL(ShapeReason(m), "bad-issued-annex-order");
    m.vIssuedOut = {Out(3, token, 5)};
    BOOST_CHECK_EQUAL(ShapeReason(m), "bad-issued-annex-out");
    m.vIssuedOut = {Out(0, token, 0)};
    BOOST_CHECK_EQUAL(ShapeReason(m), "bad-issued-annex-units");
    m.vIssuedOut = {Out(0, token, 5, 6)};
    BOOST_CHECK_EQUAL(ShapeReason(m), "bad-issued-annex-units");
    m.vIssuedOut = {Out(0, uint256(), 5)};
    BOOST_CHECK_EQUAL(ShapeReason(m), "bad-issued-annex-units");
    m = mtx;
    m.vout[2].scriptPubKey = CScript() << OP_RETURN;
    BOOST_CHECK_EQUAL(ShapeReason(m), "bad-issued-annex-unspendable");

    // Nine tokens in one transaction is one too many.
    m = TokenTx(ISSUED_OP_TRANSFER, 1, 9);
    for (uint32_t n = 0; n < 9; n++)
        m.vIssuedOut.push_back(Out(n, uint256S(strprintf("%02x", (int)n + 1)), 1));
    BOOST_CHECK_EQUAL(ShapeReason(m), "bad-issued-annex-tokens");

    // Credit ops don't carry issued units until their own rules learn them.
    CMutableTransaction house;
    house.nVersion = TRANSACTION_HOUSE_VERSION;
    house.vin.emplace_back(COutPoint(uint256S("01"), 0));
    house.vout.emplace_back(1000, CScript() << OP_TRUE);
    house.vIssuedOut = {Out(0, token, 5)};
    BOOST_CHECK_EQUAL(ShapeReason(house), "bad-issued-annex-op");
    // A TRANSFER with nothing to move is no transfer.
    m = TokenTx(ISSUED_OP_TRANSFER, 1, 1);
    BOOST_CHECK_EQUAL(ShapeReason(m), "bad-issued-transfer-empty");
    // An unknown op.
    m = TokenTx(99, 1, 1);
    BOOST_CHECK_EQUAL(ShapeReason(m), "bad-issued-op");
}

BOOST_AUTO_TEST_CASE(issued_units_are_conserved)
{
    const uint256 a = uint256S("aa"), b = uint256S("bb");
    CMutableTransaction mtx = TokenTx(ISSUED_OP_TRANSFER, 2, 3);
    mtx.vIssuedOut = {Out(0, a, 60), Out(1, a, 40), Out(2, b, 7)};
    BOOST_CHECK_EQUAL(FlowReason(mtx, {IssuedCoin(a, 100), IssuedCoin(b, 7)}), "");
    BOOST_CHECK_EQUAL(FlowReason(mtx, {IssuedCoin(a, 101), IssuedCoin(b, 7)}), "bad-issued-flow");   // a unit lost
    BOOST_CHECK_EQUAL(FlowReason(mtx, {IssuedCoin(a, 100), IssuedCoin(b, 6)}), "bad-issued-flow");   // a unit made

    // MINT adds exactly its units, BURN removes exactly its units.
    IssuedMint mint;
    mint.tokenID = a;
    mint.nUnits = 50;
    CMutableTransaction m = TokenTx(ISSUED_OP_MINT, 1, 1);
    m.vchIssuedPayload = Enc(mint);
    m.vIssuedOut = {Out(0, a, 50)};
    Coin plainCoin(CTxOut(10000, CScript() << OP_TRUE), 5, false, false, false, uint256());
    BOOST_CHECK_EQUAL(FlowReason(m, {plainCoin}), "");
    m.vIssuedOut = {Out(0, a, 51)};
    BOOST_CHECK_EQUAL(FlowReason(m, {plainCoin}), "bad-issued-mint-flow");
    m.vIssuedOut = {Out(0, b, 50)};   // minting one token can't make another's units
    BOOST_CHECK(FlowReason(m, {plainCoin}) != "");

    IssuedBurn burn;
    burn.tokenID = a;
    burn.nUnits = 30;
    burn.vchEthDest = std::vector<unsigned char>(20, 1);
    m = TokenTx(ISSUED_OP_BURN, 1, 1);
    m.vchIssuedPayload = Enc(burn);
    m.vIssuedOut = {Out(0, a, 70)};
    BOOST_CHECK_EQUAL(FlowReason(m, {IssuedCoin(a, 100)}), "");
    m.vIssuedOut = {Out(0, a, 71)};
    BOOST_CHECK_EQUAL(FlowReason(m, {IssuedCoin(a, 100)}), "bad-issued-burn-flow");

    // Issued coins never move in a plain transaction (their units would vanish) or a credit op without an annex.
    CMutableTransaction plain;
    plain.nVersion = 2;
    plain.vin.emplace_back(COutPoint(uint256S("01"), 0));
    plain.vout.emplace_back(1000, CScript() << OP_TRUE);
    BOOST_CHECK_EQUAL(FlowReason(plain, {IssuedCoin(a, 100)}), "bad-issued-input-op");
    CMutableTransaction house = plain;
    house.nVersion = TRANSACTION_HOUSE_VERSION;
    BOOST_CHECK_EQUAL(FlowReason(house, {IssuedCoin(a, 100)}), "bad-issued-input-op");
}

BOOST_AUTO_TEST_CASE(issued_create_mint_burn_against_the_units_state)
{
    CUnitsView units(nullptr);
    CKey issuer, other;
    issuer.MakeNewKey(true);
    other.MakeNewKey(true);
    const uint256 token = CreateToken(units, issuer, nullptr);
    CIssuedToken rec;
    BOOST_REQUIRE(units.Get(IssuedTokenKey(token), rec));
    BOOST_CHECK_EQUAL(rec.nSupply, 0u);
    BOOST_CHECK_EQUAL(rec.strUpstream, "acme-gold");
    BOOST_CHECK_EQUAL(rec.nCreateHeight, 10);

    // MINT: only the issuer key; the signature is bound to this transaction's inputs, outputs and annex.
    IssuedMint mint;
    mint.tokenID = token;
    mint.nUnits = 1000;
    CMutableTransaction m = TokenTx(ISSUED_OP_MINT, 1, 1);
    m.vIssuedOut = {Out(0, token, 1000)};
    m.vchIssuedPayload = Enc(mint);
    BOOST_REQUIRE(other.Sign(IssuedSigHash(CTransaction(m)), mint.vchIssuerSig));
    m.vchIssuedPayload = Enc(mint);
    Coin fund(CTxOut(10000, P2PKH(issuer)), 5, false, false, false, uint256());
    Inputs in(m, {fund});
    BOOST_CHECK_EQUAL(ConnectReason(m, in.view, units), "bad-issued-mint-sig");
    BOOST_REQUIRE(issuer.Sign(IssuedSigHash(CTransaction(m)), mint.vchIssuerSig));
    m.vchIssuedPayload = Enc(mint);
    BOOST_CHECK_EQUAL(ConnectReason(m, in.view, units), "");
    BOOST_REQUIRE(units.Get(IssuedTokenKey(token), rec));
    BOOST_CHECK_EQUAL(rec.nSupply, 1000u);

    // The same signature in another transaction (another input) mints nothing.
    CMutableTransaction replay = m;
    replay.vin[0].prevout = COutPoint(uint256S("77"), 0);
    Inputs in2(replay, {fund});
    BOOST_CHECK_EQUAL(ConnectReason(replay, in2.view, units), "bad-issued-mint-sig");

    // MINT of an unknown token.
    IssuedMint ghost = mint;
    ghost.tokenID = uint256S("99");
    CMutableTransaction g = TokenTx(ISSUED_OP_MINT, 1, 1);
    g.vIssuedOut = {Out(0, ghost.tokenID, 1000)};
    g.vchIssuedPayload = Enc(ghost);
    BOOST_CHECK_EQUAL(ConnectReason(g, in.view, units), "bad-issued-mint-token");

    // BURN: supply falls, the burn joins the queue with its Ethereum destination.
    IssuedBurn burn;
    burn.tokenID = token;
    burn.nUnits = 300;
    burn.vchEthDest = std::vector<unsigned char>(20, 0xcc);
    CMutableTransaction b = TokenTx(ISSUED_OP_BURN, 1, 1);
    b.vIssuedOut = {Out(0, token, 700)};
    b.vchIssuedPayload = Enc(burn);
    Inputs inB(b, {IssuedCoin(token, 1000)});
    BOOST_CHECK_EQUAL(ConnectReason(b, inB.view, units, 12), "");
    BOOST_REQUIRE(units.Get(IssuedTokenKey(token), rec));
    BOOST_CHECK_EQUAL(rec.nSupply, 700u);
    BOOST_CHECK_EQUAL(rec.nBurnSeq, 1u);
    CIssuedBurn queued;
    BOOST_REQUIRE(units.Get(IssuedBurnKey(token, 0), queued));
    BOOST_CHECK_EQUAL(queued.nUnits, 300u);
    BOOST_CHECK_EQUAL(queued.nHeight, 12);
    BOOST_CHECK(queued.vchDest == burn.vchEthDest);
    BOOST_CHECK_EQUAL(queued.nForm, ISSUED_BURN_ETHEREUM);

    // S2X-5: ATMP checks against the tip's supply, so a BURN of a pooled MINT's units (more than the tip's supply
    // covers) is refused there. An honest peer one block ahead sends it: DoS 0 in ATMP, 100 in a block.
    IssuedBurn over = burn;
    over.nUnits = 800;
    CMutableTransaction bo = TokenTx(ISSUED_OP_BURN, 1, 1);
    bo.vIssuedOut = {Out(0, token, 200)};
    bo.vchIssuedPayload = Enc(over);
    Inputs inO(bo, {IssuedCoin(token, 1000)});
    for (bool fMempool : {false, true}) {
        const auto v = ConnectVerdict(bo, inO.view, units, 13, fMempool);
        BOOST_CHECK_EQUAL(v.first, "bad-issued-burn-supply");
        BOOST_CHECK_EQUAL(v.second, fMempool ? 0 : 100);
    }
}

BOOST_AUTO_TEST_CASE(issued_frozen_units_follow_the_annex)
{
    CUnitsView units(nullptr);
    CKey issuer, freezer;
    issuer.MakeNewKey(true);
    freezer.MakeNewKey(true);
    const uint256 token = CreateToken(units, issuer, &freezer);

    // A held coin of 100 units; the freeze key freezes 40 of them.
    const COutPoint held(uint256S("51"), 0);
    CCoinsView base;
    CCoinsViewCache view(&base);
    view.AddCoin(held, IssuedCoin(token, 100), false);

    IssuedFreeze fz;
    fz.tokenID = token;
    fz.vOutpoint = {held};
    fz.vFrozen = {40};
    CMutableTransaction f = TokenTx(ISSUED_OP_FREEZE, 1, 1);
    f.vchIssuedPayload = Enc(fz);
    BOOST_REQUIRE(issuer.Sign(IssuedSigHash(CTransaction(f)), fz.vchFreezeSig));   // the issuer key isn't the freeze key
    f.vchIssuedPayload = Enc(fz);
    BOOST_CHECK_EQUAL(ConnectReason(f, view, units), "bad-issued-freeze-sig");
    BOOST_REQUIRE(freezer.Sign(IssuedSigHash(CTransaction(f)), fz.vchFreezeSig));
    f.vchIssuedPayload = Enc(fz);
    BOOST_CHECK_EQUAL(ConnectReason(f, view, units), "");
    uint64_t nFrozen = 0;
    BOOST_REQUIRE(units.Get(IssuedFrozenKey(held.hash, held.n), nFrozen));
    BOOST_CHECK_EQUAL(nFrozen, 40u);
    // FREEZE only raises: freezing to 40 again is refused.
    BOOST_CHECK_EQUAL(ConnectReason(f, view, units), "bad-issued-freeze-direction");

    // Spending it: the 40 frozen units must go on, frozen, wherever the annex puts them.
    CMutableTransaction t = TokenTx(ISSUED_OP_TRANSFER, 1, 2);
    t.vin[0].prevout = held;
    t.vIssuedOut = {Out(0, token, 60), Out(1, token, 40)};
    BOOST_CHECK_EQUAL(ConnectReason(t, view, units), "bad-issued-frozen-flow");   // shed the freeze: refused
    t.vIssuedOut = {Out(0, token, 60, 0), Out(1, token, 40, 40)};
    BOOST_CHECK_EQUAL(ConnectReason(t, view, units), "");
    BOOST_CHECK(!units.Have(IssuedFrozenKey(held.hash, held.n)));   // the record went with the coin

    // A coin created frozen by an annex counts as frozen when spent, with no record at all.
    const COutPoint born(uint256S("52"), 1);
    view.AddCoin(born, IssuedCoin(token, 40, 40), false);
    CMutableTransaction t2 = TokenTx(ISSUED_OP_TRANSFER, 1, 1);
    t2.vin[0].prevout = born;
    t2.vIssuedOut = {Out(0, token, 40, 0)};
    BOOST_CHECK_EQUAL(ConnectReason(t2, view, units), "bad-issued-frozen-flow");
    t2.vIssuedOut = {Out(0, token, 40, 40)};
    BOOST_CHECK_EQUAL(ConnectReason(t2, view, units), "");

    // UNFREEZE lowers; a token with no freeze key can't be frozen at all.
    IssuedFreeze un = fz;
    un.vOutpoint = {born};
    un.vFrozen = {0};
    CMutableTransaction u = TokenTx(ISSUED_OP_UNFREEZE, 1, 1);
    u.vchIssuedPayload = Enc(un);
    BOOST_REQUIRE(freezer.Sign(IssuedSigHash(CTransaction(u)), un.vchFreezeSig));
    u.vchIssuedPayload = Enc(un);
    BOOST_CHECK_EQUAL(ConnectReason(u, view, units), "");
    BOOST_REQUIRE(units.Get(IssuedFrozenKey(born.hash, born.n), nFrozen));
    BOOST_CHECK_EQUAL(nFrozen, 0u);

    const uint256 plainToken = CreateToken(units, issuer, nullptr);
    const COutPoint held2(uint256S("53"), 0);
    view.AddCoin(held2, IssuedCoin(plainToken, 10), false);
    IssuedFreeze fz2;
    fz2.tokenID = plainToken;
    fz2.vOutpoint = {held2};
    fz2.vFrozen = {10};
    CMutableTransaction f2 = TokenTx(ISSUED_OP_FREEZE, 1, 1);
    f2.vchIssuedPayload = Enc(fz2);
    BOOST_CHECK_EQUAL(ConnectReason(f2, view, units), "bad-issued-freeze-no-key");
}

BOOST_AUTO_TEST_CASE(issued_coin_tags_from_the_annex)
{
    const uint256 token = uint256S("aa");
    CMutableTransaction mtx = TokenTx(ISSUED_OP_TRANSFER, 1, 3);
    mtx.vIssuedOut = {Out(1, token, 9, 4)};
    const CTransaction tx(mtx);
    for (uint32_t n = 0; n < 3; n++) {
        Coin c(tx.vout[n], 7, false, false, false, uint256());
        ApplyIssuedCoinTags(tx, n, c);
        BOOST_CHECK_EQUAL(c.fIssued, n == 1);
        if (n == 1) {
            BOOST_CHECK(c.assetID == token && c.nIssuedUnits == 9u && c.nIssuedFrozen == 4u);
            BOOST_CHECK(c.IsAssetColoured() && !c.IsV10Asset());
        }
    }
    // The coin round-trips through its disk record with its units.
    Coin c(tx.vout[1], 7, false, false, false, uint256());
    ApplyIssuedCoinTags(tx, 1, c);
    CDataStream ss(SER_DISK, CLIENT_VERSION);
    ss << c;
    Coin back;
    ss >> back;
    BOOST_CHECK(back.fIssued && back.assetID == token && back.nIssuedUnits == 9u && back.nIssuedFrozen == 4u);
}

// MP1-12 (security 12-07): consensus never fixes an issued-token output's value (ISSUED_COIN_VALUE is the wallet's), so
// the policy dust rule applies to it like any plain output. Before the fix the issued tag exempted it.
BOOST_AUTO_TEST_CASE(mp1_12_issued_outputs_meet_the_dust_rule)
{
    const uint256 token = uint256S("aa");
    CKey k;
    k.MakeNewKey(true);
    const CScript p2pkh = GetScriptForDestination(k.GetPubKey().GetID());
    CMutableTransaction mtx = TokenTx(ISSUED_OP_TRANSFER, 1, 1);
    mtx.vIssuedOut = {Out(0, token, 9)};
    const CAmount nDust = GetDustThreshold(CTxOut(0, p2pkh), ::dustRelayFee);
    BOOST_REQUIRE(nDust > 1 && ISSUED_COIN_VALUE >= nDust);   // the wallet's value meets the rule
    mtx.vout[0] = CTxOut(nDust - 1, p2pkh);
    {
        const CTransaction tx(mtx);
        Coin c(tx.vout[0], 7, false, false, false, uint256());
        ApplyIssuedCoinTags(tx, 0, c);
        BOOST_REQUIRE(c.fIssued);   // the output carries the issued tag, as connect gives it
    }
    std::string reason;
    BOOST_CHECK(!AreFreeBankOutputsStandard(CTransaction(mtx), reason));
    BOOST_CHECK_EQUAL(reason, "dust");
    mtx.vout[0].nValue = nDust;
    reason.clear();
    BOOST_CHECK_MESSAGE(AreFreeBankOutputsStandard(CTransaction(mtx), reason), "at the dust threshold: " + reason);
    mtx.vout[0].nValue = ISSUED_COIN_VALUE;
    reason.clear();
    BOOST_CHECK_MESSAGE(AreFreeBankOutputsStandard(CTransaction(mtx), reason), "at the wallet's value: " + reason);
}

BOOST_AUTO_TEST_CASE(issued_token_pool_create_and_swap)
{
    // Gold B: tokens are dollar tokens now, whose pools open at nDollarPoolTime; open them for the test.
    UpdateLaterRuleTimes(Params().GetConsensus().nNotePoolTime, 0);
    CUnitsView units(nullptr);
    CKey issuer, freezer;
    issuer.MakeNewKey(true);
    freezer.MakeNewKey(true);
    const uint256 token = CreateToken(units, issuer, nullptr);
    // A supply of 1,000,000 mg (as a mint would have made it).
    CIssuedToken rec;
    BOOST_REQUIRE(units.Get(IssuedTokenKey(token), rec));
    rec.nSupply = 1000000;
    units.Put(IssuedTokenKey(token), rec);

    // CREATE: 600,000 mg and 66,000,000 sats (110,000 sats per gram).
    uint64_t nLpOut = 0, nLpSupply = 0;
    BOOST_REQUIRE(PoolLpMintInitial(600000, 66000000, nLpOut, nLpSupply));
    IssuedPoolCreate pc;
    pc.tokenID = token;
    pc.nFeeBps = 30;
    pc.nInitUnits = 600000;
    pc.nInitSats = 66000000;
    pc.nLpOut = nLpOut;
    CMutableTransaction c = TokenTx(ISSUED_OP_POOL_CREATE, 2, 4);
    c.vout[0] = CTxOut(ISSUED_COIN_VALUE, TokenPoolScript(token));
    c.vout[1] = CTxOut(66000000, TokenPoolScript(token));
    c.vIssuedOut = {Out(0, token, 600000), Out(2, LpTokenID(token), nLpOut), Out(3, token, 400000)};
    c.vchIssuedPayload = Enc(pc);
    BOOST_CHECK_EQUAL(ShapeReason(c), "");
    Coin plain(CTxOut(COIN, CScript() << OP_TRUE), 5, false, false, false, uint256());
    BOOST_CHECK_EQUAL(FlowReason(c, {IssuedCoin(token, 1000000), plain}), "");
    Inputs inC(c, {IssuedCoin(token, 1000000), plain});
    BOOST_CHECK_EQUAL(ConnectReason(c, inC.view, units, 20), "");
    CTokenPool pool;
    BOOST_REQUIRE(units.Get(TokenPoolKey(token), pool));
    BOOST_CHECK_EQUAL(pool.nUnits, 600000u);
    BOOST_CHECK_EQUAL(pool.nLpSupply, nLpSupply);
    CIssuedToken lp;
    BOOST_REQUIRE(units.Get(IssuedTokenKey(LpTokenID(token)), lp));
    BOOST_CHECK_EQUAL(lp.nSupply, nLpOut);
    // One pool per token.
    BOOST_CHECK_EQUAL(ConnectReason(c, inC.view, units, 21), "bad-issued-pool-exists");

    // SWAP: sell 10,000 mg; the reserves are the custody coins the swap spends.
    const uint256 txCreate = CTransaction(c).GetHash();
    Coin custodyToken = IssuedCoin(token, 600000);
    custodyToken.out = CTxOut(ISSUED_COIN_VALUE, TokenPoolScript(token));
    custodyToken.SetCustody();
    Coin custodySats(CTxOut(66000000, TokenPoolScript(token)), 20, false, false, false, uint256());
    custodySats.SetCustody();
    uint64_t nOut = 0;
    BOOST_REQUIRE(PoolSwapOut(10000, 600000, 66000000, 30, nOut));
    IssuedPoolSwap sw;
    sw.tokenID = token;
    sw.fSellTokens = 1;
    sw.nAmountIn = 10000;
    sw.nAmountOut = nOut;
    CMutableTransaction s1 = TokenTx(ISSUED_OP_POOL_SWAP, 3, 2);
    s1.vin[0].prevout = COutPoint(txCreate, 0);
    s1.vin[1].prevout = COutPoint(txCreate, 1);
    s1.vout[0] = CTxOut(ISSUED_COIN_VALUE, TokenPoolScript(token));
    s1.vout[1] = CTxOut(66000000 - (CAmount)nOut, TokenPoolScript(token));
    s1.vIssuedOut = {Out(0, token, 610000)};
    s1.vchIssuedPayload = Enc(sw);
    BOOST_CHECK_EQUAL(ShapeReason(s1), "");
    Inputs inS(s1, {custodyToken, custodySats, IssuedCoin(token, 10000)});
    BOOST_CHECK_EQUAL(ConnectReason(s1, inS.view, units, 22), "");
    BOOST_REQUIRE(units.Get(TokenPoolKey(token), pool));
    BOOST_CHECK_EQUAL(pool.nUnits, 610000u);
    BOOST_CHECK_EQUAL(pool.nSats, 66000000 - (CAmount)nOut);
    // An amount out that isn't the formula's is refused (one sat too many).
    IssuedPoolSwap greedy = sw;
    greedy.nAmountOut = nOut + 1;
    CMutableTransaction s2 = s1;
    s2.vout[1].nValue -= 1;
    s2.vchIssuedPayload = Enc(greedy);
    BOOST_CHECK_EQUAL(ConnectReason(s2, inS.view, units, 22), "bad-issued-pool-swap-amount");

    // A SWAP neither reads nor writes the pool's share record: with it there or gone, the same verdicts and the same
    // pool record after, and the share record as it was.
    {
        CTokenPool poolBefore;
        BOOST_REQUIRE(units.Get(TokenPoolKey(token), poolBefore));
        poolBefore.nUnits = 600000;   // the reserves the swap's custody coins hold
        poolBefore.nSats = 66000000;
        CIssuedToken lpBefore;
        BOOST_REQUIRE(units.Get(IssuedTokenKey(LpTokenID(token)), lpBefore));
        std::vector<CTokenPool> vAfter;
        for (const bool fLp : {true, false}) {
            CUnitsView u(nullptr);
            u.Put(IssuedTokenKey(token), rec);
            u.Put(TokenPoolKey(token), poolBefore);
            if (fLp)
                u.Put(IssuedTokenKey(LpTokenID(token)), lpBefore);
            BOOST_CHECK_EQUAL(ConnectReason(s2, inS.view, u, 22), "bad-issued-pool-swap-amount");
            BOOST_CHECK_EQUAL(ConnectReason(s1, inS.view, u, 22), "");
            CTokenPool after;
            BOOST_REQUIRE(u.Get(TokenPoolKey(token), after));
            vAfter.push_back(after);
            CIssuedToken lpAfter;
            BOOST_CHECK_EQUAL(u.Get(IssuedTokenKey(LpTokenID(token)), lpAfter), fLp);
            if (fLp)
                BOOST_CHECK_EQUAL(lpAfter.nSupply, lpBefore.nSupply);
        }
        BOOST_CHECK(vAfter[0].nUnits == vAfter[1].nUnits && vAfter[0].nSats == vAfter[1].nSats &&
                    vAfter[0].nLpSupply == vAfter[1].nLpSupply && vAfter[0].outToken == vAfter[1].outToken &&
                    vAfter[0].outSats == vAfter[1].outSats);
        BOOST_CHECK_EQUAL(vAfter[0].nUnits, 610000u);
    }

    // S2X-3: a SWAP on a pool this node hasn't connected (its CREATE is in a block one ahead): DoS 0 in ATMP, 100 in a
    // block.
    {
        CUnitsView unitsNoPool(nullptr);
        unitsNoPool.Put(IssuedTokenKey(token), rec);
        for (bool fMempool : {false, true}) {
            const auto v = ConnectVerdict(s1, inS.view, unitsNoPool, 22, fMempool);
            BOOST_CHECK_EQUAL(v.first, "bad-issued-pool-unknown");
            BOOST_CHECK_EQUAL(v.second, fMempool ? 0 : 100);
        }
    }

    // A freeze-keyed token has no pool (R1-6).
    const uint256 fzToken = CreateToken(units, issuer, &freezer);
    IssuedPoolCreate pf = pc;
    pf.tokenID = fzToken;
    CMutableTransaction cf = c;
    cf.vout[0] = CTxOut(ISSUED_COIN_VALUE, TokenPoolScript(fzToken));
    cf.vout[1] = CTxOut(66000000, TokenPoolScript(fzToken));
    cf.vIssuedOut = {Out(0, fzToken, 600000), Out(2, LpTokenID(fzToken), nLpOut), Out(3, fzToken, 400000)};
    cf.vchIssuedPayload = Enc(pf);
    Inputs inF(cf, {IssuedCoin(fzToken, 1000000), plain});
    BOOST_CHECK_EQUAL(ConnectReason(cf, inF.view, units, 23), "bad-issued-pool-freeze-key");

    UpdateLaterRuleTimes(Params().GetConsensus().nNotePoolTime, Consensus::LATER_RULE_NEVER);
}

BOOST_AUTO_TEST_CASE(issued_create_burns_the_fixed_fee)
{
    // D-2026-11-04-1 (3b), Gold B (hole 4): with the burn on, a CREATE that burns less than nCreateFeeSats is refused; no
    // price is needed.
    UpdateCreateFeeForTest(Consensus::GramParams().nCreateFeeSats);
    CKey issuer;
    issuer.MakeNewKey(true);
    CUnitsView units(nullptr);
    CMutableTransaction mtx = TokenTx(ISSUED_OP_CREATE, 1, 1);
    IssuedCreate c = MakeCreate(issuer, nullptr);
    mtx.vchIssuedPayload = Enc(c);
    BOOST_REQUIRE(issuer.Sign(IssuedSigHash(CTransaction(mtx)), c.vchIssuerSig));
    mtx.vchIssuedPayload = Enc(c);
    Inputs in(mtx, {});
    BOOST_CHECK_EQUAL(ConnectReason(mtx, in.view, units), "bad-issued-create-fee");
    UpdateCreateFeeForTest(0);
    BOOST_CHECK_EQUAL(ConnectReason(mtx, in.view, units), "");
}

// testing (2026-11-10), ultra s2 UR2-1. ISSUED_OP_BURN never reads the token's kind, so a holder can burn a token
// pool's LP shares (ISSUED_KIND_POOL_LP) through the generic burn instead of POOL_REMOVE: the LP record's supply falls
// but CTokenPool::nLpSupply doesn't, the burner's claim becomes a burn-queue entry no issuer pays, and the reserves
// behind those shares are stranded. Self-inflicted (security and freebankd 11-09: normal), but the counts desync.
// The guard may sit in any layer (shape, flow or connect), so the test passes if any refuses, and checks nothing moved.
// FAILS on v1.2.1 (all three accept it).
BOOST_AUTO_TEST_CASE(testing_ur2_1_lp_shares_cannot_be_burned)
{
    UpdateLaterRuleTimes(Params().GetConsensus().nNotePoolTime, 0);   // dollar-token pools open for the test
    CUnitsView units(nullptr);
    CKey issuer;
    issuer.MakeNewKey(true);
    const uint256 token = CreateToken(units, issuer, nullptr);
    CIssuedToken rec;
    BOOST_REQUIRE(units.Get(IssuedTokenKey(token), rec));
    rec.nSupply = 1000000;
    units.Put(IssuedTokenKey(token), rec);

    // A pool, so an LP record exists (the create exactly as issued_token_pool_create_and_swap).
    uint64_t nLpOut = 0, nLpSupply = 0;
    BOOST_REQUIRE(PoolLpMintInitial(600000, 66000000, nLpOut, nLpSupply));
    IssuedPoolCreate pc;
    pc.tokenID = token;
    pc.nFeeBps = 30;
    pc.nInitUnits = 600000;
    pc.nInitSats = 66000000;
    pc.nLpOut = nLpOut;
    CMutableTransaction c = TokenTx(ISSUED_OP_POOL_CREATE, 2, 4);
    c.vout[0] = CTxOut(ISSUED_COIN_VALUE, TokenPoolScript(token));
    c.vout[1] = CTxOut(66000000, TokenPoolScript(token));
    c.vIssuedOut = {Out(0, token, 600000), Out(2, LpTokenID(token), nLpOut), Out(3, token, 400000)};
    c.vchIssuedPayload = Enc(pc);
    Coin plain(CTxOut(COIN, CScript() << OP_TRUE), 5, false, false, false, uint256());
    Inputs inC(c, {IssuedCoin(token, 1000000), plain});
    BOOST_REQUIRE_EQUAL(ConnectReason(c, inC.view, units, 20), "");
    CIssuedToken lp;
    BOOST_REQUIRE(units.Get(IssuedTokenKey(LpTokenID(token)), lp));
    BOOST_REQUIRE_EQUAL(lp.nKind, ISSUED_KIND_POOL_LP);
    BOOST_REQUIRE(nLpOut > 2000);

    // The LP holder burns 1,000 LP units (the burn minimum) through the generic BURN.
    IssuedBurn burn;
    burn.tokenID = LpTokenID(token);
    burn.nUnits = 1000;
    burn.vchEthDest = std::vector<unsigned char>(20, 0xcc);
    CMutableTransaction b = TokenTx(ISSUED_OP_BURN, 1, 1);
    b.vIssuedOut = {Out(0, LpTokenID(token), nLpOut - 1000)};
    b.vchIssuedPayload = Enc(burn);
    const Coin lpCoin = IssuedCoin(LpTokenID(token), nLpOut);
    Inputs inB(b, {lpCoin});
    const std::string strShape = ShapeReason(b);
    const std::string strFlow = strShape.empty() ? FlowReason(b, {lpCoin}) : "";
    const std::string strConnect = (strShape.empty() && strFlow.empty()) ? ConnectReason(b, inB.view, units, 22) : "";
    BOOST_CHECK_MESSAGE(!strShape.empty() || !strFlow.empty() || !strConnect.empty(),
                        "a BURN of pool LP shares passed shape, flow and connect (UR2-1): LP shares must leave via POOL_REMOVE");
    // Nothing moved: the LP supply still matches the pool's count, and no burn was queued against the LP token.
    BOOST_REQUIRE(units.Get(IssuedTokenKey(LpTokenID(token)), lp));
    BOOST_CHECK_MESSAGE(lp.nSupply == nLpOut, "the LP record's supply fell to " << lp.nSupply << " while the pool still counts "
                        << nLpSupply << " - the counts desync (UR2-1)");
    CIssuedBurn queued;
    BOOST_CHECK_MESSAGE(!units.Get(IssuedBurnKey(LpTokenID(token), 0), queued),
                        "a burn-queue entry was created for LP shares, which no issuer pays (UR2-1)");

    UpdateLaterRuleTimes(Params().GetConsensus().nNotePoolTime, Consensus::LATER_RULE_NEVER);
}

// Gold and USD on FreeBank (D-2026-12-23-3, -4) are behind one switch, and the helper is the only reader: never on main
// and beta until main's launch release sets main's (D-2027-01-01-1), never on regtest unless -nativetokenheight sets it,
// and from block 1 of easynet's v1.2.14 chain (D-2027-01-01-2).
BOOST_AUTO_TEST_CASE(native_token_switch_per_network)
{
    for (const std::string& net : {CBaseChainParams::MAIN, CBaseChainParams::BETA, CBaseChainParams::REGTEST}) {
        BOOST_CHECK_MESSAGE(CreateChainParams(net)->GetConsensus().nNativeTokenHeight == Consensus::NATIVE_TOKEN_HEIGHT_NEVER,
                            net + ": the gold and USD switch must be never");
    }
    const std::unique_ptr<CChainParams> easynet = CreateChainParams(CBaseChainParams::EASYNET);
    BOOST_CHECK_EQUAL(easynet->GetConsensus().nNativeTokenHeight, 1);
    BOOST_CHECK(!easynet->GetConsensus().NativeTokensOn(0));
    BOOST_CHECK(easynet->GetConsensus().NativeTokensOn(1));
    const int nBefore = Params().GetConsensus().nNativeTokenHeight;
    BOOST_CHECK(nBefore == Consensus::NATIVE_TOKEN_HEIGHT_NEVER);
    // Never: no height reaches it, the highest included.
    for (int h : {0, 1, 1000000, std::numeric_limits<int>::max() - 1, std::numeric_limits<int>::max()})
        BOOST_CHECK(!NativeTokensOn(h));   // a sentinel or saturated height too (security, piece 0 nit 1)
    UpdateNativeTokenHeight(0);   // -nativetokenheight=0: from genesis
    BOOST_CHECK(NativeTokensOn(0));
    BOOST_CHECK(NativeTokensOn(1));
    UpdateNativeTokenHeight(150);   // a gate's switch: off below, on from it
    BOOST_CHECK(!NativeTokensOn(149));
    BOOST_CHECK(NativeTokensOn(150));
    BOOST_CHECK(NativeTokensOn(151));
    UpdateNativeTokenHeight(nBefore);
    BOOST_CHECK(!NativeTokensOn(151));
}

// GU-1 piece 1 (D-2026-12-23-3): CREATE_V2 and BURN_V2, the gold, USD and general kinds, the backing and burn forms.
static IssuedCreateV2 MakeCreateV2(const CKey& issuer, uint8_t nKind)
{
    IssuedCreateV2 c;
    c.nKind = nKind;
    c.strTicker = nKind == ISSUED_KIND_GOLD_MG ? "GOLDV" : nKind == ISSUED_KIND_USD_CENTS ? "USDV" : "SILV";
    if (nKind == ISSUED_KIND_GENERAL) {
        c.strUnitName = "oz silver";
        c.nDecimals = 3;
    }
    c.vchIssuerKey = ToByteVector(issuer.GetPubKey());
    c.nBackingForm = ISSUED_BACKING_OFFCHAIN;
    c.strBackingStatement = "Vault 7, Bangkok; held by Acme Bullion Ltd";
    c.nBurnForms = ISSUED_BURN_FORMS_ALL;
    c.nBurnMinUnits = IssuedBurnMinFloor(nKind);
    c.strUpstream = "acme-bullion";
    return c;
}

/** pFreeze: the named freeze key's signer (D-2026-12-24-1), or none. */
static CMutableTransaction SignedCreateV2(const CKey& issuer, IssuedCreateV2& c, const CKey* pFreeze = nullptr)
{
    CMutableTransaction mtx = TokenTx(ISSUED_OP_CREATE_V2, 1, 1);
    mtx.vchIssuedPayload = Enc(c);
    const uint256 hash = IssuedSigHash(CTransaction(mtx));
    BOOST_REQUIRE(issuer.Sign(hash, c.vchIssuerSig));
    if (pFreeze)
        BOOST_REQUIRE(pFreeze->Sign(hash, c.vchFreezeKeySig));
    mtx.vchIssuedPayload = Enc(c);
    return mtx;
}

static CMutableTransaction BurnV2Tx(const uint256& token, uint64_t nUnits, uint8_t nForm, const std::vector<unsigned char>& vchDest)
{
    IssuedBurnV2 b;
    b.tokenID = token;
    b.nUnits = nUnits;
    b.nForm = nForm;
    b.vchDest = vchDest;
    CMutableTransaction mtx = TokenTx(ISSUED_OP_BURN_V2, 1, 1);
    mtx.vchIssuedPayload = Enc(b);
    return mtx;
}

BOOST_AUTO_TEST_CASE(gu1_create_v2_shape)
{
    CKey issuer;
    issuer.MakeNewKey(true);
    const auto fnReason = [&](uint8_t nKind, const std::function<void(IssuedCreateV2&)>& fnEdit) {
        IssuedCreateV2 c = MakeCreateV2(issuer, nKind);
        fnEdit(c);
        CMutableTransaction mtx = TokenTx(ISSUED_OP_CREATE_V2, 1, 1);
        mtx.vchIssuedPayload = Enc(c);
        return ShapeReason(mtx);
    };
    const auto fnNone = [](IssuedCreateV2&) {};
    for (uint8_t nKind : {ISSUED_KIND_GOLD_MG, ISSUED_KIND_USD_CENTS, ISSUED_KIND_GENERAL})
        BOOST_CHECK_EQUAL(fnReason(nKind, fnNone), "");
    const uint8_t G = ISSUED_KIND_GOLD_MG, U = ISSUED_KIND_USD_CENTS, X = ISSUED_KIND_GENERAL;
    // Ethereum backing, as CREATE's.
    BOOST_CHECK_EQUAL(fnReason(U, [](IssuedCreateV2& c) {
        c.nBackingForm = ISSUED_BACKING_ETHEREUM; c.strBackingStatement.clear();
        c.vchBackingContract.assign(20, 0xaa); c.vchBackingAddress.assign(20, 0xbb); c.nBurnForms = ISSUED_BURN_ETHEREUM; }), "");
    // The version and the kind.
    BOOST_CHECK_EQUAL(fnReason(G, [](IssuedCreateV2& c) { c.nVersion = 2; }), "bad-issued-create-version");
    BOOST_CHECK_EQUAL(fnReason(G, [](IssuedCreateV2& c) { c.nVersion = 0; }), "bad-issued-create-version");
    for (uint8_t nBad : {(uint8_t)0, ISSUED_KIND_POOL_LP, (uint8_t)5, (uint8_t)255})
        BOOST_CHECK_EQUAL(fnReason(G, [nBad](IssuedCreateV2& c) { c.nKind = nBad; }), "bad-issued-create-kind");
    // The unit: fixed by the kind for gold and USD, named for general.
    BOOST_CHECK_EQUAL(fnReason(G, [](IssuedCreateV2& c) { c.strUnitName = "g"; }), "bad-issued-create-unit");
    BOOST_CHECK_EQUAL(fnReason(U, [](IssuedCreateV2& c) { c.nDecimals = 2; }), "bad-issued-create-unit");
    BOOST_CHECK_EQUAL(fnReason(X, [](IssuedCreateV2& c) { c.strUnitName.clear(); }), "bad-issued-create-unit");
    BOOST_CHECK_EQUAL(fnReason(X, [](IssuedCreateV2& c) { c.nDecimals = 9; }), "bad-issued-create-unit");
    BOOST_CHECK_EQUAL(fnReason(X, [](IssuedCreateV2& c) { c.nDecimals = 8; }), "");
    BOOST_CHECK_EQUAL(fnReason(X, [](IssuedCreateV2& c) { c.strUnitName = " oz"; }), "bad-issued-create-unit");
    BOOST_CHECK_EQUAL(fnReason(X, [](IssuedCreateV2& c) { c.strUnitName = "oz "; }), "bad-issued-create-unit");
    BOOST_CHECK_EQUAL(fnReason(X, [](IssuedCreateV2& c) { c.strUnitName = std::string("o\x01z"); }), "bad-issued-create-unit");
    BOOST_CHECK_EQUAL(fnReason(X, [](IssuedCreateV2& c) { c.strUnitName = std::string("o\x7fz"); }), "bad-issued-create-unit");
    BOOST_CHECK_EQUAL(fnReason(X, [](IssuedCreateV2& c) { c.strUnitName = std::string(12, 'u'); }), "");
    BOOST_CHECK_EQUAL(fnReason(X, [](IssuedCreateV2& c) { c.strUnitName = std::string(13, 'u'); }), "bad-issued-create-payload");
    // The backing form.
    BOOST_CHECK_EQUAL(fnReason(G, [](IssuedCreateV2& c) { c.nBackingForm = 0; }), "bad-issued-create-backing-form");
    BOOST_CHECK_EQUAL(fnReason(G, [](IssuedCreateV2& c) { c.nBackingForm = 3; }), "bad-issued-create-backing-form");
    BOOST_CHECK_EQUAL(fnReason(G, [](IssuedCreateV2& c) { c.strBackingStatement.clear(); }), "bad-issued-create-backing");
    BOOST_CHECK_EQUAL(fnReason(G, [](IssuedCreateV2& c) { c.strBackingStatement = "Vault\n7"; }), "bad-issued-create-backing");
    BOOST_CHECK_EQUAL(fnReason(G, [](IssuedCreateV2& c) { c.vchBackingAddress.assign(20, 0xbb); }), "bad-issued-create-backing");
    BOOST_CHECK_EQUAL(fnReason(G, [](IssuedCreateV2& c) { c.strBackingStatement = std::string(64, 's'); }), "");
    BOOST_CHECK_EQUAL(fnReason(G, [](IssuedCreateV2& c) { c.strBackingStatement = std::string(65, 's'); }), "bad-issued-create-payload");
    BOOST_CHECK_EQUAL(fnReason(G, [](IssuedCreateV2& c) {
        c.nBackingForm = ISSUED_BACKING_ETHEREUM; c.vchBackingContract.assign(20, 0xaa); c.vchBackingAddress.assign(20, 0xbb); }),
        "bad-issued-create-backing");   // a statement with Ethereum backing
    BOOST_CHECK_EQUAL(fnReason(G, [](IssuedCreateV2& c) {
        c.nBackingForm = ISSUED_BACKING_ETHEREUM; c.strBackingStatement.clear(); c.vchBackingContract.assign(19, 0xaa);
        c.vchBackingAddress.assign(20, 0xbb); }), "bad-issued-create-backing");
    // The burn forms and minimum.
    for (uint8_t nForms : {(uint8_t)0, (uint8_t)4, (uint8_t)7, (uint8_t)0x80})
        BOOST_CHECK_EQUAL(fnReason(G, [nForms](IssuedCreateV2& c) { c.nBurnForms = nForms; }), "bad-issued-create-burn-forms");
    BOOST_CHECK_EQUAL(fnReason(G, [](IssuedCreateV2& c) { c.nBurnForms = ISSUED_BURN_OFFCHAIN; }), "");
    BOOST_CHECK_EQUAL(IssuedBurnMinFloor(U), 1000u);
    BOOST_CHECK_EQUAL(IssuedBurnMinFloor(G), 100u);
    BOOST_CHECK_EQUAL(IssuedBurnMinFloor(X), 1u);
    BOOST_CHECK_EQUAL(IssuedBurnMinFloor(ISSUED_KIND_POOL_LP), 0u);
    BOOST_CHECK_EQUAL(fnReason(U, [](IssuedCreateV2& c) { c.nBurnMinUnits = 999; }), "bad-issued-create-burn-min");
    BOOST_CHECK_EQUAL(fnReason(G, [](IssuedCreateV2& c) { c.nBurnMinUnits = 99; }), "bad-issued-create-burn-min");
    BOOST_CHECK_EQUAL(fnReason(X, [](IssuedCreateV2& c) { c.nBurnMinUnits = 0; }), "bad-issued-create-burn-min");
    BOOST_CHECK_EQUAL(fnReason(G, [](IssuedCreateV2& c) { c.nBurnMinUnits = (uint64_t)MAX_MONEY + 1; }), "bad-issued-create-burn-min");
    BOOST_CHECK_EQUAL(fnReason(G, [](IssuedCreateV2& c) { c.nBurnMinUnits = 1000000; }), "");   // a 1 kg minimum
    // As CREATE: keys, ticker, upstream, no house, no annex.
    BOOST_CHECK_EQUAL(fnReason(G, [](IssuedCreateV2& c) { c.strTicker = "gold"; }), "bad-issued-create-ticker");
    BOOST_CHECK_EQUAL(fnReason(G, [](IssuedCreateV2& c) { c.vchIssuerKey.resize(32); }), "bad-issued-create-issuer-key");
    BOOST_CHECK_EQUAL(fnReason(G, [](IssuedCreateV2& c) { c.vchFreezeKey.assign(33, 4); }), "bad-issued-create-freeze-key");
    BOOST_CHECK_EQUAL(fnReason(G, [](IssuedCreateV2& c) { c.strUpstream.clear(); }), "bad-issued-create-upstream");
    BOOST_CHECK_EQUAL(fnReason(G, [](IssuedCreateV2& c) { c.nIssuerHouseID = 1; }), "bad-issued-create-house");
    IssuedCreateV2 c = MakeCreateV2(issuer, G);
    CMutableTransaction annexed = TokenTx(ISSUED_OP_CREATE_V2, 1, 1);
    annexed.vchIssuedPayload = Enc(c);
    annexed.vIssuedOut = {Out(0, uint256S("77"), 1000)};
    BOOST_CHECK_EQUAL(ShapeReason(annexed), "bad-issued-annex-op");
    // A trailing byte is not this payload.
    CMutableTransaction trailing = TokenTx(ISSUED_OP_CREATE_V2, 1, 1);
    trailing.vchIssuedPayload = Enc(c);
    trailing.vchIssuedPayload.push_back(0);
    BOOST_CHECK_EQUAL(ShapeReason(trailing), "bad-issued-create-payload");
}

BOOST_AUTO_TEST_CASE(gu1_burn_v2_shape_and_flow)
{
    const uint256 token = uint256S("77");
    const std::vector<unsigned char> vchEth(20, 0x11), vchRef(ISSUED_BURN_REF_SIZE, 0x22);
    BOOST_CHECK_EQUAL(ShapeReason(BurnV2Tx(token, 5000, ISSUED_BURN_ETHEREUM, vchEth)), "");
    BOOST_CHECK_EQUAL(ShapeReason(BurnV2Tx(token, 5000, ISSUED_BURN_OFFCHAIN, vchRef)), "");
    BOOST_CHECK_EQUAL(ShapeReason(BurnV2Tx(token, 5000, 0, vchEth)), "bad-issued-burn-form");
    BOOST_CHECK_EQUAL(ShapeReason(BurnV2Tx(token, 5000, 3, vchEth)), "bad-issued-burn-form");
    BOOST_CHECK_EQUAL(ShapeReason(BurnV2Tx(token, 5000, ISSUED_BURN_ETHEREUM, vchRef)), "bad-issued-burn-dest");
    BOOST_CHECK_EQUAL(ShapeReason(BurnV2Tx(token, 5000, ISSUED_BURN_OFFCHAIN, vchEth)), "bad-issued-burn-dest");
    BOOST_CHECK_EQUAL(ShapeReason(BurnV2Tx(token, 5000, ISSUED_BURN_OFFCHAIN, {})), "bad-issued-burn-dest");
    BOOST_CHECK_EQUAL(ShapeReason(BurnV2Tx(token, 5000, ISSUED_BURN_ETHEREUM, std::vector<unsigned char>(20, 0))), "bad-issued-burn-dest-zero");
    BOOST_CHECK_EQUAL(ShapeReason(BurnV2Tx(token, 5000, ISSUED_BURN_OFFCHAIN, std::vector<unsigned char>(32, 0))), "bad-issued-burn-dest-zero");
    BOOST_CHECK_EQUAL(ShapeReason(BurnV2Tx(token, 0, ISSUED_BURN_ETHEREUM, vchEth)), "bad-issued-burn-units");
    BOOST_CHECK_EQUAL(ShapeReason(BurnV2Tx(uint256(), 5000, ISSUED_BURN_ETHEREUM, vchEth)), "bad-issued-burn-units");
    // The burn minimum is the token's (connect), so 1 unit passes shape.
    BOOST_CHECK_EQUAL(ShapeReason(BurnV2Tx(token, 1, ISSUED_BURN_ETHEREUM, vchEth)), "");
    // Flow: the burned units leave; the rest go where the annex says.
    CMutableTransaction b = BurnV2Tx(token, 300, ISSUED_BURN_OFFCHAIN, vchRef);
    b.vIssuedOut = {Out(0, token, 700)};
    BOOST_CHECK_EQUAL(ShapeReason(b), "");
    BOOST_CHECK_EQUAL(FlowReason(b, {IssuedCoin(token, 1000)}), "");
    b.vIssuedOut = {Out(0, token, 701)};
    BOOST_CHECK_EQUAL(FlowReason(b, {IssuedCoin(token, 1000)}), "bad-issued-burn-flow");
}

BOOST_AUTO_TEST_CASE(gu1_switch_gates_create_and_burn)
{
    CKey issuer;
    issuer.MakeNewKey(true);
    CUnitsView units(nullptr);
    const int nBefore = Params().GetConsensus().nNativeTokenHeight;
    BOOST_REQUIRE(nBefore == Consensus::NATIVE_TOKEN_HEIGHT_NEVER);

    // Before the switch: CREATE and BURN as today; CREATE_V2 and BURN_V2 refused, in a block (100) and the mempool (0).
    IssuedCreateV2 cg = MakeCreateV2(issuer, ISSUED_KIND_GOLD_MG);
    CMutableTransaction createGold = SignedCreateV2(issuer, cg);
    BOOST_REQUIRE_EQUAL(ShapeReason(createGold), "");
    Inputs in0(createGold, {});
    BOOST_CHECK(ConnectVerdict(createGold, in0.view, units, 10, false) == std::make_pair(std::string("bad-issued-op-not-yet"), 100));
    BOOST_CHECK(ConnectVerdict(createGold, in0.view, units, 10, true) == std::make_pair(std::string("bad-issued-op-not-yet"), 0));
    const uint256 oldToken = CreateToken(units, issuer, nullptr);   // CREATE still works before it
    CIssuedToken rec;
    BOOST_REQUIRE(units.Get(IssuedTokenKey(oldToken), rec));
    BOOST_CHECK_EQUAL(rec.nBackingForm, ISSUED_BACKING_ETHEREUM);
    BOOST_CHECK_EQUAL(rec.nBurnForms, ISSUED_BURN_ETHEREUM);
    BOOST_CHECK_EQUAL(rec.nBurnMinUnits, ISSUED_BURN_MIN_UNITS);
    CMutableTransaction burnOld = BurnV2Tx(oldToken, 1000, ISSUED_BURN_ETHEREUM, std::vector<unsigned char>(20, 0x11));
    Inputs inB0(burnOld, {IssuedCoin(oldToken, 1000)});
    BOOST_CHECK_EQUAL(ConnectReason(burnOld, inB0.view, units), "bad-issued-op-not-yet");

    // From the switch (-nativetokenheight=0): CREATE and BURN refused; the second forms take their place.
    UpdateNativeTokenHeight(0);
    CMutableTransaction createOld = TokenTx(ISSUED_OP_CREATE, 1, 1);
    IssuedCreate co = MakeCreate(issuer, nullptr);
    createOld.vchIssuedPayload = Enc(co);
    BOOST_REQUIRE(issuer.Sign(IssuedSigHash(CTransaction(createOld)), co.vchIssuerSig));
    createOld.vchIssuedPayload = Enc(co);
    Inputs inC(createOld, {});
    BOOST_CHECK(ConnectVerdict(createOld, inC.view, units, 10, false) == std::make_pair(std::string("bad-issued-op-replaced"), 100));
    IssuedBurn bo;
    bo.tokenID = oldToken;
    bo.nUnits = 1000;
    bo.vchEthDest = std::vector<unsigned char>(20, 0x11);
    CMutableTransaction burnV1 = TokenTx(ISSUED_OP_BURN, 1, 1);
    burnV1.vchIssuedPayload = Enc(bo);
    BOOST_CHECK_EQUAL(ConnectReason(burnV1, inB0.view, units), "bad-issued-op-replaced");

    // CREATE_V2: the record keeps every field; the signature binds them.
    BOOST_CHECK_EQUAL(ConnectReason(createGold, in0.view, units), "");
    const uint256 gold = CTransaction(createGold).GetHash();
    BOOST_REQUIRE(units.Get(IssuedTokenKey(gold), rec));
    BOOST_CHECK_EQUAL(rec.nKind, ISSUED_KIND_GOLD_MG);
    BOOST_CHECK_EQUAL(rec.nBackingForm, ISSUED_BACKING_OFFCHAIN);
    BOOST_CHECK_EQUAL(rec.strBackingStatement, cg.strBackingStatement);
    BOOST_CHECK_EQUAL(rec.nBurnForms, ISSUED_BURN_FORMS_ALL);
    BOOST_CHECK_EQUAL(rec.nBurnMinUnits, 100u);
    BOOST_CHECK_EQUAL(ConnectReason(createGold, in0.view, units), "bad-issued-create-exists");
    IssuedCreateV2 cx = MakeCreateV2(issuer, ISSUED_KIND_GENERAL);
    CMutableTransaction createGen = SignedCreateV2(issuer, cx);
    IssuedCreateV2 tampered = cx;
    tampered.nBurnMinUnits = 5;   // a field changed after signing
    CMutableTransaction createBad = createGen;
    createBad.vchIssuedPayload = Enc(tampered);
    Inputs inX(createGen, {});
    BOOST_CHECK_EQUAL(ConnectReason(createBad, inX.view, units), "bad-issued-create-sig");
    BOOST_CHECK_EQUAL(ConnectReason(createGen, inX.view, units), "");
    const uint256 gen = CTransaction(createGen).GetHash();
    BOOST_REQUIRE(units.Get(IssuedTokenKey(gen), rec));
    BOOST_CHECK_EQUAL(rec.strUnitName, "oz silver");
    BOOST_CHECK_EQUAL(rec.nDecimals, 3);

    // BURN_V2: the token's forms and minimum. An Ethereum-only token refuses the off-FreeBank form.
    const std::vector<unsigned char> vchRef(ISSUED_BURN_REF_SIZE, 0x22);
    CMutableTransaction refOld = BurnV2Tx(oldToken, 1000, ISSUED_BURN_OFFCHAIN, vchRef);
    Inputs inR(refOld, {IssuedCoin(oldToken, 1000)});
    BOOST_CHECK_EQUAL(ConnectReason(refOld, inR.view, units), "bad-issued-burn-form-refused");
    CMutableTransaction smallOld = BurnV2Tx(oldToken, 999, ISSUED_BURN_ETHEREUM, std::vector<unsigned char>(20, 0x11));
    smallOld.vIssuedOut = {Out(0, oldToken, 1)};
    BOOST_CHECK_EQUAL(ConnectReason(smallOld, inR.view, units), "bad-issued-burn-small");
    // A gold token's minimum is its own 100 mg (supply set by hand: MINT is unchanged and tested above).
    units.Get(IssuedTokenKey(gold), rec);
    rec.nSupply = 5000;
    units.Put(IssuedTokenKey(gold), rec);
    CMutableTransaction g99 = BurnV2Tx(gold, 99, ISSUED_BURN_OFFCHAIN, vchRef);
    Inputs inG(g99, {IssuedCoin(gold, 99)});
    BOOST_CHECK_EQUAL(ConnectReason(g99, inG.view, units), "bad-issued-burn-small");
    CMutableTransaction g100 = BurnV2Tx(gold, 100, ISSUED_BURN_OFFCHAIN, vchRef);
    Inputs inG2(g100, {IssuedCoin(gold, 100)});
    BOOST_CHECK_EQUAL(ConnectReason(g100, inG2.view, units, 14), "");
    CIssuedBurn queued;
    BOOST_REQUIRE(units.Get(IssuedBurnKey(gold, 0), queued));
    BOOST_CHECK_EQUAL(queued.nUnits, 100u);
    BOOST_CHECK_EQUAL(queued.nForm, ISSUED_BURN_OFFCHAIN);
    BOOST_CHECK(queued.vchDest == vchRef);
    BOOST_CHECK_EQUAL(queued.nHeight, 14);
    units.Get(IssuedTokenKey(gold), rec);
    BOOST_CHECK_EQUAL(rec.nSupply, 4900u);
    BOOST_CHECK_EQUAL(rec.nBurnSeq, 1u);
    // The old token burns on Ethereum through BURN_V2.
    CMutableTransaction ethOld = BurnV2Tx(oldToken, 1000, ISSUED_BURN_ETHEREUM, std::vector<unsigned char>(20, 0x11));
    units.Get(IssuedTokenKey(oldToken), rec);
    rec.nSupply = 1000;
    units.Put(IssuedTokenKey(oldToken), rec);
    BOOST_CHECK_EQUAL(ConnectReason(ethOld, inR.view, units), "");

    // Pools (piece 3): a general token never has one; a gold token from the switch (it gets past the kind check to the
    // LP arithmetic, which this payload fails on purpose), even with dollar pools still shut.
    const auto fnPoolReason = [&](const uint256& t) {
        IssuedPoolCreate pc;
        pc.tokenID = t;
        pc.nFeeBps = 30;
        pc.nInitUnits = 1000;
        pc.nInitSats = 1000000;
        CMutableTransaction p = TokenTx(ISSUED_OP_POOL_CREATE, 2, 3);
        p.vchIssuedPayload = Enc(pc);
        Inputs inP(p, {IssuedCoin(t, 1000), Coin(CTxOut(1000000, CScript() << OP_TRUE), 5, false, false, false, uint256())});
        return ConnectReason(p, inP.view, units);
    };
    BOOST_CHECK_EQUAL(fnPoolReason(gen), "bad-issued-pool-kind");
    BOOST_CHECK_EQUAL(fnPoolReason(gold), "bad-issued-pool-lp-amount");
    UpdateLaterRuleTimes(Params().GetConsensus().nNotePoolTime, 0);
    BOOST_CHECK_EQUAL(fnPoolReason(gen), "bad-issued-pool-kind");
    UpdateLaterRuleTimes(Params().GetConsensus().nNotePoolTime, Consensus::LATER_RULE_NEVER);
    UpdateNativeTokenHeight(nBefore);
}

// GU-1 piece 2 (D-2026-12-23-4): issuer- and freeze-key rotation. The new key signs too (D-2026-12-24-1): by itself
// unless pNewSigner names another signer (a test of the wrong key).
static CMutableTransaction RotateIssuerTx(const uint256& token, const CKey& signer, const CKey& newKey,
                                          const CKey* pNewSigner = nullptr)
{
    IssuedRotateIssuer r;
    r.tokenID = token;
    r.vchNewKey = ToByteVector(newKey.GetPubKey());
    CMutableTransaction mtx = TokenTx(ISSUED_OP_ROTATE_ISSUER, 1, 1);
    mtx.vchIssuedPayload = Enc(r);
    const uint256 hash = IssuedSigHash(CTransaction(mtx));
    BOOST_REQUIRE(signer.Sign(hash, r.vchIssuerSig));
    BOOST_REQUIRE((pNewSigner ? *pNewSigner : newKey).Sign(hash, r.vchNewKeySig));
    mtx.vchIssuedPayload = Enc(r);
    return mtx;
}

static CMutableTransaction RotateFreezeTx(const uint256& token, const CKey& issuer, const CKey& freezer, const CKey* pNew,
                                          const CKey* pNewSigner = nullptr)
{
    IssuedRotateFreeze r;
    r.tokenID = token;
    if (pNew)
        r.vchNewKey = ToByteVector(pNew->GetPubKey());
    CMutableTransaction mtx = TokenTx(ISSUED_OP_ROTATE_FREEZE, 1, 1);
    mtx.vchIssuedPayload = Enc(r);
    const uint256 hash = IssuedSigHash(CTransaction(mtx));
    BOOST_REQUIRE(issuer.Sign(hash, r.vchIssuerSig));
    BOOST_REQUIRE(freezer.Sign(hash, r.vchFreezeSig));
    if (pNew)
        BOOST_REQUIRE((pNewSigner ? *pNewSigner : *pNew).Sign(hash, r.vchNewKeySig));
    mtx.vchIssuedPayload = Enc(r);
    return mtx;
}

static CMutableTransaction MintTx(const uint256& token, const CKey& signer, uint64_t nUnits)
{
    IssuedMint m;
    m.tokenID = token;
    m.nUnits = nUnits;
    CMutableTransaction mtx = TokenTx(ISSUED_OP_MINT, 1, 1);
    mtx.vIssuedOut = {Out(0, token, nUnits)};
    mtx.vchIssuedPayload = Enc(m);
    BOOST_REQUIRE(signer.Sign(IssuedSigHash(CTransaction(mtx)), m.vchIssuerSig));
    mtx.vchIssuedPayload = Enc(m);
    return mtx;
}

static CMutableTransaction FreezeTx(uint8_t nOp, const uint256& token, const CKey& freezer, const COutPoint& o, uint64_t nFrozen)
{
    IssuedFreeze f;
    f.tokenID = token;
    f.vOutpoint = {o};
    f.vFrozen = {nFrozen};
    CMutableTransaction mtx = TokenTx(nOp, 1, 1);
    mtx.vchIssuedPayload = Enc(f);
    BOOST_REQUIRE(freezer.Sign(IssuedSigHash(CTransaction(mtx)), f.vchFreezeSig));
    mtx.vchIssuedPayload = Enc(f);
    return mtx;
}

BOOST_AUTO_TEST_CASE(gu2_key_rotation)
{
    CUnitsView units(nullptr);
    CKey issuer, issuer2, freezer, freezer2;
    issuer.MakeNewKey(true);
    issuer2.MakeNewKey(true);
    freezer.MakeNewKey(true);
    freezer2.MakeNewKey(true);
    const int nBefore = Params().GetConsensus().nNativeTokenHeight;
    const uint256 token = CreateToken(units, issuer, &freezer);    // made before the switch (CREATE)
    const uint256 plain = CreateToken(units, issuer, nullptr);
    CCoinsView base;
    CCoinsViewCache view(&base);
    CIssuedToken rec;

    // Shape.
    CMutableTransaction r = RotateIssuerTx(token, issuer, issuer2);
    BOOST_CHECK_EQUAL(ShapeReason(r), "");
    BOOST_CHECK_EQUAL(ShapeReason(RotateFreezeTx(token, issuer, freezer, nullptr)), "");   // a removal
    IssuedRotateIssuer bad;
    bad.tokenID = token;
    bad.vchNewKey.assign(33, 4);   // not a compressed key
    CMutableTransaction rb = TokenTx(ISSUED_OP_ROTATE_ISSUER, 1, 1);
    rb.vchIssuedPayload = Enc(bad);
    BOOST_CHECK_EQUAL(ShapeReason(rb), "bad-issued-rotate-key");
    bad.vchNewKey.clear();   // the issuer key can't be removed
    rb.vchIssuedPayload = Enc(bad);
    BOOST_CHECK_EQUAL(ShapeReason(rb), "bad-issued-rotate-key");
    bad.tokenID.SetNull();
    rb.vchIssuedPayload = Enc(bad);
    BOOST_CHECK_EQUAL(ShapeReason(rb), "bad-issued-rotate-token");
    CMutableTransaction ra = r;
    ra.vIssuedOut = {Out(0, token, 10)};
    BOOST_CHECK_EQUAL(ShapeReason(ra), "bad-issued-annex-op");

    // Both rotations take the issuer's slot: the same key as a MINT or FREEZE of the token.
    std::vector<uint256> vRot, vRotF, vMint;
    TokenSlotKeys(CTransaction(r), vRot);
    TokenSlotKeys(CTransaction(RotateFreezeTx(token, issuer, freezer, &freezer2)), vRotF);
    TokenSlotKeys(CTransaction(MintTx(token, issuer, 10)), vMint);
    BOOST_REQUIRE_EQUAL(vRot.size(), 1u);
    BOOST_CHECK(vRot == vMint);
    BOOST_CHECK(vRotF == vMint);

    // Before the switch: refused.
    BOOST_CHECK_EQUAL(ConnectReason(r, view, units), "bad-issued-op-not-yet");
    UpdateNativeTokenHeight(0);

    // ROTATE_ISSUER: the current key signs; the new key signs from then on, the old one no longer.
    BOOST_CHECK_EQUAL(ConnectReason(RotateIssuerTx(token, issuer2, issuer2), view, units), "bad-issued-rotate-sig");
    BOOST_CHECK_EQUAL(ConnectReason(RotateIssuerTx(token, issuer, issuer), view, units), "bad-issued-rotate-same");
    BOOST_CHECK_EQUAL(ConnectReason(RotateIssuerTx(uint256S("99"), issuer, issuer2), view, units), "bad-issued-rotate-token");
    {   // a 33-byte key off the curve could never sign, so the token would have no issuer key: refused at shape
        IssuedRotateIssuer off;
        off.tokenID = token;
        off.vchNewKey.assign(33, 2);
        for (int b = 1; CPubKey(off.vchNewKey).IsFullyValid() && b < 256; b++)
            std::fill(off.vchNewKey.begin() + 1, off.vchNewKey.end(), (unsigned char)b);
        BOOST_REQUIRE(!CPubKey(off.vchNewKey).IsFullyValid());
        CMutableTransaction ro = TokenTx(ISSUED_OP_ROTATE_ISSUER, 1, 1);
        ro.vchIssuedPayload = Enc(off);
        BOOST_REQUIRE(issuer.Sign(IssuedSigHash(CTransaction(ro)), off.vchIssuerSig));
        ro.vchIssuedPayload = Enc(off);
        BOOST_CHECK_EQUAL(ShapeReason(ro), "bad-issued-rotate-key");
    }
    BOOST_REQUIRE(units.Get(IssuedTokenKey(token), rec));
    BOOST_CHECK_EQUAL(rec.nIssuerKeyHeight, 10);   // the creation height (design 12-23: when each key last changed)
    BOOST_CHECK_EQUAL(rec.nFreezeKeyHeight, 10);
    BOOST_CHECK_EQUAL(ConnectReason(r, view, units, 12), "");
    BOOST_REQUIRE(units.Get(IssuedTokenKey(token), rec));
    BOOST_CHECK(rec.vchIssuerKey == ToByteVector(issuer2.GetPubKey()));
    BOOST_CHECK(rec.vchFreezeKey == ToByteVector(freezer.GetPubKey()));   // untouched
    BOOST_CHECK_EQUAL(rec.nIssuerKeyHeight, 12);
    BOOST_CHECK_EQUAL(rec.nFreezeKeyHeight, 10);
    BOOST_CHECK_EQUAL(ConnectReason(MintTx(token, issuer, 10), view, units), "bad-issued-mint-sig");
    BOOST_CHECK_EQUAL(ConnectReason(MintTx(token, issuer2, 10), view, units), "");

    // ROTATE_FREEZE: both current keys sign.
    IssuedRotateFreeze half;
    half.tokenID = token;
    half.vchNewKey = ToByteVector(freezer2.GetPubKey());
    CMutableTransaction rh = TokenTx(ISSUED_OP_ROTATE_FREEZE, 1, 1);
    rh.vchIssuedPayload = Enc(half);
    BOOST_REQUIRE(issuer2.Sign(IssuedSigHash(CTransaction(rh)), half.vchIssuerSig));
    BOOST_REQUIRE(issuer2.Sign(IssuedSigHash(CTransaction(rh)), half.vchFreezeSig));   // not the freeze key
    BOOST_REQUIRE(freezer2.Sign(IssuedSigHash(CTransaction(rh)), half.vchNewKeySig));
    rh.vchIssuedPayload = Enc(half);
    BOOST_CHECK_EQUAL(ConnectReason(rh, view, units), "bad-issued-rotate-freeze-sig");
    BOOST_CHECK_EQUAL(ConnectReason(RotateFreezeTx(token, issuer, freezer, &freezer2), view, units), "bad-issued-rotate-sig");   // the old issuer key
    BOOST_CHECK_EQUAL(ConnectReason(RotateFreezeTx(token, issuer2, freezer, &freezer), view, units), "bad-issued-rotate-same");
    BOOST_CHECK_EQUAL(ConnectReason(RotateFreezeTx(token, issuer2, freezer, &freezer2), view, units, 13), "");
    BOOST_REQUIRE(units.Get(IssuedTokenKey(token), rec));
    BOOST_CHECK_EQUAL(rec.nIssuerKeyHeight, 12);
    BOOST_CHECK_EQUAL(rec.nFreezeKeyHeight, 13);
    BOOST_REQUIRE(units.Get(IssuedTokenKey(token), rec));
    BOOST_CHECK(rec.vchFreezeKey == ToByteVector(freezer2.GetPubKey()));

    // FREEZE with the new key keeps the token's frozen total; a removal is refused while any unit is frozen.
    const COutPoint held(uint256S("61"), 0);
    view.AddCoin(held, IssuedCoin(token, 100), false);
    BOOST_CHECK_EQUAL(ConnectReason(FreezeTx(ISSUED_OP_FREEZE, token, freezer, held, 40), view, units), "bad-issued-freeze-sig");
    BOOST_CHECK_EQUAL(ConnectReason(FreezeTx(ISSUED_OP_FREEZE, token, freezer2, held, 40), view, units), "");
    BOOST_REQUIRE(units.Get(IssuedTokenKey(token), rec));
    BOOST_CHECK_EQUAL(rec.nFrozenUnits, 40u);
    BOOST_CHECK_EQUAL(ConnectReason(FreezeTx(ISSUED_OP_FREEZE, token, freezer2, held, 70), view, units), "");
    BOOST_REQUIRE(units.Get(IssuedTokenKey(token), rec));
    BOOST_CHECK_EQUAL(rec.nFrozenUnits, 70u);
    BOOST_CHECK_EQUAL(ConnectReason(RotateFreezeTx(token, issuer2, freezer2, nullptr), view, units), "bad-issued-rotate-frozen");
    BOOST_CHECK_EQUAL(ConnectReason(FreezeTx(ISSUED_OP_UNFREEZE, token, freezer2, held, 30), view, units), "");
    BOOST_REQUIRE(units.Get(IssuedTokenKey(token), rec));
    BOOST_CHECK_EQUAL(rec.nFrozenUnits, 30u);
    // The total follows the units through a spend (frozen units go on, frozen).
    CMutableTransaction t = TokenTx(ISSUED_OP_TRANSFER, 1, 2);
    t.vin[0].prevout = held;
    t.vIssuedOut = {Out(0, token, 70, 0), Out(1, token, 30, 30)};
    BOOST_CHECK_EQUAL(ConnectReason(t, view, units), "");
    BOOST_REQUIRE(units.Get(IssuedTokenKey(token), rec));
    BOOST_CHECK_EQUAL(rec.nFrozenUnits, 30u);
    const COutPoint moved(uint256S("62"), 1);
    view.AddCoin(moved, IssuedCoin(token, 30, 30), false);   // the transfer's frozen output, confirmed
    BOOST_CHECK_EQUAL(ConnectReason(FreezeTx(ISSUED_OP_UNFREEZE, token, freezer2, moved, 0), view, units), "");
    BOOST_REQUIRE(units.Get(IssuedTokenKey(token), rec));
    BOOST_CHECK_EQUAL(rec.nFrozenUnits, 0u);

    // Nothing frozen: the removal goes through; after it no freeze key can come back, nor on a token that never had one.
    BOOST_CHECK_EQUAL(ConnectReason(RotateFreezeTx(token, issuer2, freezer2, nullptr), view, units), "");
    BOOST_REQUIRE(units.Get(IssuedTokenKey(token), rec));
    BOOST_CHECK(rec.vchFreezeKey.empty());
    BOOST_CHECK_EQUAL(ConnectReason(RotateFreezeTx(token, issuer2, freezer2, &freezer), view, units), "bad-issued-rotate-no-freeze-key");
    BOOST_CHECK_EQUAL(ConnectReason(RotateFreezeTx(plain, issuer, freezer, &freezer), view, units), "bad-issued-rotate-no-freeze-key");
    BOOST_CHECK_EQUAL(ConnectReason(FreezeTx(ISSUED_OP_FREEZE, token, freezer2, moved, 10), view, units), "bad-issued-freeze-no-key");

    // A pool's LP shares have no keys.
    CIssuedToken lp;
    lp.tokenID = LpTokenID(plain);
    lp.nKind = ISSUED_KIND_POOL_LP;
    lp.strTicker = "LP";
    units.Put(IssuedTokenKey(lp.tokenID), lp);
    BOOST_CHECK_EQUAL(ConnectReason(RotateIssuerTx(lp.tokenID, issuer, issuer2), view, units), "bad-issued-rotate-lp");

    UpdateNativeTokenHeight(nBefore);
}

// D-2026-12-24-1: a newly named issuer or freeze key signs too, from the gold and USD switch: CREATE_V2's freeze key (when
// named), ROTATE_ISSUER's and ROTATE_FREEZE's new key (not a removal). Every signature is out of IssuedSigHash and the
// new key is in it, so the keys sign the same hash apart. Missing or stray signature bytes fail the shape; a signature by
// another key fails at connect; a format-7 payload (no field) fails to decode.
BOOST_AUTO_TEST_CASE(gu_keysig_new_key_signs)
{
    CUnitsView units(nullptr);
    CKey issuer, issuer2, freezer, freezer2, stranger;
    for (CKey* k : {&issuer, &issuer2, &freezer, &freezer2, &stranger})
        k->MakeNewKey(true);
    const int nBefore = Params().GetConsensus().nNativeTokenHeight;
    const uint256 token = CreateToken(units, issuer, &freezer);   // made before the switch (CREATE, v1)
    CCoinsView base;
    CCoinsViewCache view(&base);
    CIssuedToken rec;

    // Shape: ROTATE_ISSUER needs the new key's signature (1-72 bytes).
    {
        IssuedRotateIssuer r;
        r.tokenID = token;
        r.vchNewKey = ToByteVector(issuer2.GetPubKey());
        r.vchIssuerSig.assign(70, 0x30);
        CMutableTransaction m = TokenTx(ISSUED_OP_ROTATE_ISSUER, 1, 1);
        m.vchIssuedPayload = Enc(r);
        BOOST_CHECK_EQUAL(ShapeReason(m), "bad-issued-rotate-new-sig");   // missing
        r.vchNewKeySig.assign(73, 0x30);
        m.vchIssuedPayload = Enc(r);
        BOOST_CHECK_EQUAL(ShapeReason(m), "bad-issued-rotate-new-sig");   // over 72 bytes
        r.vchNewKeySig.assign(72, 0x30);
        m.vchIssuedPayload = Enc(r);
        BOOST_CHECK_EQUAL(ShapeReason(m), "");
        // Format 7 (no field): the payload doesn't decode.
        CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
        ss << r.tokenID << r.vchNewKey << r.vchIssuerSig;
        m.vchIssuedPayload.assign(ss.begin(), ss.end());
        BOOST_CHECK_EQUAL(ShapeReason(m), "bad-issued-rotate-payload");
    }
    // Shape: ROTATE_FREEZE needs it with a new key, and has none on a removal.
    {
        IssuedRotateFreeze r;
        r.tokenID = token;
        r.vchNewKey = ToByteVector(freezer2.GetPubKey());
        r.vchIssuerSig.assign(70, 0x30);
        r.vchFreezeSig.assign(70, 0x30);
        CMutableTransaction m = TokenTx(ISSUED_OP_ROTATE_FREEZE, 1, 1);
        m.vchIssuedPayload = Enc(r);
        BOOST_CHECK_EQUAL(ShapeReason(m), "bad-issued-rotate-new-sig");   // a new key, no signature
        r.vchNewKey.clear();
        r.vchNewKeySig.assign(70, 0x30);
        m.vchIssuedPayload = Enc(r);
        BOOST_CHECK_EQUAL(ShapeReason(m), "bad-issued-rotate-new-sig");   // a removal with stray signature bytes
        r.vchNewKeySig.clear();
        m.vchIssuedPayload = Enc(r);
        BOOST_CHECK_EQUAL(ShapeReason(m), "");                            // a removal
        CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
        ss << r.tokenID << r.vchNewKey << r.vchIssuerSig << r.vchFreezeSig;   // format 7
        m.vchIssuedPayload.assign(ss.begin(), ss.end());
        BOOST_CHECK_EQUAL(ShapeReason(m), "bad-issued-rotate-payload");
    }
    // Shape: CREATE_V2's freeze-key signature exactly when a freeze key is named.
    {
        IssuedCreateV2 c = MakeCreateV2(issuer, ISSUED_KIND_GOLD_MG);
        BOOST_CHECK_EQUAL(ShapeReason(SignedCreateV2(issuer, c)), "");    // no freeze key, no signature
        c.vchFreezeKeySig.assign(70, 0x30);
        CMutableTransaction m = TokenTx(ISSUED_OP_CREATE_V2, 1, 1);
        m.vchIssuedPayload = Enc(c);
        BOOST_CHECK_EQUAL(ShapeReason(m), "bad-issued-create-freeze-sig");   // stray signature bytes
        c = MakeCreateV2(issuer, ISSUED_KIND_GOLD_MG);
        c.vchFreezeKey = ToByteVector(freezer.GetPubKey());
        BOOST_CHECK_EQUAL(ShapeReason(SignedCreateV2(issuer, c)), "bad-issued-create-freeze-sig");   // named, unsigned
        c.vchIssuerSig.clear();
        BOOST_CHECK_EQUAL(ShapeReason(SignedCreateV2(issuer, c, &freezer)), "");
        // Format 7 ended at vchIssuerSig: a payload without the new field (its 1-byte empty length dropped) fails.
        IssuedCreateV2 c7 = MakeCreateV2(issuer, ISSUED_KIND_GOLD_MG);
        c7.vchIssuerSig.assign(70, 0x30);
        std::vector<unsigned char> v = Enc(c7);
        BOOST_REQUIRE_EQUAL(v.back(), 0x00);
        v.pop_back();
        CMutableTransaction m7 = TokenTx(ISSUED_OP_CREATE_V2, 1, 1);
        m7.vchIssuedPayload = v;
        BOOST_CHECK_EQUAL(ShapeReason(m7), "bad-issued-create-payload");
    }

    // The hash: every signature field is out of it, the new key in it.
    {
        CMutableTransaction a = RotateIssuerTx(token, issuer, issuer2);
        IssuedRotateIssuer r;
        BOOST_REQUIRE(DecodeIssuedPayload(a.vchIssuedPayload, r));
        const uint256 h = IssuedSigHash(CTransaction(a));
        r.vchNewKeySig.assign(70, 0x30);
        a.vchIssuedPayload = Enc(r);
        BOOST_CHECK(IssuedSigHash(CTransaction(a)) == h);
        r.vchNewKey = ToByteVector(freezer2.GetPubKey());
        a.vchIssuedPayload = Enc(r);
        BOOST_CHECK(IssuedSigHash(CTransaction(a)) != h);
        IssuedCreateV2 c = MakeCreateV2(issuer, ISSUED_KIND_GOLD_MG);
        c.vchFreezeKey = ToByteVector(freezer.GetPubKey());
        CMutableTransaction cm = SignedCreateV2(issuer, c, &freezer);
        const uint256 hc = IssuedSigHash(CTransaction(cm));
        c.vchFreezeKeySig.assign(70, 0x30);
        cm.vchIssuedPayload = Enc(c);
        BOOST_CHECK(IssuedSigHash(CTransaction(cm)) == hc);
    }

    // Before the switch the ops are refused as before.
    BOOST_CHECK_EQUAL(ConnectReason(RotateIssuerTx(token, issuer, issuer2), view, units), "bad-issued-op-not-yet");
    UpdateNativeTokenHeight(0);

    // ROTATE_ISSUER: a signature by another key fails; the new key's own passes. The token, made by v1 CREATE before
    // the switch, rotates from the switch only with the new key's signature.
    BOOST_CHECK_EQUAL(ConnectReason(RotateIssuerTx(token, issuer, issuer2, &stranger), view, units), "bad-issued-rotate-new-sig");
    BOOST_CHECK_EQUAL(ConnectReason(RotateIssuerTx(token, issuer, issuer2, &issuer), view, units), "bad-issued-rotate-new-sig");
    BOOST_REQUIRE(units.Get(IssuedTokenKey(token), rec));
    BOOST_CHECK(rec.vchIssuerKey == ToByteVector(issuer.GetPubKey()));   // refused: nothing written
    BOOST_CHECK_EQUAL(ConnectReason(RotateIssuerTx(token, issuer, issuer), view, units), "bad-issued-rotate-same");
    BOOST_CHECK_EQUAL(ConnectReason(RotateIssuerTx(token, issuer, issuer2), view, units, 12), "");
    BOOST_REQUIRE(units.Get(IssuedTokenKey(token), rec));
    BOOST_CHECK(rec.vchIssuerKey == ToByteVector(issuer2.GetPubKey()));

    // ROTATE_FREEZE: likewise for a new freeze key; a removal needs no third signature.
    BOOST_CHECK_EQUAL(ConnectReason(RotateFreezeTx(token, issuer2, freezer, &freezer2, &stranger), view, units), "bad-issued-rotate-new-sig");
    BOOST_CHECK_EQUAL(ConnectReason(RotateFreezeTx(token, issuer2, freezer, &freezer2, &freezer), view, units), "bad-issued-rotate-new-sig");
    BOOST_REQUIRE(units.Get(IssuedTokenKey(token), rec));
    BOOST_CHECK(rec.vchFreezeKey == ToByteVector(freezer.GetPubKey()));
    BOOST_CHECK_EQUAL(ConnectReason(RotateFreezeTx(token, issuer2, freezer, &freezer2), view, units, 13), "");
    BOOST_REQUIRE(units.Get(IssuedTokenKey(token), rec));
    BOOST_CHECK(rec.vchFreezeKey == ToByteVector(freezer2.GetPubKey()));
    BOOST_CHECK_EQUAL(ConnectReason(RotateFreezeTx(token, issuer2, freezer2, nullptr), view, units, 14), "");
    BOOST_REQUIRE(units.Get(IssuedTokenKey(token), rec));
    BOOST_CHECK(rec.vchFreezeKey.empty());

    // CREATE_V2: a named freeze key's signature by another key fails; its own passes; none is needed without one.
    {
        IssuedCreateV2 c = MakeCreateV2(issuer, ISSUED_KIND_GOLD_MG);
        c.vchFreezeKey = ToByteVector(freezer.GetPubKey());
        CMutableTransaction bad = SignedCreateV2(issuer, c, &stranger);
        Inputs inBad(bad, {});
        BOOST_CHECK_EQUAL(ConnectReason(bad, inBad.view, units), "bad-issued-create-freeze-sig");
        BOOST_CHECK(!units.Have(IssuedTokenKey(CTransaction(bad).GetHash())));
        c.vchIssuerSig.clear();
        c.vchFreezeKeySig.clear();
        CMutableTransaction good = SignedCreateV2(issuer, c, &freezer);
        Inputs inGood(good, {});
        BOOST_CHECK_EQUAL(ConnectReason(good, inGood.view, units), "");
        BOOST_REQUIRE(units.Get(IssuedTokenKey(CTransaction(good).GetHash()), rec));
        BOOST_CHECK(rec.vchFreezeKey == ToByteVector(freezer.GetPubKey()));
        IssuedCreateV2 n = MakeCreateV2(issuer, ISSUED_KIND_USD_CENTS);
        CMutableTransaction none = SignedCreateV2(issuer, n);
        Inputs inNone(none, {});
        BOOST_CHECK_EQUAL(ConnectReason(none, inNone.view, units), "");
    }

    UpdateNativeTokenHeight(nBefore);
}

// TK2-2 (family refactor OP-3, optable.md 3.1d): from the family rules' switch a pool op's token custody (vout[0])
// carries exactly ISSUED_COIN_VALUE. A CREATE with a 546-sat custody connects below the switch and is refused from it,
// 100 in a block and 0 on the mempool's paths; a SWAP on a pool whose carrier was funded at 5000 sats before the switch
// may take it back to 1000 from the switch, never to 546 and never leave it at 5000; an ADD at 546 is valid below the
// switch and refused at it. REMOVE shares ADD's and SWAP's branch.
BOOST_AUTO_TEST_CASE(op3_tk2_2_pool_custody_carries_the_coin_value_from_the_switch)
{
    UpdateLaterRuleTimes(Params().GetConsensus().nNotePoolTime, 0);   // dollar pools open, as the pool test does
    CUnitsView units(nullptr);
    CKey issuer;
    issuer.MakeNewKey(true);
    const uint256 token = CreateToken(units, issuer, nullptr);
    CIssuedToken rec;
    BOOST_REQUIRE(units.Get(IssuedTokenKey(token), rec));
    rec.nSupply = 1000000;
    units.Put(IssuedTokenKey(token), rec);
    uint64_t nLpOut = 0, nLpSupply = 0;
    BOOST_REQUIRE(PoolLpMintInitial(600000, 66000000, nLpOut, nLpSupply));
    IssuedPoolCreate pc;
    pc.tokenID = token;
    pc.nFeeBps = 30;
    pc.nInitUnits = 600000;
    pc.nInitSats = 66000000;
    pc.nLpOut = nLpOut;
    const auto create = [&](CAmount nCustody) {
        CMutableTransaction c = TokenTx(ISSUED_OP_POOL_CREATE, 2, 4);
        c.vout[0] = CTxOut(nCustody, TokenPoolScript(token));
        c.vout[1] = CTxOut(66000000, TokenPoolScript(token));
        c.vIssuedOut = {Out(0, token, 600000), Out(2, LpTokenID(token), nLpOut), Out(3, token, 400000)};
        c.vchIssuedPayload = Enc(pc);
        return c;
    };
    const Coin plain(CTxOut(COIN, CScript() << OP_TRUE), 5, false, false, false, uint256());
    const int nSwitch = 30;
    FamilyRuleScope sw(nSwitch);
    {
        const CMutableTransaction c = create(546);
        BOOST_CHECK_EQUAL(ShapeReason(c), "");
        Inputs in(c, {IssuedCoin(token, 1000000), plain});
        CUnitsView u(units);
        BOOST_CHECK_EQUAL(ConnectReason(c, in.view, u, nSwitch - 1), "");
        for (const bool fMempool : {false, true}) {
            CUnitsView u2(units);
            const auto v = ConnectVerdict(c, in.view, u2, nSwitch, fMempool);
            BOOST_CHECK_EQUAL(v.first, "bad-issued-pool-custody-value");
            BOOST_CHECK_EQUAL(v.second, fMempool ? 0 : 100);
        }
        CUnitsView u3(units);
        Inputs in1000(create(ISSUED_COIN_VALUE), {IssuedCoin(token, 1000000), plain});
        BOOST_CHECK_EQUAL(ConnectReason(create(ISSUED_COIN_VALUE), in1000.view, u3, nSwitch), "");
    }
    // A pool created below the switch with its carrier at 5000 sats.
    const CMutableTransaction c5 = create(5000);
    Inputs inC(c5, {IssuedCoin(token, 1000000), plain});
    BOOST_REQUIRE_EQUAL(ConnectReason(c5, inC.view, units, nSwitch - 2), "");
    const uint256 txCreate = CTransaction(c5).GetHash();
    Coin custodyToken = IssuedCoin(token, 600000);
    custodyToken.out = CTxOut(5000, TokenPoolScript(token));
    custodyToken.SetCustody();
    Coin custodySats(CTxOut(66000000, TokenPoolScript(token)), 20, false, false, false, uint256());
    custodySats.SetCustody();
    uint64_t nOut = 0;
    BOOST_REQUIRE(PoolSwapOut(10000, 600000, 66000000, 30, nOut));
    IssuedPoolSwap swp;
    swp.tokenID = token;
    swp.fSellTokens = 1;
    swp.nAmountIn = 10000;
    swp.nAmountOut = nOut;
    const auto swap = [&](CAmount nCustody) {
        CMutableTransaction s = TokenTx(ISSUED_OP_POOL_SWAP, 3, 2);
        s.vin[0].prevout = COutPoint(txCreate, 0);
        s.vin[1].prevout = COutPoint(txCreate, 1);
        s.vout[0] = CTxOut(nCustody, TokenPoolScript(token));
        s.vout[1] = CTxOut(66000000 - (CAmount)nOut, TokenPoolScript(token));
        s.vIssuedOut = {Out(0, token, 610000)};
        s.vchIssuedPayload = Enc(swp);
        return s;
    };
    const auto run = [&](CAmount nCustody, int nHeight) {
        const CMutableTransaction s = swap(nCustody);
        Inputs in(s, {custodyToken, custodySats, IssuedCoin(token, 10000)});
        CUnitsView u(units);
        return ConnectReason(s, in.view, u, nHeight);
    };
    BOOST_CHECK_EQUAL(run(546, nSwitch - 1), "");
    BOOST_CHECK_EQUAL(run(5000, nSwitch - 1), "");
    BOOST_CHECK_EQUAL(run(ISSUED_COIN_VALUE, nSwitch), "");
    BOOST_CHECK_EQUAL(run(546, nSwitch), "bad-issued-pool-custody-value");
    BOOST_CHECK_EQUAL(run(5000, nSwitch), "bad-issued-pool-custody-value");
    // An ADD of 6,000 mg and 660,000 sats to the same pool, its custody at 546 sats: valid below the switch, refused at it.
    uint64_t nLpAdd = 0;
    BOOST_REQUIRE(PoolLpMintProportional(6000, 660000, 600000, 66000000, nLpSupply, nLpAdd));
    IssuedPoolAdd add;
    add.tokenID = token;
    add.nPriorLpSupply = nLpSupply;
    add.nAddUnits = 6000;
    add.nAddSats = 660000;
    add.nLpMinted = nLpAdd;
    const auto runAdd = [&](CAmount nCustody, int nHeight) {
        CMutableTransaction a = TokenTx(ISSUED_OP_POOL_ADD, 4, 3);
        a.vin[0].prevout = COutPoint(txCreate, 0);
        a.vin[1].prevout = COutPoint(txCreate, 1);
        a.vout[0] = CTxOut(nCustody, TokenPoolScript(token));
        a.vout[1] = CTxOut(66000000 + 660000, TokenPoolScript(token));
        a.vIssuedOut = {Out(0, token, 606000), Out(2, LpTokenID(token), nLpAdd)};
        a.vchIssuedPayload = Enc(add);
        BOOST_CHECK_EQUAL(ShapeReason(a), "");
        Inputs in(a, {custodyToken, custodySats, IssuedCoin(token, 6000), plain});
        CUnitsView u(units);
        return ConnectVerdict(a, in.view, u, nHeight, false);
    };
    BOOST_CHECK(runAdd(546, nSwitch - 1) == std::make_pair(std::string(), 0));
    BOOST_CHECK(runAdd(ISSUED_COIN_VALUE, nSwitch) == std::make_pair(std::string(), 0));
    BOOST_CHECK(runAdd(546, nSwitch) == std::make_pair(std::string("bad-issued-pool-custody-value"), 100));
    UpdateLaterRuleTimes(Params().GetConsensus().nNotePoolTime, Consensus::LATER_RULE_NEVER);
}

BOOST_AUTO_TEST_SUITE_END()
