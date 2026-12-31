// Copyright (c) 2026 The FreeBank developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// testing (GU-1, D-2026-12-23-3 and -4): gold and USD on FreeBank, pieces 1-5, tested from the design, not from the
// code or freebankd's own tests. The rules come from gateway docs/design/units/NATIVE_GOLD_USD_DESIGN.md (draft 4, the
// signed rule, at gateway e551184; "draft 4 X" names its rule letter, "section N" its numbered sections, "P1-a" etc.
// design's 12-23 answers to security's piece ratings) and freebankd's refusal list (12-23). Each case cites the rule it checks. A case marked "DISAGREES WITH CODE" keeps the design's rule where the
// code reads it differently: design and freebankd settle it; testing doesn't change the assertion to match the code.
// Malformed input is built from bytes where the point is the bytes.

#include <consensus_ops.h>   // RULE-A S6's stage counts
#include <issued.h>
#include <house.h>
#include <houserate.h>
#include <pool.h>

#include <chainparams.h>
#include <coins.h>
#include <consensus/validation.h>
#include <key.h>
#include <primitives/transaction.h>
#include <streams.h>
#include <test/sidedb_test_access.h>
#include <test/test_bitcoin.h>
#include <tinyformat.h>
#include <units.h>
#include <validation.h>   // NativeTokensOn, TokenSlotKeys
#include <validation_credit.h>   // VerifyReserveProofs (piece 5)
#include <script/standard.h>
#include <version.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <functional>
#include <map>
#include <tuple>

/** A chain clock at time t, monotone and active alike (no stall): the clock the charter rules take. */
static CChainClock CharterClock(int64_t t)
{
    CChainClock c;
    c.nMonoTime = t;
    c.nActiveTime = t;
    return c;
}

namespace {

template <typename T>
std::vector<unsigned char> GuEnc(const T& x)
{
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << x;
    return std::vector<unsigned char>(ss.begin(), ss.end());
}

CMutableTransaction GuTokenTx(uint8_t nOp, size_t nIn = 1, size_t nOut = 1)
{
    CMutableTransaction mtx;
    mtx.nVersion = TRANSACTION_TOKEN_VERSION;
    mtx.nIssuedOp = nOp;
    for (size_t i = 0; i < nIn; i++)
        mtx.vin.emplace_back(COutPoint(uint256S(strprintf("6775%02x", (int)i + 1)), 0));
    for (size_t i = 0; i < nOut; i++)
        mtx.vout.emplace_back(ISSUED_COIN_VALUE, CScript() << OP_TRUE);
    return mtx;
}

std::string GuShape(const CMutableTransaction& mtx)
{
    std::string strReason;
    CheckIssuedShape(CTransaction(mtx), strReason);
    return strReason;
}

std::string GuConnect(const CMutableTransaction& mtx, const CCoinsViewCache& view, CUnitsView& units, int nHeight)
{
    CValidationState state;
    if (ConnectIssuedTx(CTransaction(mtx), view, units, nHeight, state, OpPath::BLOCK))
        return "";
    return state.GetRejectReason().empty() ? std::string("(refused)") : state.GetRejectReason();
}

Coin GuCoin(const uint256& token, uint64_t nUnits, uint64_t nFrozen = 0)
{
    Coin c(CTxOut(ISSUED_COIN_VALUE, CScript() << OP_TRUE), 5, false, false, false, uint256());
    c.SetIssued(token, nUnits, nFrozen);
    return c;
}

CIssuedOut GuOut(uint32_t n, const uint256& token, uint64_t nUnits, uint64_t nFrozen = 0)
{
    CIssuedOut o;
    o.nOut = n;
    o.tokenID = token;
    o.nUnits = nUnits;
    o.nFrozen = nFrozen;
    return o;
}

/** The gold and USD switch at nHeight for the scope, restored after (-nativetokenheight on regtest). */
struct GuSwitch {
    const int nBefore;
    explicit GuSwitch(int nHeight) : nBefore(Params().GetConsensus().nNativeTokenHeight) { UpdateNativeTokenHeight(nHeight); }
    ~GuSwitch() { UpdateNativeTokenHeight(nBefore); }
};

/** The freeze keys GuCreate named, by public key, so GuSigned can sign with them (D-2026-12-24-1: a named freeze key
 *  signs the creation too). */
std::map<std::vector<unsigned char>, CKey>& GuFreezeSigners()
{
    static std::map<std::vector<unsigned char>, CKey> m;
    return m;
}

/** A valid CREATE_V2 of each kind (section 1): gold (mg) and USD (cents) with the unit their kind fixes; general with a
 *  unit name and decimals; off-FreeBank backing; both burn forms; the kind's lowest burn minimum. A freeze key, when
 *  named, gets a placeholder signature of the right size (the shape checks size only); GuSigned replaces it. */
IssuedCreateV2 GuCreate(const CKey& issuer, uint8_t nKind, const CKey* pFreeze = nullptr)
{
    IssuedCreateV2 c;
    c.nKind = nKind;
    c.strTicker = nKind == ISSUED_KIND_GOLD_MG ? "GOLDT" : nKind == ISSUED_KIND_USD_CENTS ? "USDT" : "SILVT";
    if (nKind == ISSUED_KIND_GENERAL) {
        c.strUnitName = "troy oz";
        c.nDecimals = 0;
    }
    c.vchIssuerKey = ToByteVector(issuer.GetPubKey());
    if (pFreeze) {
        c.vchFreezeKey = ToByteVector(pFreeze->GetPubKey());
        c.vchFreezeKeySig.assign(70, 0x30);
        GuFreezeSigners()[c.vchFreezeKey] = *pFreeze;
    }
    c.nBackingForm = ISSUED_BACKING_OFFCHAIN;
    c.strBackingStatement = "Vault 3, Zurich; held by Example Custody AG";
    c.nBurnForms = ISSUED_BURN_FORMS_ALL;
    c.nBurnMinUnits = nKind == ISSUED_KIND_USD_CENTS ? 1000 : nKind == ISSUED_KIND_GOLD_MG ? 100 : 1;
    c.strUpstream = "example-custody";
    return c;
}

CMutableTransaction GuSigned(const CKey& issuer, IssuedCreateV2 c)
{
    CMutableTransaction mtx = GuTokenTx(ISSUED_OP_CREATE_V2);
    c.vchIssuerSig.clear();
    mtx.vchIssuedPayload = GuEnc(c);
    const uint256 hash = IssuedSigHash(CTransaction(mtx));   // every signature is out of it
    BOOST_REQUIRE(issuer.Sign(hash, c.vchIssuerSig));
    if (!c.vchFreezeKey.empty()) {
        const auto it = GuFreezeSigners().find(c.vchFreezeKey);
        BOOST_REQUIRE(it != GuFreezeSigners().end());
        BOOST_REQUIRE(it->second.Sign(hash, c.vchFreezeKeySig));
    }
    mtx.vchIssuedPayload = GuEnc(c);
    return mtx;
}

std::string GuCreateShape(const IssuedCreateV2& c)
{
    CMutableTransaction mtx = GuTokenTx(ISSUED_OP_CREATE_V2);
    mtx.vchIssuedPayload = GuEnc(c);
    return GuShape(mtx);
}

CMutableTransaction GuBurnV2(const uint256& token, uint64_t nUnits, uint8_t nForm, const std::vector<unsigned char>& vchDest)
{
    IssuedBurnV2 b;
    b.tokenID = token;
    b.nUnits = nUnits;
    b.nForm = nForm;
    b.vchDest = vchDest;
    CMutableTransaction mtx = GuTokenTx(ISSUED_OP_BURN_V2);
    mtx.vchIssuedPayload = GuEnc(b);
    return mtx;
}

CMutableTransaction GuMint(const uint256& token, const CKey& signer, uint64_t nUnits)
{
    IssuedMint m;
    m.tokenID = token;
    m.nUnits = nUnits;
    CMutableTransaction mtx = GuTokenTx(ISSUED_OP_MINT);
    mtx.vIssuedOut = {GuOut(0, token, nUnits)};
    mtx.vchIssuedPayload = GuEnc(m);
    BOOST_REQUIRE(signer.Sign(IssuedSigHash(CTransaction(mtx)), m.vchIssuerSig));
    mtx.vchIssuedPayload = GuEnc(m);
    return mtx;
}

CMutableTransaction GuRotateIssuer(const uint256& token, const CKey& signer, const CKey& newKey)
{
    IssuedRotateIssuer r;
    r.tokenID = token;
    r.vchNewKey = ToByteVector(newKey.GetPubKey());
    CMutableTransaction mtx = GuTokenTx(ISSUED_OP_ROTATE_ISSUER);
    mtx.vchIssuedPayload = GuEnc(r);
    const uint256 hash = IssuedSigHash(CTransaction(mtx));
    BOOST_REQUIRE(signer.Sign(hash, r.vchIssuerSig));
    BOOST_REQUIRE(newKey.Sign(hash, r.vchNewKeySig));   // D-2026-12-24-1: the new key signs too
    mtx.vchIssuedPayload = GuEnc(r);
    return mtx;
}

/** ROTATE_FREEZE signed by issuerSigner and freezeSigner (pNew null: remove the freeze key). */
CMutableTransaction GuRotateFreeze(const uint256& token, const CKey& issuerSigner, const CKey& freezeSigner, const CKey* pNew)
{
    IssuedRotateFreeze r;
    r.tokenID = token;
    if (pNew)
        r.vchNewKey = ToByteVector(pNew->GetPubKey());
    CMutableTransaction mtx = GuTokenTx(ISSUED_OP_ROTATE_FREEZE);
    mtx.vchIssuedPayload = GuEnc(r);
    const uint256 hash = IssuedSigHash(CTransaction(mtx));
    BOOST_REQUIRE(issuerSigner.Sign(hash, r.vchIssuerSig));
    BOOST_REQUIRE(freezeSigner.Sign(hash, r.vchFreezeSig));
    if (pNew)
        BOOST_REQUIRE(pNew->Sign(hash, r.vchNewKeySig));   // D-2026-12-24-1: a new freeze key signs too
    mtx.vchIssuedPayload = GuEnc(r);
    return mtx;
}

CMutableTransaction GuFreeze(uint8_t nOp, const uint256& token, const CKey& freezer, const COutPoint& o, uint64_t nFrozen)
{
    IssuedFreeze f;
    f.tokenID = token;
    f.vOutpoint = {o};
    f.vFrozen = {nFrozen};
    CMutableTransaction mtx = GuTokenTx(nOp);
    mtx.vchIssuedPayload = GuEnc(f);
    BOOST_REQUIRE(freezer.Sign(IssuedSigHash(CTransaction(mtx)), f.vchFreezeSig));
    mtx.vchIssuedPayload = GuEnc(f);
    return mtx;
}

/** A token record put by hand, for the charter and pool cases (the CREATE path is not what they test). */
void GuPutToken(CUnitsView& units, const uint256& id, uint8_t nKind, bool fFreezeKey = false)
{
    CIssuedToken t;
    t.tokenID = id;
    t.nKind = nKind;
    t.strTicker = "TOK";
    if (fFreezeKey) {
        CKey k;
        k.MakeNewKey(true);
        t.vchFreezeKey = ToByteVector(k.GetPubKey());
    }
    units.Put(IssuedTokenKey(id), t);
}

HouseCharter GuNativeEntry(uint32_t nHouseID, const uint256& token)
{
    HouseCharter ch;
    ch.nHouseID = nHouseID;
    ch.nKind = HOUSE_CHARTER_ADD;
    ch.nChainID = CHARTER_CHAIN_NATIVE;
    ch.vchContract.assign(token.begin(), token.end());
    ch.nRelated = HOUSE_RELATED_NO;
    ch.vApproverIndex = {0};
    ch.vApproverSig = {std::vector<unsigned char>(71, 0x30)};
    return ch;
}

std::string GuCharterShape(const HouseCharter& ch)
{
    CMutableTransaction mtx;
    mtx.nVersion = TRANSACTION_HOUSE_VERSION;
    mtx.nHouseOp = HOUSE_OP_CHARTER;
    mtx.vin.emplace_back(COutPoint(uint256S("677501"), 0));
    mtx.vout.emplace_back(1000, CScript() << OP_TRUE);
    mtx.vchHousePayload = GuEnc(ch);
    CValidationState state;
    CheckHouseTransactionShape(CTransaction(mtx), state);
    return state.GetRejectReason();
}

const uint32_t GU_HOUSE = 2;
const int64_t GU_DAY = RATE_DAY_SECONDS;
const int64_t GU_T0 = 300 * GU_DAY;

/** A short chain over one in-memory units DB: each block advances the chain clock, applies its ops and is written with
 *  its undo record, so a case can disconnect it (draft 4 J: disconnect and reconnect restore every count). */
struct GuChain {
    CUnitsDB db;
    CCoinsView coinsBase;
    CCoinsViewCache coins;
    std::vector<uint256> vHash;
    uint32_t nSeq;
    GuChain() : db(1 << 20, true, true), coins(&coinsBase), nSeq(0) {}

    uint32_t NextHeight() const { return vHash.size() + 1; }
    std::string Block(int64_t nTime, const std::function<std::string(CUnitsView&, uint32_t)>& fn)
    {
        const uint32_t nHeight = NextHeight();
        CUnitsView view(&db);
        AdvanceChainClock(view, nHeight, nTime, Params().GetConsensus().GramAt(nHeight));
        const std::string strResult = fn(view, nHeight);
        std::map<UnitsKey, UnitsSlot> mapChange, mapBefore;
        view.GetChanges(mapChange, mapBefore);
        const uint256 hash = uint256S(strprintf("%x", 0x47550000 + nHeight));
        BOOST_REQUIRE(SideDBTestAccess::WriteBlock(db, mapChange, mapBefore, hash));
        vHash.push_back(hash);
        return strResult;
    }
    std::string Tx(int64_t nTime, const CMutableTransaction& mtx)
    {
        return Block(nTime, [&](CUnitsView& view, uint32_t nHeight) { return GuConnect(mtx, coins, view, (int)nHeight); });
    }
    void Undo()
    {
        const uint256 hash = vHash.back();
        vHash.pop_back();
        BOOST_REQUIRE(SideDBTestAccess::UndoBlock(db, hash, vHash.empty() ? uint256S("00") : vHash.back()));
    }
    std::vector<std::pair<UnitsKey, UnitsValue>> Rows(unsigned char chPrefix) const
    {
        return db.Scan(UnitsKey(chPrefix), UnitsKey(chPrefix), SIZE_MAX);
    }
    bool Token(const uint256& id, CIssuedToken& t)
    {
        CUnitsView v(&db);
        return v.Get(IssuedTokenKey(id), t);
    }

    // House rate ops for GU_HOUSE (the counts each op follows, read at the tip as the wallet does).
    uint64_t RateSeq(bool fKey)
    {
        CUnitsView v(&db);
        uint64_t n = 0;
        v.Get(fKey ? HouseRateKeySeqKey(GU_HOUSE) : HouseRatePostSeqKey(GU_HOUSE), n);
        return n;
    }
    CMutableTransaction RateTx(const HouseRate& r)
    {
        CMutableTransaction mtx;
        mtx.nVersion = TRANSACTION_HOUSE_VERSION;
        mtx.nHouseOp = HOUSE_OP_RATE;
        mtx.vin.emplace_back(COutPoint(uint256S("67554832"), nSeq++));
        mtx.vout.emplace_back(1000, CScript() << OP_TRUE);
        mtx.vchHousePayload = GuEnc(r);
        return mtx;
    }
    CMutableTransaction SetKey(const CKey& key)
    {
        HouseRate r;
        r.nHouseID = GU_HOUSE;
        r.nKind = HOUSE_RATE_SETKEY;
        const CPubKey pub = key.GetPubKey();
        r.vchRatePubKey.assign(pub.begin(), pub.end());
        r.nPrevSeq = RateSeq(true);
        return RateTx(r);
    }
    /** A POST_USD: the ECX bid and ask (sats per gram; nAsk 0 = the bid) and the USD bid and ask (cents per gram;
     *  nUsdAsk 0 = the bid). */
    CMutableTransaction PostUsd(const CKey& key, uint64_t nBid, uint64_t nUsdBid, uint64_t nUsdAsk = 0, uint64_t nAsk = 0)
    {
        HouseRate r;
        r.nHouseID = GU_HOUSE;
        r.nKind = HOUSE_RATE_POST_USD;
        r.nBid = nBid;
        r.nAsk = nAsk ? nAsk : nBid;
        r.nUsdBid = nUsdBid;
        r.nUsdAsk = nUsdAsk ? nUsdAsk : nUsdBid;
        r.nPrevSeq = RateSeq(false);
        CMutableTransaction mtx = RateTx(r);
        BOOST_REQUIRE(key.Sign(HouseRateSigHash(CTransaction(mtx)), r.vchRateSig));
        mtx.vchHousePayload = GuEnc(r);
        return mtx;
    }
    /** The rate in effect at nHeight in the series (bid, ask), or (0, 0) with none. */
    std::pair<uint64_t, uint64_t> RateAt(uint32_t nHeight, uint8_t nSeries)
    {
        CUnitsView v(&db);
        uint64_t nBid = 0, nAsk = 0;
        if (!HouseRateAt(v, GU_HOUSE, nHeight, nBid, nAsk, nSeries))
            return {0, 0};
        return {nBid, nAsk};
    }
    /** The series' highest ask in the nDays days to nNow, as read at nHeight (0: never posted). */
    uint64_t WindowAsk(uint32_t nHeight, int64_t nNow, uint32_t nDays, uint8_t nSeries)
    {
        CUnitsView v(&db);
        uint64_t nMaxBid = 0, nMaxAsk = 0;
        if (!HouseRateWindowMax(v, GU_HOUSE, nHeight, nNow, nDays, nMaxBid, nMaxAsk, nSeries))
            return 0;
        return nMaxAsk;
    }

    // Piece 5: the token records (put by hand) and GU_HOUSE's native charter entries, in one block.
    std::string Seed(int64_t nTime, const std::vector<std::pair<uint256, uint8_t>>& vToken, const std::vector<uint256>& vEntry)
    {
        return Block(nTime, [&](CUnitsView& v, uint32_t nHeight) {
            for (const auto& t : vToken)
                GuPutToken(v, t.first, t.second);
            const Consensus::GramParams gp;
            std::string strReject;
            for (const uint256& e : vEntry)
                if (!ApplyHouseCharter(v, GuNativeEntry(GU_HOUSE, e), nHeight, CharterClock(nTime), gp, strReject))
                    return strReject;
            return std::string();
        });
    }
    std::string Charter(int64_t nTime, const HouseCharter& op)
    {
        return Block(nTime, [&](CUnitsView& v, uint32_t nHeight) {
            const Consensus::GramParams gp;
            std::string strReject;
            return ApplyHouseCharter(v, op, nHeight, CharterClock(nTime), gp, strReject) ? std::string() : strReject;
        });
    }
    std::string Empty(int64_t nTime)
    {
        return Block(nTime, [](CUnitsView&, uint32_t) { return std::string(); });
    }
    // Read as a check in the next block does: rates, tokens, frozen records and the charter at the tip.
    uint64_t TokenTillMg(const CHouse& house, const HouseTillTokens& v)
    {
        CUnitsView view(&db);
        ReadViewScope scope(&view);
        return HouseTokenTillMg(house, (int)NextHeight(), v);
    }
    uint64_t TillMg(const CHouse& house, CAmount amountSats, const HouseTillTokens& v)
    {
        CUnitsView view(&db);
        ReadViewScope scope(&view);
        uint64_t nTill = 0;
        BOOST_REQUIRE(HouseTillMgForChecks(house, (int)NextHeight(), amountSats, nTill, &v));
        return nTill;
    }
    CAmount DeferLock(const CHouse& house)
    {
        CUnitsView view(&db);
        ReadViewScope scope(&view);
        return HouseDeferLockSats(house, (int)NextHeight());
    }
};

/** Draft 4 F's own till for the scope: test_bitcoin.cpp's cap override (the pre-gram caps, for the older tests) off,
 *  and every house's ECX rate at nA30 sats per gram (the rate override), so A30 = nA30. */
struct GuRealTill {
    const std::function<void(const CHouse&, int, CHouseCapital&)> fnPrev;
    const uint64_t nRatePrev;
    explicit GuRealTill(uint64_t nA30) : fnPrev(g_fnCapitalForChecksTestOverride), nRatePrev(g_nHouseRateTestOverride)
    {
        g_fnCapitalForChecksTestOverride = nullptr;
        g_nHouseRateTestOverride = nA30;
    }
    ~GuRealTill()
    {
        g_fnCapitalForChecksTestOverride = fnPrev;
        g_nHouseRateTestOverride = nRatePrev;
    }
};

/** Draft 4 F, written out here from the design and not from the code: K = sum of min(t_i, floor(T / 2)), T = sum t_i. */
uint64_t GuK(const std::vector<uint64_t>& vT)
{
    uint64_t nT = 0, nK = 0;
    for (uint64_t t : vT)
        nT += t;
    for (uint64_t t : vT)
        nK += std::min(t, nT / 2);
    return nK;
}

/** An Ethereum charter entry: a gold token on Ethereum (18 decimals, a troy ounce per token). */
HouseCharter GuEthEntry(uint32_t nHouseID, unsigned char ch)
{
    HouseCharter e = GuNativeEntry(nHouseID, uint256());
    e.nChainID = 1;
    e.vchContract.assign(20, ch);
    e.nDecimals = 18;
    e.nGramsNum = 311034768;
    e.nGramsDen = 10000000;
    return e;
}

/** A REMOVE of the entry `added`, which sits at nIndex (the op names the token too). */
HouseCharter GuRemoveEntry(const HouseCharter& added, uint32_t nIndex)
{
    HouseCharter r = added;
    r.nKind = HOUSE_CHARTER_REMOVE;
    r.nIndex = nIndex;
    return r;
}

} // namespace

// The creation burn needs a price feed these cases don't have (as issued_tests' fixture): off here.
struct GuDocSetup : public CsMainTestingSetup {
    GuDocSetup() { UpdateCreateFeeForTest(0); }
    ~GuDocSetup() { UpdateCreateFeeForTest(Consensus::GramParams().nCreateFeeSats); }
};

BOOST_FIXTURE_TEST_SUITE(gu_doc_tests, GuDocSetup)

// ===========================================================================
// Piece 1: CREATE_V2 and BURN_V2, the kinds, the backing and burn forms, the burn minimums.
// ===========================================================================

// Piece 0/1 switch, both sides of the switch height: before it every new op is refused and the old forms work as
// today; from it the old CREATE and BURN are refused (freebankd's refusal list).
BOOST_AUTO_TEST_CASE(gu_doc_p1_switch_height_both_sides)
{
    CKey issuer;
    issuer.MakeNewKey(true);
    CCoinsView base;
    CCoinsViewCache view(&base);
    const std::vector<unsigned char> vchEth(20, 0x11), vchRef(ISSUED_BURN_REF_SIZE, 0x22);
    const uint256 someToken = uint256S("6775aa");

    {   // Never (every public network): CREATE_V2 of each kind, BURN_V2 in each form and both rotations refused.
        GuSwitch sw(Consensus::NATIVE_TOKEN_HEIGHT_NEVER);
        CUnitsView units(nullptr);
        for (uint8_t nKind : {ISSUED_KIND_GOLD_MG, ISSUED_KIND_USD_CENTS, ISSUED_KIND_GENERAL}) {
            const CMutableTransaction c = GuSigned(issuer, GuCreate(issuer, nKind));
            BOOST_CHECK_EQUAL(GuShape(c), "");
            BOOST_CHECK_EQUAL(GuConnect(c, view, units, 1000), "bad-issued-op-not-yet");
        }
        BOOST_CHECK_EQUAL(GuConnect(GuBurnV2(someToken, 5000, ISSUED_BURN_ETHEREUM, vchEth), view, units, 1000), "bad-issued-op-not-yet");
        BOOST_CHECK_EQUAL(GuConnect(GuBurnV2(someToken, 5000, ISSUED_BURN_OFFCHAIN, vchRef), view, units, 1000), "bad-issued-op-not-yet");
        CKey k2;
        k2.MakeNewKey(true);
        BOOST_CHECK_EQUAL(GuConnect(GuRotateIssuer(someToken, issuer, k2), view, units, 1000), "bad-issued-op-not-yet");
        BOOST_CHECK_EQUAL(GuConnect(GuRotateFreeze(someToken, issuer, k2, nullptr), view, units, 1000), "bad-issued-op-not-yet");

        // As today: the old CREATE takes only the USD kind (gold "lives on Ethereum", general doesn't exist).
        for (uint8_t nKind : {ISSUED_KIND_GOLD_MG, ISSUED_KIND_GENERAL, ISSUED_KIND_USD_CENTS}) {
            IssuedCreate c;
            c.nKind = nKind;
            c.strTicker = "OLDT";
            c.vchIssuerKey = ToByteVector(issuer.GetPubKey());
            c.vchBackingContract.assign(20, 0xaa);
            c.vchBackingAddress.assign(20, 0xbb);
            c.strUpstream = "example-custody";
            CMutableTransaction mtx = GuTokenTx(ISSUED_OP_CREATE);
            mtx.vchIssuedPayload = GuEnc(c);
            BOOST_CHECK_EQUAL(GuShape(mtx), nKind == ISSUED_KIND_USD_CENTS ? "" : "bad-issued-create-kind");
        }
    }

    {   // The switch at height 150 (a gate's -nativetokenheight=150): 149 refuses, 150 takes the new forms.
        GuSwitch sw(150);
        IssuedCreateV2 cg = GuCreate(issuer, ISSUED_KIND_GOLD_MG);
        const CMutableTransaction createGold = GuSigned(issuer, cg);
        CUnitsView u149(nullptr), u150(nullptr);
        BOOST_CHECK_EQUAL(GuConnect(createGold, view, u149, 149), "bad-issued-op-not-yet");
        BOOST_CHECK(!u149.Have(IssuedTokenKey(CTransaction(createGold).GetHash())));
        BOOST_CHECK_EQUAL(GuConnect(createGold, view, u150, 150), "");
        BOOST_CHECK(u150.Have(IssuedTokenKey(CTransaction(createGold).GetHash())));

        // From the switch the old forms are refused: CREATE and BURN (BURN even of a token made before the switch).
        IssuedCreate co;
        co.nKind = ISSUED_KIND_USD_CENTS;
        co.strTicker = "OLDT";
        co.vchIssuerKey = ToByteVector(issuer.GetPubKey());
        co.vchBackingContract.assign(20, 0xaa);
        co.vchBackingAddress.assign(20, 0xbc);
        co.strUpstream = "example-custody";
        CMutableTransaction createOld = GuTokenTx(ISSUED_OP_CREATE);
        createOld.vchIssuedPayload = GuEnc(co);
        BOOST_REQUIRE(issuer.Sign(IssuedSigHash(CTransaction(createOld)), co.vchIssuerSig));
        createOld.vchIssuedPayload = GuEnc(co);
        CUnitsView uOld(nullptr);
        BOOST_CHECK_EQUAL(GuConnect(createOld, view, uOld, 149), "");   // before: as today
        const uint256 oldToken = CTransaction(createOld).GetHash();
        CUnitsView uOld2(nullptr);
        BOOST_CHECK_EQUAL(GuConnect(createOld, view, uOld2, 150), "bad-issued-op-replaced");
        IssuedBurn bo;
        bo.tokenID = oldToken;
        bo.nUnits = 1000;
        bo.vchEthDest = vchEth;
        CMutableTransaction burnOld = GuTokenTx(ISSUED_OP_BURN);
        burnOld.vchIssuedPayload = GuEnc(bo);
        CCoinsViewCache vb(&base);
        vb.AddCoin(burnOld.vin[0].prevout, GuCoin(oldToken, 1000), false);
        BOOST_CHECK_EQUAL(GuConnect(burnOld, vb, uOld, 150), "bad-issued-op-replaced");
    }
}

// Draft 4 L: CREATE_V2 leads with a version byte and carries a backing-form byte; neither is ever inferred from field
// sizes. From bytes: the first byte is the version, and flipping the backing-form byte alone never reads the same
// fields as the other form.
BOOST_AUTO_TEST_CASE(gu_doc_p1_version_and_backing_form_bytes)
{
    CKey issuer;
    issuer.MakeNewKey(true);
    IssuedCreateV2 off = GuCreate(issuer, ISSUED_KIND_GOLD_MG);
    std::vector<unsigned char> vch = GuEnc(off);
    BOOST_REQUIRE_EQUAL((int)vch[0], (int)ISSUED_CREATE_V2_VERSION);
    const auto fnShapeBytes = [](const std::vector<unsigned char>& v) {
        CMutableTransaction mtx = GuTokenTx(ISSUED_OP_CREATE_V2);
        mtx.vchIssuedPayload = v;
        return GuShape(mtx);
    };
    BOOST_CHECK_EQUAL(fnShapeBytes(vch), "");
    for (unsigned char b : {(unsigned char)0, (unsigned char)2, (unsigned char)0xff}) {
        std::vector<unsigned char> v = vch;
        v[0] = b;
        BOOST_CHECK_EQUAL(fnShapeBytes(v), "bad-issued-create-version");
    }

    // The backing-form byte: find it by encoding the same payload with each form.
    IssuedCreateV2 eth = off;
    eth.nBackingForm = ISSUED_BACKING_ETHEREUM;
    eth.strBackingStatement.clear();
    eth.vchBackingContract.assign(20, 0xaa);
    eth.vchBackingAddress.assign(20, 0xbb);
    BOOST_REQUIRE_EQUAL(GuCreateShape(eth), "");
    IssuedCreateV2 probe = eth;
    probe.nBackingForm = ISSUED_BACKING_OFFCHAIN;   // same fields, only the byte differs
    const std::vector<unsigned char> vEth = GuEnc(eth), vProbe = GuEnc(probe);
    BOOST_REQUIRE_EQUAL(vEth.size(), vProbe.size());
    size_t nFormAt = vEth.size();
    for (size_t i = 0; i < vEth.size(); i++)
        if (vEth[i] != vProbe[i]) { nFormAt = i; break; }
    BOOST_REQUIRE(nFormAt < vEth.size());
    BOOST_REQUIRE_EQUAL((int)vEth[nFormAt], (int)ISSUED_BACKING_ETHEREUM);
    // Ethereum fields under the off-FreeBank byte: refused, not read as Ethereum.
    BOOST_CHECK_EQUAL(fnShapeBytes(vProbe), "bad-issued-create-backing");
    // A statement under the Ethereum byte: refused, not read as off-FreeBank.
    std::vector<unsigned char> vOff = GuEnc(off);
    IssuedCreateV2 probe2 = off;
    probe2.nBackingForm = ISSUED_BACKING_ETHEREUM;
    const std::vector<unsigned char> vOff2 = GuEnc(probe2);
    BOOST_REQUIRE(vOff.size() == vOff2.size() && vOff[nFormAt] == ISSUED_BACKING_OFFCHAIN && vOff2[nFormAt] == ISSUED_BACKING_ETHEREUM);
    BOOST_CHECK_EQUAL(fnShapeBytes(vOff2), "bad-issued-create-backing");
    // No third form.
    for (unsigned char b : {(unsigned char)0, (unsigned char)3, (unsigned char)0xff}) {
        std::vector<unsigned char> v = vOff;
        v[nFormAt] = b;
        BOOST_CHECK_EQUAL(fnShapeBytes(v), "bad-issued-create-backing-form");
    }
}

// Section 1: the kinds. Gold (mg) and USD (cents) have the unit their kind fixes; the general kind names a unit of up
// to 12 characters, printable, with 0-8 decimals. Backing: Ethereum (contract and address) or a 1-64 character
// statement. Houses can't create tokens ("That stays").
BOOST_AUTO_TEST_CASE(gu_doc_p1_kinds_and_backing_boundaries)
{
    CKey issuer;
    issuer.MakeNewKey(true);
    const uint8_t G = ISSUED_KIND_GOLD_MG, U = ISSUED_KIND_USD_CENTS, X = ISSUED_KIND_GENERAL;
    const auto fn = [&](uint8_t nKind, const std::function<void(IssuedCreateV2&)>& fnEdit) {
        IssuedCreateV2 c = GuCreate(issuer, nKind);
        fnEdit(c);
        return GuCreateShape(c);
    };
    for (uint8_t k : {G, U, X})
        BOOST_CHECK_EQUAL(fn(k, [](IssuedCreateV2&) {}), "");
    // Only these three kinds (LP shares are never created; nothing else exists).
    for (uint8_t k : {(uint8_t)0, ISSUED_KIND_POOL_LP, (uint8_t)5})
        BOOST_CHECK_EQUAL(fn(G, [k](IssuedCreateV2& c) { c.nKind = k; }), "bad-issued-create-kind");
    // Gold and USD: the kind fixes the unit.
    for (uint8_t k : {G, U}) {
        BOOST_CHECK_EQUAL(fn(k, [](IssuedCreateV2& c) { c.strUnitName = "g"; }), "bad-issued-create-unit");
        BOOST_CHECK_EQUAL(fn(k, [](IssuedCreateV2& c) { c.nDecimals = 1; }), "bad-issued-create-unit");
    }
    // General: a unit name of 1-12 printable characters, both ends.
    BOOST_CHECK_EQUAL(fn(X, [](IssuedCreateV2& c) { c.strUnitName = "u"; }), "");
    BOOST_CHECK_EQUAL(fn(X, [](IssuedCreateV2& c) { c.strUnitName = std::string(12, 'u'); }), "");
    BOOST_CHECK_EQUAL(fn(X, [](IssuedCreateV2& c) { c.strUnitName.clear(); }), "bad-issued-create-unit");
    BOOST_CHECK(fn(X, [](IssuedCreateV2& c) { c.strUnitName = std::string(13, 'u'); }) != "");
    BOOST_CHECK_EQUAL(fn(X, [](IssuedCreateV2& c) { c.strUnitName = std::string("o\nz"); }), "bad-issued-create-unit");
    BOOST_CHECK_EQUAL(fn(X, [](IssuedCreateV2& c) { c.strUnitName = std::string("o\x80z"); }), "bad-issued-create-unit");
    // General: 0-8 decimals, both ends.
    BOOST_CHECK_EQUAL(fn(X, [](IssuedCreateV2& c) { c.nDecimals = 0; }), "");
    BOOST_CHECK_EQUAL(fn(X, [](IssuedCreateV2& c) { c.nDecimals = 8; }), "");
    BOOST_CHECK_EQUAL(fn(X, [](IssuedCreateV2& c) { c.nDecimals = 9; }), "bad-issued-create-unit");
    // Off-FreeBank backing: a statement of 1-64 characters (the chain checks shape only).
    BOOST_CHECK_EQUAL(fn(G, [](IssuedCreateV2& c) { c.strBackingStatement = "V"; }), "");
    BOOST_CHECK_EQUAL(fn(G, [](IssuedCreateV2& c) { c.strBackingStatement = std::string(64, 'v'); }), "");
    BOOST_CHECK_EQUAL(fn(G, [](IssuedCreateV2& c) { c.strBackingStatement.clear(); }), "bad-issued-create-backing");
    BOOST_CHECK(fn(G, [](IssuedCreateV2& c) { c.strBackingStatement = std::string(65, 'v'); }) != "");
    // Ethereum backing: a 20-byte contract and a 20-byte address, as today.
    const auto fnEth = [](size_t nContract, size_t nAddress) {
        return [nContract, nAddress](IssuedCreateV2& c) {
            c.nBackingForm = ISSUED_BACKING_ETHEREUM;
            c.strBackingStatement.clear();
            c.vchBackingContract.assign(nContract, 0xaa);
            c.vchBackingAddress.assign(nAddress, 0xbb);
        };
    };
    BOOST_CHECK_EQUAL(fn(U, fnEth(20, 20)), "");
    BOOST_CHECK_EQUAL(fn(U, fnEth(19, 20)), "bad-issued-create-backing");
    BOOST_CHECK_EQUAL(fn(U, fnEth(20, 21)), "bad-issued-create-backing");
    BOOST_CHECK_EQUAL(fn(U, fnEth(0, 0)), "bad-issued-create-backing");
    // Houses can't create tokens: a house's paper is its notes.
    BOOST_CHECK_EQUAL(fn(G, [](IssuedCreateV2& c) { c.nIssuerHouseID = 1; }), "bad-issued-create-house");
}

// Draft 4 K: a burn minimum per kind (USD 1,000 cents, gold 100 mg, general 1 unit, as the issuer's lowest), CREATE
// declares the burn forms the token accepts (a non-empty set of the two), and BURN must match them.
BOOST_AUTO_TEST_CASE(gu_doc_p1_burn_minimums_and_forms)
{
    CKey issuer;
    issuer.MakeNewKey(true);
    const auto fn = [&](uint8_t nKind, uint64_t nMin, uint8_t nForms) {
        IssuedCreateV2 c = GuCreate(issuer, nKind);
        c.nBurnMinUnits = nMin;
        c.nBurnForms = nForms;
        return GuCreateShape(c);
    };
    const uint8_t ALL = ISSUED_BURN_ETHEREUM | ISSUED_BURN_OFFCHAIN;
    // The kind's floor, both sides.
    BOOST_CHECK_EQUAL(fn(ISSUED_KIND_USD_CENTS, 999, ALL), "bad-issued-create-burn-min");
    BOOST_CHECK_EQUAL(fn(ISSUED_KIND_USD_CENTS, 1000, ALL), "");
    BOOST_CHECK_EQUAL(fn(ISSUED_KIND_GOLD_MG, 99, ALL), "bad-issued-create-burn-min");
    BOOST_CHECK_EQUAL(fn(ISSUED_KIND_GOLD_MG, 100, ALL), "");
    BOOST_CHECK_EQUAL(fn(ISSUED_KIND_GENERAL, 0, ALL), "bad-issued-create-burn-min");
    BOOST_CHECK_EQUAL(fn(ISSUED_KIND_GENERAL, 1, ALL), "");
    // An issuer may set a higher minimum (its smallest redemption).
    BOOST_CHECK_EQUAL(fn(ISSUED_KIND_GOLD_MG, 1000000, ALL), "");
    // The burn forms: at least one, only the two that exist.
    BOOST_CHECK_EQUAL(fn(ISSUED_KIND_GOLD_MG, 100, ISSUED_BURN_ETHEREUM), "");
    BOOST_CHECK_EQUAL(fn(ISSUED_KIND_GOLD_MG, 100, ISSUED_BURN_OFFCHAIN), "");
    for (uint8_t nForms : {(uint8_t)0, (uint8_t)4, (uint8_t)(ALL | 4), (uint8_t)0x80})
        BOOST_CHECK_EQUAL(fn(ISSUED_KIND_GOLD_MG, 100, nForms), "bad-issued-create-burn-forms");

    // BURN_V2's destination: an Ethereum address (20 bytes) or the salted reference hash (32 bytes, draft 4 K), never
    // all zero; the form is one of the two.
    const uint256 t = uint256S("6775bb");
    const std::vector<unsigned char> vchEth(20, 0x11), vchRef(ISSUED_BURN_REF_SIZE, 0x22);
    BOOST_CHECK_EQUAL(GuShape(GuBurnV2(t, 5000, ISSUED_BURN_ETHEREUM, vchEth)), "");
    BOOST_CHECK_EQUAL(GuShape(GuBurnV2(t, 5000, ISSUED_BURN_OFFCHAIN, vchRef)), "");
    BOOST_CHECK_EQUAL(GuShape(GuBurnV2(t, 5000, 0, vchEth)), "bad-issued-burn-form");
    BOOST_CHECK_EQUAL(GuShape(GuBurnV2(t, 5000, ALL, vchEth)), "bad-issued-burn-form");
    BOOST_CHECK_EQUAL(GuShape(GuBurnV2(t, 5000, ISSUED_BURN_ETHEREUM, vchRef)), "bad-issued-burn-dest");
    BOOST_CHECK_EQUAL(GuShape(GuBurnV2(t, 5000, ISSUED_BURN_OFFCHAIN, vchEth)), "bad-issued-burn-dest");
    BOOST_CHECK_EQUAL(GuShape(GuBurnV2(t, 5000, ISSUED_BURN_OFFCHAIN, std::vector<unsigned char>(33, 0x22))), "bad-issued-burn-dest");
    BOOST_CHECK_EQUAL(GuShape(GuBurnV2(t, 5000, ISSUED_BURN_ETHEREUM, std::vector<unsigned char>(20, 0))), "bad-issued-burn-dest-zero");
    BOOST_CHECK_EQUAL(GuShape(GuBurnV2(t, 5000, ISSUED_BURN_OFFCHAIN, std::vector<unsigned char>(32, 0))), "bad-issued-burn-dest-zero");
    BOOST_CHECK_EQUAL(GuShape(GuBurnV2(t, 0, ISSUED_BURN_ETHEREUM, vchEth)), "bad-issued-burn-units");

    // At connect: BURN matches the forms CREATE declared, and burns at least the token's own minimum.
    GuSwitch sw(0);
    CUnitsView units(nullptr);
    CCoinsView base;
    const auto fnMake = [&](uint8_t nKind, uint8_t nForms, uint64_t nMin) {
        IssuedCreateV2 c = GuCreate(issuer, nKind);
        c.nBurnForms = nForms;
        c.nBurnMinUnits = nMin;
        c.strTicker = strprintf("T%dX%dX%d", (int)nKind, (int)nForms, (int)(nMin % 100000));
        const CMutableTransaction mtx = GuSigned(issuer, c);
        CCoinsViewCache v(&base);
        BOOST_REQUIRE_EQUAL(GuConnect(mtx, v, units, 10), "");
        const uint256 id = CTransaction(mtx).GetHash();
        CCoinsViewCache vm(&base);
        BOOST_REQUIRE_EQUAL(GuConnect(GuMint(id, issuer, 1000000), vm, units, 11), "");
        return id;
    };
    const auto fnBurn = [&](const uint256& id, uint64_t nUnits, uint8_t nForm, int nHeight) {
        CMutableTransaction b = GuBurnV2(id, nUnits, nForm, nForm == ISSUED_BURN_ETHEREUM ? vchEth : vchRef);
        CCoinsViewCache v(&base);
        v.AddCoin(b.vin[0].prevout, GuCoin(id, nUnits), false);
        BOOST_REQUIRE_EQUAL(GuShape(b), "");
        return GuConnect(b, v, units, nHeight);
    };
    const uint256 ethOnly = fnMake(ISSUED_KIND_GOLD_MG, ISSUED_BURN_ETHEREUM, 100);
    const uint256 offOnly = fnMake(ISSUED_KIND_USD_CENTS, ISSUED_BURN_OFFCHAIN, 1000);
    const uint256 both = fnMake(ISSUED_KIND_GENERAL, ALL, 1);
    const uint256 big = fnMake(ISSUED_KIND_GOLD_MG, ALL, 5000);   // an issuer's own higher minimum (5 g)
    BOOST_CHECK_EQUAL(fnBurn(ethOnly, 100, ISSUED_BURN_OFFCHAIN, 20), "bad-issued-burn-form-refused");
    BOOST_CHECK_EQUAL(fnBurn(ethOnly, 100, ISSUED_BURN_ETHEREUM, 21), "");
    BOOST_CHECK_EQUAL(fnBurn(offOnly, 1000, ISSUED_BURN_ETHEREUM, 22), "bad-issued-burn-form-refused");
    BOOST_CHECK_EQUAL(fnBurn(offOnly, 1000, ISSUED_BURN_OFFCHAIN, 23), "");
    BOOST_CHECK_EQUAL(fnBurn(both, 1, ISSUED_BURN_ETHEREUM, 24), "");
    BOOST_CHECK_EQUAL(fnBurn(both, 1, ISSUED_BURN_OFFCHAIN, 25), "");
    // Each kind's floor at connect, both sides (the token declared exactly the floor).
    BOOST_CHECK_EQUAL(fnBurn(ethOnly, 99, ISSUED_BURN_ETHEREUM, 26), "bad-issued-burn-small");
    BOOST_CHECK_EQUAL(fnBurn(offOnly, 999, ISSUED_BURN_OFFCHAIN, 27), "bad-issued-burn-small");
    // The issuer's own minimum, both sides.
    BOOST_CHECK_EQUAL(fnBurn(big, 4999, ISSUED_BURN_OFFCHAIN, 28), "bad-issued-burn-small");
    BOOST_CHECK_EQUAL(fnBurn(big, 5000, ISSUED_BURN_OFFCHAIN, 29), "");
    // The burn is queued in its own form, with its own destination.
    CIssuedToken rec;
    BOOST_REQUIRE(units.Get(IssuedTokenKey(big), rec));
    BOOST_CHECK_EQUAL(rec.nSupply, 1000000u - 5000u);
    CIssuedBurn queued;
    BOOST_REQUIRE(units.Get(IssuedBurnKey(big, 0), queued));
    BOOST_CHECK_EQUAL(queued.nForm, ISSUED_BURN_OFFCHAIN);
    BOOST_CHECK(queued.vchDest == vchRef);
}

// Draft 4 J (disconnect and reconnect restore every count): a CREATE_V2 disconnected leaves no token, reconnected
// gives the same record.
BOOST_AUTO_TEST_CASE(gu_doc_p1_create_v2_undo)
{
    GuSwitch sw(0);
    CKey issuer;
    issuer.MakeNewKey(true);
    GuChain c;
    const auto vBefore = c.Rows(UNITS_ISSUED_TOKEN);
    const CMutableTransaction create = GuSigned(issuer, GuCreate(issuer, ISSUED_KIND_GENERAL));
    const uint256 id = CTransaction(create).GetHash();
    BOOST_REQUIRE_EQUAL(c.Tx(GU_T0, create), "");
    CIssuedToken rec;
    BOOST_REQUIRE(c.Token(id, rec));
    const auto vAfter = c.Rows(UNITS_ISSUED_TOKEN);
    BOOST_CHECK_EQUAL(rec.strUnitName, "troy oz");
    BOOST_CHECK_EQUAL(rec.nBurnMinUnits, 1u);
    c.Undo();
    BOOST_CHECK(!c.Token(id, rec));
    BOOST_CHECK(c.Rows(UNITS_ISSUED_TOKEN) == vBefore);
    BOOST_REQUIRE_EQUAL(c.Tx(GU_T0, create), "");
    BOOST_CHECK(c.Rows(UNITS_ISSUED_TOKEN) == vAfter);
}

// ===========================================================================
// Piece 2: key rotation (D-2026-12-23-4; design "After the yes": the issuer key signs its successor, effective from
// the next block; a freeze-key change or removal needs both current keys; a freeze key is never added where none was
// declared) and each token's frozen total.
// ===========================================================================

BOOST_AUTO_TEST_CASE(gu_doc_p2_rotation_rules)
{
    GuSwitch sw(0);
    CKey issuer, issuer2, stranger, freezer, freezer2;
    for (CKey* k : {&issuer, &issuer2, &stranger, &freezer, &freezer2})
        k->MakeNewKey(true);
    CUnitsView units(nullptr);
    CCoinsView base;
    CCoinsViewCache view(&base);
    const CMutableTransaction cf = GuSigned(issuer, GuCreate(issuer, ISSUED_KIND_GOLD_MG, &freezer));
    BOOST_REQUIRE_EQUAL(GuConnect(cf, view, units, 10), "");
    const uint256 token = CTransaction(cf).GetHash();
    IssuedCreateV2 cn = GuCreate(issuer, ISSUED_KIND_USD_CENTS);   // no freeze key declared
    const CMutableTransaction cnTx = GuSigned(issuer, cn);
    BOOST_REQUIRE_EQUAL(GuConnect(cnTx, view, units, 10), "");
    const uint256 noFreeze = CTransaction(cnTx).GetHash();
    CIssuedToken rec;

    // "Effective from the next block": a rotation takes the same slot as every other op signed by the token's keys
    // (MINT, FREEZE, UNFREEZE and the other rotation), so none of them shares its block.
    std::vector<uint256> vRotI, vRotF, vMint, vFreeze, vUnfreeze;
    TokenSlotKeys(CTransaction(GuRotateIssuer(token, issuer, issuer2)), vRotI);
    TokenSlotKeys(CTransaction(GuRotateFreeze(token, issuer, freezer, &freezer2)), vRotF);
    TokenSlotKeys(CTransaction(GuMint(token, issuer, 10)), vMint);
    TokenSlotKeys(CTransaction(GuFreeze(ISSUED_OP_FREEZE, token, freezer, COutPoint(uint256S("6775c1"), 0), 1)), vFreeze);
    TokenSlotKeys(CTransaction(GuFreeze(ISSUED_OP_UNFREEZE, token, freezer, COutPoint(uint256S("6775c1"), 0), 0)), vUnfreeze);
    BOOST_REQUIRE(!vRotI.empty());
    BOOST_CHECK(vRotI == vRotF);
    BOOST_CHECK(vRotI == vMint);
    BOOST_CHECK(vRotI == vFreeze);
    BOOST_CHECK(vRotI == vUnfreeze);

    // The issuer key signs its successor: no one else's signature, and not the same key.
    BOOST_CHECK_EQUAL(GuConnect(GuRotateIssuer(token, stranger, issuer2), view, units, 11), "bad-issued-rotate-sig");
    BOOST_CHECK_EQUAL(GuConnect(GuRotateIssuer(token, freezer, issuer2), view, units, 11), "bad-issued-rotate-sig");
    BOOST_CHECK_EQUAL(GuConnect(GuRotateIssuer(token, issuer, issuer), view, units, 11), "bad-issued-rotate-same");
    BOOST_CHECK_EQUAL(GuConnect(GuRotateIssuer(uint256S("6775dd"), issuer, issuer2), view, units, 11), "bad-issued-rotate-token");
    BOOST_CHECK_EQUAL(GuConnect(GuRotateIssuer(token, issuer, issuer2), view, units, 11), "");
    BOOST_REQUIRE(units.Get(IssuedTokenKey(token), rec));
    BOOST_CHECK(rec.vchIssuerKey == ToByteVector(issuer2.GetPubKey()));
    BOOST_CHECK(rec.vchFreezeKey == ToByteVector(freezer.GetPubKey()));   // only the issuer key changes
    // From then on the successor signs, the old key no longer.
    BOOST_CHECK_EQUAL(GuConnect(GuMint(token, issuer, 10), view, units, 12), "bad-issued-mint-sig");
    BOOST_CHECK_EQUAL(GuConnect(GuMint(token, issuer2, 10), view, units, 12), "");
    BOOST_CHECK_EQUAL(GuConnect(GuRotateIssuer(token, issuer, stranger), view, units, 13), "bad-issued-rotate-sig");

    // A freeze-key change needs both current keys: the current issuer key and the current freeze key.
    BOOST_CHECK_EQUAL(GuConnect(GuRotateFreeze(token, issuer2, issuer2, &freezer2), view, units, 14), "bad-issued-rotate-freeze-sig");
    BOOST_CHECK_EQUAL(GuConnect(GuRotateFreeze(token, issuer2, stranger, &freezer2), view, units, 14), "bad-issued-rotate-freeze-sig");
    BOOST_CHECK_EQUAL(GuConnect(GuRotateFreeze(token, freezer, freezer, &freezer2), view, units, 14), "bad-issued-rotate-sig");
    BOOST_CHECK_EQUAL(GuConnect(GuRotateFreeze(token, issuer, freezer, &freezer2), view, units, 14), "bad-issued-rotate-sig");   // the old issuer key
    BOOST_CHECK_EQUAL(GuConnect(GuRotateFreeze(token, issuer2, freezer, &freezer), view, units, 14), "bad-issued-rotate-same");
    BOOST_CHECK_EQUAL(GuConnect(GuRotateFreeze(token, issuer2, freezer, &freezer2), view, units, 14), "");
    BOOST_REQUIRE(units.Get(IssuedTokenKey(token), rec));
    BOOST_CHECK(rec.vchFreezeKey == ToByteVector(freezer2.GetPubKey()));
    BOOST_CHECK(rec.vchIssuerKey == ToByteVector(issuer2.GetPubKey()));
    // The old freeze key no longer freezes; the new one does.
    const COutPoint held(uint256S("6775e1"), 0);
    view.AddCoin(held, GuCoin(token, 500), false);
    BOOST_CHECK_EQUAL(GuConnect(GuFreeze(ISSUED_OP_FREEZE, token, freezer, held, 10), view, units, 15), "bad-issued-freeze-sig");
    BOOST_CHECK_EQUAL(GuConnect(GuFreeze(ISSUED_OP_FREEZE, token, freezer2, held, 10), view, units, 15), "");
    // The old freeze key can't rotate either.
    BOOST_CHECK_EQUAL(GuConnect(GuRotateFreeze(token, issuer2, freezer, &freezer), view, units, 16), "bad-issued-rotate-freeze-sig");

    // A freeze key is never added where none was declared.
    BOOST_CHECK_EQUAL(GuConnect(GuRotateFreeze(noFreeze, issuer, freezer, &freezer2), view, units, 17), "bad-issued-rotate-no-freeze-key");
    BOOST_REQUIRE(units.Get(IssuedTokenKey(noFreeze), rec));
    BOOST_CHECK(rec.vchFreezeKey.empty());

    // Shape: a null token, a malformed new key, the issuer key's removal, and a trailing byte are refused.
    IssuedRotateIssuer ri;
    ri.tokenID = token;
    ri.vchNewKey = ToByteVector(issuer.GetPubKey());
    ri.vchNewKeySig.assign(70, 0x30);   // D-2026-12-24-1: the shape needs the new key's signature (its size)
    CMutableTransaction rb = GuTokenTx(ISSUED_OP_ROTATE_ISSUER);
    rb.vchIssuedPayload = GuEnc(ri);
    BOOST_CHECK_EQUAL(GuShape(rb), "");
    rb.vchIssuedPayload.push_back(0);
    BOOST_CHECK_EQUAL(GuShape(rb), "bad-issued-rotate-payload");
    ri.vchNewKey.clear();   // the issuer key can't be removed (nothing could sign again)
    rb.vchIssuedPayload = GuEnc(ri);
    BOOST_CHECK_EQUAL(GuShape(rb), "bad-issued-rotate-key");
    ri.vchNewKey.assign(65, 0x04);   // not a compressed key
    rb.vchIssuedPayload = GuEnc(ri);
    BOOST_CHECK_EQUAL(GuShape(rb), "bad-issued-rotate-key");
    ri.vchNewKey = ToByteVector(issuer.GetPubKey());
    ri.tokenID.SetNull();
    rb.vchIssuedPayload = GuEnc(ri);
    BOOST_CHECK_EQUAL(GuShape(rb), "bad-issued-rotate-token");

    // A pool's LP shares have no keys to rotate.
    GuPutToken(units, uint256S("6775f1"), ISSUED_KIND_POOL_LP);
    BOOST_CHECK_EQUAL(GuConnect(GuRotateIssuer(uint256S("6775f1"), issuer, issuer2), view, units, 18), "bad-issued-rotate-lp");
}

// D-2026-12-23-4: a freeze key's removal is refused while any of the token's units are frozen (nobody could unfreeze
// them), counted by the token's frozen total, which FREEZE raises, UNFREEZE lowers and a spend carries; frozen units
// are never burnt.
BOOST_AUTO_TEST_CASE(gu_doc_p2_frozen_total_and_removal)
{
    GuSwitch sw(0);
    CKey issuer, freezer;
    issuer.MakeNewKey(true);
    freezer.MakeNewKey(true);
    CUnitsView units(nullptr);
    CCoinsView base;
    CCoinsViewCache view(&base);
    const CMutableTransaction cf = GuSigned(issuer, GuCreate(issuer, ISSUED_KIND_GOLD_MG, &freezer));
    BOOST_REQUIRE_EQUAL(GuConnect(cf, view, units, 10), "");
    const uint256 token = CTransaction(cf).GetHash();
    const CMutableTransaction mint = GuMint(token, issuer, 1000);
    BOOST_REQUIRE_EQUAL(GuConnect(mint, view, units, 11), "");
    const COutPoint a(CTransaction(mint).GetHash(), 0);
    view.AddCoin(a, GuCoin(token, 1000), false);
    CIssuedToken rec;
    const auto fnTotal = [&]() { BOOST_REQUIRE(units.Get(IssuedTokenKey(token), rec)); return rec.nFrozenUnits; };
    BOOST_CHECK_EQUAL(fnTotal(), 0u);

    BOOST_CHECK_EQUAL(GuConnect(GuFreeze(ISSUED_OP_FREEZE, token, freezer, a, 400), view, units, 12), "");
    BOOST_CHECK_EQUAL(fnTotal(), 400u);
    BOOST_CHECK_EQUAL(GuConnect(GuRotateFreeze(token, issuer, freezer, nullptr), view, units, 13), "bad-issued-rotate-frozen");
    BOOST_CHECK_EQUAL(GuConnect(GuFreeze(ISSUED_OP_UNFREEZE, token, freezer, a, 1), view, units, 14), "");
    BOOST_CHECK_EQUAL(fnTotal(), 1u);
    // One unit still frozen: still refused.
    BOOST_CHECK_EQUAL(GuConnect(GuRotateFreeze(token, issuer, freezer, nullptr), view, units, 15), "bad-issued-rotate-frozen");

    // Frozen units are never burnt: a burn of the whole coin is refused; burning only the unfrozen part, with the frozen
    // unit carried on frozen, goes through and leaves the total.
    const std::vector<unsigned char> vchRef(ISSUED_BURN_REF_SIZE, 0x33);
    CMutableTransaction burnAll = GuBurnV2(token, 1000, ISSUED_BURN_OFFCHAIN, vchRef);
    burnAll.vin[0].prevout = a;
    BOOST_CHECK(GuConnect(burnAll, view, units, 16) != "");
    CMutableTransaction burnFree = GuBurnV2(token, 999, ISSUED_BURN_OFFCHAIN, vchRef);
    burnFree.vin[0].prevout = a;
    burnFree.vIssuedOut = {GuOut(0, token, 1, 1)};
    BOOST_CHECK_EQUAL(GuConnect(burnFree, view, units, 17), "");
    BOOST_CHECK_EQUAL(fnTotal(), 1u);
    view.SpendCoin(a);
    const COutPoint b(CTransaction(burnFree).GetHash(), 0);
    view.AddCoin(b, GuCoin(token, 1, 1), false);
    // The removal waits for the last unit, wherever it went.
    BOOST_CHECK_EQUAL(GuConnect(GuRotateFreeze(token, issuer, freezer, nullptr), view, units, 18), "bad-issued-rotate-frozen");
    BOOST_CHECK_EQUAL(GuConnect(GuFreeze(ISSUED_OP_UNFREEZE, token, freezer, b, 0), view, units, 19), "");
    BOOST_CHECK_EQUAL(fnTotal(), 0u);
    BOOST_CHECK_EQUAL(GuConnect(GuRotateFreeze(token, issuer, freezer, nullptr), view, units, 20), "");
    BOOST_REQUIRE(units.Get(IssuedTokenKey(token), rec));
    BOOST_CHECK(rec.vchFreezeKey.empty());
    // Removed is never re-added (none is declared any more), and nothing can freeze.
    BOOST_CHECK_EQUAL(GuConnect(GuRotateFreeze(token, issuer, freezer, &freezer), view, units, 21), "bad-issued-rotate-no-freeze-key");
    BOOST_CHECK(GuConnect(GuFreeze(ISSUED_OP_FREEZE, token, freezer, b, 1), view, units, 22) != "");
}

// Draft 4 J (disconnect restores every count) for piece 2: a rotation disconnected gives the old key back, and a
// FREEZE disconnected gives the old frozen total back.
BOOST_AUTO_TEST_CASE(gu_doc_p2_rotation_and_freeze_undo)
{
    GuSwitch sw(0);
    CKey issuer, issuer2, freezer, freezer2;
    for (CKey* k : {&issuer, &issuer2, &freezer, &freezer2})
        k->MakeNewKey(true);
    GuChain c;
    const CMutableTransaction cf = GuSigned(issuer, GuCreate(issuer, ISSUED_KIND_GOLD_MG, &freezer));
    const uint256 token = CTransaction(cf).GetHash();
    BOOST_REQUIRE_EQUAL(c.Tx(GU_T0, cf), "");
    const auto vTokenBefore = c.Rows(UNITS_ISSUED_TOKEN);
    CIssuedToken rec;

    BOOST_REQUIRE_EQUAL(c.Tx(GU_T0 + 600, GuRotateIssuer(token, issuer, issuer2)), "");
    BOOST_REQUIRE(c.Token(token, rec));
    BOOST_CHECK(rec.vchIssuerKey == ToByteVector(issuer2.GetPubKey()));
    c.Undo();
    BOOST_REQUIRE(c.Token(token, rec));
    BOOST_CHECK(rec.vchIssuerKey == ToByteVector(issuer.GetPubKey()));
    BOOST_CHECK(c.Rows(UNITS_ISSUED_TOKEN) == vTokenBefore);

    BOOST_REQUIRE_EQUAL(c.Tx(GU_T0 + 600, GuRotateFreeze(token, issuer, freezer, &freezer2)), "");
    c.Undo();
    BOOST_REQUIRE(c.Token(token, rec));
    BOOST_CHECK(rec.vchFreezeKey == ToByteVector(freezer.GetPubKey()));
    BOOST_CHECK(c.Rows(UNITS_ISSUED_TOKEN) == vTokenBefore);

    const COutPoint held(uint256S("6775e2"), 0);
    c.coins.AddCoin(held, GuCoin(token, 300), false);
    const auto vFrozenBefore = c.Rows(UNITS_ISSUED_FROZEN);
    BOOST_REQUIRE_EQUAL(c.Tx(GU_T0 + 600, GuFreeze(ISSUED_OP_FREEZE, token, freezer, held, 120)), "");
    BOOST_REQUIRE(c.Token(token, rec));
    BOOST_CHECK_EQUAL(rec.nFrozenUnits, 120u);
    c.Undo();
    BOOST_REQUIRE(c.Token(token, rec));
    BOOST_CHECK_EQUAL(rec.nFrozenUnits, 0u);
    BOOST_CHECK(c.Rows(UNITS_ISSUED_TOKEN) == vTokenBefore);
    BOOST_CHECK(c.Rows(UNITS_ISSUED_FROZEN) == vFrozenBefore);
}

// ===========================================================================
// Piece 3: native charter entries (section 5; draft 4 A and J) and gold-token pools (section 6).
// ===========================================================================

BOOST_AUTO_TEST_CASE(gu_doc_p3_native_charter_entries)
{
    Consensus::GramParams gp;
    std::string strReject;
    const int64_t t0 = 200 * GU_DAY;
    const uint256 gold = uint256S("6775a1"), usd = uint256S("6775a2"), gen = uint256S("6775a3"), lp = uint256S("6775a4");
    const auto fnSeed = [&](CUnitsView& u) {
        GuPutToken(u, gold, ISSUED_KIND_GOLD_MG);
        GuPutToken(u, usd, ISSUED_KIND_USD_CENTS);
        GuPutToken(u, gen, ISSUED_KIND_GENERAL);
        GuPutToken(u, lp, ISSUED_KIND_POOL_LP);
    };

    {   // Before the switch: a native entry is refused; an Ethereum entry works as today.
        GuSwitch sw(Consensus::NATIVE_TOKEN_HEIGHT_NEVER);
        CUnitsView units(nullptr);
        fnSeed(units);
        BOOST_CHECK(!ApplyHouseCharter(units, GuNativeEntry(5, gold), 10, CharterClock(t0), gp, strReject));
        BOOST_CHECK_EQUAL(strReject, "bad-house-charter-not-yet");
        HouseCharter eth = GuNativeEntry(5, gold);
        eth.nChainID = 1;
        eth.vchContract.assign(20, 0x45);
        eth.nDecimals = 18;
        eth.nGramsNum = 311034768;
        eth.nGramsDen = 10000000;
        BOOST_CHECK_EQUAL(GuCharterShape(eth), "");
        BOOST_CHECK_MESSAGE(ApplyHouseCharter(units, eth, 10, CharterClock(t0), gp, strReject), strReject);
    }

    GuSwitch sw(150);
    {   // The switch height, both sides.
        CUnitsView units(nullptr);
        fnSeed(units);
        BOOST_CHECK(!ApplyHouseCharter(units, GuNativeEntry(5, gold), 149, CharterClock(t0), gp, strReject));
        BOOST_CHECK_EQUAL(strReject, "bad-house-charter-not-yet");
        BOOST_CHECK_MESSAGE(ApplyHouseCharter(units, GuNativeEntry(5, gold), 150, CharterClock(t0), gp, strReject), strReject);
    }
    {   // Gold and USD tokens only: the general kind counts nowhere, LP shares are no asset; and only a token that exists.
        CUnitsView units(nullptr);
        fnSeed(units);
        BOOST_CHECK(!ApplyHouseCharter(units, GuNativeEntry(5, gen), 200, CharterClock(t0), gp, strReject));
        BOOST_CHECK_EQUAL(strReject, "bad-house-charter-native-kind");
        BOOST_CHECK(!ApplyHouseCharter(units, GuNativeEntry(5, lp), 200, CharterClock(t0), gp, strReject));
        BOOST_CHECK_EQUAL(strReject, "bad-house-charter-native-kind");
        BOOST_CHECK(!ApplyHouseCharter(units, GuNativeEntry(5, uint256S("6775a9")), 200, CharterClock(t0), gp, strReject));
        BOOST_CHECK_EQUAL(strReject, "bad-house-charter-native-token");
        BOOST_CHECK_MESSAGE(ApplyHouseCharter(units, GuNativeEntry(5, gold), 200, CharterClock(t0), gp, strReject), strReject);
        BOOST_CHECK_MESSAGE(ApplyHouseCharter(units, GuNativeEntry(5, usd), 201, CharterClock(t0 + 60), gp, strReject), strReject);
    }
    {   // Draft 4 J: the token is read as of the block's start. A token created earlier in the same block (in the block's
        // view but not at its start) is missing; a token at the block's start is found.
        CUnitsView start(nullptr);
        CUnitsView block(nullptr);
        GuPutToken(block, gold, ISSUED_KIND_GOLD_MG);   // this block's CREATE_V2, earlier in the block
        {
            ReadViewScope scope(&block, &start);
            BOOST_CHECK(!ApplyHouseCharter(block, GuNativeEntry(5, gold), 200, CharterClock(t0), gp, strReject));
            BOOST_CHECK_EQUAL(strReject, "bad-house-charter-native-token");
        }
        CUnitsView start2(nullptr);
        CUnitsView block2(nullptr);
        GuPutToken(start2, gold, ISSUED_KIND_GOLD_MG);
        GuPutToken(block2, gold, ISSUED_KIND_GOLD_MG);
        {
            ReadViewScope scope(&block2, &start2);
            BOOST_CHECK_MESSAGE(ApplyHouseCharter(block2, GuNativeEntry(5, gold), 200, CharterClock(t0), gp, strReject), strReject);
        }
        // The kind is read at the block's start too: what the block's view says doesn't count.
        CUnitsView start3(nullptr);
        CUnitsView block3(nullptr);
        GuPutToken(start3, gen, ISSUED_KIND_GENERAL);
        GuPutToken(block3, gen, ISSUED_KIND_GOLD_MG);
        {
            ReadViewScope scope(&block3, &start3);
            BOOST_CHECK(!ApplyHouseCharter(block3, GuNativeEntry(5, gen), 200, CharterClock(t0), gp, strReject));
            BOOST_CHECK_EQUAL(strReject, "bad-house-charter-native-kind");
        }
    }
    {   // Draft 4 A: a native entry's grams come from its kind, never from a house-declared ratio; its id is 32 bytes.
        HouseCharter a = GuNativeEntry(5, gold);
        BOOST_CHECK_EQUAL(GuCharterShape(a), "");
        HouseCharter b = a;
        b.nGramsNum = 1;
        b.nGramsDen = 1;
        BOOST_CHECK_EQUAL(GuCharterShape(b), "bad-house-charter-add");
        b = a;
        b.nGramsNum = 1;
        BOOST_CHECK_EQUAL(GuCharterShape(b), "bad-house-charter-add");
        b = a;
        b.nDecimals = 2;
        BOOST_CHECK_EQUAL(GuCharterShape(b), "bad-house-charter-add");
        b = a;
        b.vchContract.resize(20);
        BOOST_CHECK_EQUAL(GuCharterShape(b), "bad-house-charter-add");
        b = a;
        b.vchContract.assign(32, 0);
        BOOST_CHECK_EQUAL(GuCharterShape(b), "bad-house-charter-add");
        b = a;   // the related-issuer declaration is required, as for an Ethereum entry
        b.nRelated = HOUSE_RELATED_UNDECLARED;
        BOOST_CHECK_EQUAL(GuCharterShape(b), "bad-house-charter-add");
    }
    {   // Section 5: up to 8 live entries, native ones included.
        CUnitsView units(nullptr);
        for (int i = 0; i < 9; i++)
            GuPutToken(units, uint256S(strprintf("6775b%d", i)), i % 2 ? ISSUED_KIND_GOLD_MG : ISSUED_KIND_USD_CENTS);
        for (int i = 0; i < 8; i++)
            BOOST_CHECK_MESSAGE(ApplyHouseCharter(units, GuNativeEntry(6, uint256S(strprintf("6775b%d", i))), 200 + i, CharterClock(t0 + 60 * i), gp, strReject), strReject);
        BOOST_CHECK(!ApplyHouseCharter(units, GuNativeEntry(6, uint256S("6775b8")), 210, CharterClock(t0 + 600), gp, strReject));
        BOOST_CHECK_EQUAL(strReject, "bad-house-charter-full");
    }
}

// Section 6: native gold/sECX pools from launch (the switch); dollar pools keep nDollarPoolTime; freeze-keyed tokens
// stay out of pools (R1-6); the general kind and LP shares never (pools are named for gold and USD only).
BOOST_AUTO_TEST_CASE(gu_doc_p3_pools)
{
    const uint256 gold = uint256S("6775c1"), goldFrozenKey = uint256S("6775c2"), usd = uint256S("6775c3"),
                  gen = uint256S("6775c4");
    CCoinsView base;
    const auto fnPool = [&](const uint256& t, int nHeight) {
        IssuedPoolCreate pc;
        pc.tokenID = t;
        pc.nFeeBps = 30;
        pc.nInitUnits = 100000;
        pc.nInitSats = 10000000;
        uint64_t nLpSupply = 0;
        PoolLpMintInitial(pc.nInitUnits, pc.nInitSats, pc.nLpOut, nLpSupply);
        CMutableTransaction p = GuTokenTx(ISSUED_OP_POOL_CREATE, 2, 3);
        p.vchIssuedPayload = GuEnc(pc);
        CCoinsViewCache v(&base);
        v.AddCoin(p.vin[0].prevout, GuCoin(t, pc.nInitUnits), false);
        v.AddCoin(p.vin[1].prevout, Coin(CTxOut(pc.nInitSats, CScript() << OP_TRUE), 5, false, false, false, uint256()), false);
        CUnitsView units(nullptr);   // each try on fresh state
        GuPutToken(units, gold, ISSUED_KIND_GOLD_MG);
        GuPutToken(units, goldFrozenKey, ISSUED_KIND_GOLD_MG, true);
        GuPutToken(units, usd, ISSUED_KIND_USD_CENTS);
        GuPutToken(units, gen, ISSUED_KIND_GENERAL);
        return GuConnect(p, v, units, nHeight);
    };
    const int64_t nDollarBefore = Params().GetConsensus().nDollarPoolTime;
    const int64_t nNoteBefore = Params().GetConsensus().nNotePoolTime;
    UpdateLaterRuleTimes(nNoteBefore, Consensus::LATER_RULE_NEVER);
    {   // Before the switch: no gold pool (as today).
        GuSwitch sw(Consensus::NATIVE_TOKEN_HEIGHT_NEVER);
        BOOST_CHECK_EQUAL(fnPool(gold, 100), "bad-issued-pool-kind");
    }
    {
        GuSwitch sw(150);
        BOOST_CHECK_EQUAL(fnPool(gold, 149), "bad-issued-pool-kind");
        const std::string strGold = fnPool(gold, 150);
        BOOST_CHECK_MESSAGE(strGold != "bad-issued-pool-kind" && strGold != "bad-issued-pool-freeze-key",
                            "a gold pool from the switch is refused for its kind: " + strGold);
        BOOST_CHECK_EQUAL(fnPool(goldFrozenKey, 150), "bad-issued-pool-freeze-key");
        BOOST_CHECK_EQUAL(fnPool(gen, 150), "bad-issued-pool-kind");
        // Dollar pools keep their own time: still shut with the switch on.
        BOOST_CHECK_EQUAL(fnPool(usd, 150), "bad-issued-pool-kind");
        // With dollar pools open, the general kind still never.
        UpdateLaterRuleTimes(nNoteBefore, 0);
        BOOST_CHECK_EQUAL(fnPool(gen, 150), "bad-issued-pool-kind");
        const std::string strUsd = fnPool(usd, 150);
        BOOST_CHECK_MESSAGE(strUsd != "bad-issued-pool-kind", "a USD pool after nDollarPoolTime: " + strUsd);
    }
    UpdateLaterRuleTimes(nNoteBefore, nDollarBefore);
}

// GU1-P2-b / GU1-P3-e (FR-1 READ-VIEW step 6): under the family switch a POOL_CREATE reads the token's freeze key at
// the block's start as well as so far, so where a ROTATE_FREEZE that removes the key sits in the block (it holds the
// issuer slot, which a POOL_CREATE doesn't take) no longer changes the verdict. Each order is the block so far with or
// without the removal, against the same block start (keyed). Below the switch [ROTATE, POOL_CREATE] passes, as today.
BOOST_AUTO_TEST_CASE(fr1_gu1_p2_b_pool_create_reads_the_freeze_key_at_block_start)
{
    const uint256 gold = uint256S("6775d1");
    CCoinsView base;
    const auto fnPool = [&](bool fKeyedAtStart, bool fKeyedSoFar, int nHeight) {
        IssuedPoolCreate pc;
        pc.tokenID = gold;
        pc.nFeeBps = 30;
        pc.nInitUnits = 100000;
        pc.nInitSats = 10000000;
        uint64_t nLpSupply = 0;
        PoolLpMintInitial(pc.nInitUnits, pc.nInitSats, pc.nLpOut, nLpSupply);
        CMutableTransaction p = GuTokenTx(ISSUED_OP_POOL_CREATE, 2, 3);
        p.vchIssuedPayload = GuEnc(pc);
        CCoinsViewCache v(&base);
        v.AddCoin(p.vin[0].prevout, GuCoin(gold, pc.nInitUnits), false);
        v.AddCoin(p.vin[1].prevout, Coin(CTxOut(pc.nInitSats, CScript() << OP_TRUE), 5, false, false, false, uint256()),
                  false);
        CUnitsView start(nullptr), sofar(nullptr);
        GuPutToken(start, gold, ISSUED_KIND_GOLD_MG, fKeyedAtStart);
        GuPutToken(sofar, gold, ISSUED_KIND_GOLD_MG, fKeyedSoFar);
        LOCK(cs_main);
        ReadViewScope scope(&sofar, &start);
        return GuConnect(p, v, sofar, nHeight);
    };
    const int nFamilyBefore = Params().GetConsensus().nFamilyRuleHeight;
    GuSwitch sw(0);
    for (int nSwitch : {Consensus::FAMILY_RULE_HEIGHT_NEVER, 151, 150}) {
        UpdateFamilyRuleHeight(nSwitch);
        const bool fOn = nSwitch == 150;
        // [ROTATE removing the key, POOL_CREATE]: keyed at the block's start, unkeyed so far.
        const std::string strRemovedFirst = fnPool(true, false, 150);
        if (fOn) {
            BOOST_CHECK_EQUAL(strRemovedFirst, "bad-issued-pool-freeze-key");
        } else {
            BOOST_CHECK_MESSAGE(strRemovedFirst != "bad-issued-pool-freeze-key" &&
                                    strRemovedFirst != "bad-issued-pool-kind",
                                "below the switch the removal earlier in the block counts: " + strRemovedFirst);
        }
        // [POOL_CREATE, ROTATE removing the key]: keyed both ways: refused under either rule.
        BOOST_CHECK_EQUAL(fnPool(true, true, 150), "bad-issued-pool-freeze-key");
        // An unkeyed token: nothing in a block can key it (a ROTATE replaces or removes a key, never adds one).
        const std::string strUnkeyed = fnPool(false, false, 150);
        BOOST_CHECK_MESSAGE(strUnkeyed != "bad-issued-pool-freeze-key" && strUnkeyed != "bad-issued-pool-kind",
                            "an unkeyed gold token's pool: " + strUnkeyed);
    }
    UpdateFamilyRuleHeight(nFamilyBefore);
}

// ===========================================================================
// Piece 4: the house's USD rate (section 3; draft 3 "USD rate"; draft 4 M): a USD bid and ask in cents per gram beside
// the ECX rate, under the ECX rate's spread, rise cap and restore rules.
// ===========================================================================

// From bytes: the USD fields follow from the kind, never from the payload's size.
BOOST_AUTO_TEST_CASE(gu_doc_p4_usd_fields_follow_the_kind)
{
    HouseRate r;
    r.nHouseID = 4;
    r.nKind = HOUSE_RATE_POST;
    r.nBid = r.nAsk = 100000;
    r.vchRateSig.assign(71, 0x30);
    const auto fnShapeBytes = [](const std::vector<unsigned char>& v) {
        CMutableTransaction mtx;
        mtx.nVersion = TRANSACTION_HOUSE_VERSION;
        mtx.nHouseOp = HOUSE_OP_RATE;
        mtx.vin.emplace_back(COutPoint(uint256S("677501"), 0));
        mtx.vout.emplace_back(1000, CScript() << OP_TRUE);
        mtx.vchHousePayload = v;
        CValidationState state;
        CheckHouseTransactionShape(CTransaction(mtx), state);
        return state.GetRejectReason();
    };
    std::vector<unsigned char> vPost = GuEnc(r);
    BOOST_CHECK_EQUAL(fnShapeBytes(vPost), "");
    // A plain POST with sixteen more bytes is not a USD post.
    std::vector<unsigned char> vLong = vPost;
    vLong.insert(vLong.end(), 16, 0x01);
    BOOST_CHECK(fnShapeBytes(vLong) != "");
    // A POST_USD without its two fields is refused.
    r.nKind = HOUSE_RATE_POST_USD;
    r.nUsdBid = r.nUsdAsk = 7500;
    std::vector<unsigned char> vUsd = GuEnc(r);
    BOOST_CHECK_EQUAL(fnShapeBytes(vUsd), "");
    BOOST_REQUIRE(vUsd.size() == vPost.size() + 16);
    std::vector<unsigned char> vShort(vUsd.begin(), vUsd.end() - 16);
    BOOST_CHECK(fnShapeBytes(vShort) != "");
}

// Section 3 / draft 3: the switch; then the USD rate takes effect from the next block, as the ECX rate does.
BOOST_AUTO_TEST_CASE(gu_doc_p4_usd_rate_switch)
{
    CKey key;
    key.MakeNewKey(true);
    {
        GuSwitch sw(Consensus::NATIVE_TOKEN_HEIGHT_NEVER);
        GuChain c;
        BOOST_REQUIRE_EQUAL(c.Tx(GU_T0 - 600, c.SetKey(key)), "");
        BOOST_CHECK_EQUAL(c.Tx(GU_T0, c.PostUsd(key, 100000, 7500)), "bad-house-rate-not-yet");
        BOOST_CHECK(c.Rows(UNITS_HOUSE_RATE_USD).empty());
        BOOST_CHECK(c.Rows(UNITS_HOUSE_RATE).empty());   // a refused post writes neither rate
    }
    {   // The switch at height 3, both sides.
        GuSwitch sw(3);
        GuChain c;
        BOOST_REQUIRE_EQUAL(c.Tx(GU_T0 - 600, c.SetKey(key)), "");                   // 1
        BOOST_CHECK_EQUAL(c.Tx(GU_T0, c.PostUsd(key, 100000, 7500)), "bad-house-rate-not-yet");   // 2
        BOOST_CHECK_EQUAL(c.Tx(GU_T0 + 600, c.PostUsd(key, 100000, 7500)), "");     // 3
        BOOST_CHECK(c.RateAt(3, RATE_SERIES_USD) == std::make_pair((uint64_t)0, (uint64_t)0));
        BOOST_CHECK(c.RateAt(4, RATE_SERIES_USD) == std::make_pair((uint64_t)7500, (uint64_t)7500));
        BOOST_CHECK(c.RateAt(4, RATE_SERIES_ECX) == std::make_pair((uint64_t)100000, (uint64_t)100000));
    }
}

// P4-e (design 12-23, gateway cd43997, within D-2026-12-23-3): "Any live house may post a USD rate. It is used only
// where the house's charter names USD tokens." (Section 3's "if its charter names USD tokens" now means where it is
// used, not who may post.) So the post is taken with or without a USD charter entry.
BOOST_AUTO_TEST_CASE(gu_doc_p4_usd_rate_any_live_house_may_post)
{
    GuSwitch sw(0);
    CKey key;
    key.MakeNewKey(true);
    Consensus::GramParams gp;
    const uint256 gold = uint256S("6775d1"), usd = uint256S("6775d2");
    const auto fnChain = [&](GuChain& c, const std::vector<uint256>& vEntry) {
        BOOST_REQUIRE_EQUAL(c.Block(GU_T0 - 1200, [&](CUnitsView& v, uint32_t nHeight) {
            GuPutToken(v, gold, ISSUED_KIND_GOLD_MG);
            GuPutToken(v, usd, ISSUED_KIND_USD_CENTS);
            std::string strReject;
            for (size_t i = 0; i < vEntry.size(); i++)
                if (!ApplyHouseCharter(v, GuNativeEntry(GU_HOUSE, vEntry[i]), nHeight, CharterClock(GU_T0 - 1200), gp, strReject))
                    return strReject;
            return std::string();
        }), "");
        BOOST_REQUIRE_EQUAL(c.Tx(GU_T0 - 600, c.SetKey(key)), "");
    };
    {   // No charter at all.
        GuChain c;
        fnChain(c, {});
        BOOST_CHECK_EQUAL(c.Tx(GU_T0, c.PostUsd(key, 100000, 7500)), "");   // P4-e: any live house may post
    }
    {   // A charter naming only a gold token.
        GuChain c;
        fnChain(c, {gold});
        BOOST_CHECK_EQUAL(c.Tx(GU_T0, c.PostUsd(key, 100000, 7500)), "");   // P4-e: any live house may post
    }
    {   // A charter naming a USD token: the USD rate is taken.
        GuChain c;
        fnChain(c, {gold, usd});
        BOOST_CHECK_EQUAL(c.Tx(GU_T0, c.PostUsd(key, 100000, 7500)), "");
    }
}

// Draft 4 M: the ECX rate's spread and rise cap apply to the USD rate, at the same boundaries; a USD refusal reads
// bad-house-rate-usd-X where the ECX one reads bad-house-rate-X; and a refused POST_USD changes neither rate.
BOOST_AUTO_TEST_CASE(gu_doc_p4_usd_rate_mirrors_the_ecx_rules)
{
    GuSwitch sw(0);
    CKey key;
    key.MakeNewKey(true);
    const Consensus::GramParams& gp = Params().GetConsensus().GramAt(1);
    const uint64_t nSpread = gp.nRateSpreadBps, nRise = gp.nRateRiseBps;
    BOOST_REQUIRE(nSpread > 0 && nRise > 0);
    // Boundaries computed from the rule, exact in integers for these bases: ask <= bid x (1 + spread), and the bid at
    // most base x (1 + rise) once a day has passed since the last post (the base is the lowest bid in effect over it).
    const uint64_t nUsd0 = 8000, nEcx0 = 100000;
    BOOST_REQUIRE((nUsd0 * (10000 + nRise)) % 10000 == 0 && (nEcx0 * (10000 + nRise)) % 10000 == 0);
    const uint64_t nUsdTop = nUsd0 * (10000 + nRise) / 10000, nEcxTop = nEcx0 * (10000 + nRise) / 10000;
    BOOST_REQUIRE((nUsdTop * (10000 + nSpread)) % 10000 == 0 && (nEcxTop * (10000 + nSpread)) % 10000 == 0);
    const uint64_t nUsdWide = nUsdTop * (10000 + nSpread) / 10000, nEcxWide = nEcxTop * (10000 + nSpread) / 10000;

    {   // The USD series.
        GuChain c;
        BOOST_REQUIRE_EQUAL(c.Tx(GU_T0 - 600, c.SetKey(key)), "");
        BOOST_REQUIRE_EQUAL(c.Tx(GU_T0, c.PostUsd(key, nEcx0, nUsd0)), "");
        const auto vRate = c.Rows(UNITS_HOUSE_RATE), vRateUsd = c.Rows(UNITS_HOUSE_RATE_USD);
        const int64_t t = GU_T0 + 2 * GU_DAY;
        BOOST_CHECK_EQUAL(c.Tx(t, c.PostUsd(key, nEcx0, nUsdTop + 1)), "bad-house-rate-usd-rise");
        // Refused: neither series changed (the ECX part, a valid re-post, wasn't written either).
        BOOST_CHECK(c.Rows(UNITS_HOUSE_RATE) == vRate);
        BOOST_CHECK(c.Rows(UNITS_HOUSE_RATE_USD) == vRateUsd);
        BOOST_CHECK_EQUAL(c.Tx(t + 600, c.PostUsd(key, nEcx0, nUsdTop)), "");
        BOOST_CHECK_EQUAL(c.Tx(t + 1200, c.PostUsd(key, nEcx0, nUsdTop, nUsdWide + 1)), "bad-house-rate-usd-spread");
        BOOST_CHECK_EQUAL(c.Tx(t + 1800, c.PostUsd(key, nEcx0, nUsdTop, nUsdWide)), "");
        const uint32_t h = c.NextHeight();
        BOOST_CHECK(c.RateAt(h, RATE_SERIES_USD) == std::make_pair(nUsdTop, nUsdWide));
        BOOST_CHECK(c.RateAt(h, RATE_SERIES_ECX) == std::make_pair(nEcx0, nEcx0));
        // A USD cut is never capped (no fall cap), as the ECX rate's.
        BOOST_CHECK_EQUAL(c.Tx(t + 2400, c.PostUsd(key, nEcx0, 1)), "");
        // And the ask can't sit below the bid (shape).
        HouseRate bad;
        bad.nHouseID = GU_HOUSE;
        bad.nKind = HOUSE_RATE_POST_USD;
        bad.nBid = bad.nAsk = nEcx0;
        bad.nUsdBid = 9000;
        bad.nUsdAsk = 8999;
        bad.vchRateSig.assign(71, 0x30);
        CMutableTransaction mtx = c.RateTx(bad);
        CValidationState state;
        CheckHouseTransactionShape(CTransaction(mtx), state);
        BOOST_CHECK(state.GetRejectReason() != "");
    }
    {   // The ECX series at the same boundaries, unprefixed; a refused ECX part leaves the USD rate alone too.
        GuChain c;
        BOOST_REQUIRE_EQUAL(c.Tx(GU_T0 - 600, c.SetKey(key)), "");
        BOOST_REQUIRE_EQUAL(c.Tx(GU_T0, c.PostUsd(key, nEcx0, nUsd0)), "");
        const auto vRate = c.Rows(UNITS_HOUSE_RATE), vRateUsd = c.Rows(UNITS_HOUSE_RATE_USD);
        const int64_t t = GU_T0 + 2 * GU_DAY;
        BOOST_CHECK_EQUAL(c.Tx(t, c.PostUsd(key, nEcxTop + 1, nUsd0 + 1)), "bad-house-rate-rise");
        BOOST_CHECK(c.Rows(UNITS_HOUSE_RATE) == vRate);
        BOOST_CHECK(c.Rows(UNITS_HOUSE_RATE_USD) == vRateUsd);
        BOOST_CHECK_EQUAL(c.Tx(t + 600, c.PostUsd(key, nEcxTop, nUsd0)), "");
        BOOST_CHECK_EQUAL(c.Tx(t + 1200, c.PostUsd(key, nEcxTop, nUsd0, 0, nEcxWide + 1)), "bad-house-rate-spread");
        BOOST_CHECK_EQUAL(c.Tx(t + 1800, c.PostUsd(key, nEcxTop, nUsd0, 0, nEcxWide)), "");
    }
}

// Section 3: the till counts USD at the 30-day highest USD ask (F's A30usd), the USD series alone; and draft 4 J: a
// USD post in a block doesn't change that block's reads (it takes effect from the next block), so where it sits in
// its block can't change a count.
BOOST_AUTO_TEST_CASE(gu_doc_p4_usd_30_day_high)
{
    GuSwitch sw(0);
    CKey key;
    key.MakeNewKey(true);
    GuChain c;
    BOOST_REQUIRE_EQUAL(c.Tx(GU_T0 - 600, c.SetKey(key)), "");               // 1
    BOOST_REQUIRE_EQUAL(c.Tx(GU_T0, c.PostUsd(key, 100000, 8000)), "");      // 2: USD ask 8000
    BOOST_REQUIRE_EQUAL(c.Tx(GU_T0 + 2 * GU_DAY, c.PostUsd(key, 100000, 7000)), "");   // 3: cut to 7000
    // The cut: 7000 is in effect, but the 30-day high is still 8000.
    BOOST_CHECK(c.RateAt(4, RATE_SERIES_USD) == std::make_pair((uint64_t)7000, (uint64_t)7000));
    BOOST_CHECK_EQUAL(c.WindowAsk(4, GU_T0 + 3 * GU_DAY, 30, RATE_SERIES_USD), 8000u);
    BOOST_CHECK_EQUAL(c.WindowAsk(4, GU_T0 + 20 * GU_DAY, 30, RATE_SERIES_USD), 8000u);
    // Long after, only 7000 is left in the window.
    BOOST_CHECK_EQUAL(c.WindowAsk(4, GU_T0 + 40 * GU_DAY, 30, RATE_SERIES_USD), 7000u);
    // The ECX series' high is its own (sats per gram), untouched by USD posts.
    BOOST_CHECK_EQUAL(c.WindowAsk(4, GU_T0 + 3 * GU_DAY, 30, RATE_SERIES_ECX), 100000u);

    // J: a raise posted in block 4 is not in block 4's own read, and is from block 5.
    BOOST_REQUIRE_EQUAL(c.Tx(GU_T0 + 4 * GU_DAY, c.PostUsd(key, 100000, 8750)), "");   // 4: +25% of 7000
    BOOST_CHECK_EQUAL(c.WindowAsk(4, GU_T0 + 4 * GU_DAY, 0, RATE_SERIES_USD), 7000u);
    BOOST_CHECK_EQUAL(c.WindowAsk(5, GU_T0 + 4 * GU_DAY, 0, RATE_SERIES_USD), 8750u);
    BOOST_CHECK_EQUAL(c.WindowAsk(4, GU_T0 + 4 * GU_DAY, 30, RATE_SERIES_USD), 8000u);
    BOOST_CHECK_EQUAL(c.WindowAsk(5, GU_T0 + 4 * GU_DAY, 30, RATE_SERIES_USD), 8750u);

    // Disconnect restores the USD series exactly (draft 4 J).
    const auto vBefore = c.Rows(UNITS_HOUSE_RATE_USD);
    const auto vDayBefore = c.Rows(UNITS_RATE_DAY_USD);
    BOOST_REQUIRE_EQUAL(c.Tx(GU_T0 + 6 * GU_DAY, c.PostUsd(key, 100000, 9000)), "");
    BOOST_CHECK(c.Rows(UNITS_HOUSE_RATE_USD) != vBefore);
    c.Undo();
    BOOST_CHECK(c.Rows(UNITS_HOUSE_RATE_USD) == vBefore);
    BOOST_CHECK(c.Rows(UNITS_RATE_DAY_USD) == vDayBefore);
}

// ===========================================================================
// Design's 12-23 answers (gateway cd43997, e551184): rule K's floor, P1-a, P2-c, P3-a.
// ===========================================================================

// Draft 4 K: a floor per kind, in the token's base units: 1,000 cents for USD, 100 mg for gold, 1 base unit for the
// general kind, whatever its decimals.
BOOST_AUTO_TEST_CASE(gu_doc_k_burn_floor_per_kind_in_base_units)
{
    CKey issuer;
    issuer.MakeNewKey(true);
    const auto fn = [&](uint8_t nKind, uint8_t nDecimals, uint64_t nMin) {
        IssuedCreateV2 c = GuCreate(issuer, nKind);
        if (nKind == ISSUED_KIND_GENERAL)
            c.nDecimals = nDecimals;
        c.nBurnMinUnits = nMin;
        return GuCreateShape(c);
    };
    // The general kind: 1 base unit at any decimals (an 8-decimal token's 1 is 0.00000001 of its unit), never 0.
    for (uint8_t nDec : {(uint8_t)0, (uint8_t)2, (uint8_t)8, ISSUED_DECIMALS_MAX}) {
        BOOST_CHECK_EQUAL(fn(ISSUED_KIND_GENERAL, nDec, 1), "");
        BOOST_CHECK_EQUAL(fn(ISSUED_KIND_GENERAL, nDec, 0), "bad-issued-create-burn-min");
    }
    // USD and gold keep their floors.
    BOOST_CHECK_EQUAL(fn(ISSUED_KIND_USD_CENTS, 0, 999), "bad-issued-create-burn-min");
    BOOST_CHECK_EQUAL(fn(ISSUED_KIND_USD_CENTS, 0, 1000), "");
    BOOST_CHECK_EQUAL(fn(ISSUED_KIND_GOLD_MG, 0, 99), "bad-issued-create-burn-min");
    BOOST_CHECK_EQUAL(fn(ISSUED_KIND_GOLD_MG, 0, 100), "");

    // At connect: an 8-decimal general token declared at the floor burns a single base unit.
    GuSwitch sw(0);
    CUnitsView units(nullptr);
    CCoinsView base;
    IssuedCreateV2 c = GuCreate(issuer, ISSUED_KIND_GENERAL);
    c.nDecimals = 8;
    c.nBurnMinUnits = 1;
    c.strTicker = "SILV8";
    const CMutableTransaction mtx = GuSigned(issuer, c);
    {
        CCoinsViewCache v(&base);
        BOOST_REQUIRE_EQUAL(GuConnect(mtx, v, units, 10), "");
    }
    const uint256 id = CTransaction(mtx).GetHash();
    {
        CCoinsViewCache v(&base);
        BOOST_REQUIRE_EQUAL(GuConnect(GuMint(id, issuer, 1000), v, units, 11), "");
    }
    CMutableTransaction b = GuBurnV2(id, 1, ISSUED_BURN_OFFCHAIN, std::vector<unsigned char>(ISSUED_BURN_REF_SIZE, 0x22));
    CCoinsViewCache v(&base);
    v.AddCoin(b.vin[0].prevout, GuCoin(id, 1), false);
    BOOST_CHECK_EQUAL(GuShape(b), "");
    BOOST_CHECK_EQUAL(GuConnect(b, v, units, 12), "");
}

// P1-a: a charter ADD of a native token whose burn minimum is above the native-demand minimum (10,000 mg for gold,
// 100,000 cents for USD) is refused; exactly the minimum is accepted. Issuers outside houses keep any minimum.
BOOST_AUTO_TEST_CASE(gu_doc_p1a_charter_caps_the_burn_minimum)
{
    GuSwitch sw(0);
    const Consensus::GramParams gp;
    const auto fnAdd = [&](uint8_t nKind, uint64_t nMin) {
        const uint256 id = uint256S(strprintf("6776%02x%010x", (int)nKind, nMin));
        CUnitsView units(nullptr);
        CIssuedToken t;
        t.tokenID = id;
        t.nKind = nKind;
        t.strTicker = "TOK";
        t.nBurnMinUnits = nMin;
        units.Put(IssuedTokenKey(id), t);
        std::string strReject;
        return ApplyHouseCharter(units, GuNativeEntry(5, id), 200, CharterClock(200 * GU_DAY), gp, strReject) ? std::string() : strReject;
    };
    BOOST_CHECK_EQUAL(fnAdd(ISSUED_KIND_GOLD_MG, 100), "");
    BOOST_CHECK_EQUAL(fnAdd(ISSUED_KIND_GOLD_MG, 10000), "");
    BOOST_CHECK_EQUAL(fnAdd(ISSUED_KIND_GOLD_MG, 10001), "bad-house-charter-native-burnmin");
    BOOST_CHECK_EQUAL(fnAdd(ISSUED_KIND_GOLD_MG, 1000000), "bad-house-charter-native-burnmin");
    BOOST_CHECK_EQUAL(fnAdd(ISSUED_KIND_USD_CENTS, 1000), "");
    BOOST_CHECK_EQUAL(fnAdd(ISSUED_KIND_USD_CENTS, 100000), "");
    BOOST_CHECK_EQUAL(fnAdd(ISSUED_KIND_USD_CENTS, 100001), "bad-house-charter-native-burnmin");
    // Issuers outside houses keep any minimum: CREATE_V2 takes one above the cap.
    CKey issuer;
    issuer.MakeNewKey(true);
    IssuedCreateV2 g = GuCreate(issuer, ISSUED_KIND_GOLD_MG);
    g.nBurnMinUnits = 10001;
    BOOST_CHECK_EQUAL(GuCreateShape(g), "");
    IssuedCreateV2 u = GuCreate(issuer, ISSUED_KIND_USD_CENTS);
    u.nBurnMinUnits = 100001;
    BOOST_CHECK_EQUAL(GuCreateShape(u), "");
}

// P3-a: GOLD_B section 2's keep-one-entry rule counts gold entries only (Ethereum entries and native gold tokens). A
// USD entry doesn't let a house drop its last gold entry; a USD entry may go while a gold entry stays; and a house whose
// only entry is USD may remove it (freebankd's added case, 12-23: no gold entry, nothing to keep).
BOOST_AUTO_TEST_CASE(gu_doc_p3a_keep_one_gold_entry)
{
    GuSwitch sw(0);
    const Consensus::GramParams gp;
    const uint256 gold = uint256S("6776a1"), usd = uint256S("6776a2"), usd2 = uint256S("6776a3");
    const HouseCharter eth1 = GuEthEntry(5, 0x45), eth2 = GuEthEntry(5, 0x46), ng = GuNativeEntry(5, gold),
                       nu = GuNativeEntry(5, usd), nu2 = GuNativeEntry(5, usd2);
    // ADD the entries in order (an entry's index is its place), then REMOVE the listed indexes in turn: every REMOVE
    // but the last must pass; the result is the last one's.
    const auto fn = [&](const std::vector<HouseCharter>& vAdd, const std::vector<uint32_t>& vRemove) {
        CUnitsView units(nullptr);
        GuPutToken(units, gold, ISSUED_KIND_GOLD_MG);
        GuPutToken(units, usd, ISSUED_KIND_USD_CENTS);
        GuPutToken(units, usd2, ISSUED_KIND_USD_CENTS);
        std::string strReject;
        int64_t t = 200 * GU_DAY;
        for (const HouseCharter& a : vAdd) {
            if (!ApplyHouseCharter(units, a, 200, CharterClock(t), gp, strReject))
                return "add: " + strReject;
            t += 60;
        }
        for (size_t i = 0; i < vRemove.size(); i++) {
            const bool fOk = ApplyHouseCharter(units, GuRemoveEntry(vAdd[vRemove[i]], vRemove[i]), 201, CharterClock(t), gp, strReject);
            t += 60;
            if (i + 1 == vRemove.size())
                return fOk ? std::string() : strReject;
            if (!fOk)
                return "earlier remove: " + strReject;
        }
        return std::string("no remove");
    };
    // The last gold entry stays, whatever USD entries there are.
    BOOST_CHECK_EQUAL(fn({eth1, nu}, {0}), "bad-house-charter-last");
    BOOST_CHECK_EQUAL(fn({ng, nu}, {0}), "bad-house-charter-last");
    BOOST_CHECK_EQUAL(fn({ng, nu, nu2}, {0}), "bad-house-charter-last");
    BOOST_CHECK_EQUAL(fn({eth1, eth2, nu}, {0, 1}), "bad-house-charter-last");   // eth1 leaving doesn't stay
    BOOST_CHECK_EQUAL(fn({nu, ng}, {0}), "");                                     // USD may go first...
    BOOST_CHECK_EQUAL(fn({nu, ng}, {0, 1}), "bad-house-charter-last");            // ...but then gold stays
    BOOST_CHECK_EQUAL(fn({eth1}, {0}), "bad-house-charter-last");                 // as before the switch
    // A USD entry may go while a gold entry stays; either form of gold counts.
    BOOST_CHECK_EQUAL(fn({ng, nu}, {1}), "");
    BOOST_CHECK_EQUAL(fn({eth1, nu}, {1}), "");
    BOOST_CHECK_EQUAL(fn({eth1, ng}, {0}), "");   // a native gold entry is a gold entry
    BOOST_CHECK_EQUAL(fn({eth1, ng}, {1}), "");
    // A house whose only entries are USD may remove them.
    BOOST_CHECK_EQUAL(fn({nu}, {0}), "");
    BOOST_CHECK_EQUAL(fn({nu, nu2}, {0, 1}), "");
}

// P2-c: the token record stores the height of the last issuer-key change and of the last freeze-key change, each its
// own. Draft 4 doesn't give the starting value or which block a change counts at; those legs assert freebankd's
// statement (12-23, relayed by testing): both start at the CREATE_V2 height, and a rotation sets its own key's height
// to the rotation's block. Disconnect restores them (FB-6: state identical after disconnect).
BOOST_AUTO_TEST_CASE(gu_doc_p2c_key_change_heights)
{
    GuSwitch sw(0);
    CKey issuer, issuer2, issuer3, freezer, freezer2;
    for (CKey* k : {&issuer, &issuer2, &issuer3, &freezer, &freezer2})
        k->MakeNewKey(true);
    GuChain c;
    BOOST_REQUIRE_EQUAL(c.Empty(GU_T0 - 600), "");
    const CMutableTransaction cf = GuSigned(issuer, GuCreate(issuer, ISSUED_KIND_GOLD_MG, &freezer));
    const uint256 token = CTransaction(cf).GetHash();
    const int hCreate = (int)c.NextHeight();
    BOOST_REQUIRE_EQUAL(c.Tx(GU_T0, cf), "");
    CIssuedToken rec;
    BOOST_REQUIRE(c.Token(token, rec));
    BOOST_CHECK_EQUAL(rec.nIssuerKeyHeight, hCreate);   // freebankd's statement
    BOOST_CHECK_EQUAL(rec.nFreezeKeyHeight, hCreate);   // freebankd's statement
    BOOST_REQUIRE_EQUAL(c.Empty(GU_T0 + 600), "");
    const auto vTokenAtCreate = c.Rows(UNITS_ISSUED_TOKEN);

    // An issuer-key change moves the issuer key's height only.
    const int hIssuer = (int)c.NextHeight();
    BOOST_REQUIRE_EQUAL(c.Tx(GU_T0 + 1200, GuRotateIssuer(token, issuer, issuer2)), "");
    BOOST_REQUIRE(c.Token(token, rec));
    BOOST_CHECK_EQUAL(rec.nIssuerKeyHeight, hIssuer);   // the rotation's block: freebankd's statement
    BOOST_CHECK_EQUAL(rec.nFreezeKeyHeight, hCreate);
    // A freeze-key change (signed by the new issuer key, in force from the block after its rotation) moves the freeze
    // key's height only.
    const int hFreeze = (int)c.NextHeight();
    BOOST_REQUIRE_EQUAL(c.Tx(GU_T0 + 1800, GuRotateFreeze(token, issuer2, freezer, &freezer2)), "");
    BOOST_REQUIRE(c.Token(token, rec));
    BOOST_CHECK_EQUAL(rec.nFreezeKeyHeight, hFreeze);
    BOOST_CHECK_EQUAL(rec.nIssuerKeyHeight, hIssuer);
    // The last change is what's stored: a second issuer-key change, then the freeze key's removal (a change too).
    const int hIssuer2 = (int)c.NextHeight();
    BOOST_REQUIRE_EQUAL(c.Tx(GU_T0 + 2400, GuRotateIssuer(token, issuer2, issuer3)), "");
    const int hRemove = (int)c.NextHeight();
    BOOST_REQUIRE_EQUAL(c.Tx(GU_T0 + 3000, GuRotateFreeze(token, issuer3, freezer2, nullptr)), "");
    BOOST_REQUIRE(c.Token(token, rec));
    BOOST_CHECK_EQUAL(rec.nIssuerKeyHeight, hIssuer2);
    BOOST_CHECK_EQUAL(rec.nFreezeKeyHeight, hRemove);

    // Disconnect, one block at a time: each height goes back to its value before that block.
    c.Undo();
    BOOST_REQUIRE(c.Token(token, rec));
    BOOST_CHECK_EQUAL(rec.nFreezeKeyHeight, hFreeze);
    BOOST_CHECK_EQUAL(rec.nIssuerKeyHeight, hIssuer2);
    c.Undo();
    BOOST_REQUIRE(c.Token(token, rec));
    BOOST_CHECK_EQUAL(rec.nIssuerKeyHeight, hIssuer);
    c.Undo();
    BOOST_REQUIRE(c.Token(token, rec));
    BOOST_CHECK_EQUAL(rec.nFreezeKeyHeight, hCreate);
    BOOST_CHECK_EQUAL(rec.nIssuerKeyHeight, hIssuer);
    c.Undo();
    BOOST_REQUIRE(c.Token(token, rec));
    BOOST_CHECK_EQUAL(rec.nIssuerKeyHeight, hCreate);
    BOOST_CHECK(c.Rows(UNITS_ISSUED_TOKEN) == vTokenAtCreate);

    // A token created with no freeze key: both start at its CREATE_V2 height (freebankd's statement).
    const CMutableTransaction cn = GuSigned(issuer, GuCreate(issuer, ISSUED_KIND_USD_CENTS));
    const int hCreate2 = (int)c.NextHeight();
    BOOST_REQUIRE_EQUAL(c.Tx(GU_T0 + 3600, cn), "");
    BOOST_REQUIRE(c.Token(CTransaction(cn).GetHash(), rec));
    BOOST_CHECK_EQUAL(rec.nIssuerKeyHeight, hCreate2);
    BOOST_CHECK_EQUAL(rec.nFreezeKeyHeight, hCreate2);
}

// ===========================================================================
// Piece 5: gold and USD in the till (draft 4 F, exact), the DEFER lock's token part (draft 4 C), reserve proofs that
// count token coins (draft 4 I), every native read at the block's start (draft 4 J).
// ===========================================================================

// Draft 4 F (exact): K = sum of c_i, c_i = min(t_i, floor(T / 2)), T = sum of t_i; till = S + min(K, S). One issuer
// counts half its holdings (rounded down), no token counts for more than half, and the tokens count for at most S.
BOOST_AUTO_TEST_CASE(gu_doc_p5_half_rule_arithmetic)
{
    BOOST_CHECK_EQUAL(TillTokenHalfSum(std::vector<uint64_t>()), 0u);
    BOOST_CHECK_EQUAL(TillTokenHalfSum({1000}), 500u);          // one issuer: half
    BOOST_CHECK_EQUAL(TillTokenHalfSum({1001}), 500u);          // floor(T / 2)
    BOOST_CHECK_EQUAL(TillTokenHalfSum({1}), 0u);
    BOOST_CHECK_EQUAL(TillTokenHalfSum({500, 500}), 1000u);     // each exactly half: all of it counts
    BOOST_CHECK_EQUAL(TillTokenHalfSum({501, 500}), 1000u);     // T 1001, half 500: 500 + 500
    BOOST_CHECK_EQUAL(TillTokenHalfSum({600, 400}), 900u);      // 500 + 400
    BOOST_CHECK_EQUAL(TillTokenHalfSum({700, 200, 100}), 800u); // 500 + 200 + 100
    BOOST_CHECK_EQUAL(TillTokenHalfSum({1, 1, 1}), 3u);         // T 3, half 1
    BOOST_CHECK_EQUAL(TillTokenHalfSum({4000, 0}), 2000u);      // a t of 0 (USD with no rate) adds nothing to T
    // A sweep against F as written out in this file (GuK).
    int nWrong = 0;
    for (uint64_t a = 0; a <= 40; a++)
        for (uint64_t b = 0; b <= 40; b += 3)
            for (uint64_t c : {0, 1, 7, 50, 200}) {
                const std::vector<uint64_t> vT = {a, b, c};
                if (TillTokenHalfSum(vT) != GuK(vT) && nWrong++ < 5)
                    BOOST_ERROR(strprintf("K(%u, %u, %u): code %u, F %u", a, b, c, TillTokenHalfSum(vT), GuK(vT)));
            }
    BOOST_CHECK_EQUAL(nWrong, 0);
    // till = S + min(K, S), both sides.
    BOOST_CHECK_EQUAL(TillWithTokensMg(1000, 999), 1999u);
    BOOST_CHECK_EQUAL(TillWithTokensMg(1000, 1000), 2000u);
    BOOST_CHECK_EQUAL(TillWithTokensMg(1000, 1001), 2000u);
    BOOST_CHECK_EQUAL(TillWithTokensMg(0, 5000), 0u);   // tokens alone count nothing
    BOOST_CHECK_EQUAL(TillWithTokensMg(7, 0), 7u);
}

// Draft 4 F through the house's own records: t_i is a gold token's unfrozen units (mg), a USD token's
// floor(cents x 1000 / A30usd), or 0 with no USD rate; only the house's live native charter entries count, and a rate
// move or a charter removal applies when the till is read; S = floor(sats x 1000 / A30); nothing before the switch.
// P4-d: no freshness rule (a USD rate stays until replaced; a first USD post no rise cap limits stays inside min(K, S)).
BOOST_AUTO_TEST_CASE(gu_doc_p5_till_counts_holdings)
{
    GuSwitch sw(0);
    GuRealTill real(3000);   // A30 = 3000 sats per gram: S = floor(sats / 3)
    CKey key;
    key.MakeNewKey(true);
    const uint256 g1 = uint256S("6775f1"), g2 = uint256S("6775f2"), u1 = uint256S("6775f3"), u2 = uint256S("6775f4"),
                  gen = uint256S("6775f5");
    GuChain c;
    BOOST_REQUIRE_EQUAL(c.Seed(GU_T0 - 1200, {{g1, ISSUED_KIND_GOLD_MG}, {g2, ISSUED_KIND_GOLD_MG}, {u1, ISSUED_KIND_USD_CENTS},
                                              {u2, ISSUED_KIND_USD_CENTS}, {gen, ISSUED_KIND_GENERAL}}, {g1, g2, u1}), "");
    BOOST_REQUIRE_EQUAL(c.Tx(GU_T0 - 600, c.SetKey(key)), "");
    CHouse house;
    house.nHouseID = GU_HOUSE;

    // No USD rate posted: a USD token counts 0, so T is the gold alone, and one issuer counts half (rounded down).
    const HouseTillTokens vG4000U = {{g1, 4000}, {u1, 100000}}, vG4001 = {{g1, 4001}};
    BOOST_CHECK_EQUAL(c.TokenTillMg(house, vG4000U), 2000u);
    BOOST_CHECK_EQUAL(c.TokenTillMg(house, vG4001), 2000u);

    // A USD rate: bid 7000, ask 7001 cents per gram. t = floor(cents x 1000 / 7001): 7001 cents are 1000 mg exactly,
    // 7000 cents 999 mg (rounded down), 701 cents 100 mg.
    BOOST_REQUIRE_EQUAL(c.Tx(GU_T0, c.PostUsd(key, 100000, 7000, 7001)), "");
    const HouseTillTokens vU7001 = {{u1, 7001}};                         // T 1000: half
    BOOST_CHECK_EQUAL(c.TokenTillMg(house, vU7001), 500u);
    const HouseTillTokens vG1000U7001 = {{g1, 1000}, {u1, 7001}};        // 1000 and 1000, each at half: 2000
    BOOST_CHECK_EQUAL(c.TokenTillMg(house, vG1000U7001), 2000u);
    const HouseTillTokens vG1000U7000 = {{g1, 1000}, {u1, 7000}};        // 1000 and 999, T 1999, half 999: 999 + 999
    BOOST_CHECK_EQUAL(c.TokenTillMg(house, vG1000U7000), 1998u);
    const HouseTillTokens vThree = {{g1, 700}, {g2, 200}, {u1, 701}};    // 700, 200, 100; T 1000, half 500
    BOOST_CHECK_EQUAL(c.TokenTillMg(house, vThree), 800u);
    // A USD token the charter doesn't name, and a general token (draft 4 K: general tokens count in no till): t = 0.
    const HouseTillTokens vStray = {{g1, 1000}, {u2, 7001}, {gen, 5000}};
    BOOST_CHECK_EQUAL(c.TokenTillMg(house, vStray), 500u);

    // till = S + min(K, S) with K = 2000: both sides of K = S, and the floor in S.
    BOOST_CHECK_EQUAL(c.TillMg(house, 5999, vG1000U7001), 3998u);   // S 1999: 1999 + 1999
    BOOST_CHECK_EQUAL(c.TillMg(house, 6000, vG1000U7001), 4000u);   // S 2000 = K
    BOOST_CHECK_EQUAL(c.TillMg(house, 6002, vG1000U7001), 4000u);   // S = floor(2000.67) = 2000
    BOOST_CHECK_EQUAL(c.TillMg(house, 6003, vG1000U7001), 4001u);   // S 2001: all of K counts
    BOOST_CHECK_EQUAL(c.TillMg(house, 0, vG1000U7001), 0u);         // tokens alone count nothing
    BOOST_CHECK_EQUAL(c.TillMg(house, 6003, HouseTillTokens()), 2001u);

    // The switch, both sides: before it no token counts.
    {
        GuSwitch before((int)c.NextHeight() + 1);
        BOOST_CHECK_EQUAL(c.TokenTillMg(house, vG1000U7001), 0u);
        BOOST_CHECK_EQUAL(c.TillMg(house, 6003, vG1000U7001), 2001u);
    }
    {
        GuSwitch at((int)c.NextHeight());
        BOOST_CHECK_EQUAL(c.TokenTillMg(house, vG1000U7001), 2000u);
        BOOST_CHECK_EQUAL(c.TillMg(house, 6003, vG1000U7001), 4001u);
    }

    // A rate move applies when the till is read (F: stored per token, not as grams): the USD rate up to 8000 (inside a
    // day's rise cap on 7000) makes A30usd 8000, so the same 7001 cents now count floor(7001000 / 8000) = 875 mg.
    BOOST_REQUIRE_EQUAL(c.Tx(GU_T0 + 2 * GU_DAY, c.PostUsd(key, 100000, 8000)), "");
    BOOST_CHECK_EQUAL(c.TokenTillMg(house, vU7001), 437u);           // T 875, half 437
    BOOST_CHECK_EQUAL(c.TokenTillMg(house, vG1000U7001), 1812u);     // 1000 and 875; T 1875, half 937: 937 + 875
    const HouseTillTokens vG1000U8000 = {{g1, 1000}, {u1, 8000}};
    BOOST_CHECK_EQUAL(c.TokenTillMg(house, vG1000U8000), 2000u);

    // P4-d: no freshness rule. 100 days on, with no USD post since, the rate still counts.
    BOOST_REQUIRE_EQUAL(c.Empty(GU_T0 + 100 * GU_DAY), "");
    BOOST_CHECK_EQUAL(c.TokenTillMg(house, vG1000U8000), 2000u);

    // A charter removal applies when the till is read: g2's entry (index 1) removed; once the removal has taken effect,
    // g2 counts 0.
    const HouseTillTokens vG1G2 = {{g1, 1000}, {g2, 1000}};
    BOOST_CHECK_EQUAL(c.TokenTillMg(house, vG1G2), 2000u);
    const int64_t tRemove = GU_T0 + 101 * GU_DAY;
    BOOST_REQUIRE_EQUAL(c.Charter(tRemove, GuRemoveEntry(GuNativeEntry(GU_HOUSE, g2), 1)), "");
    BOOST_REQUIRE_EQUAL(c.Empty(tRemove + (int64_t)Consensus::GramParams().nCharterRemovalSecs + 600), "");
    BOOST_CHECK_EQUAL(c.TokenTillMg(house, vG1G2), 500u);

    {   // P4-d and E's bound: a first USD post has no rise cap to limit it, so a lowball rate (1 cent per gram) inflates
        // the USD count. It moves counting only inside the token half: the tokens never count for more than S.
        GuChain d;
        BOOST_REQUIRE_EQUAL(d.Seed(GU_T0 - 1200, {{g1, ISSUED_KIND_GOLD_MG}, {u1, ISSUED_KIND_USD_CENTS}}, {g1, u1}), "");
        BOOST_REQUIRE_EQUAL(d.Tx(GU_T0 - 600, d.SetKey(key)), "");
        BOOST_REQUIRE_EQUAL(d.Tx(GU_T0, d.PostUsd(key, 100000, 1)), "");
        const HouseTillTokens vU1000 = {{u1, 1000}};                   // t = 1,000,000 mg; one issuer: half
        BOOST_CHECK_EQUAL(d.TokenTillMg(house, vU1000), 500000u);
        BOOST_CHECK_EQUAL(d.TillMg(house, 6000, vU1000), 4000u);      // S 2000 + min(500000, 2000)
    }
}

// Design's ask (P4-e, 12-23): a USD rate from a house whose charter names no USD token connects and changes no count:
// a USD token's t_i stays 0. Once the charter names that token, the rate is used for it.
BOOST_AUTO_TEST_CASE(gu_doc_p5_stray_usd_rate_changes_no_count)
{
    GuSwitch sw(0);
    GuRealTill real(3000);
    CKey key;
    key.MakeNewKey(true);
    const uint256 g1 = uint256S("6775e5"), u2 = uint256S("6775e6");
    GuChain c;
    BOOST_REQUIRE_EQUAL(c.Seed(GU_T0 - 1200, {{g1, ISSUED_KIND_GOLD_MG}, {u2, ISSUED_KIND_USD_CENTS}}, {g1}), "");
    BOOST_REQUIRE_EQUAL(c.Tx(GU_T0 - 600, c.SetKey(key)), "");
    CHouse house;
    house.nHouseID = GU_HOUSE;
    const HouseTillTokens vHeld = {{g1, 4000}, {u2, 7000}};
    const uint64_t nK = c.TokenTillMg(house, vHeld), nTill = c.TillMg(house, 30000, vHeld);
    BOOST_CHECK_EQUAL(nK, 2000u);        // g1 alone, at half; u2 at 0
    BOOST_CHECK_EQUAL(nTill, 12000u);    // S 10000 + 2000

    BOOST_CHECK_EQUAL(c.Tx(GU_T0, c.PostUsd(key, 100000, 7000)), "");   // connects
    BOOST_CHECK_EQUAL(c.TokenTillMg(house, vHeld), nK);                 // and changes no count
    BOOST_CHECK_EQUAL(c.TillMg(house, 30000, vHeld), nTill);

    // The charter now names u2: the rate is used for it, t = floor(7000 x 1000 / 7000) = 1000; T 5000, half 2500.
    BOOST_REQUIRE_EQUAL(c.Charter(GU_T0 + 600, GuNativeEntry(GU_HOUSE, u2)), "");
    BOOST_CHECK_EQUAL(c.TokenTillMg(house, vHeld), 3500u);
}

// Draft 4 C and "F, exact": a DEFER locks at least the attested sECX plus ceil(min(K, S) x A30 / 1000) sats; with no
// token part, the attested sECX alone (as before the switch).
BOOST_AUTO_TEST_CASE(gu_doc_p5_defer_lock_adds_the_token_part)
{
    GuSwitch sw(0);
    const uint64_t nA30 = 3001;   // so the products round
    GuRealTill real(nA30);
    CKey key;
    key.MakeNewKey(true);
    const uint256 g1 = uint256S("6775e7"), u1 = uint256S("6775e8"), u2 = uint256S("6775e9");
    GuChain c;
    BOOST_REQUIRE_EQUAL(c.Seed(GU_T0 - 1200, {{g1, ISSUED_KIND_GOLD_MG}, {u1, ISSUED_KIND_USD_CENTS}, {u2, ISSUED_KIND_USD_CENTS}},
                               {g1, u1}), "");
    BOOST_REQUIRE_EQUAL(c.Tx(GU_T0 - 600, c.SetKey(key)), "");
    BOOST_REQUIRE_EQUAL(c.Tx(GU_T0, c.PostUsd(key, 100000, 7000, 7001)), "");
    CHouse house;
    house.nHouseID = GU_HOUSE;
    const auto fnLock = [&](CAmount amountSats, const HouseTillTokens& v) {
        house.amountLastAttestReserves = amountSats;
        house.vAttestTokens = v;
        return c.DeferLock(house);
    };
    const HouseTillTokens v1998 = {{g1, 1000}, {u1, 7000}}, v2000 = {{g1, 1000}, {u1, 7001}}, vUncounted = {{u2, 7001}};
    BOOST_REQUIRE_EQUAL(c.TokenTillMg(house, v1998), 1998u);
    BOOST_REQUIRE_EQUAL(c.TokenTillMg(house, v2000), 2000u);

    // K below S: + ceil(1998 x 3001 / 1000) = ceil(5995.998) = 5996.
    BOOST_CHECK_EQUAL(fnLock(1000000, v1998), 1000000 + 5996);
    // An exact product isn't rounded up: 2000 x 3001 / 1000 = 6002.
    BOOST_CHECK_EQUAL(fnLock(1000000, v2000), 1000000 + 6002);
    // min(K, S) from S's side, S = floor(sats x 1000 / 3001).
    BOOST_CHECK_EQUAL(fnLock(5996, v1998), 5996 + 5996);   // S 1998 = K
    BOOST_CHECK_EQUAL(fnLock(5995, v1998), 5995 + 5993);   // S 1997: ceil(5992.997)
    BOOST_CHECK_EQUAL(fnLock(3000, v1998), 3000 + 2998);   // S 999: ceil(2997.999)
    // A sweep against "F, exact" written out here.
    int nWrong = 0;
    for (CAmount amountSats = 5900; amountSats <= 6100; amountSats++) {
        const uint64_t nS = (uint64_t)amountSats * 1000 / nA30;
        const uint64_t nPart = std::min<uint64_t>(1998, nS);
        const CAmount amountWant = amountSats + (CAmount)((nPart * nA30 + 999) / 1000);
        const CAmount amountGot = fnLock(amountSats, v1998);
        if (amountGot != amountWant && nWrong++ < 5)
            BOOST_ERROR(strprintf("sats %d: lock %d, F %d", amountSats, amountGot, amountWant));
    }
    BOOST_CHECK_EQUAL(nWrong, 0);
    // No token part: the attested sECX alone.
    BOOST_CHECK_EQUAL(fnLock(1000000, HouseTillTokens()), 1000000);
    BOOST_CHECK_EQUAL(fnLock(1000000, vUncounted), 1000000);   // held, but not chartered: counts 0
    {
        GuSwitch before((int)c.NextHeight() + 1);
        BOOST_CHECK_EQUAL(fnLock(1000000, v1998), 1000000);
    }
}

// Draft 4 I, F and J: reserve proofs count a chartered gold or USD token coin at its unfrozen units (frozen as of the
// block's start), never its carrier sats; an uncountable token coin is refused at 0 in the mempool and 100 in a block.
BOOST_AUTO_TEST_CASE(gu_doc_p5_reserve_proofs_count_unfrozen_units)
{
    GuSwitch sw(0);
    CKey owner;
    owner.MakeNewKey(true);
    const CScript script = GetScriptForDestination(owner.GetPubKey().GetID());
    const uint256 houseID = uint256S("6775485f"), hashAsOf = uint256S("6775aa0f");
    const uint32_t nAsOf = 10;
    const int nHeight = 12;
    const uint256 g1 = uint256S("6775d6"), u1 = uint256S("6775d7"), u2 = uint256S("6775d8"), gen = uint256S("6775d9");
    const COutPoint oPlain(uint256S("6775c0"), 0), oGold(uint256S("6775c1"), 0), oGold2(uint256S("6775c2"), 1),
                    oUsd(uint256S("6775c3"), 0), oU2(uint256S("6775c4"), 0), oGen(uint256S("6775c5"), 0),
                    oFull(uint256S("6775c6"), 0);
    // start: the units at the block's start; block: the same, plus a FREEZE earlier in this block.
    CUnitsView start(nullptr), block(nullptr);
    for (CUnitsView* pUnits : {&start, &block}) {
        const Consensus::GramParams gp;
        AdvanceChainClock(*pUnits, 11, GU_T0, gp);
        GuPutToken(*pUnits, g1, ISSUED_KIND_GOLD_MG);
        GuPutToken(*pUnits, u1, ISSUED_KIND_USD_CENTS);
        GuPutToken(*pUnits, u2, ISSUED_KIND_USD_CENTS);
        GuPutToken(*pUnits, gen, ISSUED_KIND_GENERAL);
        std::string strReject;
        BOOST_REQUIRE(ApplyHouseCharter(*pUnits, GuNativeEntry(GU_HOUSE, g1), 5, CharterClock(GU_T0 - 1200), gp, strReject));
        BOOST_REQUIRE(ApplyHouseCharter(*pUnits, GuNativeEntry(GU_HOUSE, u1), 5, CharterClock(GU_T0 - 1200), gp, strReject));
        pUnits->Put(IssuedFrozenKey(oFull.hash, oFull.n), (uint64_t)300);
    }
    start.Put(IssuedFrozenKey(oGold.hash, oGold.n), (uint64_t)1200);
    block.Put(IssuedFrozenKey(oGold.hash, oGold.n), (uint64_t)5000);   // this block's FREEZE: not this block's count

    std::map<COutPoint, Coin> mapCoin;
    const auto fnPut = [&](const COutPoint& o, const uint256& token, uint64_t nUnits, uint64_t nFrozen, CAmount nValue) {
        Coin coin(CTxOut(nValue, script), 5, false, false, false, uint256());
        if (!token.IsNull())
            coin.SetIssued(token, nUnits, nFrozen);
        mapCoin.erase(o);
        mapCoin.insert(std::make_pair(o, coin));
    };
    fnPut(oPlain, uint256(), 0, 0, 50000);
    fnPut(oGold, g1, 5000, 0, ISSUED_COIN_VALUE);     // 1200 frozen at the block's start
    fnPut(oGold2, g1, 300, 100, ISSUED_COIN_VALUE);   // 100 frozen on the coin
    fnPut(oUsd, u1, 7001, 0, ISSUED_COIN_VALUE);
    fnPut(oU2, u2, 1000, 0, ISSUED_COIN_VALUE);
    fnPut(oGen, gen, 1000, 0, ISSUED_COIN_VALUE);
    fnPut(oFull, g1, 300, 0, ISSUED_COIN_VALUE);      // all 300 frozen
    const std::function<bool(const COutPoint&, Coin&)> fnCoin = [&](const COutPoint& o, Coin& coin) {
        const auto it = mapCoin.find(o);
        if (it == mapCoin.end())
            return false;
        coin = it->second;
        return true;
    };
    const std::function<bool(uint32_t, uint256&)> fnHash = [&](uint32_t n, uint256& hash) {
        hash = hashAsOf;
        return n == nAsOf;
    };
    const auto fnProof = [&](const COutPoint& o) {
        AttestProof p;
        p.outpoint = o;
        p.vchPubKey = ToByteVector(owner.GetPubKey());
        BOOST_REQUIRE(owner.Sign(HouseAttestChallenge(houseID, nAsOf, hashAsOf, o), p.vchSig));
        return p;
    };
    const std::vector<CTxIn> vin = {CTxIn(COutPoint(uint256S("6775ff"), 0))};
    ReadViewScope scope(&block, &start);

    {
        const std::vector<AttestProof> vAll = {fnProof(oPlain), fnProof(oGold), fnProof(oGold2), fnProof(oUsd), fnProof(oFull)};
        CValidationState state;
        CAmount amount = -1;
        HouseTillTokens vTokens;
        BOOST_CHECK_MESSAGE(VerifyReserveProofs(houseID, nAsOf, vAll, vin, nHeight, fnCoin, fnHash, amount, state,
                                                "bad-house-attest", OpPath::BLOCK, &vTokens, GU_HOUSE), state.GetRejectReason());
        BOOST_CHECK_EQUAL(amount, 50000);   // the sECX alone: no token coin's carrier counts
        std::map<uint256, uint64_t> mapGot(vTokens.begin(), vTokens.end());
        BOOST_CHECK_EQUAL(vTokens.size(), mapGot.size());   // one figure per token
        // g1: 5000 - 1200 (frozen at the block's start; the block's own FREEZE of 5000 doesn't count here)
        //     + 300 - 100 + 300 - 300 = 4000. u1: 7001.
        BOOST_CHECK_EQUAL(mapGot[g1], 4000u);
        BOOST_CHECK_EQUAL(mapGot[u1], 7001u);
    }
    // Uncountable token coins: another kind, a token not in this house's charter (or chartered by another house only).
    const auto fnRefused = [&](const COutPoint& o, uint32_t nHouseID, bool fMempool) {
        const std::vector<AttestProof> vOne = {fnProof(o)};
        CValidationState state;
        CAmount amount = 0;
        HouseTillTokens vTokens;
        BOOST_CHECK(!VerifyReserveProofs(houseID, nAsOf, vOne, vin, nHeight, fnCoin, fnHash, amount, state,
                                         "bad-house-attest", fMempool ? OpPath::ATMP : OpPath::BLOCK, &vTokens, nHouseID));
        int nDoS = -1;
        BOOST_CHECK(state.IsInvalid(nDoS));
        BOOST_CHECK_EQUAL(nDoS, fMempool ? 0 : 100);
        return state.GetRejectReason();
    };
    for (bool fMempool : {true, false}) {
        BOOST_CHECK_EQUAL(fnRefused(oGen, GU_HOUSE, fMempool), "bad-house-attest-coin-token-kind");
        BOOST_CHECK_EQUAL(fnRefused(oU2, GU_HOUSE, fMempool), "bad-house-attest-coin-token-charter");
        BOOST_CHECK_EQUAL(fnRefused(oGold, GU_HOUSE + 1, fMempool), "bad-house-attest-coin-token-charter");
    }
    {   // Before the switch the callers pass no token list: a token coin is refused as tagged, as today.
        const std::vector<AttestProof> vOne = {fnProof(oGold)};
        CValidationState state;
        CAmount amount = 0;
        BOOST_CHECK(!VerifyReserveProofs(houseID, nAsOf, vOne, vin, nHeight, fnCoin, fnHash, amount, state,
                                         "bad-house-attest", OpPath::BLOCK));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "bad-house-attest-coin-tagged");
        GuSwitch before(nHeight + 1);
        uint64_t nUnits = 0;
        std::string strWhy;
        BOOST_CHECK(!HouseTokenCoinCountable(GU_HOUSE, oGold, mapCoin.at(oGold), nHeight, nUnits, strWhy));
        BOOST_CHECK_EQUAL(nUnits, 0u);
    }
}

// RULE-A S6 (gateway docs/freebank/fr1/rulea_ban.md, the till's reads): one VerifyReserveProofs call reads the chain
// clock once and each token's kind and charter entry once, whatever the order of its coins; each coin's frozen units
// are its own. A chartered gold token and an unchartered USD token: proofs of both, in either order, are refused
// "-coin-token-charter" (100 in a block, 0 in the mempool); with both chartered, both count. HouseTokenTillValues reads
// the USD window at the first USD token, so a till of gold alone never reads it.
BOOST_AUTO_TEST_CASE(rulea_s6_reserve_proofs_read_each_token_once)
{
    GuSwitch sw(0);
    CKey owner;
    owner.MakeNewKey(true);
    const CScript script = GetScriptForDestination(owner.GetPubKey().GetID());
    const uint256 houseID = uint256S("6776485f"), hashAsOf = uint256S("6776aa0f");
    const uint32_t nAsOf = 10;
    const int nHeight = 12;
    const uint256 g = uint256S("6776d6"), u = uint256S("6776d7");
    const COutPoint oG1(uint256S("6776c1"), 0), oG2(uint256S("6776c2"), 1), oU1(uint256S("6776c3"), 0),
                    oU2(uint256S("6776c4"), 0);
    CUnitsView goldOnly(nullptr), both(nullptr);   // the units at the block's start: g chartered; g and u chartered
    for (CUnitsView* pUnits : {&goldOnly, &both}) {
        const Consensus::GramParams gp;
        AdvanceChainClock(*pUnits, 11, GU_T0, gp);
        GuPutToken(*pUnits, g, ISSUED_KIND_GOLD_MG);
        GuPutToken(*pUnits, u, ISSUED_KIND_USD_CENTS);
        std::string strReject;
        BOOST_REQUIRE(ApplyHouseCharter(*pUnits, GuNativeEntry(GU_HOUSE, g), 5, CharterClock(GU_T0 - 1200), gp,
                                        strReject));
    }
    {
        const Consensus::GramParams gp;
        std::string strReject;
        BOOST_REQUIRE(ApplyHouseCharter(both, GuNativeEntry(GU_HOUSE, u), 5, CharterClock(GU_T0 - 1200), gp,
                                        strReject));
    }
    std::map<COutPoint, Coin> mapCoin;
    for (const auto& c : std::vector<std::tuple<COutPoint, uint256, uint64_t>>{
             {oG1, g, 1000}, {oG2, g, 500}, {oU1, u, 2000}, {oU2, u, 300}}) {
        Coin coin(CTxOut(ISSUED_COIN_VALUE, script), 5, false, false, false, uint256());
        coin.SetIssued(std::get<1>(c), std::get<2>(c), 0);
        mapCoin.insert(std::make_pair(std::get<0>(c), coin));
    }
    const std::function<bool(const COutPoint&, Coin&)> fnCoin = [&](const COutPoint& o, Coin& coin) {
        const auto it = mapCoin.find(o);
        if (it == mapCoin.end())
            return false;
        coin = it->second;
        return true;
    };
    const std::function<bool(uint32_t, uint256&)> fnHash = [&](uint32_t n, uint256& hash) {
        hash = hashAsOf;
        return n == nAsOf;
    };
    const auto fnRun = [&](const std::vector<COutPoint>& vOut, OpPath path, int& nDoS, HouseTillTokens& vTokens) {
        std::vector<AttestProof> vProofs;
        for (const COutPoint& o : vOut) {
            AttestProof p;
            p.outpoint = o;
            p.vchPubKey = ToByteVector(owner.GetPubKey());
            BOOST_REQUIRE(owner.Sign(HouseAttestChallenge(houseID, nAsOf, hashAsOf, o), p.vchSig));
            vProofs.push_back(p);
        }
        const std::vector<CTxIn> vin = {CTxIn(COutPoint(uint256S("6776ff"), 0))};
        CValidationState state;
        CAmount amount = -1;
        const bool fOk = VerifyReserveProofs(houseID, nAsOf, vProofs, vin, nHeight, fnCoin, fnHash, amount, state,
                                             "bad-house-attest", path, &vTokens, GU_HOUSE);
        nDoS = -1;
        state.IsInvalid(nDoS);
        return fOk ? std::string("OK") : state.GetRejectReason();
    };
    {   // the USD token isn't chartered: refused in either order, whichever token's coin comes first
        ReadViewScope scope(&goldOnly, &goldOnly);
        for (const auto& vOrder : std::vector<std::vector<COutPoint>>{{oG1, oU1, oG2}, {oU1, oG1}, {oG1, oG2, oU2}}) {
            for (const OpPath path : {OpPath::BLOCK, OpPath::ATMP}) {
                int nDoS = 0;
                HouseTillTokens vTokens;
                BOOST_CHECK_EQUAL(fnRun(vOrder, path, nDoS, vTokens), "bad-house-attest-coin-token-charter");
                BOOST_CHECK_EQUAL(nDoS, path == OpPath::BLOCK ? 100 : 0);
            }
        }
    }
    {   // both chartered: both count, in either order
        ReadViewScope scope(&both, &both);
        for (const auto& vOrder : std::vector<std::vector<COutPoint>>{{oG1, oU1, oG2, oU2}, {oU2, oU1, oG2, oG1}}) {
            int nDoS = 0;
            HouseTillTokens vTokens;
            BOOST_CHECK_EQUAL(fnRun(vOrder, OpPath::BLOCK, nDoS, vTokens), "OK");
            std::map<uint256, uint64_t> mapGot(vTokens.begin(), vTokens.end());
            BOOST_CHECK_EQUAL(mapGot[g], 1500u);
            BOOST_CHECK_EQUAL(mapGot[u], 2300u);
        }
        // The memo's counts over four coins of two tokens: one clock read, one kind-and-charter read a token.
        HouseTokenCountMemo memo;
        for (const COutPoint& o : {oG1, oU1, oG2, oU2}) {
            uint64_t nUnits = 0;
            std::string strWhy;
            BOOST_CHECK(HouseTokenCoinCountable(GU_HOUSE, o, mapCoin.at(o), nHeight, nUnits, strWhy, &memo));
            BOOST_CHECK_EQUAL(nUnits, mapCoin.at(o).nIssuedUnits);
        }
        BOOST_CHECK_EQUAL(memo.nClockReads, 1U);
        BOOST_CHECK_EQUAL(memo.nTokenReads, 2U);
        BOOST_CHECK_EQUAL(memo.mapToken.size(), 2U);
        // The till's values: the USD window (an index read) only once a USD token is met.
        CHouse house;
        house.nHouseID = GU_HOUSE;
        CMutableTransaction mtxAttest;
        mtxAttest.nVersion = TRANSACTION_HOUSE_VERSION;
        mtxAttest.nHouseOp = HOUSE_OP_ATTEST;
        const CTransaction txAttest(mtxAttest);
        const auto fnIndexReads = [&](const HouseTillTokens& vTill) {
            {
                OpStages stages(txAttest, OpPath::BLOCK);
                stages.Authorized();
                stages.Enter(OpStage::WORK);
                HouseTokenTillValues(house, nHeight, vTill);
            }
            return OpStageLast().n[(int)OpStage::WORK][(int)OpReadKind::INDEX];
        };
        BOOST_CHECK_EQUAL(fnIndexReads({{g, 1000}}), 0U);
        BOOST_CHECK_EQUAL(fnIndexReads({{g, 1000}, {u, 2000}, {u, 300}}), 1U);
        BOOST_CHECK_EQUAL(fnIndexReads({{u, 2000}, {g, 1000}}), 1U);
    }
}

// RS-W1 houses #3 (rs wave 1 pass 1, houses slice #3, 2026-12-30; security: Low, fixed now at Michael's yes 12-30). From
// the gold and USD switch a chartered token coin proves till (D-2026-12-23-3), but VerifyReserveProofs counts it only in
// the token list, never in the sats sum. A house whose till is all chartered tokens proves a sum of 0, and the ATTEST arm
// wants amountReserves == that sum; the shape rule refuses a zero claim that carries proofs ("A zero-reserve
// attestation carries no proofs"). So no claim passes both rules: the house can't attest (nor pass a recovery ATTEST)
// until it gets and proves a plain sECX coin. The fix (security): refuse only a positive claim with no proofs at the
// shape; the contextual sum still catches sECX proofs that don't add up.
BOOST_AUTO_TEST_CASE(rsw1_houses3_a_token_only_till_can_attest)
{
    GuSwitch sw(0);
    CKey owner;
    owner.MakeNewKey(true);
    const CScript script = GetScriptForDestination(owner.GetPubKey().GetID());
    const uint256 houseID = uint256S("6779485f"), hashAsOf = uint256S("6779aa0f");
    const uint32_t nAsOf = 10;
    const int nHeight = 12;
    const uint256 g = uint256S("6779d6");
    const COutPoint oG1(uint256S("6779c1"), 0), oG2(uint256S("6779c2"), 1);
    CUnitsView units(nullptr);   // g chartered by the house
    {
        const Consensus::GramParams gp;
        AdvanceChainClock(units, 11, GU_T0, gp);
        GuPutToken(units, g, ISSUED_KIND_GOLD_MG);
        std::string strReject;
        BOOST_REQUIRE(ApplyHouseCharter(units, GuNativeEntry(GU_HOUSE, g), 5, CharterClock(GU_T0 - 1200), gp, strReject));
    }
    std::map<COutPoint, Coin> mapCoin;
    for (const auto& c : std::vector<std::pair<COutPoint, uint64_t>>{{oG1, 1000}, {oG2, 500}}) {
        Coin coin(CTxOut(ISSUED_COIN_VALUE, script), 5, false, false, false, uint256());
        coin.SetIssued(g, c.second, 0);
        mapCoin.insert(std::make_pair(c.first, coin));
    }
    const std::function<bool(const COutPoint&, Coin&)> fnCoin = [&](const COutPoint& o, Coin& coin) {
        const auto it = mapCoin.find(o);
        if (it == mapCoin.end())
            return false;
        coin = it->second;
        return true;
    };
    const std::function<bool(uint32_t, uint256&)> fnHash = [&](uint32_t n, uint256& hash) {
        hash = hashAsOf;
        return n == nAsOf;
    };
    std::vector<AttestProof> vProofs;
    for (const COutPoint& o : {oG1, oG2}) {
        AttestProof pr;
        pr.outpoint = o;
        pr.vchPubKey = ToByteVector(owner.GetPubKey());
        BOOST_REQUIRE(owner.Sign(HouseAttestChallenge(houseID, nAsOf, hashAsOf, o), pr.vchSig));
        vProofs.push_back(pr);
    }
    // The contextual side: the proofs are good, the sats sum is 0, the till is 1,500 mg of g.
    CAmount amountSum = -1;
    HouseTillTokens vTokens;
    {
        ReadViewScope scope(&units, &units);
        const std::vector<CTxIn> vin = {CTxIn(COutPoint(uint256S("6779ff"), 0))};
        CValidationState state;
        BOOST_REQUIRE_MESSAGE(VerifyReserveProofs(houseID, nAsOf, vProofs, vin, nHeight, fnCoin, fnHash, amountSum, state,
                                                  "bad-house-attest", OpPath::BLOCK, &vTokens, GU_HOUSE),
                              state.GetRejectReason());
    }
    BOOST_CHECK_EQUAL(amountSum, 0);
    BOOST_REQUIRE_EQUAL(vTokens.size(), 1U);
    BOOST_CHECK_EQUAL(vTokens[0].second, 1500U);
    // The ATTEST the arm can accept claims exactly that sum: 0, with the two token proofs.
    auto fnShape = [&](CAmount amountReserves, const std::vector<AttestProof>& v) {
        HouseAttest att;
        att.nHouseID = GU_HOUSE;
        att.nSchemaVersion = 1;
        att.nAsOfHeight = nAsOf;
        att.amountReserves = amountReserves;
        att.vProofs = v;
        att.vApproverIndex.push_back(0);
        att.vApproverSig.push_back(std::vector<unsigned char>(70, 0x30));
        CMutableTransaction mtx;
        mtx.nVersion = TRANSACTION_HOUSE_VERSION;
        mtx.nHouseOp = HOUSE_OP_ATTEST;
        CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
        ss << att;
        mtx.vchHousePayload.assign(ss.begin(), ss.end());
        mtx.vin.push_back(CTxIn(COutPoint(uint256S("6779ff"), 0)));
        mtx.vout.push_back(CTxOut(1000, CScript() << OP_TRUE));
        CValidationState state;
        return CheckHouseTransactionShape(CTransaction(mtx), state) ? std::string("OK") : state.GetRejectReason();
    };
    BOOST_CHECK_MESSAGE(fnShape(amountSum, vProofs) == "OK",
                        "RS-W1 houses #3: a token-only till's ATTEST (amountReserves 0, token proofs) is refused at the "
                        "shape: " + fnShape(amountSum, vProofs));
    // A positive claim with no proofs stays refused.
    BOOST_CHECK_EQUAL(fnShape(1000, {}), "bad-house-attest-proof-count");
}

BOOST_AUTO_TEST_SUITE_END()
