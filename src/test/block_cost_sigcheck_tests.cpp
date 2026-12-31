// Copyright (c) 2026 The FreeBank developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// Block cost, the signature-check count's proof: every live op, in a block of its own through TestBlockValidity, at
// its largest shape for the payload signatures it checks (each signature list at the most the shape check or the
// family's payload bound allows, approvers at the most a house can have), with real keys and signatures and the
// records seeded so that every check the op can reach runs; an op with more than one way to authorize has a row for
// each (a plain note DEMAND aside: an open house refuses it, and its one signature is the pre-authorized form's
// first). The calls into the verify primitives are counted: FbVerifyStrict, CashuVerifyDLEQ, the hash-to-curve counters
// tried, CashuPointSub, and the script signature checker's CheckSig (CHECKSIG, and each key a CHECKMULTISIG tries).
// Script checks never exceed the inputs' own signature operations as the block budgets count them
// (GetSpentLegacySigOps, CountWitnessSigOps), so an op whose payload checks none is shown at a plain shape. The one-step
// note and deposit CLAIMs are refused from the family switch (a failed house's claims are registered, then collected),
// before their payload signature is checked: their rows show the refusal and the calls made before it. A live op
// without a row fails block_cost_sigchecks_every_live_op, the suite's last case.
//
// Each row's tx goes straight into its block (never through the pool), and the signature and script execution caches
// are emptied before each block, so every check runs. Each row's count (GetTxCheckUnits: legacy + witness + column +
// refund requests at their weight, in units, with its scripts' hash ops and signed bytes) must be at most SC_TX_FIT. Two plain rows show a script spend's calls against the
// sigops the budgets count for it: a 2-of-3 P2WSH and a bare 1-of-3 CHECKMULTISIG, each signed by its first keys.
//
// The setup, as the rows need it: TestChain100Setup fixes every house rate (g_nHouseRateTestOverride) and sizes the
// capital from the record (g_fnCapitalForChecksTestOverride), so both are cleared for these tests and restored after.
// Its first 100 blocks carry no chain clock records, so a row whose windows start below the tip mines empty blocks
// first. A failed house's snapshot prices claims at the highest bid of the 90 days before the failure, so its rate is
// posted before the failure.

#include <base58.h>
#include <chainparams.h>
#include <coins.h>
#include <consensus/merkle.h>
#include <consensus/tx_verify.h>
#include <consensus/validation.h>
#include <consensus_ops.h>
#include <deposit.h>
#include <bill.h>
#include <cashu.h>
#include <hash.h>
#include <house.h>
#include <houserate.h>
#include <issued.h>
#include <key.h>
#include <keystore.h>
#include <miner.h>
#include <policy/policy.h>
#include <pool.h>
#include <note.h>
#include <primitives/transaction.h>
#include <pubkey.h>
#include <script/interpreter.h>
#include <script/sigcache.h>
#include <script/sign.h>
#include <script/standard.h>
#include <secp256k1.h>
#include <settle.h>
#include <sidechain.h>
#include <streams.h>
#include <token.h>
#include <test/block_cost_unit.h>
#include <test/sidechain_test_util.h>
#include <test/sidedb_test_access.h>
#include <test/test_bitcoin.h>
#include <timedata.h>
#include <tinyformat.h>
#include <txdb.h>
#include <units.h>
#include <util.h>
#include <utilstrencodings.h>
#include <validation.h>
#include <validation_credit.h>   // CapitalCapUnits

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <chrono>
#include <cmath>
#include <functional>
#include <map>
#include <memory>
#include <numeric>
#include <set>
#include <string>
#include <vector>

bool TipCoin(const COutPoint& out, Coin& coin);   // validation.cpp: ATMP's confirmed-coin resolver
bool MaterializeInsolvency(CHouse& house, int nHeight, const std::function<bool(const COutPoint&, Coin&)>& fnGetCoin,
                           OpPath path);   // validation_credit.cpp

namespace {

typedef std::vector<unsigned char> Bytes;

Bytes ScV(const CPubKey& p) { return Bytes(p.begin(), p.end()); }
CScript ScP2PKH(unsigned char c)
{
    return CScript() << OP_DUP << OP_HASH160 << Bytes(20, c) << OP_EQUALVERIFY << OP_CHECKSIG;
}
template <typename T>
Bytes ScEnc(const T& p)
{
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << p;
    return Bytes(ss.begin(), ss.end());
}

const CAmount SC_FEE = 10000;
/** The most a row's tx may count (GetTxCheckUnits): the per-tx cap, in units. */
const uint64_t SC_TX_FIT = MAX_TX_CHECK_UNITS;

/** A fixed key for (a, b), so a row's bytes are the same from run to run. */
CKey ScKey(uint32_t a, uint32_t b)
{
    const std::string s = strprintf("sigcheck key %u %u", a, b);
    const uint256 h = Hash(s.begin(), s.end());
    CKey key;
    key.Set(h.begin(), h.end(), true);
    BOOST_REQUIRE(key.IsValid());
    return key;
}
std::vector<CKey> ScKeys(uint32_t a, size_t n)
{
    std::vector<CKey> v;
    for (size_t i = 0; i < n; i++)
        v.push_back(ScKey(a, (uint32_t)i));
    return v;
}
Bytes ScSign(const CKey& key, const uint256& hash)
{
    Bytes v;
    BOOST_REQUIRE(key.Sign(hash, v));
    return v;
}
/** Indices 0 .. n-1, skipping nSkip (when it is below n + 1). */
std::vector<uint32_t> ScIndices(size_t n, uint32_t nSkip = 0xffffffff)
{
    std::vector<uint32_t> v;
    for (uint32_t i = 0; v.size() < n; i++)
        if (i != nSkip)
            v.push_back(i);
    return v;
}
std::vector<Bytes> ScApprove(const std::vector<CKey>& vKey, const std::vector<uint32_t>& vIndex, const uint256& hash)
{
    std::vector<Bytes> v;
    for (uint32_t i : vIndex)
        v.push_back(ScSign(vKey[i], hash));
    return v;
}
/** A placeholder signature list of n entries (the binding hashes leave signature fields out). */
std::vector<Bytes> ScDummySigs(size_t n) { return std::vector<Bytes>(n, Bytes(71, 0x30)); }
CIssuedOut ScOut(uint32_t nOut, const uint256& token, uint64_t nUnits, uint64_t nFrozen)
{
    CIssuedOut o;
    o.nOut = nOut;
    o.tokenID = token;
    o.nUnits = nUnits;
    o.nFrozen = nFrozen;
    return o;
}

/** tx's op byte and payload for its family (the version names the family). */
void ScSetOp(CMutableTransaction& mtx, uint8_t nOp, const Bytes& vPayload)
{
    switch (mtx.nVersion) {
    case TRANSACTION_BILL_VERSION: mtx.nBillOp = nOp; mtx.vchBillPayload = vPayload; break;
    case TRANSACTION_HOUSE_VERSION: mtx.nHouseOp = nOp; mtx.vchHousePayload = vPayload; break;
    case TRANSACTION_NOTE_VERSION: mtx.nNoteOp = nOp; mtx.vchNotePayload = vPayload; break;
    case TRANSACTION_DEPOSIT_VERSION: mtx.nDepositOp = nOp; mtx.vchDepositPayload = vPayload; break;
    case TRANSACTION_POOL_VERSION: mtx.nPoolOp = nOp; mtx.vchPoolPayload = vPayload; break;
    case TRANSACTION_SETTLE_VERSION: mtx.nSettleOp = nOp; mtx.vchSettlePayload = vPayload; break;
    case TRANSACTION_TOKEN_VERSION: mtx.nIssuedOp = nOp; mtx.vchIssuedPayload = vPayload; break;
    default: BOOST_FAIL("ScSetOp: no family for this version");
    }
}

/** The most approvers (up to a house's partners) whose signatures, each at the 72-byte DER bound, keep p's encoding
 *  within nCap bytes: the largest approval set the family's payload bound lets an op carry. */
template <typename P>
size_t ScFitApprovers(P p, size_t nCap)
{
    for (size_t n = MAX_HOUSE_PARTNERS; n > 0; n--) {
        p.vApproverIndex = ScIndices(n);
        p.vApproverSig = std::vector<Bytes>(n, Bytes(72, 0x30));
        if (ScEnc(p).size() <= nCap)
            return n;
    }
    BOOST_FAIL("no approval set fits");
    return 0;
}

/** The calls into the verify primitives so far. */
struct ScCalls {
    uint64_t nFb = 0, nDleq = 0, nTries = 0, nPointSub = 0, nRecover = 0, nScript = 0;
    static ScCalls Now()
    {
        ScCalls c;
        c.nFb = FbVerifyStrictCalls();
        c.nDleq = CashuVerifyDLEQCalls();
        c.nTries = CashuHashToCurveTries();
        c.nPointSub = CashuPointSubCalls();
        c.nRecover = WithdrawalRefundRecoverCalls();
        c.nScript = ScriptCheckSigCalls();
        return c;
    }
    ScCalls operator-(const ScCalls& o) const
    {
        ScCalls c;
        c.nFb = nFb - o.nFb;
        c.nDleq = nDleq - o.nDleq;
        c.nTries = nTries - o.nTries;
        c.nPointSub = nPointSub - o.nPointSub;
        c.nRecover = nRecover - o.nRecover;
        c.nScript = nScript - o.nScript;
        return c;
    }
    ScCalls operator+(const ScCalls& o) const
    {
        ScCalls c;
        c.nFb = nFb + o.nFb;
        c.nDleq = nDleq + o.nDleq;
        c.nTries = nTries + o.nTries;
        c.nPointSub = nPointSub + o.nPointSub;
        c.nRecover = nRecover + o.nRecover;
        c.nScript = nScript + o.nScript;
        return c;
    }
    /** The calls outside scripts, at the column's weights (consensus_ops.h). */
    uint64_t Payload() const
    {
        return nFb * CHECKS_VERIFY + nDleq * CHECKS_DLEQ + nTries * CHECKS_CURVE_TRY + nPointSub * CHECKS_POINT_SUB +
               nRecover * CHECKS_REFUND_REQUEST;
    }
    /** Every call at its weight (a script CheckSig counts one). */
    uint64_t Weighted() const { return Payload() + nScript * CHECKS_VERIFY; }
    std::string ToString() const
    {
        return strprintf("FbVerifyStrict %u, DLEQ %u, hash-to-curve tries %u, PointSub %u, refund recoveries %u, script "
                         "CheckSig %u", nFb, nDleq, nTries, nPointSub, nRecover, nScript);
    }
};

/** One measured op: its row (family version and op byte), its shape, the calls its block made, and its scripts'
 *  signature operations as the block budgets count them (GetSpentLegacySigOps; CountWitnessSigOps over its inputs). */
struct ScMeasured {
    int nVersion;
    uint8_t nOp;
    std::string strShape;
    ScCalls calls;
    uint64_t nLegacy;
    uint64_t nWitness;
    uint64_t nColumn;   // OpChecks
    uint64_t nCount;    // GetTxCheckUnits (units)
};

/** Every row measured so far in this run (the suite's last case checks every live op has one). */
std::vector<ScMeasured>& ScMeasuredRows()
{
    static std::vector<ScMeasured> v;
    return v;
}

/** The signer of an op that carries no signature. */
struct ScNoSign {
    template <typename P>
    void operator()(P&, const CTransaction&) const {}
};

secp256k1_context* ScCtx()
{
    static secp256k1_context* c = secp256k1_context_create(SECP256K1_CONTEXT_SIGN | SECP256K1_CONTEXT_VERIFY);
    return c;
}
CashuScalar ScScalar(const CKey& key)
{
    CashuScalar s;
    memcpy(s.data(), key.begin(), 32);
    return s;
}
/** k * P. */
CPubKey ScMulPoint(const CPubKey& P, const CashuScalar& k)
{
    secp256k1_pubkey p;
    BOOST_REQUIRE(secp256k1_ec_pubkey_parse(ScCtx(), &p, P.begin(), P.size()));
    BOOST_REQUIRE(secp256k1_ec_pubkey_tweak_mul(ScCtx(), &p, k.data()));
    unsigned char buf[33];
    size_t len = 33;
    secp256k1_ec_pubkey_serialize(ScCtx(), buf, &len, &p, SECP256K1_EC_COMPRESSED);
    return CPubKey(buf, buf + len);
}
/** A token secret whose hash to the curve takes exactly nTries tries. */
Bytes ScSecretOfTries(uint32_t nTag, uint64_t nTries)
{
    for (uint32_t j = 0; j < 100000; j++) {
        const std::string str = strprintf("sc-secret-%u-%u", nTag, j);
        const Bytes v(str.begin(), str.end());
        const uint64_t nBefore = CashuHashToCurveTries();
        CPubKey Y;
        BOOST_REQUIRE(CashuHashToCurve(v, Y));
        if (CashuHashToCurveTries() - nBefore == nTries)
            return v;
    }
    BOOST_FAIL("no secret of that many tries");
    return Bytes();
}

struct ScSetup : public TestChain100Setup {
    sidechain_test::RegtestFamilyScope family;
    sidechain_test::SideDBScope sideDBs;   // the family ops read the side DBs (TestingSetup makes none)
    const int nFamilyBefore;
    const int nNativeBefore;
    const uint64_t nRateOverrideBefore;
    const std::function<void(const CHouse&, int, CHouseCapital&)> fnCapitalOverrideBefore;
    uint32_t nNext = 0;
    CBasicKeyStore keystore;
    std::map<COutPoint, CTxOut> mapOwned;
    CKey keyFund;
    CScript scriptFund;
    int64_t nBlockSpacing = 0;   // the base sweep: each block this many seconds after its parent (the clock advances)

    ScSetup()
        : nFamilyBefore(Params().GetConsensus().nFamilyRuleHeight),
          nNativeBefore(Params().GetConsensus().nNativeTokenHeight),
          nRateOverrideBefore(g_nHouseRateTestOverride),
          fnCapitalOverrideBefore(g_fnCapitalForChecksTestOverride)
    {
        // The houses' own rates and capital, as on a chain (the unit tests' setup fixes every rate at 1,000 and sizes the
        // caps from the record): the rates are posted below, and the till is what each op's reserve proofs show.
        g_nHouseRateTestOverride = 0;
        g_fnCapitalForChecksTestOverride = nullptr;
        const int nNext = Tip() + 1;
        UpdateFamilyRuleHeight(nNext);   // the count is a rule from the family switch: every row above it
        UpdateNativeTokenHeight(nNext);
        keyFund = ScKey(0, 0);
        keystore.AddKey(keyFund);
        scriptFund = GetScriptForDestination(keyFund.GetPubKey().GetID());
        MineEmpty(20);   // tranches from height 1 fully ramped; room for windows that start below the tip
    }
    ~ScSetup()
    {
        g_fnCapitalForChecksTestOverride = fnCapitalOverrideBefore;
        g_nHouseRateTestOverride = nRateOverrideBefore;
        UpdateNativeTokenHeight(nNativeBefore);
        UpdateFamilyRuleHeight(nFamilyBefore);
    }

    /** A block of vtx (none: empty), connected. cs_main not held. */
    void Connect(const std::vector<CTransactionRef>& vtx, const std::string& strWhat)
    {
        const CBlock block = NextBlock(vtx);
        int nBefore = 0;
        {
            LOCK(cs_main);
            nBefore = chainActive.Height();
        }
        sidechain_test::ProcessBlockWithoutMainchain(std::make_shared<const CBlock>(block));
        LOCK(cs_main);
        BOOST_REQUIRE_MESSAGE(chainActive.Height() == nBefore + 1, strWhat + ": the block didn't connect");
    }
    void MineEmpty(int n)
    {
        for (int i = 0; i < n; i++)
            Connect({}, "setup");
    }

    COutPoint NewOut() { return COutPoint(uint256S(strprintf("%x", 0x5c000000 + ++nNext)), 0); }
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
    int Tip()
    {
        LOCK(cs_main);
        return chainActive.Height();
    }
    /** fn's writes to the units DB, written as a connected block leaves them. cs_main held. */
    void PutUnits(const std::function<void(CUnitsView&)>& fn)
    {
        CUnitsView v(punitsdb.get());
        fn(v);
        std::map<UnitsKey, UnitsSlot> mapChange, mapBefore;
        v.GetChanges(mapChange, mapBefore);
        BOOST_REQUIRE(SideDBTestAccess::WriteBlock(*punitsdb, mapChange, mapBefore, chainActive.Tip()->GetBlockHash()));
    }
    void WriteHouse(const CHouse& h) { BOOST_REQUIRE(SideDBTestAccess::WriteHouse(*phousetree, h)); }
    /** A house op with one owned funding input and its change after vOutFirst, the payload p signed by fnSign over
     *  the finished tx (fnSign fills p's signature fields; the binding hashes leave them out). */
    template <typename P, typename F>
    CMutableTransaction SignedHouseTx(uint8_t nOp, P& p, const std::vector<CTxOut>& vOutFirst, const F& fnSign,
                                      CAmount nFundExtra = 0)
    {
        CMutableTransaction mtx = HouseTx(nOp, vOutFirst, nFundExtra);
        mtx.vchHousePayload = ScEnc(p);
        fnSign(p, CTransaction(mtx));
        mtx.vchHousePayload = ScEnc(p);
        SignOwned(mtx);
        return mtx;
    }

    /** House nID written to the side DB: nPartners partners (keys ScKey(nID, i)), threshold nM, each with one live
     *  pledge of HOUSE_MIN_PLEDGE and its tranche from height 1, attested at the tip. cs_main held. Written directly,
     *  so the threshold may be above REGISTER's MAX_HOUSE_THRESHOLD: an approval set at its shape bound (64 signatures)
     *  is then checked in full, the most calls a payload of that size can make. */
    CHouse SeedHouse(uint32_t nID, size_t nPartners, uint32_t nM, std::vector<CKey>& vKey)
    {
        vKey = ScKeys(nID, nPartners);
        CHouse h;
        h.nHouseID = nID;
        const std::string strClass = strprintf("schouse%u", nID);
        h.houseID = Hash(strClass.begin(), strClass.end());
        h.nTier = nPartners > 1 ? HOUSE_TIER_MULTI_PARTNER : HOUSE_TIER_BONDED_SOLO;
        h.nThresholdM = nM;
        h.strClassID = strClass;
        h.nDenomMgGold = 1000;
        h.vchRedemptionDestPK = ScV(vKey[0].GetPubKey());
        h.status = HOUSE_STATUS_OPEN;
        h.nRegisteredHeight = 1;
        h.nLastAttestHeight = (uint32_t)chainActive.Height();
        for (size_t i = 0; i < nPartners; i++) {
            HousePartner p;
            p.vchPubKey = ScV(vKey[i].GetPubKey());
            p.status = HOUSE_PARTNER_ACTIVE;
            p.vOutPledge.push_back(Escrow(nID, h.houseID, HOUSE_MIN_PLEDGE));
            p.amountPledge = HOUSE_MIN_PLEDGE;
            h.vEscrowTranche.Edit().emplace_back((uint32_t)i, HOUSE_MIN_PLEDGE, 1u);
            h.vPartner.Add(p);
        }
        BOOST_REQUIRE(SideDBTestAccess::WriteHouse(*phousetree, h));
        CHouse hRead;
        BOOST_REQUIRE(phousetree->GetHouse(nID, hRead));
        return hRead;
    }

    /** A house op of house h: payload p, one funding input (owned, signed) and its change, plus vExtraOut first. */
    CMutableTransaction HouseTx(uint8_t nOp, const std::vector<CTxOut>& vOutFirst, CAmount nFundExtra = 0)
    {
        CMutableTransaction mtx;
        mtx.nVersion = TRANSACTION_HOUSE_VERSION;
        mtx.nHouseOp = nOp;
        mtx.vin.push_back(CTxIn(Fund(COIN + nFundExtra)));
        for (const CTxOut& o : vOutFirst)
            mtx.vout.push_back(o);
        mtx.vout.emplace_back(COIN - SC_FEE, ScP2PKH(0x5c));
        return mtx;
    }

    /** A rate post for house nHouse at the tip: 100,000 sats a gram bid, 101,000 ask (in effect from the next block).
     *  cs_main held. */
    void SeedRate(uint32_t nHouse)
    {
        const Consensus::GramParams& gp = Params().GetConsensus().GramAt(chainActive.Height() + 1);
        PutUnits([&](CUnitsView& v) {
            CChainClock clock;
            BOOST_REQUIRE(GetChainClock(v, clock));
            std::string strReject;
            BOOST_REQUIRE_MESSAGE(ApplyHouseRatePost(v, nHouse, 100000, 101000, (uint32_t)chainActive.Height(),
                                                     clock.nMonoTime, gp, strReject),
                                  "setup: rate post refused: " + strReject);
        });
        uint64_t nBid = 0, nAsk = 0, nMaxBid = 0, nMaxAsk = 0;
        const bool fRate = HouseRateForChecks(ReadView::SoFar, nHouse, chainActive.Height() + 1, nBid, nAsk);
        const bool fMax = HouseRateMaxForChecks(ReadView::SoFar, nHouse, chainActive.Height() + 1, 30, nMaxBid, nMaxAsk);
        BOOST_REQUIRE_MESSAGE(fRate && fMax && nBid == 100000 && nAsk == 101000 && nMaxAsk == 101000,
                              strprintf("setup: house %u's rate at the next block: %d %u/%u, 30-day max %d %u/%u", nHouse,
                                        fRate, nBid, nAsk, fMax, nMaxBid, nMaxAsk));
    }
    /** A key the fixture's keystore signs for (its P2PKH coins sign in SignOwned). */
    CKey OwnedKey(uint32_t a, uint32_t b)
    {
        const CKey key = ScKey(a, b);
        keystore.AddKey(key);
        return key;
    }
    /** A P2PKH coin of key's, signed for by SignOwned. */
    COutPoint OwnedCoin(const CKey& key, CAmount nValue, const std::function<void(Coin&)>& fnTag = nullptr)
    {
        const COutPoint o = NewOut();
        const CScript script = GetScriptForDestination(key.GetPubKey().GetID());
        Coin coin(CTxOut(nValue, script), 1, false, false, false, uint256());
        if (fnTag)
            fnTag(coin);
        pcoinsTip->AddCoin(o, std::move(coin), false);
        mapOwned[o] = CTxOut(nValue, script);
        return o;
    }
    /** Bill nBillID written to the bill DB, active, issued at the tip less 1 and maturing nMaturityAhead blocks past
     *  the tip, face 1 g (1,000 mg), bond 0.01 coin, reference house nRefHouse; its title coin held by holder (owned)
     *  and its escrow bond coin. cs_main held. */
    CBill SeedBill(uint32_t nBillID, const CKey& drawer, const CKey& acceptor, const CKey& holder, uint32_t nRefHouse,
                   int nMaturityAhead)
    {
        CBill bill;
        bill.nBillID = nBillID;
        const std::string strBody = strprintf("sigcheck bill %u", nBillID);
        bill.vchEncryptedBody = Bytes(strBody.begin(), strBody.end());
        bill.billID = BillIDFromBody(bill.vchEncryptedBody);
        bill.amount = 1000;
        bill.amountEscrow = COIN / 100;
        bill.nIssuedHeight = (uint32_t)chainActive.Height() - 1;
        bill.nMaturityHeight = (uint32_t)(chainActive.Height() + nMaturityAhead);
        bill.nGraceBlocks = 0;
        bill.vchDrawerPubKey = ScV(drawer.GetPubKey());
        bill.vchAcceptorPubKey = ScV(acceptor.GetPubKey());
        bill.vchHolderPubKey = ScV(holder.GetPubKey());
        bill.nRefHouseID = nRefHouse;
        bill.status = BILL_STATUS_ACTIVE;
        bill.outTitle = OwnedCoin(holder, BILL_TITLE_VALUE, [&](Coin& c) { c.SetBill(false, nBillID); });
        bill.outEscrow = NewOut();
        Coin escrow(CTxOut(bill.amountEscrow, BillEscrowScript(bill.billID)), 1, false, false, false, uint256());
        escrow.SetBill(true, nBillID);
        pcoinsTip->AddCoin(bill.outEscrow, std::move(escrow), false);
        BOOST_REQUIRE(SideDBTestAccess::WriteBills(*pbilltree, {bill}));
        uint32_t nLast = 0;
        pbilltree->GetLastBillID(nLast);
        if (nBillID > nLast)
            BOOST_REQUIRE(SideDBTestAccess::WriteLastBillID(*pbilltree, nBillID));
        CBill read;
        BOOST_REQUIRE(pbilltree->GetBill(nBillID, read));
        return read;
    }
    /** A bill op: payload p (signed by fnSign over the finished tx), inputs vIn then one owned funding coin, outputs
     *  vOutFirst then the change. */
    template <typename P, typename F>
    CMutableTransaction SignedBillTx(uint8_t nOp, P& p, const std::vector<COutPoint>& vIn,
                                     const std::vector<CTxOut>& vOutFirst, const F& fnSign, CAmount nFundExtra = 0)
    {
        CMutableTransaction mtx;
        mtx.nVersion = TRANSACTION_BILL_VERSION;
        mtx.nBillOp = nOp;
        for (const COutPoint& o : vIn)
            mtx.vin.push_back(CTxIn(o));
        mtx.vin.push_back(CTxIn(Fund(COIN + nFundExtra)));
        for (const CTxOut& o : vOutFirst)
            mtx.vout.push_back(o);
        mtx.vout.emplace_back(COIN - SC_FEE, ScP2PKH(0x5d));
        mtx.vchBillPayload = ScEnc(p);
        fnSign(p, CTransaction(mtx));
        mtx.vchBillPayload = ScEnc(p);
        SignOwned(mtx);
        return mtx;
    }
    /** A family op of version nVersion: payload p (signed by fnSign over the finished tx; the binding hashes leave
     *  the signature fields out), inputs vIn then one owned funding coin, outputs vOutFirst then the change. */
    /** vIssuedOut: the token annex (its entries name outputs in vOutFirst). */
    template <typename P, typename F>
    CMutableTransaction SignedOpTx(int nVersion, uint8_t nOp, P& p, const std::vector<COutPoint>& vIn,
                                   const std::vector<CTxOut>& vOutFirst, const F& fnSign, CAmount nFundExtra = 0,
                                   const std::vector<CIssuedOut>& vIssuedOut = std::vector<CIssuedOut>())
    {
        CMutableTransaction mtx;
        mtx.nVersion = nVersion;
        for (const COutPoint& o : vIn)
            mtx.vin.push_back(CTxIn(o));
        mtx.vin.push_back(CTxIn(Fund(COIN + nFundExtra)));
        for (const CTxOut& o : vOutFirst)
            mtx.vout.push_back(o);
        mtx.vout.emplace_back(COIN - SC_FEE, ScP2PKH(0x5f));
        mtx.vIssuedOut = vIssuedOut;
        ScSetOp(mtx, nOp, ScEnc(p));
        fnSign(p, CTransaction(mtx));
        ScSetOp(mtx, nOp, ScEnc(p));
        SignOwned(mtx);
        return mtx;
    }
    /** A note coin of house nHouse, nUnits units, on key's P2PKH (owned). */
    COutPoint NoteCoin(const CKey& key, uint32_t nHouse, uint64_t nUnits, uint32_t nDemandTag = 0)
    {
        return OwnedCoin(key, NOTE_DUST_VALUE, [&](Coin& c) { c.SetNote(nHouse, nUnits, nDemandTag); });
    }
    /** A coin on script, not owned (custody scripts spend without a signature). */
    COutPoint ScriptCoin(const CScript& script, CAmount nValue, const std::function<void(Coin&)>& fnTag = nullptr)
    {
        const COutPoint o = NewOut();
        Coin coin(CTxOut(nValue, script), 1, false, false, false, uint256());
        if (fnTag)
            fnTag(coin);
        pcoinsTip->AddCoin(o, std::move(coin), false);
        return o;
    }
    /** Solo house nID, insolvent since nNoCure (no cure available), its snapshot taken at the next block and its pot then
     *  emptied, so every claim on it is owed nothing and no escrow moves; nMinted units out. Its rate (SeedRate) must be
     *  posted below nNoCure: the snapshot prices claims at the highest bid of the 90 days before the failure. cs_main
     *  held. */
    CHouse SeedInsolvent(uint32_t nID, uint32_t nNoCure, uint64_t nMinted, const std::function<void(CHouse&)>& fnEdit = nullptr)
    {
        std::vector<CKey> vKey;
        CHouse h = SeedHouse(nID, 1, 1, vKey);
        h.nNoCureHeight = nNoCure;
        h.nMintedUnits = nMinted;
        if (fnEdit)
            fnEdit(h);
        BOOST_REQUIRE(MaterializeInsolvency(h, chainActive.Height() + 1, TipCoin, OpPath::BLOCK));
        h.amountInsolventPot = 0;
        WriteHouse(h);
        BOOST_REQUIRE(phousetree->GetHouse(nID, h));
        return h;
    }
    /** A charter token (chain 1, a 20-byte contract of 0x44) added long ago, for house nHouse's swaps. cs_main held. */
    void SeedCharter(uint32_t nHouse)
    {
        PutUnits([&](CUnitsView& v) {
            CHouseCharter charter;
            CCharterToken tok;
            tok.nChainID = 1;
            tok.vchContract = Bytes(20, 0x44);
            tok.nDecimals = 18;
            tok.nGramsNum = 1;
            tok.nGramsDen = 1;
            tok.nAddedTime = 1;
            charter.vToken.push_back(tok);
            v.Put(HouseCharterKey(nHouse), charter);
        });
    }
    /** The chain clock at the tip. cs_main held. */
    CChainClock TipClock()
    {
        CUnitsView v(punitsdb.get());
        CChainClock clock;
        BOOST_REQUIRE(GetChainClock(v, clock));
        return clock;
    }

    /** Token records written to the house DB as a connected block leaves them. cs_main held. */
    void PutTokens(const CHouse& h, const TokenEffects& eff)
    {
        BOOST_REQUIRE(SideDBTestAccess::WriteBlockEffects(*phousetree, {h}, nullptr, chainActive.Tip()->GetBlockHash(),
                                                          nullptr, &eff, nullptr));
    }

    /** n reserve proofs for house houseID at nAsOf: P2PKH coins of fresh keys (seed a), each its own challenge
     *  signed. The coins' sum is returned in amount. cs_main held. */
    /** Pool nID (house nID's note pool) written to the pool DB with its custody pair: X note units, Y sats, S LP units.
     *  cs_main held. */
    CPool SeedPool(uint32_t nID, uint64_t X, CAmount Y, uint64_t S)
    {
        CPool pool;
        pool.nPoolID = nID;
        pool.nFeeBps = POOL_FEE_BPS_DEFAULT;
        pool.nNoteReserve = X;
        pool.amountBtxReserve = Y;
        pool.nLpSupply = S;
        pool.outNote = ScriptCoin(PoolEscrowScript(nID), POOL_DUST_VALUE, [&](Coin& c) {
            c.SetNote(nID, X);
            c.SetPoolEscrow(nID);
        });
        pool.outBtx = ScriptCoin(PoolEscrowScript(nID), Y, [&](Coin& c) { c.SetPoolEscrow(nID); });
        pool.nCreateHeight = 1;
        BOOST_REQUIRE(SideDBTestAccess::WriteBlockEffects(*ppooltree, std::vector<CPool>{pool}, std::vector<uint32_t>(),
                                                          chainActive.Tip()->GetBlockHash()));
        CPool poolRead;
        BOOST_REQUIRE(ppooltree->GetPool(nID, poolRead));
        return poolRead;
    }
    /** A token record (tag nTag) in the units DB: issuer key, freeze key if pFreeze, nSupply out, nFrozen of it
     *  frozen, both burn forms from ISSUED_BURN_MIN_UNITS. cs_main held. */
    uint256 SeedToken(uint32_t nTag, uint8_t nKind, const CKey& issuer, const CKey* pFreeze, uint64_t nSupply,
                      uint64_t nFrozen = 0)
    {
        CIssuedToken t;
        t.tokenID = uint256S(strprintf("%x", 0x7a000000 + nTag));
        t.nKind = nKind;
        t.strTicker = "SCTOK";
        t.vchIssuerKey = ScV(issuer.GetPubKey());
        if (pFreeze)
            t.vchFreezeKey = ScV(pFreeze->GetPubKey());
        t.strUpstream = "sc-upstream";
        t.nCreateHeight = t.nIssuerKeyHeight = t.nFreezeKeyHeight = 1;
        t.nSupply = nSupply;
        t.nFrozenUnits = nFrozen;
        t.nBackingForm = ISSUED_BACKING_OFFCHAIN;
        t.strBackingStatement = "sc vault";
        t.nBurnForms = ISSUED_BURN_FORMS_ALL;
        t.nBurnMinUnits = ISSUED_BURN_MIN_UNITS;
        PutUnits([&](CUnitsView& v) { v.Put(IssuedTokenKey(t.tokenID), t); });
        return t.tokenID;
    }
    /** A coin of nUnits of token (nFrozen frozen) on key's P2PKH (owned). */
    COutPoint TokenCoin(const CKey& key, const uint256& token, uint64_t nUnits, uint64_t nFrozen = 0)
    {
        return OwnedCoin(key, ISSUED_COIN_VALUE, [&](Coin& c) { c.SetIssued(token, nUnits, nFrozen); });
    }

    std::vector<AttestProof> ReserveProofs(uint32_t a, size_t n, const uint256& houseID, uint32_t nAsOf, CAmount& amount)
    {
        const uint256 hashAsOf = chainActive[nAsOf]->GetBlockHash();
        std::vector<AttestProof> v;
        amount = 0;
        for (size_t i = 0; i < n; i++) {
            const CKey key = ScKey(a, 1000 + (uint32_t)i);
            const COutPoint o = NewOut();
            pcoinsTip->AddCoin(o, Coin(CTxOut(COIN, GetScriptForDestination(key.GetPubKey().GetID())), 1, false, false,
                                       false, uint256()), false);
            AttestProof proof;
            proof.outpoint = o;
            proof.vchPubKey = ScV(key.GetPubKey());
            proof.vchSig = ScSign(key, HouseAttestChallenge(houseID, nAsOf, hashAsOf, o));
            v.push_back(proof);
            amount += COIN;
        }
        return v;
    }

    /** The next block from a coinbase-only template, vtx appended and the coinbase paying vCoinbaseExtra too. cs_main
     *  not held. */
    CBlock NextBlock(const std::vector<CTransactionRef>& vtx,
                     const std::vector<CTxOut>& vCoinbaseExtra = std::vector<CTxOut>())
    {
        BlockAssembler::Options opts;
        opts.blockMinFeeRate = CFeeRate(MAX_MONEY);   // leaves every pooled tx out
        CBlock block;
        std::string strError;
        BOOST_REQUIRE_MESSAGE(BlockAssembler(Params(), opts).GenerateBMMBlock(block, strError, nullptr,
            std::vector<CMutableTransaction>(), uint256(), CScript() << OP_TRUE), strError);
        BOOST_REQUIRE_EQUAL(block.vtx.size(), 1U);
        {
            LOCK(cs_main);
            block.nTime = chainActive.Tip()->GetMedianTimePast() + 1;
            if (nBlockSpacing > 0) {
                block.nTime = std::max<uint32_t>(block.nTime,
                                                 (uint32_t)(chainActive.Tip()->GetBlockTime() + nBlockSpacing));
                SetMockTime(std::max<int64_t>(GetTime(), block.nTime));   // never too new
            }
        }
        for (const CTransactionRef& tx : vtx)
            block.vtx.push_back(tx);
        const int nCommit = GetWitnessCommitmentIndex(block);
        const bool fRecommit = nCommit != -1 && block.vtx.size() > 1;
        if (fRecommit || !vCoinbaseExtra.empty()) {
            CMutableTransaction cb(*block.vtx[0]);
            if (fRecommit)
                cb.vout.erase(cb.vout.begin() + nCommit);
            cb.vout.insert(cb.vout.end(), vCoinbaseExtra.begin(), vCoinbaseExtra.end());
            block.vtx[0] = MakeTransactionRef(std::move(cb));
            if (fRecommit) {
                LOCK(cs_main);
                GenerateCoinbaseCommitment(block, chainActive.Tip(), Params().GetConsensus());
            }
        }
        block.hashMerkleRoot = BlockMerkleRoot(block);
        return block;
    }

    /** A TOKEN_CLAIM at insolvent house h (failed at nE) of one 1,024-unit token for each entry of vTries, entry i's
     *  secret taking vTries[i] tries to hash to the curve: each issued under a keyset of the house's, recorded before
     *  the failure, with its DLEQ and the holder's signature. Keys and secrets from nTag. cs_main held. */
    NoteTokenClaim TokenClaimOf(const CHouse& h, uint32_t nE, uint32_t nTag, const std::vector<uint64_t>& vTries)
    {
        const uint8_t nExp = 10;
        std::map<uint8_t, CashuScalar> mapK;
        CTokenKeyset ks;
        ks.nHeight = nE - 3;
        ks.vchPostingPubKey = ScV(ScKey(nTag, 900).GetPubKey());
        ks.txid = Hash(ks.vchPostingPubKey.begin(), ks.vchPostingPubKey.end());
        for (uint8_t e = 0; e <= MAX_TOKEN_AMOUNT_EXP; e++) {
            const CKey k = ScKey(nTag, 1000 + e);
            mapK[e] = ScScalar(k);
            ks.vKey.emplace_back(e, ScV(k.GetPubKey()));
        }
        const uint64_t nKeysetID = TokenKeysetID(ks.vKey);
        const CashuScalar& k = mapK.at(nExp);
        const CPubKey A = ScKey(nTag, 1000 + nExp).GetPubKey();
        TokenEffects eff;
        eff.mapKeyset[std::make_pair(h.nHouseID, nKeysetID)] = ks;
        NoteTokenClaim claim;
        claim.nHouseID = h.nHouseID;
        const CScript payout = ScP2PKH(0x49);
        for (size_t i = 0; i < vTries.size(); i++) {
            TokenClaimEntry e;
            e.nKeysetID = nKeysetID;
            e.nAmount = 1ULL << nExp;
            e.vchSecret = ScSecretOfTries(nTag + (uint32_t)i, vTries[i]);
            CPubKey Y;
            BOOST_REQUIRE(CashuHashToCurve(e.vchSecret, Y));
            const CKey keyR = ScKey(nTag + 1, (uint32_t)i);
            CPubKey B, C;
            BOOST_REQUIRE(CashuReblind(A, Y, ScMulPoint(Y, k), ScScalar(keyR), B, C));   // B = Y + rG, C = k*B
            const CKey keyNonce = ScKey(nTag + 2, (uint32_t)i);
            CashuScalar es, ss;
            BOOST_REQUIRE(CashuHashE({keyNonce.GetPubKey(), ScMulPoint(B, ScScalar(keyNonce)), A, C}, es));
            ss = es;
            BOOST_REQUIRE(secp256k1_ec_seckey_tweak_mul(ScCtx(), ss.data(), k.data()));
            BOOST_REQUIRE(secp256k1_ec_seckey_tweak_add(ScCtx(), ss.data(), ScScalar(keyNonce).data()));
            e.vchB = ScV(B);
            e.vchC = ScV(C);
            e.vchE = Bytes(es.begin(), es.end());
            e.vchS = Bytes(ss.begin(), ss.end());
            e.vchPayoutScript = Bytes(payout.begin(), payout.end());
            e.vchSig = ScSign(keyR, TokenClaimSigHash(h.nHouseID, TokenYID(Y), e.vchPayoutScript, 0, Bytes()));
            CTokenMark mark;
            mark.nHeight = nE - 2;
            mark.nKeysetID = nKeysetID;
            mark.nAmount = e.nAmount;
            eff.mapIssued[std::make_pair(h.nHouseID, e.vchB)] = mark;
            claim.vEntry.push_back(e);
            claim.vKeysetTxid.push_back(ks.txid);
        }
        PutTokens(h, eff);
        return claim;
    }

    /** TestBlockValidity's verdict on a block of tx alone: "" if valid, else its reason (*pnScore its score). */
    std::string Verdict(const CMutableTransaction& mtx, int* pnScore = nullptr)
    {
        const CBlock block = NextBlock({MakeTransactionRef(mtx)});
        LOCK(cs_main);
        CValidationState state;
        const bool fValid = TestBlockValidity(state, Params(), block, chainActive.Tip(), true, false);
        int nScore = 0;
        state.IsInvalid(nScore);
        if (pnScore)
            *pnScore = nScore;
        return fValid ? "" : state.GetRejectReason();
    }

    /** The calls a block of tx alone makes through TestBlockValidity (required valid, or with strRefused refused for
     *  that reason before any verify call on the payload; its coinbase paying vCoinbaseExtra too), recorded under
     *  strShape. Every call at its weight is held to the tx's count (GetTxCheckUnits), and the calls outside scripts
     *  to its op's column (OpChecks) and its refund requests. */
    ScCalls Measure(const CMutableTransaction& mtx, const std::string& strShape,
                    const std::vector<CTxOut>& vCoinbaseExtra = std::vector<CTxOut>(),
                    const std::string& strRefused = std::string())
    {
        const CTransactionRef tx = MakeTransactionRef(mtx);
        const CBlock block = NextBlock({tx}, vCoinbaseExtra);
        LOCK(cs_main);
        uint64_t nWitness = 0;
        for (const CTxIn& in : tx->vin) {
            const Coin& coin = pcoinsTip->AccessCoin(in.prevout);
            BOOST_REQUIRE_MESSAGE(!coin.IsSpent(), strShape + ": an input isn't in the chainstate");
            nWitness += CountWitnessSigOps(in.scriptSig, coin.out.scriptPubKey, &in.scriptWitness,
                                           STANDARD_SCRIPT_VERIFY_FLAGS);
        }
        const uint64_t nLegacy = GetSpentLegacySigOps(*tx, *pcoinsTip);
        const uint64_t nColumn = OpChecks(*tx);
        CheckUnitParts parts;
        const uint64_t nCount = GetTxCheckUnits(*tx, *pcoinsTip, STANDARD_SCRIPT_VERIFY_FLAGS, &parts);
        uint64_t nRefunds = 0;
        for (const CTxOut& o : tx->vout) {
            uint256 id;
            Bytes vchSig;
            nRefunds += o.scriptPubKey.IsWithdrawalRefundRequest(id, vchSig) ? 1 : 0;
        }
        BOOST_CHECK_EQUAL(parts.nLegacySigOps, nLegacy);
        BOOST_CHECK_EQUAL(parts.nWitnessSigOps, nWitness);
        BOOST_CHECK_EQUAL(parts.nColumn, nColumn);
        BOOST_CHECK_EQUAL(parts.nRefunds, nRefunds);
        BOOST_CHECK_EQUAL(nCount, (nLegacy + nWitness + nColumn + nRefunds * CHECKS_REFUND_REQUEST) * CHECK_UNITS +
                                      parts.nHashOps * UNITS_HASH_OP +
                                      (parts.nSignedBytes + SIGNED_BYTES_PER_UNIT - 1) / SIGNED_BYTES_PER_UNIT +
                                      parts.nScriptBytes * UNITS_SCRIPT_BYTE + parts.nOpUnits);
        BOOST_CHECK_MESSAGE(nCount <= SC_TX_FIT, strprintf("%s: a count of %s, above %s", strShape,
                                                           FormatCheckUnits(nCount), FormatCheckUnits(SC_TX_FIT)));
        InitSignatureCache();   // empty: every signature and script in the block is checked
        InitScriptExecutionCache();
        const ScCalls before = ScCalls::Now();
        CValidationState state;
        const bool fValid = TestBlockValidity(state, Params(), block, chainActive.Tip(), true, false);
        const ScCalls calls = ScCalls::Now() - before;
        if (strRefused.empty()) {
            BOOST_CHECK_MESSAGE(fValid, strShape + ": " + FormatStateMessage(state));
            if (!fValid)
                return calls;
        } else {
            BOOST_CHECK_MESSAGE(!fValid && state.GetRejectReason() == strRefused,
                                strShape + ": wanted " + strRefused + ", got " + FormatStateMessage(state));
            BOOST_CHECK_EQUAL(calls.Payload(), 0U);
        }
        BOOST_CHECK_MESSAGE(calls.nScript <= nLegacy + nWitness,
                            strprintf("%s: %u script signature checks, above its scripts' %u signature operations",
                                      strShape, calls.nScript, nLegacy + nWitness));
        BOOST_CHECK_MESSAGE(calls.Payload() <= nColumn + nRefunds * CHECKS_REFUND_REQUEST,
                            strprintf("%s: %u checks outside scripts (%s), above its column's %u and %u refund requests",
                                      strShape, calls.Payload(), calls.ToString(), nColumn, nRefunds));
        BOOST_CHECK_MESSAGE(calls.Weighted() * CHECK_UNITS <= nCount, strprintf("%s: %u checks, above its count's %s",
                                                                                strShape, calls.Weighted(),
                                                                                FormatCheckUnits(nCount)));
        const OpRule& r = GetOpRule(*tx);
        ScMeasuredRows().push_back(ScMeasured{tx->nVersion, r.nOp, strShape, calls, nLegacy, nWitness, nColumn, nCount});
        BOOST_TEST_MESSAGE("block cost sigchecks: " << strShape << ": " << calls.ToString() << "; scripts' sigops: legacy "
                           << nLegacy << ", witness " << nWitness << "; column " << nColumn << ", count "
                           << FormatCheckUnits(nCount));
        return calls;
    }
};

} // namespace

BOOST_FIXTURE_TEST_SUITE(block_cost_sigcheck_tests, ScSetup)

// The house family.
BOOST_AUTO_TEST_CASE(block_cost_sigchecks_house)
{
    // REGISTER: 64 founding partners, each signing the declaration and its pledge
    {
        LOCK(cs_main);
        const std::vector<CKey> vKey = ScKeys(2001, MAX_HOUSE_PARTNERS);
        HouseRegister reg;
        reg.nTier = HOUSE_TIER_MULTI_PARTNER;
        reg.nThresholdM = MAX_HOUSE_THRESHOLD;
        reg.strClassID = "screg2001";
        reg.nDenomMgGold = 1000;
        reg.vchRedemptionDestPK = ScV(vKey[0].GetPubKey());
        for (const CKey& k : vKey) {
            reg.vPartnerPubKey.push_back(ScV(k.GetPubKey()));
            reg.vPledgeAmount.push_back(HOUSE_MIN_PLEDGE);
        }
        const uint256 declDigest = HouseDeclarationDigest(reg, 0);
        for (size_t n = 0; n < vKey.size(); n++)
            reg.vPartnerSig.push_back(ScSign(vKey[n], HouseRegisterSigHash(declDigest, (uint32_t)n, HOUSE_MIN_PLEDGE)));
        CMutableTransaction mtx;
        mtx.nVersion = TRANSACTION_HOUSE_VERSION;
        mtx.nHouseOp = HOUSE_OP_REGISTER;
        mtx.vin.push_back(CTxIn(Fund(10 * COIN)));
        const CScript escrow = HouseEscrowScript(HouseIDFromDeclaration(reg, 0));
        for (size_t n = 0; n < vKey.size(); n++)
            mtx.vout.emplace_back(HOUSE_MIN_PLEDGE, escrow);
        mtx.vout.emplace_back(10 * COIN - (CAmount)vKey.size() * HOUSE_MIN_PLEDGE - 100000, ScP2PKH(0x7e));
        mtx.vchHousePayload = ScEnc(reg);
        SignOwned(mtx);
        Measure(mtx, "house REGISTER, 64 partners");
    }
    // TOPUP by the one partner of a solo house
    {
        LOCK(cs_main);
        std::vector<CKey> vKey;
        const CHouse h = SeedHouse(2002, 1, 1, vKey);
        HouseTopup t;
        t.nHouseID = h.nHouseID;
        t.nPartnerIndex = 0;
        t.vchSig = ScDummySigs(1)[0];
        CMutableTransaction mtx = HouseTx(HOUSE_OP_TOPUP, {CTxOut(HOUSE_MIN_PLEDGE, HouseEscrowScript(h.houseID))},
                                          HOUSE_MIN_PLEDGE);
        mtx.vchHousePayload = ScEnc(t);
        t.vchSig = ScSign(vKey[0], HouseTopupSigHash(CTransaction(mtx), h.houseID));
        mtx.vchHousePayload = ScEnc(t);
        SignOwned(mtx);
        Measure(mtx, "house TOPUP");
    }
    // ADMIT of a 64th partner, approved by all 63
    {
        LOCK(cs_main);
        std::vector<CKey> vKey;
        const CHouse h = SeedHouse(2003, MAX_HOUSE_PARTNERS - 1, MAX_HOUSE_PARTNERS - 1, vKey);
        const CKey keyNew = ScKey(2003, MAX_HOUSE_PARTNERS - 1);
        HouseAdmit ad;
        ad.nHouseID = h.nHouseID;
        ad.vchNewPubKey = ScV(keyNew.GetPubKey());
        ad.nExpiryHeight = (uint32_t)chainActive.Height() + 10;
        ad.vApproverIndex = ScIndices(MAX_HOUSE_PARTNERS - 1);
        const uint256 sighash = HouseAdmitSigHash(h.houseID, ad.vchNewPubKey, HOUSE_MIN_PLEDGE, ad.nExpiryHeight);
        ad.vchNewSig = ScSign(keyNew, sighash);
        ad.vApproverSig = ScApprove(vKey, ad.vApproverIndex, sighash);
        CMutableTransaction mtx = HouseTx(HOUSE_OP_ADMIT, {CTxOut(HOUSE_MIN_PLEDGE, HouseEscrowScript(h.houseID))},
                                          HOUSE_MIN_PLEDGE);
        mtx.vchHousePayload = ScEnc(ad);
        SignOwned(mtx);
        Measure(mtx, "house ADMIT, 63 approvers");
    }
    // EXIT by expulsion: 63 approvers at a house of 64 (the expelled partner can't approve)
    {
        LOCK(cs_main);
        std::vector<CKey> vKey;
        const CHouse h = SeedHouse(2004, MAX_HOUSE_PARTNERS, MAX_HOUSE_PARTNERS - 1, vKey);
        HouseExit ex;
        ex.nHouseID = h.nHouseID;
        ex.nPartnerIndex = MAX_HOUSE_PARTNERS - 1;
        ex.nExpiryHeight = (uint32_t)chainActive.Height() + 10;
        ex.vApproverIndex = ScIndices(MAX_HOUSE_PARTNERS - 1);
        ex.vApproverSig = ScDummySigs(ex.vApproverIndex.size());
        CMutableTransaction mtx = HouseTx(HOUSE_OP_EXIT, {});
        mtx.vchHousePayload = ScEnc(ex);
        ex.vApproverSig = ScApprove(vKey, ex.vApproverIndex, HouseExitSigHash(CTransaction(mtx), h.houseID));
        mtx.vchHousePayload = ScEnc(ex);
        SignOwned(mtx);
        Measure(mtx, "house EXIT, expulsion, 63 approvers");
    }
    // EXIT, voluntary: the partner's own signature
    {
        LOCK(cs_main);
        std::vector<CKey> vKey;
        const CHouse h = SeedHouse(2009, 3, 2, vKey);
        HouseExit ex;
        ex.nHouseID = h.nHouseID;
        ex.nPartnerIndex = 2;   // a voluntary exit carries no expiry
        ex.vchPartnerSig = ScDummySigs(1)[0];
        CMutableTransaction mtx = HouseTx(HOUSE_OP_EXIT, {});
        mtx.vchHousePayload = ScEnc(ex);
        ex.vchPartnerSig = ScSign(vKey[2], HouseExitSigHash(CTransaction(mtx), h.houseID));
        mtx.vchHousePayload = ScEnc(ex);
        SignOwned(mtx);
        Measure(mtx, "house EXIT, voluntary");
    }
    // WINDDOWN, 64 approvers
    {
        LOCK(cs_main);
        std::vector<CKey> vKey;
        const CHouse h = SeedHouse(2005, MAX_HOUSE_PARTNERS, MAX_HOUSE_PARTNERS, vKey);
        HouseWinddown wd;
        wd.nHouseID = h.nHouseID;
        wd.nExpiryHeight = (uint32_t)chainActive.Height() + 10;
        wd.vApproverIndex = ScIndices(MAX_HOUSE_PARTNERS);
        wd.vApproverSig = ScDummySigs(wd.vApproverIndex.size());
        CMutableTransaction mtx = HouseTx(HOUSE_OP_WINDDOWN, {});
        mtx.vchHousePayload = ScEnc(wd);
        wd.vApproverSig = ScApprove(vKey, wd.vApproverIndex, HouseWinddownSigHash(CTransaction(mtx), h.houseID));
        mtx.vchHousePayload = ScEnc(wd);
        SignOwned(mtx);
        Measure(mtx, "house WINDDOWN, 64 approvers");
    }
    // RATE SETKEY, 64 approvers
    {
        LOCK(cs_main);
        std::vector<CKey> vKey;
        const CHouse h = SeedHouse(2006, MAX_HOUSE_PARTNERS, MAX_HOUSE_PARTNERS, vKey);
        HouseRate rate;
        rate.nHouseID = h.nHouseID;
        rate.nKind = HOUSE_RATE_SETKEY;
        rate.vchRatePubKey = ScV(ScKey(2006, 100).GetPubKey());
        rate.houseID = h.houseID;
        rate.nPrevSeq = 0;
        rate.vApproverIndex = ScIndices(MAX_HOUSE_PARTNERS);
        rate.vApproverSig = ScDummySigs(rate.vApproverIndex.size());
        CMutableTransaction mtx = HouseTx(HOUSE_OP_RATE, {});
        mtx.vchHousePayload = ScEnc(rate);
        rate.vApproverSig = ScApprove(vKey, rate.vApproverIndex, HouseRateSigHash(CTransaction(mtx)));
        mtx.vchHousePayload = ScEnc(rate);
        SignOwned(mtx);
        Measure(mtx, "house RATE SETKEY, 64 approvers");
    }
    // ESCROW_MERGE of the CHANGE list, 500 inputs
    {
        LOCK(cs_main);
        std::vector<CKey> vKey;
        CHouse h = SeedHouse(2007, 1, 1, vKey);
        HouseEscrowMerge m;
        m.nHouseID = h.nHouseID;
        m.nList = HOUSE_ESCROW_LIST_CHANGE;
        CMutableTransaction mtx;
        mtx.nVersion = TRANSACTION_HOUSE_VERSION;
        mtx.nHouseOp = HOUSE_OP_ESCROW_MERGE;
        mtx.vchHousePayload = ScEnc(m);
        for (size_t i = 0; i < MAX_HOUSE_ESCROW_MERGE_INPUTS; i++) {
            const COutPoint o = Escrow(h.nHouseID, h.houseID, COIN);
            h.EscrowListAdd(HOUSE_ESCROW_LIST_CHANGE, o);
            mtx.vin.push_back(CTxIn(o));
        }
        BOOST_REQUIRE(SideDBTestAccess::WriteHouse(*phousetree, h));
        mtx.vout.emplace_back((CAmount)MAX_HOUSE_ESCROW_MERGE_INPUTS * COIN, HouseEscrowScript(h.houseID));
        Measure(mtx, "house ESCROW_MERGE, CHANGE list, 500 inputs");
    }
    // A tail partner's RECLAIM of its pledge
    {
        LOCK(cs_main);
        std::vector<CKey> vKey;
        CHouse h = SeedHouse(2008, 2, 1, vKey);
        h.vPartner.Edit(1).status = HOUSE_PARTNER_TAIL;
        h.vPartner.Edit(1).nTailUnlockHeight = 1;
        BOOST_REQUIRE(SideDBTestAccess::WriteHouse(*phousetree, h));
        HouseReclaim rec;
        rec.nHouseID = h.nHouseID;
        rec.nPartnerIndex = 1;
        rec.vchSig = ScDummySigs(1)[0];
        CMutableTransaction mtx;
        mtx.nVersion = TRANSACTION_HOUSE_VERSION;
        mtx.nHouseOp = HOUSE_OP_RECLAIM;
        mtx.vin.push_back(CTxIn(h.vPartner[1].vOutPledge[0]));
        mtx.vin.push_back(CTxIn(Fund()));
        mtx.vout.emplace_back(HOUSE_MIN_PLEDGE + COIN - SC_FEE, ScP2PKH(0x63));
        mtx.vchHousePayload = ScEnc(rec);
        rec.vchSig = ScSign(vKey[1], HouseReclaimSigHash(CTransaction(mtx), h.houseID));
        mtx.vchHousePayload = ScEnc(rec);
        SignOwned(mtx);
        Measure(mtx, "house RECLAIM, a tail partner");
    }
}

// The rest of the house family (CLOSE has its own case: its claim window is 700 blocks).
BOOST_AUTO_TEST_CASE(block_cost_sigchecks_house_more)
{
    const size_t P = MAX_HOUSE_PARTNERS;
    // ATTEST: 64 reserve proofs, 64 approvers
    {
        LOCK(cs_main);
        std::vector<CKey> vKey;
        CHouse h = SeedHouse(2101, P, P, vKey);
        h.nLastAttestHeight = (uint32_t)chainActive.Height() - 2;
        WriteHouse(h);
        HouseAttest att;
        att.nHouseID = h.nHouseID;
        att.nSchemaVersion = 1;
        att.nAsOfHeight = (uint32_t)chainActive.Height() - 1;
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
        const uint256 hashAsOf = chainActive[att.nAsOfHeight]->GetBlockHash();
        att.amountReserves = 0;
        for (size_t i = 0; i < MAX_ATTEST_PROOFS; i++) {
            const CKey key = ScKey(2101, 1000 + (uint32_t)i);
            const COutPoint o = NewOut();
            pcoinsTip->AddCoin(o, Coin(CTxOut(COIN, GetScriptForDestination(key.GetPubKey().GetID())), 1, false, false,
                                       false, uint256()), false);
            AttestProof proof;
            proof.outpoint = o;
            proof.vchPubKey = ScV(key.GetPubKey());
            proof.vchSig = ScSign(key, HouseAttestChallenge(h.houseID, att.nAsOfHeight, hashAsOf, o));
            att.vProofs.push_back(proof);
            att.amountReserves += COIN;
        }
        att.vApproverIndex = ScIndices(P);
        att.vApproverSig = ScDummySigs(P);
        Measure(SignedHouseTx(HOUSE_OP_ATTEST, att, {}, [&](HouseAttest& a, const CTransaction& tx) {
            a.vApproverSig = ScApprove(vKey, a.vApproverIndex, HouseAttestSigHash(tx, h.houseID));
        }), "house ATTEST, 64 reserve proofs, 64 approvers");
    }
    // DEFER at a stressed house, 64 approvers
    {
        LOCK(cs_main);
        std::vector<CKey> vKey;
        CHouse h = SeedHouse(2102, P, P, vKey);
        h.nStressSinceHeight = (uint32_t)chainActive.Height() - 1;
        WriteHouse(h);
        HouseDefer def;
        def.nHouseID = h.nHouseID;
        def.nPrevLastActivation = h.nDeferLastActivation;
        def.nPrevEpisodeAnchor = h.nEpisodeAnchor;
        def.nPrevEpisodeDeferBlocks = h.nEpisodeDeferBlocks;
        def.nPrevEpisodeFloorUsed = h.fEpisodeFloorUsed;
        def.nPrevDeferInEpisode = h.fDeferInEpisode;
        def.nExpiryHeight = (uint32_t)chainActive.Height() + 10;
        def.vApproverIndex = ScIndices(P);
        def.vApproverSig = ScDummySigs(P);
        Measure(SignedHouseTx(HOUSE_OP_DEFER, def, {CTxOut(COIN, HouseEscrowScript(h.houseID))},
                              [&](HouseDefer& d, const CTransaction& tx) {
            d.vApproverSig = ScApprove(vKey, d.vApproverIndex, HouseDeferSigHash(tx, h.houseID));
        }, COIN), "house DEFER, 64 approvers");
    }
    // RELEASE of a locked till coin, 64 approvers
    {
        LOCK(cs_main);
        std::vector<CKey> vKey;
        CHouse h = SeedHouse(2103, P, P, vKey);
        const COutPoint oLocked = Escrow(h.nHouseID, h.houseID, COIN);
        h.EscrowListAdd(HOUSE_ESCROW_LIST_RESERVE, oLocked);
        WriteHouse(h);
        HouseRelease rel;
        rel.nHouseID = h.nHouseID;
        rel.nExpiryHeight = (uint32_t)chainActive.Height() + 10;
        rel.vApproverIndex = ScIndices(P);
        rel.vApproverSig = ScDummySigs(P);
        CMutableTransaction mtx = HouseTx(HOUSE_OP_RELEASE, {CTxOut(COIN, ScP2PKH(0x52))});
        mtx.vin.push_back(CTxIn(oLocked));
        mtx.vchHousePayload = ScEnc(rel);
        rel.vApproverSig = ScApprove(vKey, rel.vApproverIndex, HouseReleaseSigHash(CTransaction(mtx), h.houseID));
        mtx.vchHousePayload = ScEnc(rel);
        SignOwned(mtx);
        Measure(mtx, "house RELEASE, 64 approvers");
    }
    // CHARTER ADD of an outside token, 64 approvers
    {
        LOCK(cs_main);
        std::vector<CKey> vKey;
        const CHouse h = SeedHouse(2104, P, P, vKey);
        HouseCharter ch;
        ch.nHouseID = h.nHouseID;
        ch.nKind = HOUSE_CHARTER_ADD;
        ch.nChainID = 1;
        ch.vchContract = Bytes(20, 0x44);
        ch.nDecimals = 18;
        ch.nGramsNum = 1;
        ch.nGramsDen = 1;
        ch.nRelated = HOUSE_RELATED_NO;
        ch.nIndex = 0;
        ch.houseID = h.houseID;
        ch.nPrevSeq = 0;
        ch.vApproverIndex = ScIndices(P);
        ch.vApproverSig = ScDummySigs(P);
        Measure(SignedHouseTx(HOUSE_OP_CHARTER, ch, {}, [&](HouseCharter& c, const CTransaction& tx) {
            c.vApproverSig = ScApprove(vKey, c.vApproverIndex, HouseCharterSigHash(tx));
        }), "house CHARTER ADD, 64 approvers");
    }
    // VAULT ADD, the address's signature at its 1,024-byte bound (stored, not verified on this chain), 64 approvers
    {
        LOCK(cs_main);
        std::vector<CKey> vKey;
        const CHouse h = SeedHouse(2105, P, P, vKey);
        HouseVault v;
        v.nHouseID = h.nHouseID;
        v.nKind = HOUSE_VAULT_ADD;
        v.nChainID = 1;
        v.vchAddress = Bytes(20, 0x56);
        v.vchAddressSig = Bytes(MAX_HOUSE_VAULT_SIG, 0x1b);
        v.nIndex = 0;
        v.houseID = h.houseID;
        v.nPrevSeq = 0;
        v.vApproverIndex = ScIndices(P);
        v.vApproverSig = ScDummySigs(P);
        Measure(SignedHouseTx(HOUSE_OP_VAULT, v, {}, [&](HouseVault& x, const CTransaction& tx) {
            x.vApproverSig = ScApprove(vKey, x.vApproverIndex, HouseVaultSigHash(tx));
        }), "house VAULT ADD, 64 approvers");
    }
    // RATE POST by the house's rate key (checked, then checked again at connect)
    {
        LOCK(cs_main);
        std::vector<CKey> vKey;
        const CHouse h = SeedHouse(2106, 1, 1, vKey);
        const CKey keyRate = ScKey(2106, 500);
        PutUnits([&](CUnitsView& v) { v.Put(RateKeyKey(h.nHouseID), ScV(keyRate.GetPubKey())); });
        HouseRate rate;
        rate.nHouseID = h.nHouseID;
        rate.nKind = HOUSE_RATE_POST;
        rate.nBid = 100000;
        rate.nAsk = 101000;
        rate.houseID = h.houseID;
        rate.nPrevSeq = 0;
        rate.vchRateSig = ScDummySigs(1)[0];
        Measure(SignedHouseTx(HOUSE_OP_RATE, rate, {}, [&](HouseRate& r, const CTransaction& tx) {
            r.vchRateSig = ScSign(keyRate, HouseRateSigHash(tx));
        }), "house RATE POST");
    }
    // MEMBER_ADD of 256 keys, 64 approvers; then (connected) MEMBER_REMOVE of them all; then MEMBER_PURGE
    {
        std::vector<CKey> vKey;
        CHouse h;
        std::vector<uint160> vMember;
        for (size_t i = 0; i < MAX_HOUSE_MEMBER_BATCH; i++) {
            const std::string strKey = strprintf("sigcheck member %u", (unsigned)i);
            vMember.push_back(Hash160(strKey.begin(), strKey.end()));
        }
        {
            LOCK(cs_main);
            h = SeedHouse(2107, P, P, vKey);
            h.nFlags = HOUSE_FLAG_MEMBERS_ONLY;
            WriteHouse(h);
        }
        auto fnMember = [&](uint8_t nOp, const std::vector<HouseMemberPrior>& vPrior, uint32_t nPrevCount) {
            LOCK(cs_main);
            HouseMemberOp op;
            op.nHouseID = h.nHouseID;
            op.vKeyID = vMember;
            op.vPrior = vPrior;
            op.nPrevCount = nPrevCount;
            op.vApproverIndex = ScIndices(P);
            op.vApproverSig = ScDummySigs(P);
            return SignedHouseTx(nOp, op, {}, [&](HouseMemberOp& o, const CTransaction& tx) {
                o.vApproverSig = ScApprove(vKey, o.vApproverIndex, HouseMemberSigHash(tx, h.houseID));
            });
        };
        const CMutableTransaction add = fnMember(HOUSE_OP_MEMBER_ADD,
                                                 std::vector<HouseMemberPrior>(vMember.size()), 0);
        Measure(add, "house MEMBER_ADD, 256 keys, 64 approvers");
        Connect({MakeTransactionRef(add)}, "house MEMBER_ADD");
        const uint32_t nAdd = (uint32_t)Tip();
        HouseMemberPrior present;
        present.fPresent = 1;
        present.rec = CHouseMember(nAdd, 0);
        const CMutableTransaction remove = fnMember(HOUSE_OP_MEMBER_REMOVE,
                                                    std::vector<HouseMemberPrior>(vMember.size(), present),
                                                    (uint32_t)vMember.size());
        Measure(remove, "house MEMBER_REMOVE, 256 keys, 64 approvers");
        Connect({MakeTransactionRef(remove)}, "house MEMBER_REMOVE");
        HouseMemberPrior removed;
        removed.fPresent = 1;
        removed.rec = CHouseMember(nAdd, (uint32_t)Tip() + MEMBER_REMOVE_DELAY);
        MineEmpty(MEMBER_REMOVE_DELAY);
        const CMutableTransaction purge = fnMember(HOUSE_OP_MEMBER_PURGE,
                                                   std::vector<HouseMemberPrior>(vMember.size(), removed),
                                                   (uint32_t)vMember.size());
        Measure(purge, "house MEMBER_PURGE, 256 keys, 64 approvers");
    }
    // REGISTER_MO: a members-only house's REGISTER, 64 founding partners
    {
        LOCK(cs_main);
        const std::vector<CKey> vKey = ScKeys(2108, P);
        HouseRegisterMO mo;
        mo.nFlags = HOUSE_FLAG_MEMBERS_ONLY;
        HouseRegister& reg = mo.reg;
        reg.nTier = HOUSE_TIER_MULTI_PARTNER;
        reg.nThresholdM = MAX_HOUSE_THRESHOLD;
        reg.strClassID = "screg2108";
        reg.nDenomMgGold = 1000;
        reg.vchRedemptionDestPK = ScV(vKey[0].GetPubKey());
        for (const CKey& k : vKey) {
            reg.vPartnerPubKey.push_back(ScV(k.GetPubKey()));
            reg.vPledgeAmount.push_back(HOUSE_MIN_PLEDGE);
        }
        const uint256 declDigest = HouseDeclarationDigest(reg, mo.nFlags);
        for (size_t n = 0; n < vKey.size(); n++)
            reg.vPartnerSig.push_back(ScSign(vKey[n], HouseRegisterSigHash(declDigest, (uint32_t)n, HOUSE_MIN_PLEDGE)));
        CMutableTransaction mtx;
        mtx.nVersion = TRANSACTION_HOUSE_VERSION;
        mtx.nHouseOp = HOUSE_OP_REGISTER_MO;
        mtx.vin.push_back(CTxIn(Fund(10 * COIN)));
        const CScript escrow = HouseEscrowScript(HouseIDFromDeclaration(reg, mo.nFlags));
        for (size_t n = 0; n < vKey.size(); n++)
            mtx.vout.emplace_back(HOUSE_MIN_PLEDGE, escrow);
        mtx.vout.emplace_back(10 * COIN - (CAmount)vKey.size() * HOUSE_MIN_PLEDGE - 100000, ScP2PKH(0x7f));
        mtx.vchHousePayload = ScEnc(mo);
        SignOwned(mtx);
        Measure(mtx, "house REGISTER_MO, 64 partners");
    }
}

// CLOSE of a failed house past its claim window, holding its pledge and two change coins (block_cost_tests' Close).
BOOST_AUTO_TEST_CASE(block_cost_sigchecks_house_close)
{
    const uint32_t nID = 2201;
    {
        LOCK(cs_main);
        SeedRate(nID);   // below the failure: the snapshot prices at the 90 days' highest bid before it
    }
    const uint32_t nNoCure = (uint32_t)Tip() + 2;
    MineEmpty((int)(nNoCure + Params().GetConsensus().nInsolventClaimWindow) - Tip() + 2);
    LOCK(cs_main);
    const CKey keyPartner = ScKey(nID, 0);
    CHouse h;
    h.nHouseID = nID;
    const std::string strClass = strprintf("schouse%u", nID);
    h.houseID = Hash(strClass.begin(), strClass.end());
    h.nTier = HOUSE_TIER_BONDED_SOLO;
    h.nThresholdM = 1;
    h.strClassID = strClass;
    h.nDenomMgGold = 1000;
    h.vchRedemptionDestPK = ScV(keyPartner.GetPubKey());
    h.status = HOUSE_STATUS_OPEN;
    h.nRegisteredHeight = 1;
    h.nLastAttestHeight = 1;
    h.nNoCureHeight = nNoCure;
    h.nMintedUnits = 1000000;
    HousePartner p;
    p.vchPubKey = ScV(keyPartner.GetPubKey());
    p.status = HOUSE_PARTNER_ACTIVE;
    const COutPoint outPledge = Escrow(nID, h.houseID, 10 * COIN);
    p.vOutPledge.push_back(outPledge);
    p.amountPledge = 10 * COIN;
    h.vEscrowTranche.Edit().emplace_back(0u, 10 * COIN, 1u);
    h.vPartner.Add(p);
    std::vector<COutPoint> vChange;
    for (int c = 0; c < 2; c++) {
        vChange.push_back(Escrow(nID, h.houseID, COIN));
        h.EscrowListAdd(HOUSE_ESCROW_LIST_CHANGE, vChange.back());
    }
    const int nSpend = chainActive.Height() + 1;
    BOOST_REQUIRE(MaterializeInsolvency(h, nSpend, TipCoin, OpPath::BLOCK));
    WriteHouse(h);
    BOOST_REQUIRE(phousetree->GetHouse(nID, h));
    const uint32_t nCloses = HouseClaimWindowCloses(h, nSpend);
    BOOST_REQUIRE(nCloses != 0 && (uint32_t)nSpend >= nCloses);
    const CAmount amountLive = 10 * COIN + (CAmount)vChange.size() * COIN;
    const CAmount amountSenior = SeniorSatsReserved(h.nInsolventUnits + h.nInsolventDepositPrincipal, h.nInsolventGoldMg,
                                                    h.amountInsolventPot, h.nInsolventSatsPerGram);
    const CAmount amountResidual = h.amountInsolventPot > amountSenior ? h.amountInsolventPot - amountSenior : 0;
    const CAmount amountResidualPaid = std::min(amountResidual, amountLive);
    HouseClose cl;
    cl.nHouseID = nID;
    CMutableTransaction close;
    close.nVersion = TRANSACTION_HOUSE_VERSION;
    close.nHouseOp = HOUSE_OP_CLOSE;
    close.vchHousePayload = ScEnc(cl);
    close.vin.push_back(CTxIn(outPledge));
    for (const COutPoint& o : vChange)
        close.vin.push_back(CTxIn(o));
    close.vin.push_back(CTxIn(Fund()));
    std::vector<std::pair<size_t, CAmount>> vShare;
    CAmount amountShareSum = 0;
    HouseResidualShares(h, amountResidualPaid, vShare, amountShareSum);
    for (const auto& sh : vShare)
        close.vout.emplace_back(sh.second, NoteScriptForPubKey(h.vPartner[sh.first].vchPubKey));
    if (amountLive - amountShareSum > 0)
        close.vout.emplace_back(amountLive - amountShareSum, MutualFundScript());
    close.vout.emplace_back(COIN - SC_FEE, ScP2PKH(0x43));
    SignOwned(close);
    Measure(close, "house CLOSE");
}

// The bill family.
BOOST_AUTO_TEST_CASE(block_cost_sigchecks_bill)
{
    const size_t P = MAX_HOUSE_PARTNERS;
    const CKey drawer = OwnedKey(3000, 1), acceptor = OwnedKey(3000, 2), holder = OwnedKey(3000, 3),
               endorsee = OwnedKey(3000, 4);
    std::vector<CKey> vRefKey;
    uint32_t nRef = 0;
    {
        LOCK(cs_main);
        nRef = SeedHouse(3001, 1, 1, vRefKey).nHouseID;
        SeedRate(nRef);
    }
    MineEmpty(1);   // the rate in effect
    // ISSUE: the drawer's and the acceptor's signatures
    {
        LOCK(cs_main);
        CHouse ref;
        BOOST_REQUIRE(phousetree->GetHouse(nRef, ref));
        BillIssue issue;
        const std::string strBody = "sigcheck bill issue";
        issue.vchEncryptedBody = Bytes(strBody.begin(), strBody.end());
        issue.amount = 1000;
        issue.nMaturityHeight = (uint32_t)chainActive.Height() + 100;
        issue.nGraceBlocks = 0;
        issue.vchDrawerPubKey = ScV(drawer.GetPubKey());
        issue.vchAcceptorPubKey = ScV(acceptor.GetPubKey());
        issue.vchHolderPubKey = ScV(holder.GetPubKey());
        issue.nRefHouseID = nRef;
        issue.nExpiryHeight = (uint32_t)chainActive.Height() + 10;
        const uint256 billID = BillIDFromBody(issue.vchEncryptedBody);
        const CAmount amountBond = COIN / 100;
        const uint256 digest = BillIssueDigest(issue, billID, amountBond, ref.houseID);
        issue.vchDrawerSig = ScSign(drawer, digest);
        issue.vchAcceptorSig = ScSign(acceptor, digest);
        CMutableTransaction mtx;
        mtx.nVersion = TRANSACTION_BILL_VERSION;
        mtx.nBillOp = BILL_OP_ISSUE;
        mtx.vin.push_back(CTxIn(Fund(COIN)));
        mtx.vout.emplace_back(BILL_TITLE_VALUE, BillScriptForPubKey(issue.vchHolderPubKey));
        mtx.vout.emplace_back(amountBond, BillEscrowScript(billID));
        mtx.vout.emplace_back(COIN - BILL_TITLE_VALUE - amountBond - SC_FEE, ScP2PKH(0x5e));
        mtx.vchBillPayload = ScEnc(issue);
        SignOwned(mtx);
        Measure(mtx, "bill ISSUE");
    }
    // ENDORSE by the holder
    {
        LOCK(cs_main);
        const CBill bill = SeedBill(3101, drawer, acceptor, holder, nRef, 100);
        BillEndorse e;
        e.nBillID = bill.nBillID;
        e.endorsement.vchFrom = bill.vchHolderPubKey;
        e.endorsement.vchTo = ScV(endorsee.GetPubKey());
        e.endorsement.nAtHeight = (uint32_t)chainActive.Height();
        e.endorsement.vchSig = ScSign(holder, BillEndorseSigHash(bill.billID, e.endorsement.vchFrom, e.endorsement.vchTo,
                                                                 e.endorsement.nAtHeight, 0));
        Measure(SignedBillTx(BILL_OP_ENDORSE, e, {bill.outTitle},
                             {CTxOut(BILL_TITLE_VALUE, BillScriptForPubKey(e.endorsement.vchTo))},
                             [](BillEndorse&, const CTransaction&) {}),
                "bill ENDORSE");
    }
    // RETIRE by the acceptor, paying the holder
    {
        LOCK(cs_main);
        const CBill bill = SeedBill(3102, drawer, acceptor, holder, nRef, 100);
        BillRetire r;
        r.nBillID = bill.nBillID;
        r.nRateNamed = 101000;
        r.vchAcceptorSig = ScDummySigs(1)[0];
        Measure(SignedBillTx(BILL_OP_RETIRE, r, {bill.outEscrow}, {CTxOut(COIN / 2, BillScriptForPubKey(bill.vchHolderPubKey))},
                             [&](BillRetire& x, const CTransaction& tx) {
            x.vchAcceptorSig = ScSign(acceptor, BillRetireSigHash(tx, bill.billID, false));
        }, COIN / 2), "bill RETIRE");
    }
    // CLAIM of the bond by the holder after the grace
    {
        LOCK(cs_main);
        const CBill bill = SeedBill(3103, drawer, acceptor, holder, nRef, -1);
        BillClaim c;
        c.nBillID = bill.nBillID;
        c.vchHolderSig = ScDummySigs(1)[0];
        Measure(SignedBillTx(BILL_OP_CLAIM, c, {bill.outEscrow}, {CTxOut(bill.amountEscrow, BillScriptForPubKey(bill.vchHolderPubKey))},
                             [&](BillClaim& x, const CTransaction& tx) {
            x.vchHolderSig = ScSign(holder, BillClaimSigHash(tx, bill.billID, false));
        }), "bill CLAIM");
    }
    // DISCOUNT into a house of 64 partners: the link and the seller's signatures, 64 approvers, 64 reserve proofs
    {
        LOCK(cs_main);
        std::vector<CKey> vKey;
        CHouse h = SeedHouse(3104, P, P, vKey);
        SeedRate(h.nHouseID);
        const CBill bill = SeedBill(3104, drawer, acceptor, holder, nRef, 100);
        BillDiscount d;
        d.nBillID = bill.nBillID;
        d.nHouseID = h.nHouseID;
        d.amountPrice = 900;
        d.amountFace = bill.amount;
        d.nBillMaturityHeight = bill.nMaturityHeight;
        d.nNoteOutputs = 1;
        d.vUnits = {900};
        d.vchCustodyPubKey = h.vchRedemptionDestPK;
        d.nExpiryHeight = (uint32_t)chainActive.Height() + 10;
        d.nAsOfHeight = (uint32_t)chainActive.Height() - 1;
        CAmount amountTill = 0;
        d.vReserveProofs = ReserveProofs(3104, MAX_ATTEST_PROOFS, h.houseID, d.nAsOfHeight, amountTill);
        d.nPrevMintedUnits = h.nMintedUnits;
        d.nPrevLoanBookFace = h.nLoanBookFace;
        d.nPrevLoanWtMatHi = h.nLoanWtMatHi;
        d.nPrevLoanWtMatLo = h.nLoanWtMatLo;
        d.endorsement.vchFrom = bill.vchHolderPubKey;
        d.endorsement.vchTo = d.vchCustodyPubKey;
        d.endorsement.nAtHeight = (uint32_t)chainActive.Height();
        d.endorsement.vchSig = ScSign(holder, BillEndorseSigHash(bill.billID, d.endorsement.vchFrom, d.endorsement.vchTo,
                                                                 d.endorsement.nAtHeight, 0));
        d.vchSellerSig = ScDummySigs(1)[0];
        d.vApproverIndex = ScIndices(P);
        d.vApproverSig = ScDummySigs(P);
        Measure(SignedBillTx(BILL_OP_DISCOUNT, d, {bill.outTitle},
                             {CTxOut(BILL_TITLE_VALUE, BillScriptForPubKey(d.vchCustodyPubKey)),
                              CTxOut(NOTE_DUST_VALUE, BillScriptForPubKey(bill.vchHolderPubKey))},
                             [&](BillDiscount& x, const CTransaction& tx) {
            const uint256 sighash = BillDiscountSigHash(tx, bill.billID, h.houseID);
            x.vchSellerSig = ScSign(holder, BillDiscountSellerSigHash(sighash, x.endorsement));
            x.vApproverSig = ScApprove(vKey, x.vApproverIndex, sighash);
        }), "bill DISCOUNT, 64 approvers, 64 reserve proofs");
    }
    // A bill held by house h (its custody key the holder, its face on the house's loan book). cs_main held.
    auto fnHeld = [&](uint32_t nBillID, const CHouse& h, int nMaturityAhead) {
        CBill bill = SeedBill(nBillID, drawer, acceptor, holder, nRef, nMaturityAhead);
        bill.nOwnerHouseID = h.nHouseID;
        bill.vchHolderPubKey = h.vchRedemptionDestPK;
        BOOST_REQUIRE(SideDBTestAccess::WriteBills(*pbilltree, {bill}));
        CHouse hh = h;
        hh.nLoanBookFace = (uint64_t)bill.amount;
        hh.SetLoanWtMaturity((unsigned __int128)(uint64_t)bill.amount * 1000000);
        hh.nMintedUnits = 1000;
        WriteHouse(hh);
        return bill;
    };
    // HRETIRE by the acceptor, paying the house's custody key
    {
        LOCK(cs_main);
        std::vector<CKey> vKey;
        const CHouse h = SeedHouse(3105, 1, 1, vKey);
        const CBill bill = fnHeld(3105, h, 100);
        CHouse hh;
        BOOST_REQUIRE(phousetree->GetHouse(h.nHouseID, hh));
        BillHRetire r;
        r.nBillID = bill.nBillID;
        r.nOwnerHouseID = h.nHouseID;
        r.amountFace = bill.amount;
        r.nBillMaturityHeight = bill.nMaturityHeight;
        r.nPrevLoanBookFace = hh.nLoanBookFace;
        r.nPrevLoanWtMatHi = hh.nLoanWtMatHi;
        r.nPrevLoanWtMatLo = hh.nLoanWtMatLo;
        r.nRateNamed = 101000;
        r.vchAcceptorSig = ScDummySigs(1)[0];
        Measure(SignedBillTx(BILL_OP_HRETIRE, r, {bill.outEscrow}, {CTxOut(COIN / 2, BillScriptForPubKey(bill.vchHolderPubKey))},
                             [&](BillHRetire& x, const CTransaction& tx) {
            x.vchAcceptorSig = ScSign(acceptor, BillRetireSigHash(tx, bill.billID, true));
        }, COIN / 2), "bill HRETIRE");
    }
    // HCLAIM by the house after the grace, the most approvers its payload bound holds
    {
        LOCK(cs_main);
        const size_t T = ScFitApprovers(BillHClaim(), MAX_BILL_OP_PAYLOAD);
        std::vector<CKey> vKey;
        const CHouse h = SeedHouse(3106, P, T, vKey);
        const CBill bill = fnHeld(3106, h, -1);
        CHouse hh;
        BOOST_REQUIRE(phousetree->GetHouse(h.nHouseID, hh));
        BillHClaim c;
        c.nBillID = bill.nBillID;
        c.nOwnerHouseID = h.nHouseID;
        c.amountFace = bill.amount;
        c.nBillMaturityHeight = bill.nMaturityHeight;
        c.nPrevLoanBookFace = hh.nLoanBookFace;
        c.nPrevLoanWtMatHi = hh.nLoanWtMatHi;
        c.nPrevLoanWtMatLo = hh.nLoanWtMatLo;
        c.vApproverIndex = ScIndices(T);
        c.vApproverSig = ScDummySigs(T);
        Measure(SignedBillTx(BILL_OP_HCLAIM, c, {bill.outEscrow}, {CTxOut(bill.amountEscrow, BillScriptForPubKey(bill.vchHolderPubKey))},
                             [&](BillHClaim& x, const CTransaction& tx) {
            x.vApproverSig = ScApprove(vKey, x.vApproverIndex, BillClaimSigHash(tx, bill.billID, true, h.houseID));
        }), strprintf("bill HCLAIM, %u approvers (the most that fit its payload bound)", (unsigned)T));
    }
    // HRETIRE_NOTES: the acceptor burns the house's notes for the whole face
    {
        LOCK(cs_main);
        std::vector<CKey> vKey;
        const CHouse h = SeedHouse(3107, 1, 1, vKey);
        const CBill bill = fnHeld(3107, h, 100);
        CHouse hh;
        BOOST_REQUIRE(phousetree->GetHouse(h.nHouseID, hh));
        const COutPoint oNote = OwnedCoin(acceptor, NOTE_DUST_VALUE, [&](Coin& c) { c.SetNote(h.nHouseID, 1000, 0); });
        BillHRetireNotes n;
        n.nBillID = bill.nBillID;
        n.nOwnerHouseID = h.nHouseID;
        n.amountFace = bill.amount;
        n.nBillMaturityHeight = bill.nMaturityHeight;
        n.nUnitsBurned = 1000;
        n.nPrevMintedUnits = hh.nMintedUnits;
        n.nPrevLoanBookFace = hh.nLoanBookFace;
        n.nPrevLoanWtMatHi = hh.nLoanWtMatHi;
        n.nPrevLoanWtMatLo = hh.nLoanWtMatLo;
        n.nRateNamed = 101000;
        n.vchAcceptorSig = ScDummySigs(1)[0];
        Measure(SignedBillTx(BILL_OP_HRETIRE_NOTES, n, {bill.outEscrow, oNote},
                             {CTxOut(bill.amountEscrow, BillScriptForPubKey(bill.vchHolderPubKey))},
                             [&](BillHRetireNotes& x, const CTransaction& tx) {
            x.vchAcceptorSig = ScSign(acceptor, BillHRetireNotesSigHash(tx, bill.billID));
        }), "bill HRETIRE_NOTES");
    }
    // HRETIRE_ESCROW and HCLAIM_ESCROW at a deferred house: the money into its escrow
    for (int nClaim = 0; nClaim < 2; nClaim++) {
        LOCK(cs_main);
        std::vector<CKey> vKey;
        CHouse h = SeedHouse(3108 + nClaim, 1, 1, vKey);
        h.nDeferInvokedHeight = (uint32_t)chainActive.Height() - 1;
        WriteHouse(h);
        const CBill bill = fnHeld(3108 + nClaim, h, nClaim ? -1 : 100);
        CHouse hh;
        BOOST_REQUIRE(phousetree->GetHouse(h.nHouseID, hh));
        const std::vector<CTxOut> vOut{CTxOut(COIN / 2, HouseEscrowScript(h.houseID))};
        if (!nClaim) {
            BillHRetireNotes n;
            n.nBillID = bill.nBillID;
            n.nOwnerHouseID = h.nHouseID;
            n.amountFace = bill.amount;
            n.nBillMaturityHeight = bill.nMaturityHeight;
            n.nUnitsBurned = 0;
            n.nPrevMintedUnits = hh.nMintedUnits;
            n.nPrevLoanBookFace = hh.nLoanBookFace;
            n.nPrevLoanWtMatHi = hh.nLoanWtMatHi;
            n.nPrevLoanWtMatLo = hh.nLoanWtMatLo;
            n.nRateNamed = 101000;
            n.vchAcceptorSig = ScDummySigs(1)[0];
            Measure(SignedBillTx(BILL_OP_HRETIRE_ESCROW, n, {bill.outEscrow}, vOut,
                                 [&](BillHRetireNotes& x, const CTransaction& tx) {
                x.vchAcceptorSig = ScSign(acceptor, BillHRetireEscrowSigHash(tx, bill.billID));
            }, COIN / 2), "bill HRETIRE_ESCROW");
        } else {
            BillHClaimEscrow c;
            c.nBillID = bill.nBillID;
            c.nOwnerHouseID = h.nHouseID;
            c.amountFace = bill.amount;
            c.nBillMaturityHeight = bill.nMaturityHeight;
            c.nPrevLoanBookFace = hh.nLoanBookFace;
            c.nPrevLoanWtMatHi = hh.nLoanWtMatHi;
            c.nPrevLoanWtMatLo = hh.nLoanWtMatLo;
            Measure(SignedBillTx(BILL_OP_HCLAIM_ESCROW, c, {bill.outEscrow}, vOut,
                                 [](BillHClaimEscrow&, const CTransaction&) {}, COIN / 2),
                    "bill HCLAIM_ESCROW");
        }
    }
    // TITLE_RELEASE of a retired bill's title coin
    {
        LOCK(cs_main);
        CBill bill = SeedBill(3110, drawer, acceptor, holder, nRef, 100);
        bill.status = BILL_STATUS_RETIRED;
        BOOST_REQUIRE(SideDBTestAccess::WriteBills(*pbilltree, {bill}));
        BillTitleRelease r;
        r.nBillID = bill.nBillID;
        r.nHClaimHouseID = 0;
        Measure(SignedBillTx(BILL_OP_TITLE_RELEASE, r, {bill.outTitle}, {},
                             [](BillTitleRelease&, const CTransaction&) {}),
                "bill TITLE_RELEASE");
    }
    // RECOURSE: the drawer pays the holder of a matured bill
    {
        LOCK(cs_main);
        const CBill bill = SeedBill(3111, drawer, acceptor, holder, nRef, -1);
        BillRecourse r;
        r.nBillID = bill.nBillID;
        r.vchPayerPubKey = bill.vchDrawerPubKey;
        r.vchPrevHolderPubKey = bill.vchHolderPubKey;
        r.nPrevStatus = (uint8_t)bill.status;
        r.amountPrevEscrow = bill.amountEscrow;
        r.nRateNamed = 101000;
        r.vchPayerSig = ScDummySigs(1)[0];
        Measure(SignedBillTx(BILL_OP_RECOURSE, r, {}, {CTxOut(COIN / 2, BillScriptForPubKey(bill.vchHolderPubKey))},
                             [&](BillRecourse& x, const CTransaction& tx) {
            x.vchPayerSig = ScSign(drawer, BillRecourseSigHash(tx, bill.billID));
        }, COIN / 2), "bill RECOURSE");
    }
}

// The note family: house-authorized ops and the plain holder ops.
BOOST_AUTO_TEST_CASE(block_cost_sigchecks_note)
{
    const size_t P = MAX_HOUSE_PARTNERS;
    const int N = TRANSACTION_NOTE_VERSION;
    const CKey holder = OwnedKey(4000, 1);
    const Bytes vchHolder = ScV(holder.GetPubKey());
    // MINT: 64 approvers, 64 reserve proofs
    {
        LOCK(cs_main);
        std::vector<CKey> vKey;
        const CHouse h = SeedHouse(4001, P, P, vKey);
        SeedRate(h.nHouseID);
        NoteMint m;
        m.nHouseID = h.nHouseID;
        m.vUnits = {1000};
        m.nAsOfHeight = (uint32_t)chainActive.Height() - 1;
        CAmount amountTill = 0;
        m.vReserveProofs = ReserveProofs(4001, MAX_ATTEST_PROOFS, h.houseID, m.nAsOfHeight, amountTill);
        m.vApproverIndex = ScIndices(P);
        m.vApproverSig = ScDummySigs(P);
        Measure(SignedOpTx(N, NOTE_OP_MINT, m, {}, {CTxOut(NOTE_DUST_VALUE, NoteScriptForPubKey(vchHolder))},
                           [&](NoteMint& x, const CTransaction& tx) {
            x.vApproverSig = ScApprove(vKey, x.vApproverIndex, NoteMintSigHash(tx, h.houseID));
        }), "note MINT, 64 approvers, 64 reserve proofs");
    }
    // TRANSFER by the holder
    {
        LOCK(cs_main);
        std::vector<CKey> vKey;
        CHouse h = SeedHouse(4002, 1, 1, vKey);
        h.nMintedUnits = 1000;
        WriteHouse(h);
        const COutPoint oNote = NoteCoin(holder, h.nHouseID, 1000);
        NoteTransfer t;
        t.nHouseID = h.nHouseID;
        t.vUnits = {1000};
        t.nDemandHeight = 0;
        t.vchSenderPubKey = vchHolder;
        t.vchSenderSig = ScDummySigs(1)[0];
        Measure(SignedOpTx(N, NOTE_OP_TRANSFER, t, {oNote}, {CTxOut(NOTE_DUST_VALUE, ScP2PKH(0x60))},
                           [&](NoteTransfer& x, const CTransaction& tx) {
            x.vchSenderSig = ScSign(holder, NoteTransferSigHash(tx));
        }), "note TRANSFER");
    }
    // LOCK: the holder's signature and 64 approvers
    {
        LOCK(cs_main);
        std::vector<CKey> vKey;
        CHouse h = SeedHouse(4003, P, P, vKey);
        h.nMintedUnits = 1000;
        WriteHouse(h);
        const COutPoint oNote = NoteCoin(holder, h.nHouseID, 1000);
        NoteLock l;
        l.nHouseID = h.nHouseID;
        l.nUnits = 1000;
        l.vchHolderPubKey = vchHolder;
        l.vchHolderSig = ScDummySigs(1)[0];
        l.vApproverIndex = ScIndices(P);
        l.vApproverSig = ScDummySigs(P);
        Measure(SignedOpTx(N, NOTE_OP_LOCK, l, {oNote}, {}, [&](NoteLock& x, const CTransaction& tx) {
            const uint256 sighash = NoteLockSigHash(tx, h.houseID);
            x.vchHolderSig = ScSign(holder, sighash);
            x.vApproverSig = ScApprove(vKey, x.vApproverIndex, sighash);
        }), "note LOCK, 64 approvers");
    }
    // UNLOCK: 64 approvers
    {
        LOCK(cs_main);
        std::vector<CKey> vKey;
        CHouse h = SeedHouse(4004, P, P, vKey);
        h.nMintedUnits = 1000;
        h.nTokenUnits = 1000;
        WriteHouse(h);
        NoteUnlock u;
        u.nHouseID = h.nHouseID;
        u.vUnits = {1000};
        u.vApproverIndex = ScIndices(P);
        u.vApproverSig = ScDummySigs(P);
        Measure(SignedOpTx(N, NOTE_OP_UNLOCK, u, {}, {CTxOut(NOTE_DUST_VALUE, NoteScriptForPubKey(vchHolder))},
                           [&](NoteUnlock& x, const CTransaction& tx) {
            x.vApproverSig = ScApprove(vKey, x.vApproverIndex, NoteUnlockSigHash(tx, h.houseID));
        }), "note UNLOCK, 64 approvers");
    }
    // DEMAND with a pre-authorized payout: the holder's two signatures
    {
        LOCK(cs_main);
        std::vector<CKey> vKey;
        CHouse h = SeedHouse(4005, 1, 1, vKey);
        h.nMintedUnits = 1000;
        WriteHouse(h);
        const COutPoint oNote = NoteCoin(holder, h.nHouseID, 1000);
        NoteDemand d;
        d.nHouseID = h.nHouseID;
        d.vUnits = {1000};
        d.vchHolderPubKey = vchHolder;
        d.fPreAuth = NOTE_DEMAND_MODE_PREAUTH;
        const CScript payout = ScP2PKH(0x61);
        d.vchPayoutScript = Bytes(payout.begin(), payout.end());
        d.nBidHeight = (uint32_t)chainActive.Height();
        CMutableTransaction mtx;
        mtx.nVersion = N;
        mtx.vin.push_back(CTxIn(oNote));
        mtx.vin.push_back(CTxIn(Fund()));
        const uint256 demandId = NoteDemandId(CTransaction(mtx), d.vUnits, d.vchPayoutScript, DemandTokenChoice(),
                                              d.nBidHeight);
        mtx.vout.emplace_back(NOTE_DUST_VALUE, NoteDemandCustodyScript(vchHolder, demandId));
        mtx.vout.emplace_back(COIN - SC_FEE, ScP2PKH(0x62));
        d.vchPreAuthSig = ScSign(holder, NotePreAuthSigHash(d.nHouseID, d.vUnits, d.vchPayoutScript, demandId,
                                                            DemandTokenChoice()));
        d.vchHolderSig = ScDummySigs(1)[0];
        ScSetOp(mtx, NOTE_OP_DEMAND, ScEnc(d));
        d.vchHolderSig = ScSign(holder, NoteDemandSigHash(CTransaction(mtx)));
        ScSetOp(mtx, NOTE_OP_DEMAND, ScEnc(d));
        SignOwned(mtx);
        Measure(mtx, "note DEMAND, pre-authorized");
    }
    // TOKEN_KEYSET of 51 keys, 64 approvers
    {
        LOCK(cs_main);
        std::vector<CKey> vKey;
        const CHouse h = SeedHouse(4006, P, P, vKey);
        NoteTokenKeyset ks;
        ks.nHouseID = h.nHouseID;
        ks.vchPostingPubKey = ScV(ScKey(4006, 900).GetPubKey());
        for (uint8_t e = 0; e <= MAX_TOKEN_AMOUNT_EXP; e++)
            ks.vKey.emplace_back(e, ScV(ScKey(4006, 1000 + e).GetPubKey()));
        ks.vApproverIndex = ScIndices(P);
        ks.vApproverSig = ScDummySigs(P);
        Measure(SignedOpTx(N, NOTE_OP_TOKEN_KEYSET, ks, {}, {}, [&](NoteTokenKeyset& x, const CTransaction& tx) {
            x.vApproverSig = ScApprove(vKey, x.vApproverIndex, TokenKeysetSigHash(tx, h.houseID));
        }), "note TOKEN_KEYSET, 51 keys, 64 approvers");
    }
    // TOKEN_POST of 2,000 issued marks by the keyset's posting key
    {
        LOCK(cs_main);
        std::vector<CKey> vKey;
        const CHouse h = SeedHouse(4007, 1, 1, vKey);
        const CKey keyPost = ScKey(4007, 900);
        CTokenKeyset rec;
        rec.nHeight = (uint32_t)chainActive.Height() - 1;
        rec.vchPostingPubKey = ScV(keyPost.GetPubKey());
        for (uint8_t e = 0; e <= MAX_TOKEN_AMOUNT_EXP; e++)
            rec.vKey.emplace_back(e, ScV(ScKey(4007, 1000 + e).GetPubKey()));
        const uint64_t nKeysetID = TokenKeysetID(rec.vKey);
        TokenEffects eff;
        eff.mapKeyset[std::make_pair(h.nHouseID, nKeysetID)] = rec;
        PutTokens(h, eff);
        NoteTokenPost post;
        post.nHouseID = h.nHouseID;
        post.nKeysetID = nKeysetID;
        for (size_t i = 0; i < MAX_TOKEN_POST_ENTRIES; i++)
            post.vIssued.emplace_back(ScV(ScKey(4007, 5000 + (uint32_t)i).GetPubKey()), 1);
        post.vchSig = ScDummySigs(1)[0];
        Measure(SignedOpTx(N, NOTE_OP_TOKEN_POST, post, {}, {}, [&](NoteTokenPost& x, const CTransaction& tx) {
            x.vchSig = ScSign(keyPost, TokenPostSigHash(tx));
        }), "note TOKEN_POST, 2,000 marks");
    }
}

// The note family: redemptions, protests and swaps at open houses.
BOOST_AUTO_TEST_CASE(block_cost_sigchecks_note_more)
{
    const int N = TRANSACTION_NOTE_VERSION;
    const CKey holder = OwnedKey(4100, 1);
    const Bytes vchHolder = ScV(holder.GetPubKey());
    // REDEEM, plain: the holder's signature
    {
        LOCK(cs_main);
        std::vector<CKey> vKey;
        CHouse h = SeedHouse(4101, 1, 1, vKey);
        h.nMintedUnits = 1000;
        WriteHouse(h);
        const COutPoint oNote = NoteCoin(holder, h.nHouseID, 1000);
        NoteRedeem r;
        r.nHouseID = h.nHouseID;
        r.vchHolderPubKey = vchHolder;
        r.vchHolderSig = ScDummySigs(1)[0];
        Measure(SignedOpTx(N, NOTE_OP_REDEEM, r, {oNote}, {}, [&](NoteRedeem& x, const CTransaction& tx) {
            x.vchHolderSig = ScSign(holder, NoteRedeemSigHash(tx));
        }), "note REDEEM, plain");
    }
    // REDEEM, a discharge of 400 pre-authorized demands, authorized by the house's rate key
    {
        LOCK(cs_main);
        std::vector<CKey> vKey;
        CHouse h = SeedHouse(4102, 1, 1, vKey);
        const size_t E = MAX_NOTE_DISCHARGE_ENTRIES;
        const uint64_t U = 1000;
        h.nMintedUnits = E * U;
        WriteHouse(h);
        SeedRate(h.nHouseID);
        const CKey keyRate = ScKey(4102, 900);
        PutUnits([&](CUnitsView& v) { v.Put(RateKeyKey(h.nHouseID), ScV(keyRate.GetPubKey())); });
        const uint32_t nDemandH = (uint32_t)chainActive.Height() - 1;
        const uint32_t nTag = NoteDemandTag(nDemandH, NOTE_DEMAND_MODE_PREAUTH);
        std::vector<NoteDischargeEntry> vEntry;
        for (size_t k = 0; k < E; k++) {
            const CKey key = ScKey(4103, (uint32_t)k);
            NoteDischargeEntry e;
            const std::string strID = strprintf("sc discharge %u", (unsigned)k);
            e.demandId = Hash(strID.begin(), strID.end());
            e.vchHolderPubKey = ScV(key.GetPubKey());
            e.vPreAuthUnits = {U};
            const CScript payout = ScP2PKH((uint8_t)(1 + k % 200));
            e.vchPayoutScript = Bytes(payout.begin(), payout.end());
            e.vchPreAuthSig = ScSign(key, NotePreAuthSigHash(h.nHouseID, e.vPreAuthUnits, e.vchPayoutScript, e.demandId,
                                                             DemandTokenChoice()));
            vEntry.push_back(e);
        }
        std::sort(vEntry.begin(), vEntry.end(),
                  [](const NoteDischargeEntry& x, const NoteDischargeEntry& y) { return x.demandId < y.demandId; });
        std::vector<COutPoint> vIn;
        std::vector<CTxOut> vOut;
        const CAmount amountPay = NOTE_DUST_VALUE + 101000;   // the dust back and 1 g at above the bid
        for (const NoteDischargeEntry& e : vEntry) {
            vIn.push_back(ScriptCoin(NoteDemandCustodyScript(e.vchHolderPubKey, e.demandId), NOTE_DUST_VALUE,
                                     [&](Coin& c) { c.SetNote(h.nHouseID, U, nTag); }));
            vOut.emplace_back(amountPay, CScript(e.vchPayoutScript.begin(), e.vchPayoutScript.end()));
        }
        NoteRedeem r;
        r.nHouseID = h.nHouseID;
        r.fPreAuthDischarge = 1;
        r.vDischarge = vEntry;
        r.nRateNamed = 100000;
        r.vchHolderPubKey = ScV(keyRate.GetPubKey());
        r.vchHolderSig = ScDummySigs(1)[0];
        Measure(SignedOpTx(N, NOTE_OP_REDEEM, r, vIn, vOut, [&](NoteRedeem& x, const CTransaction& tx) {
            x.vchHolderSig = ScSign(keyRate, NoteDischargeHouseSigHash(tx, h.houseID));
        }, (CAmount)E * amountPay), "note REDEEM, discharge of 400, house-authorized");
    }
    // PROTEST of a lapsed pre-authorized demand
    {
        LOCK(cs_main);
        std::vector<CKey> vKey;
        CHouse h = SeedHouse(4104, 1, 1, vKey);
        h.nMintedUnits = 1000;
        WriteHouse(h);
        const uint32_t nDemandH = (uint32_t)chainActive.Height() - Params().GetConsensus().nDemandWindow - 2;
        const uint32_t nTag = NoteDemandTag(nDemandH, NOTE_DEMAND_MODE_PREAUTH);
        const uint256 id = Hash(vchHolder.begin(), vchHolder.end());
        const CScript scriptCustody = NoteDemandCustodyScript(vchHolder, id);
        const COutPoint oNote = ScriptCoin(scriptCustody, NOTE_DUST_VALUE, [&](Coin& c) { c.SetNote(h.nHouseID, 1000, nTag); });
        NoteProtest pr;
        pr.nHouseID = h.nHouseID;
        pr.vUnits = {1000};
        pr.vchHolderPubKey = vchHolder;
        pr.vchHolderSig = ScDummySigs(1)[0];
        pr.nDemandTag = nTag | NOTE_DEMAND_PROTESTED_BIT;
        pr.nPrevProtestOpen = h.nProtestOpen;
        pr.nPrevProtestHeight = h.nProtestHeight;
        pr.nPrevProtestDemandHeight = h.nProtestDemandHeight;
        Measure(SignedOpTx(N, NOTE_OP_PROTEST, pr, {oNote}, {CTxOut(NOTE_DUST_VALUE, scriptCustody)},
                           [&](NoteProtest& x, const CTransaction& tx) {
            x.vchHolderSig = ScSign(holder, NoteProtestSigHash(tx));
        }), "note PROTEST");
    }
    // SWAP of 10 g by the holder
    {
        LOCK(cs_main);
        std::vector<CKey> vKey;
        CHouse h = SeedHouse(4105, 1, 1, vKey);
        h.nMintedUnits = NOTE_SWAP_MIN_MG;
        WriteHouse(h);
        SeedRate(h.nHouseID);
        SeedCharter(h.nHouseID);
        const COutPoint oNote = NoteCoin(holder, h.nHouseID, NOTE_SWAP_MIN_MG);
        NoteSwap sw;
        sw.nHouseID = h.nHouseID;
        sw.nUnits = NOTE_SWAP_MIN_MG;
        sw.vchHolderPubKey = vchHolder;
        sw.vchHolderSig = ScDummySigs(1)[0];
        sw.nChainID = 1;
        sw.vchContract = Bytes(20, 0x44);
        sw.vchEthAddress = Bytes(20, 0x45);
        const Bytes vchPre(32, 0x46);
        CSHA256().Write(vchPre.data(), vchPre.size()).Finalize(sw.hashLock.begin());
        sw.nRateNamed = 100000;
        const CScript payout = ScP2PKH(0x47);
        sw.vchPayoutScript = Bytes(payout.begin(), payout.end());
        Measure(SignedOpTx(N, NOTE_OP_SWAP, sw, {oNote}, {}, [&](NoteSwap& x, const CTransaction& tx) {
            x.vchHolderSig = ScSign(holder, NoteSwapSigHash(tx));
        }), "note SWAP");
    }
    // The swap's later steps (no signatures): DONE, PAY, EXPIRE and PROTEST of recorded swaps
    {
        LOCK(cs_main);
        std::vector<CKey> vKey;
        const CHouse h = SeedHouse(4106, 1, 1, vKey);
        SeedRate(h.nHouseID);
        const int64_t nActive = TipClock().nActiveTime;
        const CScript payout = ScP2PKH(0x48);
        auto fnSwap = [&](uint8_t nTag, int64_t nDeadline, Bytes& vchPre) {
            vchPre = Bytes(32, nTag);
            CSwapRecord r;
            r.nHouseID = h.nHouseID;
            r.nUnits = NOTE_SWAP_MIN_MG;
            r.nChainID = 1;
            r.vchContract = Bytes(20, 0x44);
            r.vchEthAddress = Bytes(20, 0x45);
            r.vchPayoutScript = Bytes(payout.begin(), payout.end());
            r.nBid0 = 100000;
            r.nDemandHeight = (uint32_t)chainActive.Height() - 1;
            r.nDeadlineActive = nDeadline;
            uint256 hashLock;
            CSHA256().Write(vchPre.data(), vchPre.size()).Finalize(hashLock.begin());
            PutUnits([&](CUnitsView& v) { v.Put(SwapKey(hashLock), r); });
            return hashLock;
        };
        Bytes vchPre;
        NoteSwapDone d;
        d.nHouseID = h.nHouseID;
        d.hashLock = fnSwap(0x51, nActive + 100000, vchPre);
        d.vchPreimage = vchPre;
        Measure(SignedOpTx(N, NOTE_OP_SWAP_DONE, d, {}, {}, ScNoSign()), "note SWAP_DONE");
        NoteSwapPay pay;
        pay.nHouseID = h.nHouseID;
        pay.hashLock = fnSwap(0x52, nActive - 100000, vchPre);
        pay.nRateNamed = 100000;
        Measure(SignedOpTx(N, NOTE_OP_SWAP_PAY, pay, {}, {CTxOut(COIN / 2, payout)}, ScNoSign(), COIN / 2), "note SWAP_PAY");
        NoteSwapExpire ex;
        ex.nHouseID = h.nHouseID;
        ex.hashLock = fnSwap(0x53, nActive - 100000, vchPre);
        ex.nRateNamed = 100000;
        Measure(SignedOpTx(N, NOTE_OP_SWAP_EXPIRE, ex, {}, {}, ScNoSign()), "note SWAP_EXPIRE");
        NoteSwapProtest pr;
        pr.nHouseID = h.nHouseID;
        pr.hashLock = fnSwap(0x54, nActive - 100000, vchPre);
        pr.nPrevProtestOpen = h.nProtestOpen;
        pr.nPrevProtestHeight = h.nProtestHeight;
        pr.nPrevProtestDemandHeight = h.nProtestDemandHeight;
        Measure(SignedOpTx(N, NOTE_OP_SWAP_PROTEST, pr, {}, {}, ScNoSign()), "note SWAP_PROTEST");
    }
}

// The note family at insolvent houses: CLAIM, the token claims and collections, SWAP_CLAIM.
BOOST_AUTO_TEST_CASE(block_cost_sigchecks_note_insolvent)
{
    {
        LOCK(cs_main);
        for (uint32_t nID : {4201u, 4202u, 4205u, 4206u, 4207u, 4208u})
            SeedRate(nID);   // below every failure: the snapshot prices at the 90 days' highest bid before it
    }
    MineEmpty(30);   // and the windows' starts have clock records (the setup's first 100 blocks have none)
    const int N = TRANSACTION_NOTE_VERSION;
    const CKey holder = OwnedKey(4200, 1);
    // CLAIM by a holder: from the switch, refused before its signature (a registration, then a COLLECT, pays it)
    {
        LOCK(cs_main);
        const CHouse h = SeedInsolvent(4201, (uint32_t)chainActive.Height() - 1, 1000);
        const COutPoint oNote = NoteCoin(holder, h.nHouseID, 1000);
        NoteClaim c;
        c.nHouseID = h.nHouseID;
        c.vchHolderPubKey = ScV(holder.GetPubKey());
        c.vchHolderSig = ScDummySigs(1)[0];
        Measure(SignedOpTx(N, NOTE_OP_CLAIM, c, {oNote}, {}, [&](NoteClaim& x, const CTransaction& tx) {
            x.vchHolderSig = ScSign(holder, NoteClaimSigHash(tx));
        }), "note CLAIM, refused from the switch", {}, "bad-note-claim-two-step");
    }
    // TOKEN_CLAIM of 64 tokens, each secret taking 4 tries to hash to the curve (256 tries, 2 x 64 + 128)
    {
        LOCK(cs_main);
        const uint32_t nE = (uint32_t)chainActive.Height() - 1;
        const CHouse h = SeedInsolvent(4202, nE, 1000);
        NoteTokenClaim claim = TokenClaimOf(h, nE, 4202, std::vector<uint64_t>(MAX_TOKEN_CLAIM_ENTRIES, 4));
        Measure(SignedOpTx(N, NOTE_OP_TOKEN_CLAIM, claim, {}, {}, ScNoSign()), "note TOKEN_CLAIM, 64 tokens, 256 tries");
    }
    // TOKEN_COLLECT of a claim after the window (owed nothing: no payout)
    {
        LOCK(cs_main);
        const uint32_t nE = (uint32_t)chainActive.Height() - Params().GetConsensus().nTokenClaimWindow - 5;
        const CHouse h = SeedInsolvent(4205, nE, 1024, [](CHouse& x) {
            x.nTokenUnits = 1024;
            x.nTokenClaimed = 1024;
            x.nTokenClaims = 1;
        });
        TokenEffects eff;
        const uint256 y = Hash(h.houseID.begin(), h.houseID.end());
        CTokenClaim rec;
        rec.nAmount = 1024;
        const CScript payout = ScP2PKH(0x4a);
        rec.vchPayoutScript = Bytes(payout.begin(), payout.end());
        rec.nHeight = nE + 1;
        eff.mapClaim[std::make_pair(h.nHouseID, y)] = rec;
        PutTokens(h, eff);
        NoteTokenCollect col;
        col.nHouseID = h.nHouseID;
        col.vY = {y};
        Measure(SignedOpTx(N, NOTE_OP_TOKEN_COLLECT, col, {}, {}, ScNoSign()), "note TOKEN_COLLECT");
    }
    // SWAP_CLAIM of a swap past its deadline (owed nothing: no escrow moves)
    {
        LOCK(cs_main);
        COutPoint oEscrow;
        const CHouse h = SeedInsolvent(4206, (uint32_t)chainActive.Height() - 1, NOTE_SWAP_MIN_MG, [&](CHouse& x) {
            oEscrow = Escrow(x.nHouseID, x.houseID, COIN);
            x.EscrowListAdd(HOUSE_ESCROW_LIST_CHANGE, oEscrow);
        });
        const CScript payout = ScP2PKH(0x4b);
        CSwapRecord r;
        r.nHouseID = h.nHouseID;
        r.nUnits = NOTE_SWAP_MIN_MG;
        r.nChainID = 1;
        r.vchContract = Bytes(20, 0x44);
        r.vchEthAddress = Bytes(20, 0x45);
        r.vchPayoutScript = Bytes(payout.begin(), payout.end());
        r.nBid0 = 100000;
        r.nDemandHeight = (uint32_t)chainActive.Height() - 3;
        r.nDeadlineActive = TipClock().nActiveTime - 100000;
        const Bytes vchPre(32, 0x55);
        uint256 hashLock;
        CSHA256().Write(vchPre.data(), vchPre.size()).Finalize(hashLock.begin());
        PutUnits([&](CUnitsView& v) { v.Put(SwapKey(hashLock), r); });
        NoteSwapClaim c;
        c.nHouseID = h.nHouseID;
        c.hashLock = hashLock;
        c.fEscrowChange = 1;   // the escrow passes through whole: the claim is owed nothing
        Measure(SignedOpTx(N, NOTE_OP_SWAP_CLAIM, c, {oEscrow}, {CTxOut(1000, payout), CTxOut(COIN, HouseEscrowScript(h.houseID))},
                           ScNoSign(), 1000), "note SWAP_CLAIM");
    }
    // CLAIM_REGISTER by a holder, burning a note: one signature
    {
        LOCK(cs_main);
        const CHouse h = SeedInsolvent(4207, (uint32_t)chainActive.Height() - 1, 1000);
        const COutPoint oNote = NoteCoin(holder, h.nHouseID, 1000);
        const CScript payout = ScP2PKH(0x4c);
        FailedClaimRegister r;
        r.nHouseID = h.nHouseID;
        r.vchHolderPubKey = ScV(holder.GetPubKey());
        r.vchPayoutScript = Bytes(payout.begin(), payout.end());
        r.vchHolderSig = ScDummySigs(1)[0];
        Measure(SignedOpTx(N, NOTE_OP_CLAIM_REGISTER, r, {oNote}, {CTxOut(FAILED_CLAIM_REGISTER_BURN, CScript() << OP_RETURN)},
                           [&](FailedClaimRegister& x, const CTransaction& tx) {
            x.vchHolderSig = ScSign(holder, NoteClaimRegisterSigHash(tx));
        }), "note CLAIM_REGISTER");
    }
    // CLAIM_COLLECT of a registered claim (owed nothing: no payout, no escrow moves): no signature
    {
        LOCK(cs_main);
        const CHouse h = SeedInsolvent(4208, (uint32_t)chainActive.Height() - 1, 1000, [](CHouse& x) {
            x.nFailedClaimRegs = 1;
        });
        const COutPoint oKey = NewOut();   // the burned note its registration keyed the record by
        const CScript payout = ScP2PKH(0x4d);
        CFailedClaim rec;
        rec.nKind = FAILED_CLAIM_NOTE;
        rec.nAmount = 1000;
        rec.vchPayoutScript = Bytes(payout.begin(), payout.end());
        rec.nHeight = (uint32_t)chainActive.Height();
        TokenEffects eff;
        eff.mapFailedClaim[std::make_pair(h.nHouseID, oKey)] = rec;
        PutTokens(h, eff);
        FailedClaimCollect col;
        col.nHouseID = h.nHouseID;
        col.vClaim = {oKey};
        Measure(SignedOpTx(N, NOTE_OP_CLAIM_COLLECT, col, {}, {}, ScNoSign()), "note CLAIM_COLLECT");
    }
}

// The deposit family.
BOOST_AUTO_TEST_CASE(block_cost_sigchecks_deposit)
{
    {
        LOCK(cs_main);
        SeedRate(5008);   // the insolvent houses', below their failure
        SeedRate(5009);
    }
    MineEmpty(3);
    const size_t P = MAX_HOUSE_PARTNERS;
    const int D = TRANSACTION_DEPOSIT_VERSION;
    const CKey holder = OwnedKey(5000, 1);
    const Bytes vchHolder = ScV(holder.GetPubKey());
    const uint64_t U = 1000;
    const uint32_t nRate = 500;
    // ORIGINATE of one receipt, 64 approvers
    {
        LOCK(cs_main);
        std::vector<CKey> vKey;
        const CHouse h = SeedHouse(5001, P, P, vKey);
        SeedRate(h.nHouseID);
        DepositOriginate o;
        o.nHouseID = h.nHouseID;
        o.vPrincipal = {U};
        o.vRateBps = {nRate};
        o.vMaturityHeight = {(uint32_t)chainActive.Height() + 100};
        o.vApproverIndex = ScIndices(P);
        o.vApproverSig = ScDummySigs(P);
        Measure(SignedOpTx(D, DEPOSIT_OP_ORIGINATE, o, {}, {CTxOut(DEPOSIT_DUST_VALUE, DepositScriptForPubKey(vchHolder))},
                           [&](DepositOriginate& x, const CTransaction& tx) {
            x.vApproverSig = ScApprove(vKey, x.vApproverIndex, DepositOriginateSigHash(tx, h.houseID));
        }), "deposit ORIGINATE, 64 approvers");
    }
    const uint32_t nOrig = 2, nMat = 3;   // a receipt long matured
    auto fnReceipt = [&](uint32_t nHouse, const CScript& script, uint32_t nTag) {
        return ScriptCoin(script, DEPOSIT_DUST_VALUE, [&](Coin& c) {
            c.SetDeposit(nHouse, U, nRate, nMat, nOrig);
            c.nDemandHeight = nTag;
        });
    };
    // TRANSFER of a receipt
    {
        LOCK(cs_main);
        std::vector<CKey> vKey;
        CHouse h = SeedHouse(5002, 1, 1, vKey);
        h.nDepositUnits = U;
        h.SetDepositWtMaturity((unsigned __int128)U * 1000);
        WriteHouse(h);
        const COutPoint oReceipt = OwnedCoin(holder, DEPOSIT_DUST_VALUE, [&](Coin& c) { c.SetDeposit(h.nHouseID, U, nRate, nMat, nOrig); });
        DepositTransfer t;
        t.nHouseID = h.nHouseID;
        t.nPrincipal = U;
        t.nRateBps = nRate;
        t.nMaturityHeight = nMat;
        t.nOriginationHeight = nOrig;
        t.vchSenderPubKey = vchHolder;
        t.vchSenderSig = ScDummySigs(1)[0];
        Measure(SignedOpTx(D, DEPOSIT_OP_TRANSFER, t, {oReceipt},
                           {CTxOut(DEPOSIT_DUST_VALUE, DepositScriptForPubKey(ScV(ScKey(5002, 9).GetPubKey())))},
                           [&](DepositTransfer& x, const CTransaction& tx) {
            x.vchSenderSig = ScSign(holder, DepositTransferSigHash(tx));
        }), "deposit TRANSFER");
    }
    // WITHDRAW of a matured receipt
    {
        LOCK(cs_main);
        std::vector<CKey> vKey;
        CHouse h = SeedHouse(5003, 1, 1, vKey);
        h.nDepositUnits = U;
        h.SetDepositWtMaturity((unsigned __int128)U * 1000);
        WriteHouse(h);
        SeedRate(h.nHouseID);
        const COutPoint oReceipt = OwnedCoin(holder, DEPOSIT_DUST_VALUE, [&](Coin& c) { c.SetDeposit(h.nHouseID, U, nRate, nMat, nOrig); });
        DepositWithdraw w;
        w.nHouseID = h.nHouseID;
        w.vchHolderPubKey = vchHolder;
        w.vchHolderSig = ScDummySigs(1)[0];
        w.nRateNamed = 100000;
        Measure(SignedOpTx(D, DEPOSIT_OP_WITHDRAW, w, {oReceipt}, {CTxOut(COIN / 100, DepositScriptForPubKey(vchHolder))},
                           [&](DepositWithdraw& x, const CTransaction& tx) {
            x.vchHolderSig = ScSign(holder, DepositWithdrawSigHash(tx));
        }, COIN / 100), "deposit WITHDRAW");
    }
    const CScript payout = ScP2PKH(0x56);
    const Bytes vchPayout(payout.begin(), payout.end());
    // DEMAND on a matured receipt: the pre-authorization
    {
        LOCK(cs_main);
        std::vector<CKey> vKey;
        CHouse h = SeedHouse(5004, 1, 1, vKey);
        h.nDepositUnits = U;
        h.SetDepositWtMaturity((unsigned __int128)U * 1000);
        WriteHouse(h);
        const COutPoint oReceipt = OwnedCoin(holder, DEPOSIT_DUST_VALUE, [&](Coin& c) { c.SetDeposit(h.nHouseID, U, nRate, nMat, nOrig); });
        DepositDemand d;
        d.nHouseID = h.nHouseID;
        d.nPrincipal = U;
        d.nRateBps = nRate;
        d.nMaturityHeight = nMat;
        d.nOriginationHeight = nOrig;
        d.vchHolderPubKey = vchHolder;
        d.vchPayoutScript = vchPayout;
        d.nBidHeight = (uint32_t)chainActive.Height();
        const uint256 id = DepositDemandId(oReceipt, d);
        d.vchPreAuthSig = ScSign(holder, DepositPreAuthSigHash(d.nHouseID, U, nRate, nMat, nOrig, vchPayout, id, d.choice));
        Measure(SignedOpTx(D, DEPOSIT_OP_DEMAND, d, {oReceipt}, {CTxOut(DEPOSIT_DUST_VALUE, NoteDemandCustodyScript(vchHolder, id))},
                           ScNoSign()), "deposit DEMAND");
    }
    // PROTEST of a lapsed demand: the holder's signature and the re-stated pre-authorization
    {
        LOCK(cs_main);
        std::vector<CKey> vKey;
        CHouse h = SeedHouse(5005, 1, 1, vKey);
        h.nDepositUnits = U;
        h.SetDepositWtMaturity((unsigned __int128)U * 1000);
        WriteHouse(h);
        const uint32_t nDemandH = (uint32_t)chainActive.Height() - Params().GetConsensus().nDemandWindow - 2;
        const uint32_t nTag = NoteDemandTag(nDemandH, NOTE_DEMAND_MODE_PREAUTH);
        const uint256 idPrior = Hash(vchPayout.begin(), vchPayout.end());
        const COutPoint oReceipt = fnReceipt(h.nHouseID, NoteDemandCustodyScript(vchHolder, idPrior), nTag);
        DepositProtest pr;
        pr.nHouseID = h.nHouseID;
        pr.nPrincipal = U;
        pr.nRateBps = nRate;
        pr.nMaturityHeight = nMat;
        pr.nOriginationHeight = nOrig;
        pr.nDemandTag = nTag;
        pr.vchHolderPubKey = vchHolder;
        pr.nPrevProtestOpen = h.nProtestOpen;
        pr.nPrevProtestHeight = h.nProtestHeight;
        pr.nPrevProtestDemandHeight = h.nProtestDemandHeight;
        pr.vchPayoutScript = vchPayout;
        const uint256 idNew = DepositProtestDemandId(idPrior, vchPayout, pr.choice);
        pr.vchPreAuthSig = ScSign(holder, DepositPreAuthSigHash(h.nHouseID, U, nRate, nMat, nOrig, vchPayout, idNew, pr.choice));
        pr.vchHolderSig = ScDummySigs(1)[0];
        Measure(SignedOpTx(D, DEPOSIT_OP_PROTEST, pr, {oReceipt}, {CTxOut(DEPOSIT_DUST_VALUE, NoteDemandCustodyScript(vchHolder, idNew))},
                           [&](DepositProtest& x, const CTransaction& tx) {
            x.vchHolderSig = ScSign(holder, DepositProtestSigHash(tx));
        }), "deposit PROTEST");
    }
    // DISCHARGE of 400 pre-authorized receipts, authorized by the house's rate key
    {
        LOCK(cs_main);
        std::vector<CKey> vKey;
        CHouse h = SeedHouse(5006, 1, 1, vKey);
        const size_t E = MAX_DEPOSIT_DISCHARGE_ENTRIES;
        h.nDepositUnits = E * U;
        h.SetDepositWtMaturity((unsigned __int128)E * U * 1000);
        WriteHouse(h);
        SeedRate(h.nHouseID);
        const CKey keyRate = ScKey(5006, 900);
        PutUnits([&](CUnitsView& v) { v.Put(RateKeyKey(h.nHouseID), ScV(keyRate.GetPubKey())); });
        const uint32_t nTag = NoteDemandTag((uint32_t)chainActive.Height() - 1, NOTE_DEMAND_MODE_PREAUTH);
        DepositDischarge dc;
        dc.nHouseID = h.nHouseID;
        dc.nPrevProtestOpen = h.nProtestOpen;
        dc.nRateNamed = 100000;
        std::vector<COutPoint> vIn;
        std::vector<CTxOut> vOut;
        const CAmount amountPay = COIN / 500;   // well above 1 g and its interest at the bid, and the dust
        for (size_t i = 0; i < E; i++) {
            const CKey key = ScKey(5007, (uint32_t)i);
            const Bytes vchKey = ScV(key.GetPubKey());
            const std::string strID = strprintf("sc deposit discharge %u", (unsigned)i);
            const uint256 id = Hash(strID.begin(), strID.end());
            vIn.push_back(fnReceipt(h.nHouseID, NoteDemandCustodyScript(vchKey, id), nTag));
            DepositDischargeEntry e;
            e.vchHolderPubKey = vchKey;
            const CScript script = ScP2PKH((uint8_t)(1 + i % 200));
            e.vchPayoutScript = Bytes(script.begin(), script.end());
            e.vchPreAuthSig = ScSign(key, DepositPreAuthSigHash(h.nHouseID, U, nRate, nMat, nOrig, e.vchPayoutScript, id,
                                                                DemandTokenChoice()));
            dc.vEntries.push_back(e);
            vOut.emplace_back(amountPay, script);
        }
        dc.vchHousePubKey = ScV(keyRate.GetPubKey());
        dc.vchHouseSig = ScDummySigs(1)[0];
        Measure(SignedOpTx(D, DEPOSIT_OP_DISCHARGE, dc, vIn, vOut, [&](DepositDischarge& x, const CTransaction& tx) {
            x.vchHouseSig = ScSign(keyRate, DepositDischargeHouseSigHash(tx, h.houseID));
        }, (CAmount)E * amountPay), "deposit DISCHARGE of 400, house-authorized");
    }
    // CLAIM at an insolvent house: from the switch, refused before its signature (a registration, then a COLLECT)
    {
        LOCK(cs_main);
        const CHouse h = SeedInsolvent(5008, (uint32_t)chainActive.Height() - 1, 0, [&](CHouse& x) {
            x.nDepositUnits = U;
            x.SetDepositWtMaturity((unsigned __int128)U * 1000);
        });
        const COutPoint oReceipt = OwnedCoin(holder, DEPOSIT_DUST_VALUE, [&](Coin& c) { c.SetDeposit(h.nHouseID, U, nRate, nMat, nOrig); });
        DepositClaim c;
        c.nHouseID = h.nHouseID;
        c.vchHolderPubKey = vchHolder;
        c.vchHolderSig = ScDummySigs(1)[0];
        Measure(SignedOpTx(D, DEPOSIT_OP_CLAIM, c, {oReceipt}, {}, [&](DepositClaim& x, const CTransaction& tx) {
            x.vchHolderSig = ScSign(holder, DepositClaimSigHash(tx));
        }), "deposit CLAIM, refused from the switch", {}, "bad-deposit-claim-two-step");
    }
    // CLAIM_REGISTER of a receipt at an insolvent house: one signature (its term on heights with clock records, for the
    // weight the registration fixes)
    {
        LOCK(cs_main);
        const CHouse h = SeedInsolvent(5009, (uint32_t)chainActive.Height() - 1, 0, [&](CHouse& x) {
            x.nDepositUnits = U;
            x.SetDepositWtMaturity((unsigned __int128)U * 1000);
        });
        const uint32_t nOrigClock = (uint32_t)chainActive.Height() - 10, nMatClock = (uint32_t)chainActive.Height() - 5;
        const COutPoint oReceipt = OwnedCoin(holder, DEPOSIT_DUST_VALUE, [&](Coin& c) {
            c.SetDeposit(h.nHouseID, U, nRate, nMatClock, nOrigClock);
        });
        const CScript payout = ScP2PKH(0x5d);
        FailedClaimRegister r;
        r.nHouseID = h.nHouseID;
        r.vchHolderPubKey = vchHolder;
        r.vchPayoutScript = Bytes(payout.begin(), payout.end());
        r.vchHolderSig = ScDummySigs(1)[0];
        Measure(SignedOpTx(D, DEPOSIT_OP_CLAIM_REGISTER, r, {oReceipt}, {CTxOut(FAILED_CLAIM_REGISTER_BURN, CScript() << OP_RETURN)},
                           [&](FailedClaimRegister& x, const CTransaction& tx) {
            x.vchHolderSig = ScSign(holder, DepositClaimRegisterSigHash(tx));
        }), "deposit CLAIM_REGISTER");
    }
}

// The settle family.
BOOST_AUTO_TEST_CASE(block_cost_sigchecks_settle)
{
    const int S = TRANSACTION_SETTLE_VERSION;
    const uint64_t U = 1000;
    // A house that may settle at par: open, attested at the tip with a till far above its notes, and a rate.
    auto fnHouse = [&](uint32_t nID, uint32_t nM, std::vector<CKey>& vKey) {
        CHouse h = SeedHouse(nID, MAX_HOUSE_PARTNERS, nM, vKey);
        h.nMintedUnits = 10 * U;
        h.amountLastAttestReserves = 10 * COIN;
        WriteHouse(h);
        SeedRate(nID);
        BOOST_REQUIRE(phousetree->GetHouse(nID, h));
        return h;
    };
    // EXCHANGE of 1 g each way: both houses' approval sets at the most the payload bound holds, both presenters
    {
        LOCK(cs_main);
        SettleExchange x;
        x.vchPresentKeyOfANotes = Bytes(33, 0x02);
        x.vchPresentKeyOfBNotes = Bytes(33, 0x02);
        x.vchPresentSigOfANotes = Bytes(72, 0x30);
        x.vchPresentSigOfBNotes = Bytes(72, 0x30);
        size_t T = MAX_HOUSE_PARTNERS;
        for (; T > 0; T--) {
            x.vApproverIndexA = x.vApproverIndexB = ScIndices(T);
            x.vApproverSigA = x.vApproverSigB = std::vector<Bytes>(T, Bytes(72, 0x30));
            if (ScEnc(x).size() <= MAX_SETTLE_PAYLOAD)
                break;
        }
        std::vector<CKey> vKeyA, vKeyB;
        const CHouse hA = fnHouse(6001, T, vKeyA), hB = fnHouse(6002, T, vKeyB);
        const CKey keyA = OwnedKey(6001, 900), keyB = OwnedKey(6002, 900);   // A's presenter holds A's notes, B's B's
        const COutPoint oA = NoteCoin(keyA, hA.nHouseID, U), oB = NoteCoin(keyB, hB.nHouseID, U);
        x.nHouseA = hA.nHouseID;
        x.nHouseB = hB.nHouseID;
        x.nMode = 0;
        x.nUnitsANotes = x.nUnitsBNotes = U;
        x.nCountANotes = x.nCountBNotes = 1;
        x.vchPresentKeyOfANotes = ScV(keyA.GetPubKey());
        x.vchPresentKeyOfBNotes = ScV(keyB.GetPubKey());
        x.nPrevMintedUnitsA = hA.nMintedUnits;
        x.nPrevMintedUnitsB = hB.nMintedUnits;
        x.nPrevLastSettleHeightA = hA.nLastSettleHeight;
        x.nPrevLastSettleHeightB = hB.nLastSettleHeight;
        x.nExpiryHeight = (uint32_t)chainActive.Height() + 10;
        x.vApproverIndexA = x.vApproverIndexB = ScIndices(T);
        x.vApproverSigA = x.vApproverSigB = ScDummySigs(T);
        const uint256 housesID = SettleHousesID({hA.houseID, hB.houseID});
        Measure(SignedOpTx(S, SETTLE_OP_EXCHANGE, x, {oA, oB}, {}, [&](SettleExchange& y, const CTransaction& tx) {
            const uint256 sighash = SettleExchangeSigHash(tx, housesID);
            y.vApproverSigA = ScApprove(vKeyA, y.vApproverIndexA, sighash);
            y.vApproverSigB = ScApprove(vKeyB, y.vApproverIndexB, sighash);
            y.vchPresentSigOfANotes = ScSign(keyA, sighash);
            y.vchPresentSigOfBNotes = ScSign(keyB, sighash);
        }), strprintf("settle EXCHANGE, 2 x %u approvers (the most that fit its payload bound), 2 presenters", (unsigned)T));
    }
    // NET of three houses in a ring (each presents the next's notes; every position nets to nothing), 64 approvers and a
    // presenter at each: the count grows by house, and consensus bounds the houses only by the transaction's size
    {
        LOCK(cs_main);
        const size_t H = 3;
        std::vector<std::vector<CKey>> vKey(H);
        std::vector<CHouse> vHouse;
        std::vector<CKey> vPresenter;
        for (size_t i = 0; i < H; i++) {
            vHouse.push_back(fnHouse(6011 + (uint32_t)i, MAX_HOUSE_PARTNERS, vKey[i]));
            vPresenter.push_back(OwnedKey(6011 + (uint32_t)i, 900));
        }
        SettleNet n;
        std::vector<COutPoint> vIn;
        std::vector<uint256> vCanonical;
        for (size_t i = 0; i < H; i++) {
            n.vHouseID.push_back(vHouse[i].nHouseID);
            n.vReceive.push_back(0);
            n.vPrevMintedUnits.push_back(vHouse[i].nMintedUnits);
            n.vPrevLastSettleHeight.push_back(vHouse[i].nLastSettleHeight);
            n.vPresentKey.push_back(ScV(vPresenter[i].GetPubKey()));
            n.vPresentSig.push_back(Bytes(72, 0x30));
            n.vApproverIndex.push_back(ScIndices(MAX_HOUSE_PARTNERS));
            n.vApproverSig.push_back(ScDummySigs(MAX_HOUSE_PARTNERS));
            vCanonical.push_back(vHouse[i].houseID);
            SettleNetBundle b;   // ascending (presenter, issuer): house i presents house i+1's notes (the last, the first's)
            b.nPresenter = vHouse[i].nHouseID;
            b.nIssuer = vHouse[(i + 1) % H].nHouseID;
            b.nUnits = U;
            b.nCount = 1;
            n.vBundle.push_back(b);
            vIn.push_back(NoteCoin(vPresenter[i], b.nIssuer, U));
        }
        n.nExpiryHeight = (uint32_t)chainActive.Height() + 10;
        const uint256 housesID = SettleHousesID(vCanonical);
        Measure(SignedOpTx(S, SETTLE_OP_NET, n, vIn, {}, [&](SettleNet& y, const CTransaction& tx) {
            const uint256 sighash = SettleNetSigHash(tx, housesID);
            for (size_t i = 0; i < H; i++) {
                y.vApproverSig[i] = ScApprove(vKey[i], y.vApproverIndex[i], sighash);
                y.vPresentSig[i] = ScSign(vPresenter[i], sighash);
            }
        }), "settle NET, 3 houses x (64 approvers + a presenter)");
    }
}

// Every live op has a row, and the table of them. Run with the whole suite: Boost runs a suite's cases in the order
// they are written, so the family cases above have filled the rows by now.
/** House note pools open (they open by themselves at nNotePoolTime; regtest's is never). */
struct ScNotePoolsOpen {
    const int64_t nNoteBefore;
    const int64_t nDollarBefore;
    ScNotePoolsOpen()
        : nNoteBefore(Params().GetConsensus().nNotePoolTime), nDollarBefore(Params().GetConsensus().nDollarPoolTime)
    {
        UpdateLaterRuleTimes(0, nDollarBefore);
    }
    ~ScNotePoolsOpen() { UpdateLaterRuleTimes(nNoteBefore, nDollarBefore); }
};

BOOST_AUTO_TEST_CASE(block_cost_sigchecks_pool)
{
    const int P = TRANSACTION_POOL_VERSION;
    const ScNotePoolsOpen open;
    {
        LOCK(cs_main);
        SeedRate(6106);   // the insolvent house's, below its failure
    }
    MineEmpty(3);
    LOCK(cs_main);
    // CREATE: the house's approval set at the most the payload bound holds, and the creator
    {
        const uint32_t H = 6101;
        const CKey keyCreator = OwnedKey(H, 900);
        PoolCreate c;
        c.nPoolID = H;
        c.nFeeBps = POOL_FEE_BPS_DEFAULT;
        c.nInitNoteUnits = 4000;
        c.amountInitBtx = 4000;
        c.nNoteChangeUnits = 0;
        c.vchCreatorPubKey = ScV(keyCreator.GetPubKey());
        c.vchCreatorSig = Bytes(72, 0x30);
        const size_t T = ScFitApprovers(c, MAX_POOL_PAYLOAD);
        std::vector<CKey> vKey;
        const CHouse h = SeedHouse(H, MAX_HOUSE_PARTNERS, (uint32_t)T, vKey);
        c.vApproverIndex = ScIndices(T);
        const COutPoint note = NoteCoin(keyCreator, H, 4000);
        CMutableTransaction mtx = SignedOpTx(P, POOL_OP_CREATE, c, {note},
            {CTxOut(POOL_DUST_VALUE, PoolEscrowScript(H)), CTxOut(4000, PoolEscrowScript(H)),
             CTxOut(POOL_DUST_VALUE, PoolScriptForPubKey(c.vchCreatorPubKey))},
            [&](PoolCreate& x, const CTransaction& tx) {
                const uint256 hash = PoolCreateSigHash(tx, h.houseID);
                x.vApproverSig = ScApprove(vKey, x.vApproverIndex, hash);
                x.vchCreatorSig = ScSign(keyCreator, hash);
            }, 4000 + 2 * POOL_DUST_VALUE);
        Measure(mtx, strprintf("pool CREATE, %u approvers (the most that fit its payload bound) and the creator", T));
    }
    // ADD_LIQ, REMOVE_LIQ (100 LP inputs, the most) and SWAP on one pool of 100,000 / 100,000 / 100,000
    {
        const uint32_t H = 6102;
        std::vector<CKey> vKey;
        SeedHouse(H, 1, 1, vKey);
        const uint64_t X = 100000, S = 100000;
        const CAmount Y = 100000;
        const CPool pool = SeedPool(H, X, Y, S);
        const CKey keyProv = OwnedKey(H, 901);
        const Bytes vchProv = ScV(keyProv.GetPubKey());
        {
            PoolAddLiq a;
            a.nPoolID = H;
            a.nPriorNoteReserve = X;
            a.amountPriorBtxReserve = Y;
            a.nPriorLpSupply = S;
            a.nAddNoteUnits = 1000;
            a.amountAddBtx = 1000;
            BOOST_REQUIRE(PoolLpMintProportional(a.nAddNoteUnits, a.amountAddBtx, X, Y, S, a.nLpMinted));
            a.nNoteChangeUnits = 0;
            a.vchProviderPubKey = vchProv;
            CMutableTransaction mtx = SignedOpTx(P, POOL_OP_ADD_LIQ, a, {pool.outNote, pool.outBtx, NoteCoin(keyProv, H, 1000)},
                {CTxOut(POOL_DUST_VALUE, PoolEscrowScript(H)), CTxOut(Y + 1000, PoolEscrowScript(H)),
                 CTxOut(POOL_DUST_VALUE, PoolScriptForPubKey(vchProv))},
                [&](PoolAddLiq& x, const CTransaction& tx) { x.vchProviderSig = ScSign(keyProv, PoolAddLiqSigHash(tx)); },
                1000 + POOL_DUST_VALUE);
            Measure(mtx, "pool ADD_LIQ");
        }
        {
            PoolRemoveLiq r;
            r.nPoolID = H;
            r.nPriorNoteReserve = X;
            r.amountPriorBtxReserve = Y;
            r.nPriorLpSupply = S;
            r.nBurnLp = 5 * MAX_POOL_LP_INPUTS;
            BOOST_REQUIRE(PoolLpRedeemAmounts(r.nBurnLp, X, Y, S, r.nNoteOut, r.amountBtxOut));
            BOOST_REQUIRE(r.nNoteOut > 0 && r.amountBtxOut > 0);
            r.nLpChangeUnits = 0;
            r.vchProviderPubKey = vchProv;
            std::vector<COutPoint> vIn{pool.outNote, pool.outBtx};
            for (size_t i = 0; i < MAX_POOL_LP_INPUTS; i++)
                vIn.push_back(OwnedCoin(keyProv, POOL_DUST_VALUE, [&](Coin& c) { c.SetLpShare(H, 5); }));
            CMutableTransaction mtx = SignedOpTx(P, POOL_OP_REMOVE_LIQ, r, vIn,
                {CTxOut(POOL_DUST_VALUE, PoolEscrowScript(H)), CTxOut(Y - r.amountBtxOut, PoolEscrowScript(H)),
                 CTxOut(POOL_DUST_VALUE, PoolScriptForPubKey(vchProv)), CTxOut(r.amountBtxOut, PoolScriptForPubKey(vchProv))},
                [&](PoolRemoveLiq& x, const CTransaction& tx) { x.vchProviderSig = ScSign(keyProv, PoolRemoveLiqSigHash(tx)); });
            Measure(mtx, strprintf("pool REMOVE_LIQ, %u LP inputs", MAX_POOL_LP_INPUTS));
        }
        {
            PoolSwap w;
            w.nPoolID = H;
            w.nPriorNoteReserve = X;
            w.amountPriorBtxReserve = Y;
            w.nPriorLpSupply = S;
            w.nDirection = POOL_SWAP_NOTE_TO_BTX;
            w.nAmountIn = 1000;
            BOOST_REQUIRE(PoolSwapOut(w.nAmountIn, X, (uint64_t)Y, POOL_FEE_BPS_DEFAULT, w.nAmountOut));
            w.nMinOut = w.nAmountOut;
            w.nNoteChangeUnits = 0;
            w.vchTraderPubKey = vchProv;
            CMutableTransaction mtx = SignedOpTx(P, POOL_OP_SWAP, w, {pool.outNote, pool.outBtx, NoteCoin(keyProv, H, 1000)},
                {CTxOut(POOL_DUST_VALUE, PoolEscrowScript(H)), CTxOut(Y - (CAmount)w.nAmountOut, PoolEscrowScript(H)),
                 CTxOut((CAmount)w.nAmountOut, PoolScriptForPubKey(vchProv))},
                [&](PoolSwap& x, const CTransaction& tx) { x.vchTraderSig = ScSign(keyProv, PoolSwapSigHash(tx)); });
            Measure(mtx, "pool SWAP, notes in");
        }
    }
    // RETIRE at the floor, on the approval path at the most the payload bound holds
    {
        const uint32_t H = 6105;
        PoolRetire r;
        r.nPoolID = H;
        r.nPriorNoteReserve = 1000;
        r.amountPriorBtxReserve = 1000;
        r.nPriorLpSupply = POOL_MIN_LIQUIDITY;
        r.nFeeBps = POOL_FEE_BPS_DEFAULT;
        r.nCreateHeight = 1;
        r.nTriggerPartnerIndex = 0;
        const size_t T = ScFitApprovers(r, MAX_POOL_PAYLOAD);
        std::vector<CKey> vKey;
        CHouse h = SeedHouse(H, MAX_HOUSE_PARTNERS, (uint32_t)T, vKey);
        h.nMintedUnits = 1000;
        WriteHouse(h);
        const CPool pool = SeedPool(H, 1000, 1000, POOL_MIN_LIQUIDITY);
        r.vApproverIndex = ScIndices(T);
        CMutableTransaction mtx = SignedOpTx(P, POOL_OP_RETIRE, r, {pool.outNote, pool.outBtx},
            {CTxOut(1000, PoolScriptForPubKey(h.vchRedemptionDestPK))},
            [&](PoolRetire& x, const CTransaction& tx) {
                x.vApproverSig = ScApprove(vKey, x.vApproverIndex, PoolRetireSigHash(tx, h.houseID));
            });
        Measure(mtx, strprintf("pool RETIRE, %u approvers (the most that fit its payload bound)", T));
    }
    // RETIRE at the floor by one partner of an insolvent house
    {
        const uint32_t H = 6106;
        const CHouse h = SeedInsolvent(H, (uint32_t)chainActive.Height() - 1, 1000);
        const CPool pool = SeedPool(H, 1000, 1000, POOL_MIN_LIQUIDITY);
        PoolRetire r;
        r.nPoolID = H;
        r.nPriorNoteReserve = 1000;
        r.amountPriorBtxReserve = 1000;
        r.nPriorLpSupply = POOL_MIN_LIQUIDITY;
        r.nFeeBps = POOL_FEE_BPS_DEFAULT;
        r.nCreateHeight = 1;
        r.nTriggerPartnerIndex = 0;
        r.vchTriggerSig = Bytes(72, 0x30);
        CMutableTransaction mtx = SignedOpTx(P, POOL_OP_RETIRE, r, {pool.outNote, pool.outBtx},
            {CTxOut(1000, PoolScriptForPubKey(h.vchRedemptionDestPK))},
            [&](PoolRetire& x, const CTransaction& tx) {
                x.vchTriggerSig = ScSign(ScKey(H, 0), PoolRetireSigHash(tx, h.houseID));
            });
        Measure(mtx, "pool RETIRE, a partner of an insolvent house");
    }
}

/** The native-token switch off (CREATE and BURN take their first forms below it). */
struct ScNativeTokensOff {
    const int nBefore;
    ScNativeTokensOff() : nBefore(Params().GetConsensus().nNativeTokenHeight)
    {
        UpdateNativeTokenHeight(Consensus::NATIVE_TOKEN_HEIGHT_NEVER);
    }
    ~ScNativeTokensOff() { UpdateNativeTokenHeight(nBefore); }
};

BOOST_AUTO_TEST_CASE(block_cost_sigchecks_token)
{
    const int V = TRANSACTION_TOKEN_VERSION;
    const CAmount nCreateFee = Params().GetConsensus().GramAt(Tip() + 1).nCreateFeeSats;
    const CTxOut outBurnFee(nCreateFee, CreationBurnScript());
    LOCK(cs_main);
    const CKey keyIssuer = OwnedKey(7001, 0), keyFreeze = OwnedKey(7001, 1), keyNew = OwnedKey(7001, 2);
    const CKey keyHolder = OwnedKey(7001, 3);
    const CScript scriptHolder = GetScriptForDestination(keyHolder.GetPubKey().GetID());
    // Below the native-token switch: CREATE and BURN, the first forms
    {
        const ScNativeTokensOff off;
        IssuedCreate c;
        c.nKind = ISSUED_KIND_USD_CENTS;
        c.strTicker = "GOLDA";
        c.vchIssuerKey = ScV(keyIssuer.GetPubKey());
        c.vchFreezeKey = ScV(keyFreeze.GetPubKey());
        c.vchBackingContract = Bytes(20, 0xaa);
        c.vchBackingAddress = Bytes(20, 0xbc);
        c.strUpstream = "acme-gold";
        CMutableTransaction mtx = SignedOpTx(V, ISSUED_OP_CREATE, c, {}, {outBurnFee},
            [&](IssuedCreate& x, const CTransaction& tx) { x.vchIssuerSig = ScSign(keyIssuer, IssuedSigHash(tx)); },
            nCreateFee);
        Measure(mtx, "token CREATE, a freeze key named");

        const uint256 token = SeedToken(1, ISSUED_KIND_USD_CENTS, keyIssuer, nullptr, 1000000);
        IssuedBurn b;
        b.tokenID = token;
        b.nUnits = ISSUED_BURN_MIN_UNITS;
        b.vchEthDest = Bytes(20, 0x11);
        CMutableTransaction mtxB = SignedOpTx(V, ISSUED_OP_BURN, b, {TokenCoin(keyHolder, token, b.nUnits)}, {}, ScNoSign());
        Measure(mtxB, "token BURN");
    }
    // CREATE_V2 with a freeze key: the issuer and the freeze key sign
    {
        IssuedCreateV2 c;
        c.nKind = ISSUED_KIND_GOLD_MG;
        c.strTicker = "GOLDV";
        c.vchIssuerKey = ScV(keyIssuer.GetPubKey());
        c.vchFreezeKey = ScV(keyFreeze.GetPubKey());
        c.nBackingForm = ISSUED_BACKING_OFFCHAIN;
        c.strBackingStatement = "Vault 7, Bangkok; held by Acme Bullion Ltd";
        c.nBurnForms = ISSUED_BURN_FORMS_ALL;
        c.nBurnMinUnits = IssuedBurnMinFloor(c.nKind);
        c.strUpstream = "acme-bullion";
        CMutableTransaction mtx = SignedOpTx(V, ISSUED_OP_CREATE_V2, c, {}, {outBurnFee},
            [&](IssuedCreateV2& x, const CTransaction& tx) {
                x.vchIssuerSig = ScSign(keyIssuer, IssuedSigHash(tx));
                x.vchFreezeKeySig = ScSign(keyFreeze, IssuedSigHash(tx));
            }, nCreateFee);
        Measure(mtx, "token CREATE_V2, a freeze key named");
        c.vchFreezeKey.clear();
        c.vchFreezeKeySig.clear();
        CMutableTransaction mtxNoFreeze = SignedOpTx(V, ISSUED_OP_CREATE_V2, c, {}, {outBurnFee},
            [&](IssuedCreateV2& x, const CTransaction& tx) { x.vchIssuerSig = ScSign(keyIssuer, IssuedSigHash(tx)); },
            nCreateFee);
        Measure(mtxNoFreeze, "token CREATE_V2, no freeze key");
    }
    const uint256 token = SeedToken(2, ISSUED_KIND_GOLD_MG, keyIssuer, &keyFreeze, 10000000);
    {
        IssuedMint m;
        m.tokenID = token;
        m.nUnits = 1000;
        CMutableTransaction mtx = SignedOpTx(V, ISSUED_OP_MINT, m, {}, {CTxOut(ISSUED_COIN_VALUE, scriptHolder)},
            [&](IssuedMint& x, const CTransaction& tx) { x.vchIssuerSig = ScSign(keyIssuer, IssuedSigHash(tx)); },
            ISSUED_COIN_VALUE, {ScOut(0, token, 1000, 0)});
        Measure(mtx, "token MINT");
    }
    {
        IssuedBurnV2 b;
        b.tokenID = token;
        b.nUnits = ISSUED_BURN_MIN_UNITS;
        b.nForm = ISSUED_BURN_ETHEREUM;
        b.vchDest = Bytes(20, 0x11);
        CMutableTransaction mtx = SignedOpTx(V, ISSUED_OP_BURN_V2, b, {TokenCoin(keyHolder, token, b.nUnits)}, {}, ScNoSign());
        Measure(mtx, "token BURN_V2");
    }
    // TRANSFER: no payload; MAX_ISSUED_TOKENS_PER_TX coins in, one out
    {
        CMutableTransaction mtx;
        mtx.nVersion = V;
        mtx.nIssuedOp = ISSUED_OP_TRANSFER;
        for (size_t i = 0; i < MAX_ISSUED_TOKENS_PER_TX; i++)
            mtx.vin.push_back(CTxIn(TokenCoin(keyHolder, token, 100)));
        mtx.vin.push_back(CTxIn(Fund()));
        mtx.vout.emplace_back(ISSUED_COIN_VALUE, scriptHolder);
        mtx.vout.emplace_back(COIN - SC_FEE, ScP2PKH(0x5f));
        mtx.vIssuedOut = {ScOut(0, token, 100 * MAX_ISSUED_TOKENS_PER_TX, 0)};
        SignOwned(mtx);
        Measure(mtx, strprintf("token TRANSFER, %u coins in", MAX_ISSUED_TOKENS_PER_TX));
    }
    // FREEZE and UNFREEZE of MAX_ISSUED_FREEZE_OUTPOINTS coins, the most
    for (const uint8_t nOp : {ISSUED_OP_FREEZE, ISSUED_OP_UNFREEZE}) {
        const bool fFreeze = nOp == ISSUED_OP_FREEZE;
        const uint256 tokenF = SeedToken(fFreeze ? 3 : 4, ISSUED_KIND_GOLD_MG, keyIssuer, &keyFreeze, 100000,
                                         fFreeze ? 0 : 50 * MAX_ISSUED_FREEZE_OUTPOINTS);
        IssuedFreeze f;
        f.tokenID = tokenF;
        for (size_t i = 0; i < MAX_ISSUED_FREEZE_OUTPOINTS; i++) {
            f.vOutpoint.push_back(TokenCoin(keyHolder, tokenF, 100, fFreeze ? 0 : 50));
            f.vFrozen.push_back(fFreeze ? 50 : 0);
        }
        CMutableTransaction mtx = SignedOpTx(V, nOp, f, {}, {},
            [&](IssuedFreeze& x, const CTransaction& tx) { x.vchFreezeSig = ScSign(keyFreeze, IssuedSigHash(tx)); });
        Measure(mtx, strprintf("token %s, %u coins", fFreeze ? "FREEZE" : "UNFREEZE", MAX_ISSUED_FREEZE_OUTPOINTS));
    }
    // ROTATE_ISSUER: the issuer and the new key; ROTATE_FREEZE: the issuer, the freeze key and the new key
    {
        IssuedRotateIssuer r;
        r.tokenID = token;
        r.vchNewKey = ScV(keyNew.GetPubKey());
        CMutableTransaction mtx = SignedOpTx(V, ISSUED_OP_ROTATE_ISSUER, r, {}, {},
            [&](IssuedRotateIssuer& x, const CTransaction& tx) {
                x.vchIssuerSig = ScSign(keyIssuer, IssuedSigHash(tx));
                x.vchNewKeySig = ScSign(keyNew, IssuedSigHash(tx));
            });
        Measure(mtx, "token ROTATE_ISSUER");
    }
    {
        IssuedRotateFreeze r;
        r.tokenID = token;
        r.vchNewKey = ScV(keyNew.GetPubKey());
        CMutableTransaction mtx = SignedOpTx(V, ISSUED_OP_ROTATE_FREEZE, r, {}, {},
            [&](IssuedRotateFreeze& x, const CTransaction& tx) {
                x.vchIssuerSig = ScSign(keyIssuer, IssuedSigHash(tx));
                x.vchFreezeSig = ScSign(keyFreeze, IssuedSigHash(tx));
                x.vchNewKeySig = ScSign(keyNew, IssuedSigHash(tx));
            });
        Measure(mtx, "token ROTATE_FREEZE, a new key named");
    }
    {
        IssuedRotateFreeze r;
        r.tokenID = token;
        CMutableTransaction mtx = SignedOpTx(V, ISSUED_OP_ROTATE_FREEZE, r, {}, {},
            [&](IssuedRotateFreeze& x, const CTransaction& tx) {
                x.vchIssuerSig = ScSign(keyIssuer, IssuedSigHash(tx));
                x.vchFreezeSig = ScSign(keyFreeze, IssuedSigHash(tx));
            });
        Measure(mtx, "token ROTATE_FREEZE, the key removed");
    }
    // The pool ops on a gold token with no freeze key: CREATE, then ADD, REMOVE and SWAP on a pool of 600,000 units and
    // 66,000,000 sats
    const uint256 tokenP = SeedToken(5, ISSUED_KIND_GOLD_MG, keyIssuer, nullptr, 10000000);
    const uint256 tokenLp = LpTokenID(tokenP);
    const CScript scriptPool = TokenPoolScript(tokenP);
    const uint64_t U = 600000;
    const CAmount Ssats = 66000000;
    uint64_t nLpOut = 0, S = 0;
    BOOST_REQUIRE(PoolLpMintInitial(U, Ssats, nLpOut, S));
    {
        IssuedPoolCreate c;
        c.tokenID = tokenP;
        c.nFeeBps = POOL_FEE_BPS_DEFAULT;
        c.nInitUnits = U;
        c.nInitSats = Ssats;
        c.nLpOut = nLpOut;
        CMutableTransaction mtx = SignedOpTx(V, ISSUED_OP_POOL_CREATE, c, {TokenCoin(keyHolder, tokenP, U)},
            {CTxOut(ISSUED_COIN_VALUE, scriptPool), CTxOut(Ssats, scriptPool), CTxOut(ISSUED_COIN_VALUE, scriptHolder),
             outBurnFee},
            ScNoSign(), Ssats + ISSUED_COIN_VALUE + nCreateFee,
            {ScOut(0, tokenP, U, 0), ScOut(2, tokenLp, nLpOut, 0)});
        Measure(mtx, "token POOL_CREATE");
    }
    CTokenPool pool;
    pool.tokenID = tokenP;
    pool.nFeeBps = POOL_FEE_BPS_DEFAULT;
    pool.nLpSupply = S;
    pool.nUnits = U;
    pool.nSats = Ssats;
    pool.outToken = ScriptCoin(scriptPool, ISSUED_COIN_VALUE, [&](Coin& c) {
        c.SetIssued(tokenP, U, 0);
        c.SetCustody();
    });
    pool.outSats = ScriptCoin(scriptPool, Ssats, [&](Coin& c) { c.SetCustody(); });
    pool.nCreateHeight = 1;
    CIssuedToken lp;
    lp.tokenID = tokenLp;
    lp.nKind = ISSUED_KIND_POOL_LP;
    lp.strTicker = "LP";
    lp.nCreateHeight = 1;
    lp.nSupply = nLpOut;
    PutUnits([&](CUnitsView& v) {
        v.Put(TokenPoolKey(tokenP), pool);
        v.Put(IssuedTokenKey(tokenLp), lp);
    });
    {
        IssuedPoolAdd a;
        a.tokenID = tokenP;
        a.nPriorLpSupply = S;
        a.nAddUnits = U / 100;
        a.nAddSats = Ssats / 100;
        BOOST_REQUIRE(PoolLpMintProportional(a.nAddUnits, a.nAddSats, U, Ssats, S, a.nLpMinted));
        CMutableTransaction mtx = SignedOpTx(V, ISSUED_OP_POOL_ADD, a,
            {pool.outToken, pool.outSats, TokenCoin(keyHolder, tokenP, a.nAddUnits)},
            {CTxOut(ISSUED_COIN_VALUE, scriptPool), CTxOut(Ssats + a.nAddSats, scriptPool),
             CTxOut(ISSUED_COIN_VALUE, scriptHolder)},
            ScNoSign(), a.nAddSats, {ScOut(0, tokenP, U + a.nAddUnits, 0), ScOut(2, tokenLp, a.nLpMinted, 0)});
        Measure(mtx, "token POOL_ADD");
    }
    {
        IssuedPoolRemove r;
        r.tokenID = tokenP;
        r.nPriorLpSupply = S;
        r.nBurnLp = nLpOut / 2;
        BOOST_REQUIRE(PoolLpRedeemAmounts(r.nBurnLp, U, Ssats, S, r.nUnitsOut, r.nSatsOut));
        CMutableTransaction mtx = SignedOpTx(V, ISSUED_OP_POOL_REMOVE, r,
            {pool.outToken, pool.outSats, TokenCoin(keyHolder, tokenLp, r.nBurnLp)},
            {CTxOut(ISSUED_COIN_VALUE, scriptPool), CTxOut(Ssats - r.nSatsOut, scriptPool),
             CTxOut(ISSUED_COIN_VALUE, scriptHolder), CTxOut(r.nSatsOut, scriptHolder)},
            ScNoSign(), 0, {ScOut(0, tokenP, U - r.nUnitsOut, 0), ScOut(2, tokenP, r.nUnitsOut, 0)});
        Measure(mtx, "token POOL_REMOVE");
    }
    {
        IssuedPoolSwap w;
        w.tokenID = tokenP;
        w.fSellTokens = 1;
        w.nAmountIn = 10000;
        BOOST_REQUIRE(PoolSwapOut(w.nAmountIn, U, (uint64_t)Ssats, POOL_FEE_BPS_DEFAULT, w.nAmountOut));
        CMutableTransaction mtx = SignedOpTx(V, ISSUED_OP_POOL_SWAP, w,
            {pool.outToken, pool.outSats, TokenCoin(keyHolder, tokenP, w.nAmountIn)},
            {CTxOut(ISSUED_COIN_VALUE, scriptPool), CTxOut(Ssats - (CAmount)w.nAmountOut, scriptPool),
             CTxOut((CAmount)w.nAmountOut, scriptHolder)},
            ScNoSign(), 0, {ScOut(0, tokenP, U + w.nAmountIn, 0)});
        Measure(mtx, "token POOL_SWAP, units in");
    }
}

// Withdrawal refund requests, which plain txs carry: each one's key recovery (VerifyWithdrawalRefundRequest) counts
// CHECKS_REFUND_REQUEST. 64 in one tx, each refunding its own withdrawal and paid by the coinbase.
BOOST_AUTO_TEST_CASE(block_cost_sigchecks_refund_requests)
{
    const uint32_t N = 64;
    const CKey keyRefund = ScKey(8001, 0);
    const CScript scriptRefund = GetScriptForDestination(keyRefund.GetPubKey().GetID());
    std::vector<SidechainWithdrawal> vWt;
    for (uint32_t i = 0; i < N; i++) {
        SidechainWithdrawal wt;
        wt.nSidechain = 0;
        wt.strRefundDestination = EncodeDestination(keyRefund.GetPubKey().GetID());
        wt.amount = 1000 + (CAmount)i;
        wt.status = WITHDRAWAL_UNSPENT;
        wt.hashBlindTx = Hash(BEGIN(i), END(i));
        vWt.push_back(wt);
    }
    LOCK(cs_main);
    BOOST_REQUIRE(SideDBTestAccess::WriteWithdrawalUpdate(*psidechaintree, vWt));
    CMutableTransaction mtx;
    mtx.vin.push_back(CTxIn(Fund()));
    mtx.vout.push_back(CTxOut(COIN - SC_FEE, scriptFund));
    std::vector<CTxOut> vPayout;
    for (const SidechainWithdrawal& wt : vWt) {
        Bytes vchSig;
        BOOST_REQUIRE(keyRefund.SignCompact(GetWithdrawalRefundMessageHash(wt.GetID()), vchSig));
        mtx.vout.push_back(CTxOut(0, GenerateWithdrawalRefundRequest(wt.GetID(), vchSig)));
        vPayout.push_back(CTxOut(wt.amount, scriptRefund));
    }
    SignOwned(mtx);
    const ScCalls calls = Measure(mtx, strprintf("a plain tx, %u withdrawal refund requests", N), vPayout);
    BOOST_CHECK_EQUAL(calls.nRecover, N);
}

// Script spends, each signed by its first keys so that CHECKMULTISIG (which tries the keys from the last) tries every
// key: the calls reach the sigops the budgets count for the spend (CountWitnessSigOps for the P2WSH,
// GetSpentLegacySigOps for the bare one) and no more.
BOOST_AUTO_TEST_CASE(block_cost_sigchecks_scripts)
{
    struct SegwitOn {   // the P2WSH spend's witness runs; back to the setup's start time after
        SegwitOn()
        {
            UpdateVersionBitsParameters(Consensus::DEPLOYMENT_SEGWIT, Consensus::BIP9Deployment::ALWAYS_ACTIVE,
                                        Consensus::BIP9Deployment::NO_TIMEOUT);
        }
        ~SegwitOn() { UpdateVersionBitsParameters(Consensus::DEPLOYMENT_SEGWIT, 0, Consensus::BIP9Deployment::NO_TIMEOUT); }
    } segwit;
    const std::vector<CKey> vKey = ScKeys(8101, 3);
    std::vector<CPubKey> vPub;
    for (const CKey& k : vKey)
        vPub.push_back(k.GetPubKey());
    LOCK(cs_main);
    const auto fnRow = [&](const CBasicKeyStore& ks, const CScript& spk, const std::string& strShape,
                           uint64_t nLegacy, uint64_t nWitness) {
        const COutPoint o = NewOut();
        pcoinsTip->AddCoin(o, Coin(CTxOut(COIN, spk), 1, false, false, false, uint256()), false);
        CMutableTransaction mtx;
        mtx.vin.push_back(CTxIn(o));
        mtx.vout.push_back(CTxOut(COIN - SC_FEE, scriptFund));
        BOOST_REQUIRE(SignSignature(ks, spk, mtx, 0, COIN, SIGHASH_ALL));
        const size_t nRowsBefore = ScMeasuredRows().size();
        const ScCalls calls = Measure(mtx, strShape);
        BOOST_REQUIRE_EQUAL(ScMeasuredRows().size(), nRowsBefore + 1);
        const ScMeasured& m = ScMeasuredRows().back();
        BOOST_CHECK_EQUAL(m.nLegacy, nLegacy);
        BOOST_CHECK_EQUAL(m.nWitness, nWitness);
        BOOST_CHECK_EQUAL(calls.nScript, nLegacy + nWitness);
    };
    {
        CBasicKeyStore ks;   // the first two keys
        ks.AddKey(vKey[0]);
        ks.AddKey(vKey[1]);
        const CScript witnessScript = GetScriptForMultisig(2, vPub);
        ks.AddCScript(witnessScript);
        fnRow(ks, GetScriptForWitness(witnessScript), "a plain tx, a 2-of-3 P2WSH spend (the first two keys)", 0, 3);
    }
    {
        CBasicKeyStore ks;   // the first key
        ks.AddKey(vKey[0]);
        fnRow(ks, GetScriptForMultisig(1, vPub), "a plain tx, a bare 1-of-3 CHECKMULTISIG spend (the first key)", 3, 0);
    }
}

// From the family rules' switch, a token claim's secrets hash to the curve within 2 x entries + 128 tries in all: 64
// tokens at 256 tries are taken (block_cost_sigchecks_note_insolvent), at 257 refused (bad-token-claim-tries, 100).
// Below the switch the same claim is taken (each secret within its own 2^16 tries).
BOOST_AUTO_TEST_CASE(block_cost_sigchecks_claim_tries)
{
    {
        LOCK(cs_main);
        for (uint32_t nID : {4207u, 4208u})
            SeedRate(nID);   // below the failures
    }
    MineEmpty(30);
    std::vector<uint64_t> vTries(MAX_TOKEN_CLAIM_ENTRIES, 4);
    vTries.back() = 5;
    BOOST_REQUIRE_EQUAL(std::accumulate(vTries.begin(), vTries.end(), (uint64_t)0),
                        (uint64_t)TokenClaimBlockTryBudget(MAX_TOKEN_CLAIM_ENTRIES) + 1);
    LOCK(cs_main);
    const uint32_t nE = (uint32_t)chainActive.Height() - 1;
    {
        const CHouse h = SeedInsolvent(4207, nE, 1000);
        NoteTokenClaim claim = TokenClaimOf(h, nE, 5300, vTries);
        int nScore = 0;
        BOOST_CHECK_EQUAL(Verdict(SignedOpTx(TRANSACTION_NOTE_VERSION, NOTE_OP_TOKEN_CLAIM, claim, {}, {}, ScNoSign()),
                                  &nScore), "bad-token-claim-tries");
        BOOST_CHECK_EQUAL(nScore, 100);
    }
    {
        const int nSwitch = Params().GetConsensus().nFamilyRuleHeight;
        UpdateFamilyRuleHeight(chainActive.Height() + 2);   // the next block is one below the switch
        const CHouse h = SeedInsolvent(4208, nE, 1000);
        NoteTokenClaim claim = TokenClaimOf(h, nE, 5400, vTries);
        claim.vKeysetTxid.clear();   // from the switch only
        BOOST_CHECK_EQUAL(Verdict(SignedOpTx(TRANSACTION_NOTE_VERSION, NOTE_OP_TOKEN_CLAIM, claim, {}, {}, ScNoSign())),
                          "");
        UpdateFamilyRuleHeight(nSwitch);
    }
}

/** fn's run time in nanoseconds, n times: the samples, ascending. */
static std::vector<double> ScTimes(int n, const std::function<void()>& fn)
{
    std::vector<double> v;
    for (int i = 0; i < n; i++) {
        const auto t0 = std::chrono::steady_clock::now();
        fn();
        v.push_back(std::chrono::duration<double, std::nano>(std::chrono::steady_clock::now() - t0).count());
    }
    std::sort(v.begin(), v.end());
    return v;
}
static double ScMean(const std::vector<double>& v) { return std::accumulate(v.begin(), v.end(), 0.0) / v.size(); }
static double ScP99(const std::vector<double>& v) { return v[v.size() * 99 / 100]; }

// Each verify primitive's work against FbVerifyStrict's, as the column weighs them, over SC_WEIGHT_RUNS runs of N
// single calls each: per run, the ratio of the means and the ratio of the 99th percentiles, each against
// BC_VERIFY_MEAN_NS and BC_VERIFY_P99_NS (FbVerifyStrict's before the library swap) times the run's factor from a
// SHA-256 sample (test/block_cost_unit.h; the ratios to the run's own FbVerifyStrict are recorded beside them); over
// the runs, each ratio's median and 99th percentile (with 20 runs, the
// highest), and the single calls' mean and 99th percentile over all runs (off by default: a measurement, run by name on
// the build and machine whose figures are wanted).
BOOST_AUTO_TEST_CASE(block_cost_sigchecks_weights, *boost::unit_test::disabled())
{
    const int SC_WEIGHT_RUNS = 20;
    const int N = 2000;
    const CKey key = ScKey(9001, 0);
    const CPubKey pub = key.GetPubKey();
    const uint256 hash = Hash(BEGIN(N), END(N));
    Bytes vchSig, vchCompact;
    BOOST_REQUIRE(key.Sign(hash, vchSig));
    BOOST_REQUIRE(key.SignCompact(hash, vchCompact));
    // A token's DLEQ, as a CLAIM carries it (block_cost_sigchecks_note_insolvent)
    const CKey keyK = ScKey(9001, 1);
    const CashuScalar k = ScScalar(keyK);
    const CPubKey A = keyK.GetPubKey();
    CPubKey Y;
    BOOST_REQUIRE(CashuHashToCurve(ScSecretOfTries(9001, 1), Y));
    CPubKey B, C;
    BOOST_REQUIRE(CashuReblind(A, Y, ScMulPoint(Y, k), ScScalar(ScKey(9001, 2)), B, C));
    const CKey keyNonce = ScKey(9001, 3);
    CashuScalar es, ss;
    BOOST_REQUIRE(CashuHashE({keyNonce.GetPubKey(), ScMulPoint(B, ScScalar(keyNonce)), A, C}, es));
    ss = es;
    BOOST_REQUIRE(secp256k1_ec_seckey_tweak_mul(ScCtx(), ss.data(), k.data()));
    BOOST_REQUIRE(secp256k1_ec_seckey_tweak_add(ScCtx(), ss.data(), ScScalar(keyNonce).data()));
    BOOST_REQUIRE(CashuVerifyDLEQ(A, B, C, es, ss));

    bool fOk = true;
    const size_t K = 6;   // FbVerifyStrict first: the others are weighed against it
    const char* const apszName[K] = {"FbVerifyStrict", "CashuVerifyDLEQ", "a hash-to-curve try", "CashuPointSub",
                                     "RecoverCompact", "a point parse"};
    std::vector<std::function<void()>> vfn;
    vfn.push_back([&]() { fOk = FbVerifyStrict(pub, hash, vchSig) && fOk; });
    vfn.push_back([&]() { fOk = CashuVerifyDLEQ(A, B, C, es, ss) && fOk; });
    vfn.push_back(std::function<void()>());   // a try: timed below, over each secret's tries
    vfn.push_back([&]() {
        CPubKey D;
        fOk = CashuPointSub(B, Y, D) && fOk;
    });
    vfn.push_back([&]() {
        CPubKey R;
        fOk = R.RecoverCompact(hash, vchCompact) && R == pub && fOk;
    });
    vfn.push_back([&]() { fOk = B.IsFullyValid() && fOk; });
    std::vector<double> vMeanRatio[K], vP99Ratio[K], vMeanRun[K], vAll[K];
    uint64_t nTries = 0;
    std::string strImpl;
    BOOST_REQUIRE_MESSAGE(BcShaImplementationOk(strImpl), "CSHA256 runs " + strImpl);
    BcLiveUnit unit;
    for (int nRun = 0; nRun < SC_WEIGHT_RUNS; nRun++) {
        const double dFactor = BcLiveUnit::FactorOf(unit.Sample());
        std::vector<double> v[K];
        for (size_t i = 0; i < K; i++) {
            if (vfn[i]) {
                v[i] = ScTimes(N, vfn[i]);
                continue;
            }
            for (int j = 0; j < N; j++) {
                const std::string str = strprintf("sc-weight-%u-%u", nRun, j);
                const Bytes vch(str.begin(), str.end());
                const uint64_t nBefore = CashuHashToCurveTries();
                const auto t0 = std::chrono::steady_clock::now();
                CPubKey Y2;
                fOk = CashuHashToCurve(vch, Y2) && fOk;
                const double d = std::chrono::duration<double, std::nano>(std::chrono::steady_clock::now() - t0).count();
                const uint64_t n = CashuHashToCurveTries() - nBefore;
                nTries += n;
                v[i].push_back(d / n);
            }
            std::sort(v[i].begin(), v[i].end());
        }
        std::string strRun = strprintf("block cost sigchecks weights, run %d (factor %.3f):", nRun + 1, dFactor);
        for (size_t i = 0; i < K; i++) {
            vMeanRatio[i].push_back(ScMean(v[i]) / (BC_VERIFY_MEAN_NS * dFactor));
            vP99Ratio[i].push_back(ScP99(v[i]) / (BC_VERIFY_P99_NS * dFactor));
            vMeanRun[i].push_back(ScMean(v[i]) / ScMean(v[0]));
            vAll[i].insert(vAll[i].end(), v[i].begin(), v[i].end());
            strRun += strprintf(" %s %.3f/%.3f (%.3f to the run's);", apszName[i], vMeanRatio[i].back(),
                                vP99Ratio[i].back(), vMeanRun[i].back());
        }
        BOOST_TEST_MESSAGE(strRun);
    }
    BOOST_CHECK(fOk);
    BOOST_TEST_MESSAGE("block cost sigchecks weights: " + unit.Describe());
    for (size_t i = 0; i < K; i++) {
        std::sort(vMeanRatio[i].begin(), vMeanRatio[i].end());
        std::sort(vP99Ratio[i].begin(), vP99Ratio[i].end());
        std::sort(vMeanRun[i].begin(), vMeanRun[i].end());
        std::sort(vAll[i].begin(), vAll[i].end());
        BOOST_TEST_MESSAGE(strprintf("block cost sigchecks weights: %s: a call mean %.2f us, p99 %.2f us; ratio of means "
                                     "median %.3f, p99 %.3f; ratio of p99s median %.3f, p99 %.3f (carried figures); "
                                     "ratio of means to the run's FbVerifyStrict median %.3f", apszName[i],
                                     ScMean(vAll[i]) / 1000, ScP99(vAll[i]) / 1000,
                                     vMeanRatio[i][vMeanRatio[i].size() / 2], ScP99(vMeanRatio[i]),
                                     vP99Ratio[i][vP99Ratio[i].size() / 2], ScP99(vP99Ratio[i]),
                                     vMeanRun[i][vMeanRun[i].size() / 2]));
    }
    BOOST_TEST_MESSAGE(strprintf("block cost sigchecks weights: %.2f tries a secret, %d runs of %d calls",
                                 double(nTries) / (SC_WEIGHT_RUNS * N), SC_WEIGHT_RUNS, N));
}

BOOST_AUTO_TEST_CASE(block_cost_sigchecks_every_live_op)
{
    std::map<std::pair<int, uint8_t>, std::vector<const ScMeasured*>> mapRows;
    for (const ScMeasured& m : ScMeasuredRows())
        mapRows[std::make_pair(m.nVersion, m.nOp)].push_back(&m);
    size_t nLive = 0;
    for (const OpFamilyRule& f : GetOpFamilies()) {
        for (unsigned i = 0; i < f.nRows; i++) {
            const OpRule& r = f.pRows[i];
            if (r.status != OpStatus::LIVE)
                continue;
            nLive++;
            BOOST_CHECK_MESSAGE(r.checks != nullptr, strprintf("block cost sigchecks: the live op %s %s (%u) has no column",
                                                               f.pszName, r.pszName ? r.pszName : "?", r.nOp));
            const auto it = mapRows.find(std::make_pair(f.nVersion, r.nOp));
            BOOST_CHECK_MESSAGE(it != mapRows.end(), strprintf("block cost sigchecks: the live op %s %s (%u) has no row",
                                                               f.pszName, r.pszName ? r.pszName : "?", r.nOp));
            if (it == mapRows.end())
                continue;
            for (const ScMeasured* m : it->second)
                BOOST_TEST_MESSAGE(strprintf("block cost sigchecks table: %s %s (%u) | %s | Fb %u DLEQ %u tries %u "
                                             "PointSub %u CheckSig %u | legacy %u witness %u | weighted %u column %u "
                                             "count %s",
                                             f.pszName, r.pszName ? r.pszName : "?", r.nOp, m->strShape, m->calls.nFb, m->calls.nDleq,
                                             m->calls.nTries, m->calls.nPointSub, m->calls.nScript, m->nLegacy,
                                             m->nWitness, m->calls.Weighted(), m->nColumn, FormatCheckUnits(m->nCount)));
        }
    }
    for (const ScMeasured& m : ScMeasuredRows()) {
        if (GetOpRule(m.nVersion, m.nOp).status != OpStatus::LIVE)
            BOOST_TEST_MESSAGE(strprintf("block cost sigchecks table: v%d, no op | %s | refund recoveries %u CheckSig %u | "
                                         "legacy %u witness %u | weighted %u column %u count %s", m.nVersion, m.strShape,
                                         m.calls.nRecover, m.calls.nScript, m.nLegacy, m.nWitness, m.calls.Weighted(),
                                         m.nColumn, FormatCheckUnits(m.nCount)));
    }
    BOOST_TEST_MESSAGE("block cost sigchecks: " << nLive << " live ops, " << ScMeasuredRows().size() << " rows");
}

// ---------------------------------------------------------------------------------------------------------------------
// The base sweep: each live op's base walk units (OpRule::nBaseWalkUnits), measured (blockcost.md, "The per-op base
// column": the method, and how to run it). Each block_cost_base_sweep_* case is one run (one process) over a family's
// op shapes, off by default; the sweep runs each 20 times on an otherwise idle machine with the side DB on disk
// (-- bc-sidedb-on-disk), and test/blockcost/base_sweep.py reads the logs into the table (block_cost_base_column).
//
// A run: one verify timed (FbVerifyStrict, 6,000 calls, 3 passes); every shape's records seeded in memory; the side DB
// moved to disk; the ledger reference (the budget's ledger block: 89 short SWAP_PAYs at houses whose ledgers hold
// 12,960 entries); then each shape's blocks. A shape's block: a probe instance gives the op's weight and walk units; the
// block takes as many instances as the weight and the walk budget (the op's current base included) take, each at its
// own records; a shape whose blocks hold fewer than 1,000 ops runs as many blocks as reach 1,000 (at most 6). Each
// block is connected cold (the side DB compacted, the house cache cleared, the signature and script caches empty, no
// check before it, the side DB commit inside the time) right after an empty block connected the same way. Non-check
// time = the connects less their empty blocks', less their calls into the verify primitives at their native cost in
// verifies (script CheckSig and FbVerifyStrict 1, DLEQ 3.15, a hash-to-curve try 0.076, PointSub 0.22, a refund
// recovery 1.06; blockcost.md, SB3 weights). need = the non-check us an op / the reference's non-check us a unit - the
// walk units the op pays without its base.
// The rates and capital are a chain's (ScSetup); house ids 9100-9199 are the ledger reference's.
// ---------------------------------------------------------------------------------------------------------------------
namespace {

/** ScCalls in verifies, each primitive at its native cost (SB3 weights' native table). */
double BbNativeVerifies(const ScCalls& c)
{
    return (double)c.nFb + (double)c.nScript + 3.15 * c.nDleq + 0.076 * c.nTries + 0.22 * c.nPointSub +
           1.06 * c.nRecover;
}

/** The run's shape filter: with -- bc-shape=<text>[|<text>...], only the shapes whose description holds one of the
 *  texts run (none given: every shape). */
std::vector<std::string> BbShapeFilter()
{
    const boost::unit_test::master_test_suite_t& mts = boost::unit_test::framework::master_test_suite();
    const std::string strArg = "bc-shape=";
    std::vector<std::string> v;
    for (int i = 1; i < mts.argc; i++) {
        const std::string str(mts.argv[i]);
        if (str.compare(0, strArg.size(), strArg) != 0)
            continue;
        size_t nFrom = strArg.size();
        while (nFrom <= str.size()) {
            const size_t nBar = std::min(str.find('|', nFrom), str.size());
            if (nBar > nFrom)
                v.push_back(str.substr(nFrom, nBar - nFrom));
            nFrom = nBar + 1;
        }
    }
    return v;
}

/** True when the run's own arguments (after "--") include bc-sidedb-on-disk. */
bool BbSideDBOnDiskAsked()
{
    const boost::unit_test::master_test_suite_t& mts = boost::unit_test::framework::master_test_suite();
    for (int i = 1; i < mts.argc; i++)
        if (std::string(mts.argv[i]) == "bc-sidedb-on-disk")
            return true;
    return false;
}

/** With -- bc-clock-index: the clock index (units.h) attached to punitsdb as init attaches it, its cross-read off (timed
 *  as a node runs). Called after the units DB reopens on disk (its destructor detaches it). cs_main held. */
void BbClockIndexIfAsked()
{
    const boost::unit_test::master_test_suite_t& mts = boost::unit_test::framework::master_test_suite();
    bool fAsked = false;
    for (int i = 1; i < mts.argc; i++)
        fAsked = fAsked || std::string(mts.argv[i]) == "bc-clock-index";
    if (!fAsked)
        return;
    g_fCheckClockIndex = false;
    ClockIndexAttach(*punitsdb);
    BOOST_TEST_MESSAGE("clock index: attached, " << ClockIndexHeights() << " heights");
}

/** The walk units of vtx as a block of them at the next height (ConnectBlock's meter, as the template builds it). */
uint64_t BaseBlockUnits(const std::vector<CTransactionRef>& vtx)
{
    LOCK(cs_main);
    CUnitsView units(punitsdb.get());
    BlockWalkMeter meter(chainActive.Height() + 1, [](uint32_t nID, CHouse& h) { return phousetree->GetHouse(nID, h); },
                         [&units](uint32_t nID) { return ShortfallLedgerEntries(units, nID); },
                         [](uint32_t nID, CBill& b) { return pbilltree->GetBill(nID, b); }, true,
                         [&units](const COutPoint& out) {   // the frozen-units records, as ConnectBlock's meter reads them
                             uint64_t nFrozen = 0;
                             return units.Get(IssuedFrozenKey(out.hash, out.n), nFrozen);
                         });
    for (const CTransactionRef& tx : vtx)
        meter.Add(*tx);
    return meter.Total();
}

/** One op shape of the base sweep: its row (family version, op byte), a name, a setup that seeds instances [k0, k1)
 *  (cs_main not held), and a builder of instance k, valid in the next block (cs_main not held; called for k = 0 twice,
 *  the probe and the block). Every shape's setup runs before any shape's block (BaseSweep::Add), and Run mines one
 *  block before the first is built, so rates posted in a setup are in effect. A setup may mine blocks, but the later
 *  shapes' setups and the run's own blocks (two a measured block) come after it: what it seeds must hold through
 *  them. nMax: at most this many instances a block (0: as many as the weight and the walk budget take). nBlocksMax:
 *  at most this many blocks (0: BaseSweep's BLOCKS_MAX), for a shape whose instances are large to seed. */
struct BaseShape {
    int nVersion;
    uint8_t nOp;
    std::string strShape;
    std::function<void(size_t, size_t)> fnSetup;
    std::function<CTransactionRef(size_t)> fnBuild;
    size_t nMax;
    size_t nBlocksMax;
};

/** One run of the base sweep over fixture f (a ScSetup: a chain's rates and capital, the family and gold-and-USD
 *  switches on): Start, Add each shape (its records seeded in memory), then Run (with -- bc-sidedb-on-disk the side DB
 *  moved to disk at a node's cache size first; the shapes' blocks on the chain clock of a live chain, the unit tests'
 *  clock-is-height off so a check reads the clock records). While it lives, scripts run on this thread and every
 *  block is 600 s after its parent (the mock time with it), so the clock advances a block a block; all restored at
 *  the end. */
class BaseSweep
{
public:
    explicit BaseSweep(ScSetup& fIn)
        : f(fIn), nThreads(nScriptCheckThreads), nNative(Params().GetConsensus().nNativeTokenHeight),
          fClock(g_fClockIsHeightForTests), fParamsClock(Params().GetConsensus().fClockIsHeight),
          nMockTime(GetMockTime())
    {
        nScriptCheckThreads = 0;
        f.nBlockSpacing = 600;
    }
    ~BaseSweep()
    {
        f.nBlockSpacing = 0;
        SetMockTime(nMockTime);
        nScriptCheckThreads = nThreads;
        UpdateNativeTokenHeight(nNative);
        g_fClockIsHeightForTests = fClock;
        UpdateClockIsHeight(fParamsClock);
    }
    /** The gold and USD switch at the next block (true) or never (false), for the run's shapes. */
    void NativeTokens(bool fOn)
    {
        LOCK(cs_main);
        UpdateNativeTokenHeight(fOn ? chainActive.Height() + 1 : Consensus::NATIVE_TOKEN_HEIGHT_NEVER);
    }
    /** The run's verify time; the ledger reference's records seeded and its transactions built. */
    void Start()
    {
        TimeVerify();
        SeedLedgerReference();
    }
    /** Shape s added to the run: a probe instance seeded and built, its walk units and weight giving the block's
     *  instance count, and the rest seeded. Nothing is connected until Run. */
    void Add(const BaseShape& s)
    {
        const std::vector<std::string> vFilter = BbShapeFilter();
        if (!vFilter.empty() && std::none_of(vFilter.begin(), vFilter.end(), [&](const std::string& str) {
                return s.strShape.find(str) != std::string::npos;
            }))
            return;   // not this run's (bc-shape=): nothing seeded, nothing connected
        s.fnSetup(0, 1);
        const CTransactionRef txProbe = s.fnBuild(0);
        BOOST_REQUIRE_MESSAGE(txProbe->nVersion == s.nVersion && GetOpRule(*txProbe).nOp == s.nOp,
                              s.strShape + ": the probe isn't the shape's op");
        const uint64_t nProbeUnits = Units({txProbe});
        const size_t nWeight = (size_t)GetTransactionWeight(*txProbe);
        size_t n = (MAX_BLOCK_WEIGHT - 20000) / (nWeight + 8);
        if (nProbeUnits > 0)
            n = std::min<size_t>(n, MAX_BLOCK_WALK_UNITS / nProbeUnits);
        // and the block's signature-check count (GetTxCheckUnits, which holds UNITS_WALK for each walk unit) and sigop cost
        uint64_t nProbeCheckUnits = 0;
        int64_t nProbeSigOpCost = 0;
        {
            LOCK(cs_main);
            nProbeCheckUnits = GetTxCheckUnits(*txProbe, *pcoinsTip, STANDARD_SCRIPT_VERIFY_FLAGS) + UNITS_WALK * nProbeUnits;
            nProbeSigOpCost = GetTransactionSigOpCost(*txProbe, *pcoinsTip, STANDARD_SCRIPT_VERIFY_FLAGS);
        }
        if (nProbeCheckUnits > 0)
            n = std::min<size_t>(n, MAX_BLOCK_CHECK_UNITS / nProbeCheckUnits);
        if (nProbeSigOpCost > 0)
            n = std::min<size_t>(n, (size_t)((MAX_BLOCK_SIGOPS_COST - 400) / nProbeSigOpCost));
        if (s.nMax > 0)
            n = std::min(n, s.nMax);
        BOOST_REQUIRE_MESSAGE(n > 0, s.strShape + ": no instance fits a block");
        const size_t nBlocks = std::min<size_t>(s.nBlocksMax ? s.nBlocksMax : BLOCKS_MAX,
                                                (OPS_MIN + n - 1) / n);   // a small block's time is noisy
        if (n * nBlocks > 1)
            s.fnSetup(1, n * nBlocks);
        vShape.push_back(Planned{s, n, nBlocks});
    }
    /** The run: one block (the rates seeded so far in effect); the side DB moved to disk if the run asks; an empty
     *  block's cold connect; the ledger reference's, on the unit tests' clock (as the budget's ledger block was
     *  measured); then, on a live chain's clock, each shape's block, built now and connected cold. */
    void Run()
    {
        f.MineEmpty(1);
        if (BbSideDBOnDiskAsked()) {
            LOCK(cs_main);
            const int64_t t0 = GetTimeMicros();
            SideDBToDisk();
            BOOST_TEST_MESSAGE(strprintf("block cost base: the side DB moved to disk in %d ms", (GetTimeMicros() - t0) / 1000));
        }
        LedgerReference();
        g_fClockIsHeightForTests = false;
        UpdateClockIsHeight(false);
        for (const Planned& p : vShape)
            Shape(p);
    }

private:
    ScSetup& f;
    const int nThreads;
    const int nNative;
    const bool fClock;
    const bool fParamsClock;
    const int64_t nMockTime;
    double fVerifyUs = 0;
    double fLedgerUsPerUnit = 0;
    std::vector<CTransactionRef> vtxLedger;   // the ledger reference's
    /** A shape, its block's instance count and its blocks: as many as take OPS_MIN ops, at most BLOCKS_MAX. */
    struct Planned {
        BaseShape s;
        size_t n;
        size_t nBlocks;
    };
    static const size_t OPS_MIN = 1000, BLOCKS_MAX = 6;
    std::vector<Planned> vShape;

    /** Shape p's blocks, each of p.n instances (fewer if they take more than the walk budget), each after an empty
     *  block's cold connect (taken off its time) and connected cold; one result line over them all. */
    void Shape(const Planned& p)
    {
        const BaseShape& s = p.s;
        const OpRule& r = GetOpRule(s.nVersion, s.nOp);
        const std::string strWhat = strprintf("%s %s | %s", FamilyName(s.nVersion), r.pszName ? r.pszName : "?",
                                              s.strShape);
        uint64_t nOps = 0, nUnits = 0, nBase = 0, nWeight = 0;
        int64_t tNet = 0, tConnect = 0, nCommit = 0, tEmpty = 0, nLogs = 0;
        ScCalls calls;
        for (size_t b = 0; b < p.nBlocks; b++) {
            std::vector<CTransactionRef> vtx;
            for (size_t k = b * p.n; k < (b + 1) * p.n; k++)
                vtx.push_back(s.fnBuild(k));
            nBase = GetOpRule(*vtx[0]).nBaseWalkUnits;
            uint64_t nBlockUnits = Units(vtx);
            while (nBlockUnits > MAX_BLOCK_WALK_UNITS && vtx.size() > 1) {   // instances of more units than the probe's
                vtx.pop_back();
                nBlockUnits = Units(vtx);
            }
            ScCalls c;
            int64_t nC = 0, nL = 0;
            const int64_t tE = ColdConnect(f.NextBlock({}), "an empty block", c, nC, nL);
            const CBlock block = f.NextBlock(vtx);
            c = ScCalls();
            const int64_t t = ColdConnect(block, strWhat, c, nC, nL);
            if (t < 0 || tE < 0)
                return;
            nOps += vtx.size();
            nUnits += nBlockUnits;
            nWeight += GetBlockWeight(block);
            tNet += t - tE;
            tConnect += t;
            tEmpty += tE;
            nCommit += nC;
            nLogs += nL;
            calls = calls + c;
        }
        const double fChecks = BbNativeVerifies(calls) * fVerifyUs;
        const double fNonCheck = (double)tNet - fChecks;
        const double fUnitsPaid = (double)nUnits / nOps - (double)nBase;
        const double fNeed = fNonCheck / nOps / fLedgerUsPerUnit - fUnitsPaid;
        BOOST_TEST_MESSAGE(strprintf("block cost base: %s | ops %u, units %u (%.1f an op without its base %u), weight %u "
                                     "| blocks %u, connect %d us, the empty blocks %d us, commit %d us, regtest logs %d us "
                                     "off | %s; checks %.0f us | non-check %.1f us an op | ledger %.4f us a unit | need "
                                     "%.1f", strWhat, nOps, nUnits, fUnitsPaid, nBase, nWeight, p.nBlocks, tConnect,
                                     tEmpty, nCommit, nLogs, calls.ToString(), fChecks, fNonCheck / nOps,
                                     fLedgerUsPerUnit, fNeed));
    }

    static const char* FamilyName(int nVersion)
    {
        for (const OpFamilyRule& fam : GetOpFamilies())
            if (fam.nVersion == nVersion)
                return fam.pszName;
        return "?";
    }
    /** The shared side DB moved to disk at a node's cache size (six shares of 2 MiB, init.cpp), every record copied, the
     *  views reopened on it (block_cost_tests' SideDBToDisk). cs_main held. */
    static void SideDBToDisk()
    {
        std::unique_ptr<CDBWrapper> pDisk(new CDBWrapper(GetDataDir() / "blocks" / "sidedb-disk", 6 << 21,
                                                         false /* fMemory */, true /* fWipe */, false,
                                                         SIDEDB_WRITE_BUFFER_SIZE));
        pDisk->MarkSideDB();
        {
            CDBBatch batch(*pDisk);
            std::unique_ptr<CDBIterator> it(psidedbroot->NewIterator());
            for (it->SeekToFirst(); it->Valid(); it->Next()) {
                std::string strKey, strValue;
                it->GetRawKeyValue(strKey, strValue);
                batch.WriteSerialized(strKey, strValue);
            }
            BOOST_REQUIRE(CommitSideDBOutsideBlock(*pDisk, batch, "test: the side DB copied to disk", true));
        }
        passettree.reset();
        pbilltree.reset();
        phousetree.reset();
        ppooltree.reset();
        punitsdb.reset();
        psidechaintree.reset();
        psidedbroot.swap(pDisk);
        psidechaintree.reset(new CSidechainTreeDB(*psidedbroot));
        passettree.reset(new BitAssetDB(*psidedbroot));
        pbilltree.reset(new BillDB(*psidedbroot));
        phousetree.reset(new HouseDB(*psidedbroot));
        ppooltree.reset(new PoolDB(*psidedbroot));
        punitsdb.reset(new CUnitsDB(*psidedbroot));
        BbClockIndexIfAsked();
    }
    uint64_t Units(const std::vector<CTransactionRef>& vtx) { return BaseBlockUnits(vtx); }
    /** block connected cold (required to become the tip): the side DB compacted, the house cache cleared, the signature
     *  and script caches empty, no check before it. Its time (the side DB commit inside), its commit's, and its calls into
     *  the verify primitives. cs_main not held. */
    int64_t ColdConnect(const CBlock& block, const std::string& strWhat, ScCalls& calls, int64_t& nCommit,
                        int64_t& nLogs)
    {
        {
            LOCK(cs_main);
            psidedbroot->CompactRange(std::vector<unsigned char>(), std::vector<unsigned char>(252, 0xff));
            phousetree->ClearHouseCache();
        }
        InitSignatureCache();
        InitScriptExecutionCache();
        // A node off regtest runs neither the unit tests' stage checks (the clock memo's record re-read among them)
        // nor regtest's two log passes (FB6CAPS, FBWRITES): the checks are off for the connect, the logs' time is taken
        // off it.
        struct StagesOff {
            const bool f = g_fCheckStages;
            StagesOff() { g_fCheckStages = false; }
            ~StagesOff() { g_fCheckStages = f; }
        } stagesOff;
        const ScCalls c0 = ScCalls::Now();
        const uint64_t nServed0 = ClockIndexServedForTest();
        const int64_t t0 = GetTimeMicros();
        sidechain_test::ProcessBlockWithoutMainchain(std::make_shared<const CBlock>(block));
        nLogs = g_nLastCapsLogMicros + g_nLastSideDBKindsLogMicros;
        const int64_t t = GetTimeMicros() - t0 - nLogs;
        calls = ScCalls::Now() - c0;
        nCommit = g_nLastSideDBCommitMicros;
        if (ClockIndexServedForTest() != nServed0)   // -- bc-clock-index: the clock reads it served
            BOOST_TEST_MESSAGE(strprintf("clock index: %s: %u reads served", strWhat, ClockIndexServedForTest() - nServed0));
        LOCK(cs_main);
        if (chainActive.Tip()->GetBlockHash() != block.GetHash()) {
            CValidationState state;
            TestBlockValidity(state, Params(), block, chainActive.Tip(), true, false);
            BOOST_ERROR(strWhat + ": the block didn't connect: " + state.GetRejectReason() + " " +
                        state.GetDebugMessage());
            return -1;
        }
        return t;
    }
    /** One FbVerifyStrict (the plain check): the median of three passes of 6,000 distinct hashes. */
    void TimeVerify()
    {
        const CKey key = ScKey(7, 105);
        const CPubKey pub = key.GetPubKey();
        std::vector<uint256> vHash;
        std::vector<Bytes> vSig;
        for (uint32_t k = 0; k < 6000; k++) {
            vHash.push_back(SerializeHash(k));
            vSig.push_back(ScSign(key, vHash.back()));
        }
        std::vector<int64_t> vPass;
        for (int nPass = 0; nPass < 3; nPass++) {
            const int64_t t0 = GetTimeMicros();
            for (size_t k = 0; k < vHash.size(); k++)
                BOOST_REQUIRE(FbVerifyStrict(pub, vHash[k], vSig[k]));
            vPass.push_back(GetTimeMicros() - t0);
        }
        std::sort(vPass.begin(), vPass.end());
        fVerifyUs = (double)vPass[1] / vHash.size();
        BOOST_TEST_MESSAGE(strprintf("block cost base: a verify %.2f us (passes %d, %d, %d us for %u)", fVerifyUs,
                                     vPass[0], vPass[1], vPass[2], vHash.size()));
    }
    /** The ledger reference: the budget's ledger block, 89 short SWAP_PAYs at houses 9100-9188 whose ledgers hold 12,960
     *  entries (block_cost_tests' ledger block), each paying 12 g demanded at a bid of 1,200 at the bid now, 1,000 (the
     *  unit tests' fixed rate, on for its block alone): 2,000 mg short, a new entry. Seeded here; LedgerReference
     *  connects it cold. */
    void SeedLedgerReference()
    {
        const size_t EB = 12960, nHouses = 89;
        const uint64_t UNITS = 12000;
        std::vector<CTransactionRef>& vtx = vtxLedger;
        {
            LOCK(cs_main);
            CChainClock clock = f.TipClock();
            const int64_t nClockTip = ClockAtHeight(chainActive.Height()).Value();
            CShortfallLedger led;
            for (size_t i = 0; i < EB; i++)
                led.vEntry.emplace_back(nClockTip - (int64_t)EB + 1 + (int64_t)i, 2000);
            f.PutUnits([&](CUnitsView& v) {
                for (size_t k = 0; k < nHouses; k++) {
                    const uint32_t nID = 9100 + (uint32_t)k;
                    const CKey keyPartner = ScKey(nID, 0);
                    CHouse h;
                    h.nHouseID = nID;
                    const std::string strClass = strprintf("bbhouse%u", nID);
                    h.houseID = Hash(strClass.begin(), strClass.end());
                    h.nTier = HOUSE_TIER_BONDED_SOLO;
                    h.nThresholdM = 1;
                    h.strClassID = strClass;
                    h.nDenomMgGold = 1000;
                    h.vchRedemptionDestPK = ScV(keyPartner.GetPubKey());
                    h.status = HOUSE_STATUS_OPEN;
                    h.nRegisteredHeight = 1;
                    h.nLastAttestHeight = 1;
                    h.nMintedUnits = 1000000;
                    HousePartner p;
                    p.vchPubKey = ScV(keyPartner.GetPubKey());
                    p.status = HOUSE_PARTNER_ACTIVE;
                    p.vOutPledge.push_back(f.Escrow(nID, h.houseID, 10 * COIN));
                    p.amountPledge = 10 * COIN;
                    h.vEscrowTranche.Edit().emplace_back(0u, 10 * COIN, 1u);
                    h.vPartner.Add(p);
                    f.WriteHouse(h);
                    v.Put(ShortfallLedgerKey(nID), led);
                    const uint256 lock = ArithToUint256(arith_uint256(0x5bf00000ULL + (uint64_t)nID * 4096));
                    const CScript scriptPayout = ScP2PKH(0x64);
                    CSwapRecord rec;
                    rec.nHouseID = nID;
                    rec.nUnits = UNITS;
                    rec.nChainID = 1;
                    rec.vchContract.assign(20, 0xc0);
                    rec.vchEthAddress.assign(20, 0xea);
                    rec.vchPayoutScript.assign(scriptPayout.begin(), scriptPayout.end());
                    rec.nBid0 = 1200;
                    rec.nDemandHeight = 1;
                    rec.nDeadlineActive = clock.nActiveTime;   // reached: the payment is at the bid now
                    rec.nStatus = SWAP_PENDING;
                    v.Put(SwapKey(lock), rec);
                    v.Put(SwapPendingKey(nID), UNITS);
                    NoteSwapPay pay;
                    pay.nHouseID = nID;
                    pay.hashLock = lock;
                    pay.nRateNamed = 1000;
                    pay.fWasProtested = 0;
                    CMutableTransaction mtx;
                    mtx.nVersion = TRANSACTION_NOTE_VERSION;
                    mtx.nNoteOp = NOTE_OP_SWAP_PAY;
                    mtx.vchNotePayload = ScEnc(pay);
                    mtx.vin.push_back(CTxIn(f.Fund()));
                    mtx.vout.emplace_back((CAmount)UNITS, scriptPayout);   // 12 g at 1,000 sats a gram
                    mtx.vout.emplace_back(COIN - (CAmount)UNITS - SC_FEE, ScP2PKH(0x65));
                    f.SignOwned(mtx);
                    vtx.push_back(MakeTransactionRef(std::move(mtx)));
                }
            });
        }
    }
    void LedgerReference()
    {
        const size_t EB = 12960;
        // As many of the pays as the walk budget holds with SWAP_PAY's base; the ledger's own units (the base's off)
        // price the reference.
        std::vector<CTransactionRef> vtx = vtxLedger;
        while (Units(vtx) > MAX_BLOCK_WALK_UNITS && !vtx.empty())
            vtx.pop_back();
        const size_t nHouses = vtx.size();
        const uint64_t nBases = nHouses * (uint64_t)GetOpRule(TRANSACTION_NOTE_VERSION, NOTE_OP_SWAP_PAY).nBaseWalkUnits;
        const uint64_t nUnits = Units(vtx) - nBases;
        BOOST_REQUIRE_MESSAGE(nHouses > 0 && nUnits > MAX_BLOCK_WALK_UNITS - 4500 - nBases,
                              strprintf("the ledger reference: %u pays, %u walk units", nHouses, nUnits));
        ScCalls cEmpty;
        int64_t nCommitEmpty = 0, nLogsEmpty = 0;
        const int64_t tEmpty = ColdConnect(f.NextBlock({}), "an empty block", cEmpty, nCommitEmpty, nLogsEmpty);
        BOOST_REQUIRE(tEmpty >= 0);
        const CBlock block = f.NextBlock(vtx);
        struct RateScope {
            const uint64_t n = g_nHouseRateTestOverride;
            RateScope() { g_nHouseRateTestOverride = 1000; }
            ~RateScope() { g_nHouseRateTestOverride = n; }
        } rate;
        ScCalls calls;
        int64_t nCommit = 0, nLogs = 0;
        const int64_t tConnect = ColdConnect(block, "the ledger reference", calls, nCommit, nLogs);
        BOOST_REQUIRE(tConnect >= 0);
        const double fChecks = BbNativeVerifies(calls) * fVerifyUs;
        fLedgerUsPerUnit = ((double)(tConnect - tEmpty) - fChecks) / nUnits;
        BOOST_TEST_MESSAGE(strprintf("block cost base: ledger | %u SWAP_PAYs at houses of %u entries | units %u (their "
                                     "bases off) | connect "
                                     "%d us, the empty block %d us, commit %d us, regtest logs %d us off | %s; checks %.0f "
                                     "us | ledger %.4f us a unit", nHouses, EB, nUnits, tConnect, tEmpty, nCommit, nLogs,
                                     calls.ToString(), fChecks,
                                     fLedgerUsPerUnit));
    }
};


/** A bill op shape's per-instance records: its bill, its own house (when the op names one) and its own reference house. */
struct BaseBillInst {
    CBill bill;
    CHouse h;
    uint32_t nRef = 0;
};

/** How a bill shape seeds each instance: its bill's links, body bytes and maturity (blocks past the tip; -1 past it),
 *  its own house's partners and threshold (0: none), the bill held by that house, the house deferred, the bill
 *  retired. */
struct BaseBillSeed {
    size_t nLinks = 0;
    size_t nBody = 0;   // 0: SeedBill's own body (19-23 bytes)
    int nAhead = 300;
    size_t nPartners = 0;
    uint32_t nM = 1;
    bool fHeld = false;
    bool fDefer = false;
    bool fRetired = false;
    bool fTokens = false;   // its house charters the till tokens (BaseTillTokens)
    bool fHClaimed = false;   // the bill's title left with its house by an HCLAIM (hclaimHouseID)
};

/** A house-held bill op's fields naming its bill and its house's loan book before it. */
template <typename T>
void BaseHeldPrev(T& x, const BaseBillInst& in)
{
    x.nBillID = in.bill.nBillID;
    x.nOwnerHouseID = in.h.nHouseID;
    x.amountFace = in.bill.amount;
    x.nBillMaturityHeight = in.bill.nMaturityHeight;
    x.nPrevLoanBookFace = in.h.nLoanBookFace;
    x.nPrevLoanWtMatHi = in.h.nLoanWtMatHi;
    x.nPrevLoanWtMatLo = in.h.nLoanWtMatLo;
}

/** The fee an ENDORSE or DISCOUNT adding a bill's link to a chain of nLinks pays: the floor, at least SC_FEE. */
CAmount BaseLinkFee(size_t nLinks) { return std::max<CAmount>(SC_FEE, BillEndorseFeeFloor(nLinks + 1)); }

/** The most link-adding ops at a chain of nLinks one block's fees hold (MoneyRange of the fee sum); 0: no bound. */
size_t BaseLinkFeeMax(size_t nLinks)
{
    const CAmount nFee = BaseLinkFee(nLinks) + SC_FEE;
    return nFee > MAX_MONEY / 20000 ? (size_t)(MAX_MONEY / nFee) - 1 : 0;
}

/** House nID's 30-day window full (houserate.cpp HouseRateWindowMax reads today's record and the 30 days' before): a
 *  day record of series nSeries on each, at its posted rate. cs_main held. */
void BaseRateDays(ScSetup& f, uint32_t nID, uint8_t nSeries = RATE_SERIES_ECX)
{
    f.PutUnits([&](CUnitsView& v) {
        CChainClock clock;
        BOOST_REQUIRE(GetChainClock(v, clock));
        const uint32_t nToday = RateDayOf(clock.nMonoTime);
        CRateDay day;
        day.nMaxBid = nSeries == RATE_SERIES_USD ? 9000 : 100000;
        day.nMaxAsk = nSeries == RATE_SERIES_USD ? 9100 : 101000;
        for (uint32_t d = nToday - 30; d <= nToday; d++)
            v.Put(RateDayKey(nID, d, nSeries), day);
    });
}

/** The till tokens at their most (MAX_CHARTER_TOKENS): 4 gold and 4 USD token records, chartered at each house that
 *  names them (BaseCharter). */
struct BaseTillTokens {
    std::vector<uint256> vToken;
    void Seed(ScSetup& f)
    {
        LOCK(cs_main);
        const CKey issuer = ScKey(4900, 0);
        for (uint32_t i = 0; i < MAX_CHARTER_TOKENS; i++)
            vToken.push_back(f.SeedToken(4900 + i, i < MAX_CHARTER_TOKENS / 2 ? ISSUED_KIND_GOLD_MG : ISSUED_KIND_USD_CENTS,
                                         issuer, nullptr, 1000000000));
    }
    /** House nID's charter naming every token (added long ago), its USD rate posted and its USD window full. cs_main
     *  held. */
    void Charter(ScSetup& f, uint32_t nID) const
    {
        const Consensus::GramParams& gp = Params().GetConsensus().GramAt(chainActive.Height() + 1);
        f.PutUnits([&](CUnitsView& v) {
            CHouseCharter charter;
            for (const uint256& id : vToken) {
                CCharterToken t;
                t.nChainID = CHARTER_CHAIN_NATIVE;
                t.vchContract.assign(id.begin(), id.end());
                t.nAddedTime = 1;
                charter.vToken.push_back(t);
            }
            v.Put(HouseCharterKey(nID), charter);
            CChainClock clock;
            BOOST_REQUIRE(GetChainClock(v, clock));
            std::string strReject;
            BOOST_REQUIRE_MESSAGE(ApplyHouseRatePost(v, nID, 9000, 9100, (uint32_t)chainActive.Height(), clock.nMonoTime,
                                                     gp, strReject, -1, RATE_SERIES_USD),
                                  "setup: USD rate post refused: " + strReject);
        });
        BaseRateDays(f, nID, RATE_SERIES_USD);
    }
    /** n reserve proofs for house houseID at nAsOf on fresh keys' P2PKH (seed a), each its challenge signed: the first
     *  8 plain coins of 1 coin (the sECX the tokens may count up to), the rest coins of the tokens in turn (1,000
     *  units each). cs_main held. */
    std::vector<AttestProof> Proofs(ScSetup& f, uint32_t a, size_t n, const uint256& houseID, uint32_t nAsOf) const
    {
        const uint256 hashAsOf = chainActive[nAsOf]->GetBlockHash();
        std::vector<AttestProof> v;
        for (size_t i = 0; i < n; i++) {
            const CKey key = ScKey(a, 1000 + (uint32_t)i);
            const COutPoint o = f.NewOut();
            const bool fToken = i >= vToken.size();
            Coin coin(CTxOut(fToken ? ISSUED_COIN_VALUE : COIN, GetScriptForDestination(key.GetPubKey().GetID())), 1,
                      false, false, false, uint256());
            if (fToken)
                coin.SetIssued(vToken[i % vToken.size()], 1000, 0);
            pcoinsTip->AddCoin(o, std::move(coin), false);
            AttestProof proof;
            proof.outpoint = o;
            proof.vchPubKey = ScV(key.GetPubKey());
            proof.vchSig = ScSign(key, HouseAttestChallenge(houseID, nAsOf, hashAsOf, o));
            v.push_back(proof);
        }
        return v;
    }
};

/** A DISCOUNT of bill (a chain of nLinks links, held by holder) into house h (approvers vKey, all of them): its link and
 *  the seller's signatures, a price of 900 mg in one note, nProofs reserve proofs (pTokens: theirs, else plain coins),
 *  the fee the link's floor asks. cs_main held. */
CTransactionRef BaseDiscountTx(ScSetup& f, const CHouse& h, const std::vector<CKey>& vKey, const CBill& bill,
                               const CKey& holder, size_t nProofs, size_t nLinks, const BaseTillTokens* pTokens)
{
    BillDiscount x;
    x.nBillID = bill.nBillID;
    x.nHouseID = h.nHouseID;
    x.amountPrice = 900;
    x.amountFace = bill.amount;
    x.nBillMaturityHeight = bill.nMaturityHeight;
    x.nNoteOutputs = 1;
    x.vUnits = {900};
    x.vchCustodyPubKey = h.vchRedemptionDestPK;
    x.nExpiryHeight = (uint32_t)chainActive.Height() + 10;
    x.nAsOfHeight = (uint32_t)chainActive.Height() - 1;
    CAmount amountTill = 0;
    x.vReserveProofs = pTokens ? pTokens->Proofs(f, h.nHouseID, nProofs, h.houseID, x.nAsOfHeight)
                               : f.ReserveProofs(h.nHouseID, nProofs, h.houseID, x.nAsOfHeight, amountTill);
    x.nPrevMintedUnits = h.nMintedUnits;
    x.nPrevLoanBookFace = h.nLoanBookFace;
    x.nPrevLoanWtMatHi = h.nLoanWtMatHi;
    x.nPrevLoanWtMatLo = h.nLoanWtMatLo;
    x.endorsement.vchFrom = bill.vchHolderPubKey;
    x.endorsement.vchTo = x.vchCustodyPubKey;
    x.endorsement.nAtHeight = (uint32_t)chainActive.Height();
    x.endorsement.vchSig = ScSign(holder, BillEndorseSigHash(bill.billID, x.endorsement.vchFrom, x.endorsement.vchTo,
                                                             x.endorsement.nAtHeight, (uint32_t)nLinks));
    x.vchSellerSig = ScDummySigs(1)[0];
    x.vApproverIndex = ScIndices(vKey.size());
    x.vApproverSig = ScDummySigs(vKey.size());
    const uint256 houseID = h.houseID;
    const uint256 billID = bill.billID;
    return MakeTransactionRef(f.SignedBillTx(BILL_OP_DISCOUNT, x, {bill.outTitle},
                                             {CTxOut(BILL_TITLE_VALUE, BillScriptForPubKey(x.vchCustodyPubKey)),
                                              CTxOut(NOTE_DUST_VALUE, BillScriptForPubKey(bill.vchHolderPubKey))},
                                             [&](BillDiscount& y, const CTransaction& tx) {
        const uint256 sighash = BillDiscountSigHash(tx, billID, houseID);
        y.vchSellerSig = ScSign(holder, BillDiscountSellerSigHash(sighash, y.endorsement));
        y.vApproverSig = ScApprove(vKey, y.vApproverIndex, sighash);
    }, BaseLinkFee(nLinks) - SC_FEE + NOTE_DUST_VALUE));   // the seller's note output comes out of the fund
}

} // namespace

// The bill family's shapes: each op at its smallest record and payload, at its largest, and DISCOUNT and ENDORSE at
// the longest chain no fee floor covers (16 links) too. Shape s seeds bills 1,000,000 + 20,000 s + k and houses
// 200,000 + 20,000 s + 2k (its own) and + 2k + 1 (its reference house): every instance at its own records.
BOOST_AUTO_TEST_CASE(block_cost_base_sweep_bill, *boost::unit_test::disabled())
{
    BaseSweep sweep(*this);
    sweep.Start();
    const size_t P = MAX_HOUSE_PARTNERS;
    const size_t LINKS_MAX = 46;   // a bill's chain at most (BILL_ENDORSE_MAX_LINKS)
    const CKey drawer = OwnedKey(3000, 1), acceptor = OwnedKey(3000, 2), holder = OwnedKey(3000, 3),
               endorsee = OwnedKey(3000, 4);
    std::map<uint32_t, std::vector<CKey>> mapKeys;   // each seeded house's partner keys
    BaseTillTokens tokens;
    tokens.Seed(*this);
    uint32_t nShape = 0;
    // Shape s's instances [k0, k1) seeded as seed says (every house's 30-day window full).
    auto fnSeeder = [&](uint32_t s, const BaseBillSeed seed, std::shared_ptr<std::vector<BaseBillInst>> pv) {
        return [this, s, seed, pv, &mapKeys, &drawer, &acceptor, &holder, &tokens](size_t k0, size_t k1) {
            {
                LOCK(cs_main);
                if (pv->size() < k1)
                    pv->resize(k1);
                for (size_t k = k0; k < k1; k++) {
                    BaseBillInst& in = (*pv)[k];
                    const uint32_t nHouse = 200000 + 20000 * s + 2 * (uint32_t)k;
                    std::vector<CKey> vRefKey;
                    in.nRef = SeedHouse(nHouse + 1, 1, 1, vRefKey).nHouseID;
                    SeedRate(in.nRef);
                    BaseRateDays(*this, in.nRef);
                    if (seed.nPartners) {
                        in.h = SeedHouse(nHouse, seed.nPartners, seed.nM, mapKeys[nHouse]);
                        SeedRate(nHouse);
                        BaseRateDays(*this, nHouse);
                        if (seed.fTokens)
                            tokens.Charter(*this, nHouse);
                    }
                    CBill bill = SeedBill(1000000 + 20000 * s + (uint32_t)k, drawer, acceptor, holder, in.nRef,
                                          seed.nAhead);
                    if (seed.nBody > bill.vchEncryptedBody.size())
                        bill.vchEncryptedBody.resize(seed.nBody, 0xb0);
                    BillEndorsement e;
                    e.vchFrom = ScV(ScKey(bill.nBillID, 3).GetPubKey());
                    e.vchTo = ScV(ScKey(bill.nBillID, 4).GetPubKey());
                    e.nAtHeight = 1;
                    e.vchSig.assign(71, 0x30);   // the longest low-S DER signature
                    bill.vEndorsement.assign(seed.nLinks, e);
                    if (seed.fRetired)
                        bill.status = BILL_STATUS_RETIRED;
                    if (seed.fHClaimed)
                        bill.hclaimHouseID = in.h.houseID;
                    if (seed.fHeld) {
                        bill.nOwnerHouseID = in.h.nHouseID;
                        bill.vchHolderPubKey = in.h.vchRedemptionDestPK;
                        in.h.nLoanBookFace = (uint64_t)bill.amount;
                        in.h.SetLoanWtMaturity((unsigned __int128)(uint64_t)bill.amount * 1000000);
                        in.h.nMintedUnits = 1000;
                    }
                    if (seed.fDefer)
                        in.h.nDeferInvokedHeight = (uint32_t)chainActive.Height() - 1;
                    if (seed.fHeld || seed.fDefer)
                        WriteHouse(in.h);
                    BOOST_REQUIRE(SideDBTestAccess::WriteBills(*pbilltree, {bill}));
                    BOOST_REQUIRE(pbilltree->GetBill(bill.nBillID, in.bill));
                    if (seed.nPartners)
                        BOOST_REQUIRE(phousetree->GetHouse(nHouse, in.h));
                }
            }
        };
    };
    std::vector<BaseShape> vShape;
    auto fnAdd = [&](uint8_t nOp, const std::string& strShape, const BaseBillSeed& seed, size_t nMax,
                     const std::function<CTransactionRef(const BaseBillInst&)>& fnTx) {
        const uint32_t s = nShape++;
        auto pv = std::make_shared<std::vector<BaseBillInst>>();
        vShape.push_back(BaseShape{TRANSACTION_BILL_VERSION, nOp, strShape, fnSeeder(s, seed, pv),
                                   [pv, fnTx](size_t k) { return fnTx((*pv)[k]); }, nMax});
    };
    // ISSUE: the drawer's and the acceptor's signatures, at its own reference house; a body of nBody bytes
    for (const size_t nBody : {(size_t)20, MAX_BILL_BODY_BYTES}) {
        BaseBillSeed seed;
        fnAdd(BILL_OP_ISSUE, strprintf("a body of %u bytes", nBody), seed, 0, [this, nBody, &drawer, &acceptor,
                                                                               &holder](const BaseBillInst& in) {
            LOCK(cs_main);
            CHouse ref;
            BOOST_REQUIRE(phousetree->GetHouse(in.nRef, ref));
            BillIssue issue;
            std::string strBody = strprintf("base issue %u", in.bill.nBillID);
            strBody.resize(nBody, 'b');
            issue.vchEncryptedBody = Bytes(strBody.begin(), strBody.end());
            issue.amount = 1000;
            issue.nMaturityHeight = (uint32_t)chainActive.Height() + 100;
            issue.nGraceBlocks = 0;
            issue.vchDrawerPubKey = ScV(drawer.GetPubKey());
            issue.vchAcceptorPubKey = ScV(acceptor.GetPubKey());
            issue.vchHolderPubKey = ScV(holder.GetPubKey());
            issue.nRefHouseID = in.nRef;
            issue.nExpiryHeight = (uint32_t)chainActive.Height() + 10;
            const uint256 billID = BillIDFromBody(issue.vchEncryptedBody);
            const CAmount amountBond = COIN / 100;
            const uint256 digest = BillIssueDigest(issue, billID, amountBond, ref.houseID);
            issue.vchDrawerSig = ScSign(drawer, digest);
            issue.vchAcceptorSig = ScSign(acceptor, digest);
            CMutableTransaction mtx;
            mtx.nVersion = TRANSACTION_BILL_VERSION;
            mtx.nBillOp = BILL_OP_ISSUE;
            mtx.vin.push_back(CTxIn(Fund(COIN)));
            mtx.vout.emplace_back(BILL_TITLE_VALUE, BillScriptForPubKey(issue.vchHolderPubKey));
            mtx.vout.emplace_back(amountBond, BillEscrowScript(billID));
            mtx.vout.emplace_back(COIN - BILL_TITLE_VALUE - amountBond - SC_FEE, ScP2PKH(0x5e));
            mtx.vchBillPayload = ScEnc(issue);
            SignOwned(mtx);
            return MakeTransactionRef(std::move(mtx));
        });
    }
    // ENDORSE by the holder, onto a chain of nLinks
    for (const size_t nLinks : {(size_t)0, BILL_ENDORSE_SOFT_CAP - 1, LINKS_MAX - 1}) {
        BaseBillSeed seed;
        seed.nLinks = nLinks;
        seed.nBody = nLinks ? MAX_BILL_BODY_BYTES : 0;
        fnAdd(BILL_OP_ENDORSE, strprintf("%u links before, a body of %u bytes", nLinks, seed.nBody), seed,
              BaseLinkFeeMax(nLinks), [this, nLinks, &holder, &endorsee](const BaseBillInst& in) {
            LOCK(cs_main);
            BillEndorse e;
            e.nBillID = in.bill.nBillID;
            e.endorsement.vchFrom = in.bill.vchHolderPubKey;
            e.endorsement.vchTo = ScV(endorsee.GetPubKey());
            e.endorsement.nAtHeight = (uint32_t)chainActive.Height();
            e.endorsement.vchSig = ScSign(holder, BillEndorseSigHash(in.bill.billID, e.endorsement.vchFrom,
                                                                     e.endorsement.vchTo, e.endorsement.nAtHeight,
                                                                     (uint32_t)nLinks));
            return MakeTransactionRef(SignedBillTx(BILL_OP_ENDORSE, e, {in.bill.outTitle},
                                                   {CTxOut(BILL_TITLE_VALUE, BillScriptForPubKey(e.endorsement.vchTo))},
                                                   [](BillEndorse&, const CTransaction&) {},
                                                   BaseLinkFee(nLinks) - SC_FEE));
        });
    }
    // RETIRE by the acceptor, paying the holder; CLAIM of the bond by the holder after the grace; RECOURSE: the drawer
    // pays the holder of a matured bill; TITLE_RELEASE of a retired bill's title coin. Each at the smallest record and
    // at the largest.
    for (const size_t nLinks : {(size_t)0, LINKS_MAX}) {
        BaseBillSeed seed;
        seed.nLinks = nLinks;
        seed.nBody = nLinks ? MAX_BILL_BODY_BYTES : 0;
        const std::string strRecord = strprintf("%u links, a body of %u bytes", nLinks, seed.nBody);
        fnAdd(BILL_OP_RETIRE, strRecord, seed, 0, [this, &acceptor](const BaseBillInst& in) {
            LOCK(cs_main);
            BillRetire r;
            r.nBillID = in.bill.nBillID;
            r.nRateNamed = 101000;
            r.vchAcceptorSig = ScDummySigs(1)[0];
            return MakeTransactionRef(SignedBillTx(BILL_OP_RETIRE, r, {in.bill.outEscrow},
                                                   {CTxOut(COIN / 2, BillScriptForPubKey(in.bill.vchHolderPubKey))},
                                                   [&](BillRetire& x, const CTransaction& tx) {
                x.vchAcceptorSig = ScSign(acceptor, BillRetireSigHash(tx, in.bill.billID, false));
            }, COIN / 2));
        });
        BaseBillSeed past = seed;
        past.nAhead = -1;
        fnAdd(BILL_OP_CLAIM, strRecord, past, 0, [this, &holder](const BaseBillInst& in) {
            LOCK(cs_main);
            BillClaim c;
            c.nBillID = in.bill.nBillID;
            c.vchHolderSig = ScDummySigs(1)[0];
            return MakeTransactionRef(SignedBillTx(BILL_OP_CLAIM, c, {in.bill.outEscrow},
                                                   {CTxOut(in.bill.amountEscrow, BillScriptForPubKey(in.bill.vchHolderPubKey))},
                                                   [&](BillClaim& x, const CTransaction& tx) {
                x.vchHolderSig = ScSign(holder, BillClaimSigHash(tx, in.bill.billID, false));
            }));
        });
        fnAdd(BILL_OP_RECOURSE, strRecord, past, 0, [this, &drawer](const BaseBillInst& in) {
            LOCK(cs_main);
            BillRecourse r;
            r.nBillID = in.bill.nBillID;
            r.vchPayerPubKey = in.bill.vchDrawerPubKey;
            r.vchPrevHolderPubKey = in.bill.vchHolderPubKey;
            r.nPrevStatus = (uint8_t)in.bill.status;
            r.amountPrevEscrow = in.bill.amountEscrow;
            r.nRateNamed = 101000;
            r.vchPayerSig = ScDummySigs(1)[0];
            return MakeTransactionRef(SignedBillTx(BILL_OP_RECOURSE, r, {},
                                                   {CTxOut(COIN / 2, BillScriptForPubKey(in.bill.vchHolderPubKey))},
                                                   [&](BillRecourse& x, const CTransaction& tx) {
                x.vchPayerSig = ScSign(drawer, BillRecourseSigHash(tx, in.bill.billID));
            }, COIN / 2));
        });
        BaseBillSeed retired = seed;
        retired.fRetired = true;
        fnAdd(BILL_OP_TITLE_RELEASE, strRecord, retired, 0, [this](const BaseBillInst& in) {
            LOCK(cs_main);
            BillTitleRelease r;
            r.nBillID = in.bill.nBillID;
            r.nHClaimHouseID = 0;
            return MakeTransactionRef(SignedBillTx(BILL_OP_TITLE_RELEASE, r, {in.bill.outTitle}, {},
                                                   [](BillTitleRelease&, const CTransaction&) {}));
        });
    }
    // TITLE_RELEASE of a title an HCLAIM left with its own house (that house's header read too), at the largest record
    {
        BaseBillSeed seed;
        seed.nLinks = LINKS_MAX;
        seed.nBody = MAX_BILL_BODY_BYTES;
        seed.nPartners = 1;
        seed.fRetired = true;
        seed.fHClaimed = true;
        fnAdd(BILL_OP_TITLE_RELEASE, strprintf("its HCLAIM house named, %u links, a body of %u bytes", LINKS_MAX,
                                               MAX_BILL_BODY_BYTES), seed, 0, [this](const BaseBillInst& in) {
            LOCK(cs_main);
            BillTitleRelease r;
            r.nBillID = in.bill.nBillID;
            r.nHClaimHouseID = in.h.nHouseID;
            return MakeTransactionRef(SignedBillTx(BILL_OP_TITLE_RELEASE, r, {in.bill.outTitle}, {},
                                                   [](BillTitleRelease&, const CTransaction&) {}));
        });
    }
    // DISCOUNT into its own house: the link and the seller's signatures, nApprovers approvers, nProofs reserve proofs;
    // onto a chain of nLinks
    struct DiscountShape {
        size_t nPartners, nLinks;
        bool fTokens;
    };
    for (const DiscountShape& d : {DiscountShape{1, 0, false}, DiscountShape{P, 0, false}, DiscountShape{P, 0, true},
                                   DiscountShape{1, BILL_ENDORSE_SOFT_CAP - 1, false},
                                   DiscountShape{1, LINKS_MAX - 1, false}}) {
        BaseBillSeed seed;
        seed.nLinks = d.nLinks;
        seed.nBody = d.nLinks ? MAX_BILL_BODY_BYTES : 0;
        seed.nPartners = d.nPartners;
        seed.nM = (uint32_t)d.nPartners;
        seed.fTokens = d.fTokens;
        const size_t nProofs = d.nPartners == 1 ? 1 : MAX_ATTEST_PROOFS;
        const size_t nLinks = d.nLinks;
        const bool fTokens = d.fTokens;
        fnAdd(BILL_OP_DISCOUNT, strprintf("%u approvers, %u reserve proofs%s, %u links before, a body of %u bytes",
                                          d.nPartners, nProofs, d.fTokens ? " (8 plain, 56 of the 8 till tokens)" : "",
                                          d.nLinks, seed.nBody),
              seed, BaseLinkFeeMax(d.nLinks), [this, nProofs, nLinks, fTokens, &holder, &mapKeys,
                                               &tokens](const BaseBillInst& in) {
            LOCK(cs_main);
            return BaseDiscountTx(*this, in.h, mapKeys.at(in.h.nHouseID), in.bill, holder, nProofs, nLinks,
                                  fTokens ? &tokens : nullptr);
        });
    }
    // The house-held bill ops, each at its own house holding the bill: HRETIRE by the acceptor, HCLAIM by the house
    // after the grace (its approvers: one, or the most its payload bound holds), HRETIRE_NOTES, and HRETIRE_ESCROW and
    // HCLAIM_ESCROW at a deferred house. Each at the smallest record and at the largest.
    const size_t T = ScFitApprovers(BillHClaim(), MAX_BILL_OP_PAYLOAD);
    for (const size_t nLinks : {(size_t)0, LINKS_MAX}) {
        BaseBillSeed seed;
        seed.nLinks = nLinks;
        seed.nBody = nLinks ? MAX_BILL_BODY_BYTES : 0;
        seed.nPartners = 1;
        seed.fHeld = true;
        const std::string strRecord = strprintf("%u links, a body of %u bytes", nLinks, seed.nBody);
        fnAdd(BILL_OP_HRETIRE, strRecord, seed, 0, [this, &acceptor](const BaseBillInst& in) {
            LOCK(cs_main);
            BillHRetire r;
            BaseHeldPrev(r, in);
            r.nRateNamed = 101000;
            r.vchAcceptorSig = ScDummySigs(1)[0];
            return MakeTransactionRef(SignedBillTx(BILL_OP_HRETIRE, r, {in.bill.outEscrow},
                                                   {CTxOut(COIN / 2, BillScriptForPubKey(in.bill.vchHolderPubKey))},
                                                   [&](BillHRetire& x, const CTransaction& tx) {
                x.vchAcceptorSig = ScSign(acceptor, BillRetireSigHash(tx, in.bill.billID, true));
            }, COIN / 2));
        });
        for (const size_t nApprovers : {(size_t)1, T}) {
            BaseBillSeed claim = seed;
            claim.nAhead = -1;
            claim.nPartners = nApprovers == 1 ? 1 : P;
            claim.nM = (uint32_t)nApprovers;
            fnAdd(BILL_OP_HCLAIM, strprintf("%u approvers, %s", nApprovers, strRecord), claim, 0,
                  [this, nApprovers, &mapKeys](const BaseBillInst& in) {
                LOCK(cs_main);
                const std::vector<CKey>& vKey = mapKeys.at(in.h.nHouseID);
                BillHClaim c;
                BaseHeldPrev(c, in);
                c.vApproverIndex = ScIndices(nApprovers);
                c.vApproverSig = ScDummySigs(nApprovers);
                const uint256 houseID = in.h.houseID;
                return MakeTransactionRef(SignedBillTx(BILL_OP_HCLAIM, c, {in.bill.outEscrow},
                                                       {CTxOut(in.bill.amountEscrow, BillScriptForPubKey(in.bill.vchHolderPubKey))},
                                                       [&](BillHClaim& x, const CTransaction& tx) {
                    x.vApproverSig = ScApprove(vKey, x.vApproverIndex, BillClaimSigHash(tx, in.bill.billID, true, houseID));
                }));
            });
        }
        fnAdd(BILL_OP_HRETIRE_NOTES, strRecord, seed, 0, [this, &acceptor](const BaseBillInst& in) {
            LOCK(cs_main);
            const COutPoint oNote = OwnedCoin(acceptor, NOTE_DUST_VALUE, [&](Coin& c) { c.SetNote(in.h.nHouseID, 1000, 0); });
            BillHRetireNotes n;
            BaseHeldPrev(n, in);
            n.nUnitsBurned = 1000;
            n.nPrevMintedUnits = in.h.nMintedUnits;
            n.nRateNamed = 101000;
            n.vchAcceptorSig = ScDummySigs(1)[0];
            return MakeTransactionRef(SignedBillTx(BILL_OP_HRETIRE_NOTES, n, {in.bill.outEscrow, oNote},
                                                   {CTxOut(in.bill.amountEscrow, BillScriptForPubKey(in.bill.vchHolderPubKey))},
                                                   [&](BillHRetireNotes& x, const CTransaction& tx) {
                x.vchAcceptorSig = ScSign(acceptor, BillHRetireNotesSigHash(tx, in.bill.billID));
            }));
        });
        BaseBillSeed deferred = seed;
        deferred.fDefer = true;
        fnAdd(BILL_OP_HRETIRE_ESCROW, strRecord, deferred, 0, [this, &acceptor](const BaseBillInst& in) {
            LOCK(cs_main);
            BillHRetireNotes n;
            BaseHeldPrev(n, in);
            n.nUnitsBurned = 0;
            n.nPrevMintedUnits = in.h.nMintedUnits;
            n.nRateNamed = 101000;
            n.vchAcceptorSig = ScDummySigs(1)[0];
            return MakeTransactionRef(SignedBillTx(BILL_OP_HRETIRE_ESCROW, n, {in.bill.outEscrow},
                                                   {CTxOut(COIN / 2, HouseEscrowScript(in.h.houseID))},
                                                   [&](BillHRetireNotes& x, const CTransaction& tx) {
                x.vchAcceptorSig = ScSign(acceptor, BillHRetireEscrowSigHash(tx, in.bill.billID));
            }, COIN / 2));
        });
        BaseBillSeed deferredPast = deferred;
        deferredPast.nAhead = -1;
        fnAdd(BILL_OP_HCLAIM_ESCROW, strRecord, deferredPast, 0, [this](const BaseBillInst& in) {
            LOCK(cs_main);
            BillHClaimEscrow c;
            BaseHeldPrev(c, in);
            return MakeTransactionRef(SignedBillTx(BILL_OP_HCLAIM_ESCROW, c, {in.bill.outEscrow},
                                                   {CTxOut(COIN / 2, HouseEscrowScript(in.h.houseID))},
                                                   [](BillHClaimEscrow&, const CTransaction&) {}, COIN / 2));
        });
    }
    for (const BaseShape& shape : vShape)
        sweep.Add(shape);
    sweep.Run();
}

// The credit issue ops outside the bill family: note MINT and deposit ORIGINATE, each at its own house (its 30-day
// window full), at the smallest payload (one approver, one reserve proof, one output) and the largest (64 approvers, 64
// reserve proofs, 100 outputs or receipts), and MINT with its proofs 8 plain coins and 56 coins of the 8 till tokens. Shape s seeds houses
// 600,000 + 10,000 s + k.
BOOST_AUTO_TEST_CASE(block_cost_base_sweep_credit_issue, *boost::unit_test::disabled())
{
    BaseSweep sweep(*this);
    sweep.Start();
    const size_t P = MAX_HOUSE_PARTNERS;
    const CKey holder = OwnedKey(4000, 1);
    const Bytes vchHolder = ScV(holder.GetPubKey());
    std::map<uint32_t, std::vector<CKey>> mapKeys;
    BaseTillTokens tokens;
    tokens.Seed(*this);
    uint32_t nShape = 0;
    std::vector<BaseShape> vShape;
    // Shape s's houses [k0, k1): nPartners partners, threshold nPartners, the 30-day window full, the till tokens
    // chartered if fTokens.
    auto fnHouses = [&](uint32_t s, size_t nPartners, bool fTokens, std::shared_ptr<std::vector<CHouse>> pv) {
        return [this, s, nPartners, fTokens, pv, &mapKeys, &tokens](size_t k0, size_t k1) {
            {
                LOCK(cs_main);
                if (pv->size() < k1)
                    pv->resize(k1);
                for (size_t k = k0; k < k1; k++) {
                    const uint32_t nID = 600000 + 10000 * s + (uint32_t)k;
                    (*pv)[k] = SeedHouse(nID, nPartners, (uint32_t)nPartners, mapKeys[nID]);
                    SeedRate(nID);
                    BaseRateDays(*this, nID);
                    if (fTokens)
                        tokens.Charter(*this, nID);
                }
            }
        };
    };
    struct MintShape {
        size_t nPartners;
        bool fTokens;
    };
    for (const MintShape& ms : {MintShape{1, false}, MintShape{P, false}, MintShape{P, true}}) {
        const size_t nPartners = ms.nPartners;
        const bool fTokens = ms.fTokens;
        const size_t nProofs = nPartners == 1 ? 1 : MAX_ATTEST_PROOFS;
        const size_t nOut = nPartners == 1 ? 1 : MAX_NOTE_OUTPUTS;
        {
            const uint32_t s = nShape++;
            auto pv = std::make_shared<std::vector<CHouse>>();
            vShape.push_back(BaseShape{TRANSACTION_NOTE_VERSION, NOTE_OP_MINT,
                strprintf("%u approvers, %u reserve proofs%s, %u outputs", nPartners, nProofs,
                          fTokens ? " (8 plain, 56 of the 8 till tokens)" : "", nOut), fnHouses(s, nPartners, fTokens, pv),
                [this, pv, nProofs, nOut, fTokens, vchHolder, &mapKeys, &tokens](size_t k) {
                    LOCK(cs_main);
                    const CHouse& h = (*pv)[k];
                    const std::vector<CKey>& vKey = mapKeys.at(h.nHouseID);
                    NoteMint m;
                    m.nHouseID = h.nHouseID;
                    m.vUnits.assign(nOut, 1000);
                    m.nAsOfHeight = (uint32_t)chainActive.Height() - 1;
                    CAmount amountTill = 0;
                    m.vReserveProofs = fTokens ? tokens.Proofs(*this, h.nHouseID, nProofs, h.houseID, m.nAsOfHeight)
                                               : ReserveProofs(h.nHouseID, nProofs, h.houseID, m.nAsOfHeight, amountTill);
                    m.vApproverIndex = ScIndices(vKey.size());
                    m.vApproverSig = ScDummySigs(vKey.size());
                    const uint256 houseID = h.houseID;
                    return MakeTransactionRef(SignedOpTx(TRANSACTION_NOTE_VERSION, NOTE_OP_MINT, m, {},
                        std::vector<CTxOut>(nOut, CTxOut(NOTE_DUST_VALUE, NoteScriptForPubKey(vchHolder))),
                        [&](NoteMint& x, const CTransaction& tx) {
                            x.vApproverSig = ScApprove(vKey, x.vApproverIndex, NoteMintSigHash(tx, houseID));
                        }, (CAmount)nOut * NOTE_DUST_VALUE));
                }, 0});
        }
        if (!fTokens) {
            const uint32_t s = nShape++;
            auto pv = std::make_shared<std::vector<CHouse>>();
            const size_t nReceipts = nPartners == 1 ? 1 : MAX_DEPOSIT_OUTPUTS;
            vShape.push_back(BaseShape{TRANSACTION_DEPOSIT_VERSION, DEPOSIT_OP_ORIGINATE,
                strprintf("%u approvers, %u receipts (each its own maturity)", nPartners, nReceipts),
                fnHouses(s, nPartners, false, pv),
                [this, pv, nReceipts, vchHolder, &mapKeys](size_t k) {
                    LOCK(cs_main);
                    const CHouse& h = (*pv)[k];
                    const std::vector<CKey>& vKey = mapKeys.at(h.nHouseID);
                    DepositOriginate o;
                    o.nHouseID = h.nHouseID;
                    o.vPrincipal.assign(nReceipts, 1000);
                    o.vRateBps.assign(nReceipts, 500);
                    for (size_t i = 0; i < nReceipts; i++)
                        o.vMaturityHeight.push_back((uint32_t)chainActive.Height() + 100 + (uint32_t)i);
                    o.vApproverIndex = ScIndices(vKey.size());
                    o.vApproverSig = ScDummySigs(vKey.size());
                    const uint256 houseID = h.houseID;
                    return MakeTransactionRef(SignedOpTx(TRANSACTION_DEPOSIT_VERSION, DEPOSIT_OP_ORIGINATE, o, {},
                        std::vector<CTxOut>(nReceipts, CTxOut(DEPOSIT_DUST_VALUE, DepositScriptForPubKey(vchHolder))),
                        [&](DepositOriginate& x, const CTransaction& tx) {
                            x.vApproverSig = ScApprove(vKey, x.vApproverIndex, DepositOriginateSigHash(tx, houseID));
                        }, (CAmount)nReceipts * DEPOSIT_DUST_VALUE));
                }, 0});
        }
    }
    for (const BaseShape& shape : vShape)
        sweep.Add(shape);
    sweep.Run();
}

// The capital walk at its largest (CapitalCapUnits: each tranche of the house's escrow, and the clock at each distinct
// height a tranche starts): DISCOUNT, MINT and ORIGINATE each at a house of 64 partners, each partner's pledge in 64
// coins and 64 tranches, every tranche starting at its own height and no two of the block's houses sharing one (one
// approver, one reserve proof: the walk alone grows). Two such houses a block (8,192 heights), six blocks. Then one
// clock record's cold read, over 8,192 heights. Houses 700,000 + 100 s + k; bills 1,900,000 + k.
BOOST_AUTO_TEST_CASE(block_cost_base_sweep_capital_walk, *boost::unit_test::disabled())
{
    BaseSweep sweep(*this);
    const size_t P = MAX_HOUSE_PARTNERS, PLEDGES = MAX_HOUSE_PLEDGE_OUTPOINTS, N = 2;
    const CKey drawer = OwnedKey(3000, 1), acceptor = OwnedKey(3000, 2), holder = OwnedKey(3000, 3);
    const Bytes vchHolder = ScV(holder.GetPubKey());
    int h0 = 0;
    {
        LOCK(cs_main);
        h0 = chainActive.Height();
    }
    const int64_t tMine0 = GetTimeMicros();
    MineEmpty((int)(N * P * PLEDGES) + 2);
    BOOST_TEST_MESSAGE(strprintf("block cost base: %u blocks mined in %d ms", N * P * PLEDGES + 2,
                                 (GetTimeMicros() - tMine0) / 1000));
    sweep.Start();   // the ledger reference's entries at the clock now
    uint32_t nRef = 0;
    {
        LOCK(cs_main);
        std::vector<CKey> vRefKey;
        nRef = SeedHouse(699999, 1, 1, vRefKey).nHouseID;
        SeedRate(nRef);
    }
    std::map<uint32_t, std::vector<CKey>> mapKeys;
    // Shape s's house k: 64 partners (threshold 1), each partner's pledge 64 coins of HOUSE_MIN_PLEDGE in 64 tranches,
    // tranche j of partner i starting at h0 + 1 + 4,096 (k mod 2) + 64 i + j: a block's two houses share no height (the
    // clock memo lives for one block).
    auto fnSeed = [&](uint32_t s, std::shared_ptr<std::vector<CHouse>> pv) {
        return [this, s, pv, h0, P, PLEDGES, N, &mapKeys](size_t k0, size_t k1) {
            {
                LOCK(cs_main);
                if (pv->size() < k1)
                    pv->resize(k1);
                for (size_t k = k0; k < k1; k++) {
                    const uint32_t nID = 700000 + 100 * s + (uint32_t)k;
                    CHouse h = SeedHouse(nID, P, 1, mapKeys[nID]);
                    auto& vTranche = h.vEscrowTranche.Edit();
                    vTranche.clear();
                    for (uint32_t i = 0; i < P; i++) {
                        HousePartner& partner = h.vPartner.Edit(i);
                        partner.vOutPledge.clear();
                        for (uint32_t j = 0; j < PLEDGES; j++) {
                            partner.vOutPledge.push_back(Escrow(nID, h.houseID, HOUSE_MIN_PLEDGE));
                            vTranche.emplace_back(i, HOUSE_MIN_PLEDGE,
                                                  (uint32_t)(h0 + 1 + 4096 * (int)(k % N) + 64 * (int)i + (int)j));
                        }
                        std::sort(partner.vOutPledge.begin(), partner.vOutPledge.end());
                        partner.amountPledge = (CAmount)PLEDGES * HOUSE_MIN_PLEDGE;
                    }
                    WriteHouse(h);
                    BOOST_REQUIRE(phousetree->GetHouse(nID, (*pv)[k]));
                    BOOST_REQUIRE_EQUAL((*pv)[k].vEscrowTranche.size(), P * PLEDGES);
                    SeedRate(nID);
                    BaseRateDays(*this, nID);
                }
            }
        };
    };
    std::vector<BaseShape> vShape;
    {
        auto pv = std::make_shared<std::vector<CHouse>>();
        auto pvBill = std::make_shared<std::vector<CBill>>();
        auto fnHouses = fnSeed(0, pv);
        vShape.push_back(BaseShape{TRANSACTION_BILL_VERSION, BILL_OP_DISCOUNT,
            "64 partners' 4,096 tranches at distinct heights, 1 approver, 1 reserve proof",
            [this, fnHouses, pvBill, nRef, &drawer, &acceptor, &holder](size_t k0, size_t k1) {
                {
                    LOCK(cs_main);
                    if (pvBill->size() < k1)
                        pvBill->resize(k1);
                    for (size_t k = k0; k < k1; k++)
                        (*pvBill)[k] = SeedBill(1900000 + (uint32_t)k, drawer, acceptor, holder, nRef, 100);
                }
                fnHouses(k0, k1);
            },
            [this, pv, pvBill, &holder, &mapKeys](size_t k) {
                LOCK(cs_main);
                const CHouse& h = (*pv)[k];
                return BaseDiscountTx(*this, h, std::vector<CKey>{mapKeys.at(h.nHouseID)[0]}, (*pvBill)[k], holder, 1, 0,
                                      nullptr);
            }, N});
    }
    {
        auto pv = std::make_shared<std::vector<CHouse>>();
        vShape.push_back(BaseShape{TRANSACTION_NOTE_VERSION, NOTE_OP_MINT,
            "64 partners' 4,096 tranches at distinct heights, 1 approver, 1 reserve proof, 1 output", fnSeed(1, pv),
            [this, pv, vchHolder, &mapKeys](size_t k) {
                LOCK(cs_main);
                const CHouse& h = (*pv)[k];
                const std::vector<CKey>& vKey = mapKeys.at(h.nHouseID);
                NoteMint m;
                m.nHouseID = h.nHouseID;
                m.vUnits = {1000};
                m.nAsOfHeight = (uint32_t)chainActive.Height() - 1;
                CAmount amountTill = 0;
                m.vReserveProofs = ReserveProofs(h.nHouseID, 1, h.houseID, m.nAsOfHeight, amountTill);
                m.vApproverIndex = ScIndices(1);
                m.vApproverSig = ScDummySigs(1);
                const uint256 houseID = h.houseID;
                return MakeTransactionRef(SignedOpTx(TRANSACTION_NOTE_VERSION, NOTE_OP_MINT, m, {},
                    {CTxOut(NOTE_DUST_VALUE, NoteScriptForPubKey(vchHolder))},
                    [&](NoteMint& x, const CTransaction& tx) {
                        x.vApproverSig = ScApprove(vKey, x.vApproverIndex, NoteMintSigHash(tx, houseID));
                    }));
            }, N});
    }
    {
        auto pv = std::make_shared<std::vector<CHouse>>();
        vShape.push_back(BaseShape{TRANSACTION_DEPOSIT_VERSION, DEPOSIT_OP_ORIGINATE,
            "64 partners' 4,096 tranches at distinct heights, 1 approver, 1 receipt", fnSeed(2, pv),
            [this, pv, vchHolder, &mapKeys](size_t k) {
                LOCK(cs_main);
                const CHouse& h = (*pv)[k];
                const std::vector<CKey>& vKey = mapKeys.at(h.nHouseID);
                DepositOriginate o;
                o.nHouseID = h.nHouseID;
                o.vPrincipal = {1000};
                o.vRateBps = {500};
                o.vMaturityHeight = {(uint32_t)chainActive.Height() + 100};
                o.vApproverIndex = ScIndices(1);
                o.vApproverSig = ScDummySigs(1);
                const uint256 houseID = h.houseID;
                return MakeTransactionRef(SignedOpTx(TRANSACTION_DEPOSIT_VERSION, DEPOSIT_OP_ORIGINATE, o, {},
                    {CTxOut(DEPOSIT_DUST_VALUE, DepositScriptForPubKey(vchHolder))},
                    [&](DepositOriginate& x, const CTransaction& tx) {
                        x.vApproverSig = ScApprove(vKey, x.vApproverIndex, DepositOriginateSigHash(tx, houseID));
                    }));
            }, N});
    }
    for (const BaseShape& shape : vShape)
        sweep.Add(shape);
    sweep.Run();
    // One clock record's cold read: the clock at each of the 8,192 heights, read once each through one view with no memo,
    // after the side DB is compacted.
    {
        LOCK(cs_main);
        psidedbroot->CompactRange(std::vector<unsigned char>(), std::vector<unsigned char>(252, 0xff));
        CUnitsView units(punitsdb.get());
        ReadViewScope scope(&units);   // one view, as a block's
        const uint64_t nReads0 = ClockRecordReadsForTest();
        const int64_t t0 = GetTimeMicros();
        int64_t nSum = 0;
        for (int i = 1; i <= (int)(N * P * PLEDGES); i++)
            nSum += ClockAtHeight(h0 + i).ValueOr(0);
        const int64_t t = GetTimeMicros() - t0;
        const uint64_t nReads = ClockRecordReadsForTest() - nReads0;
        BOOST_TEST_MESSAGE(strprintf("block cost base: clock reads | %u heights, %u record reads, %d us: %.3f us a read "
                                     "(sum %d)", N * P * PLEDGES, nReads, t, nReads ? (double)t / nReads : 0.0, nSum));
    }
    // The walk alone, each house's cold: the three shapes' houses read (their records outside the timing), the side DB
    // compacted, then the capital walk timed in a fresh memo scope through one view, as an op's in a block. Against the
    // same run's ledger us a unit, base_sweep.py prices a tranche from it.
    {
        int64_t tWalk = 0;
        uint64_t nWalks = 0, nTranches = 0, nReads = 0, nSum = 0;
        for (uint32_t s = 0; s < 3; s++) {
            for (uint32_t k = 0; k < 6 * N; k++) {
                LOCK(cs_main);
                CHouse house;
                phousetree->ClearHouseCache();
                if (!phousetree->GetHouse(700000 + 100 * s + k, house))
                    continue;
                psidedbroot->CompactRange(std::vector<unsigned char>(), std::vector<unsigned char>(252, 0xff));
                CUnitsView units(punitsdb.get());
                ReadViewScope scope(&units);
                OpMemoScope memo;
                const uint64_t nReads0 = ClockRecordReadsForTest();
                const int64_t t0 = GetTimeMicros();
                nSum += CapitalCapUnits(house, chainActive.Height() + 1);
                tWalk += GetTimeMicros() - t0;
                nReads += ClockRecordReadsForTest() - nReads0;
                nWalks++;
                nTranches += house.vEscrowTranche.size();
            }
        }
        BOOST_REQUIRE(nWalks > 0 && nTranches > 0);
        BOOST_TEST_MESSAGE(strprintf("block cost tranche: capital walk | %u walks, %u tranches, %u clock record reads, %d "
                                     "us | %.1f us a walk, %.4f us a tranche (sum %u)", nWalks, nTranches, nReads, tWalk,
                                     (double)tWalk / nWalks, (double)tWalk / nTranches, nSum));
    }
}

// The walk units a tranche (the capital read's walk over its house's escrow tranches; the sweep's price, ceil(1.15 x the
// second-highest of 20 runs' units a tranche)) sit on exactly the rows whose checks read their house's counted capital:
// those whose cap inputs the regtest log writes (APPLY_CAPS_LOG). Every other row and the defaults have none.
static const unsigned TRANCHE_WALK_UNITS = 3;
BOOST_AUTO_TEST_CASE(block_cost_tranche_column)
{
    unsigned nSet = 0;
    for (const OpFamilyRule& fam : GetOpFamilies()) {
        for (unsigned i = 0; i < fam.nRows; i++) {
            const OpRule& r = fam.pRows[i];
            const unsigned nWant = (r.apply & APPLY_CAPS_LOG) ? TRANCHE_WALK_UNITS : 0;
            BOOST_CHECK_MESSAGE(r.nTrancheWalkUnits == nWant, fam.pszName << " " << r.pszName << ": "
                                << (unsigned)r.nTrancheWalkUnits << " a tranche, want " << nWant);
            if (r.nTrancheWalkUnits != 0)
                nSet++;
        }
        BOOST_CHECK(fam.pDefault->nTrancheWalkUnits == 0);
    }
    BOOST_CHECK_EQUAL(nSet, 5U);   // bill DISCOUNT, house EXIT and RECLAIM, note MINT, deposit ORIGINATE
}

// The meter charges an op the walk units a tranche of its row for each escrow tranche of its slot's house as the block
// found it, and an op whose row has none nothing for them: its units at T tranches, less its units at none, less what
// the house's partner record (which holds the tranches) adds to its read and its rewrite where the op is charged those,
// is T x its row's column.
BOOST_AUTO_TEST_CASE(block_cost_tranche_units)
{
    const uint32_t nHouseID = 7;
    struct Case { int nVersion; uint8_t nOp; size_t nHouseAt; unsigned nWant; };
    const Case vCase[] = {
        {TRANSACTION_NOTE_VERSION, NOTE_OP_MINT, 0, TRANCHE_WALK_UNITS},
        {TRANSACTION_DEPOSIT_VERSION, DEPOSIT_OP_ORIGINATE, 0, TRANCHE_WALK_UNITS},
        {TRANSACTION_BILL_VERSION, BILL_OP_DISCOUNT, 4, TRANCHE_WALK_UNITS},   // the bill, then its house
        {TRANSACTION_HOUSE_VERSION, HOUSE_OP_EXIT, 0, TRANCHE_WALK_UNITS},
        {TRANSACTION_HOUSE_VERSION, HOUSE_OP_ATTEST, 0, 0},
        {TRANSACTION_HOUSE_VERSION, HOUSE_OP_TOPUP, 0, 0},
    };
    for (const Case& c : vCase) {
        CMutableTransaction mtx;
        mtx.nVersion = c.nVersion;
        std::vector<unsigned char> vchPayload(16, 0);
        WriteLE32(vchPayload.data(), 1);
        WriteLE32(vchPayload.data() + c.nHouseAt, nHouseID);
        if (c.nVersion == TRANSACTION_NOTE_VERSION) {
            mtx.nNoteOp = c.nOp;
            mtx.vchNotePayload = vchPayload;
        } else if (c.nVersion == TRANSACTION_DEPOSIT_VERSION) {
            mtx.nDepositOp = c.nOp;
            mtx.vchDepositPayload = vchPayload;
        } else if (c.nVersion == TRANSACTION_BILL_VERSION) {
            mtx.nBillOp = c.nOp;
            mtx.vchBillPayload = vchPayload;
        } else {
            mtx.nHouseOp = c.nOp;
            mtx.vchHousePayload = vchPayload;
        }
        const CTransaction tx(mtx);
        BOOST_REQUIRE_EQUAL((unsigned)GetOpRule(tx).nTrancheWalkUnits, c.nWant);
        bool fSnapshot = false;
        const std::vector<uint32_t> vNamed = HousesNamedByTx(tx);
        const bool fRead = std::count(vNamed.begin(), vNamed.end(), nHouseID) || PartnersReadByTx(tx) == nHouseID;
        const bool fWrite = PartnersRewrittenByTx(tx, fSnapshot) == nHouseID && !fSnapshot;
        uint64_t nNone = 0;
        uint64_t nRecordNone = 0;
        for (const unsigned nTranches : {0U, 1U, 63U, 64U, 65U, 4096U}) {
            CHouse house;
            house.nHouseID = nHouseID;
            for (unsigned t = 0; t < nTranches; t++)
                house.vEscrowTranche.Edit().emplace_back(t % 64, COIN, 1000 + t);
            const BlockWalkMeter meter(2000,
                [&](uint32_t nID, CHouse& h) { if (nID != nHouseID) return false; h = house; return true; },
                [](uint32_t) { return (uint64_t)0; }, [](uint32_t, CBill&) { return false; }, true);
            BlockWalkMeter::Pending pending;
            const uint64_t n = meter.Units(tx, pending);
            const uint64_t nRecord = (fRead ? HousePartnersReadUnits(&house) : 0) +
                                     (fWrite ? HousePartnersWriteUnits(&house) : 0);
            if (nTranches == 0) {
                nNone = n;
                nRecordNone = nRecord;
                continue;
            }
            BOOST_CHECK_MESSAGE(n - nNone - (nRecord - nRecordNone) == (uint64_t)c.nWant * nTranches,
                                GetOpRule(tx).pszName << " at " << nTranches << " tranches: " << n << " units, "
                                << nNone << " at none, record " << nRecord << " / " << nRecordNone);
        }
    }
}

// The walk units a KiB: no row that isn't live carries them, nor any family's default row; and an op's charge is its
// row's column for each KiB of the tx's weight / 4, rounded up once: 0 for a row without them, K at exactly one KiB,
// K + 1 one weight unit past it (K = 1), and the same at the largest weights.
BOOST_AUTO_TEST_CASE(block_cost_kib_units)
{
    for (const OpFamilyRule& fam : GetOpFamilies()) {
        for (unsigned i = 0; i < fam.nRows; i++) {
            const OpRule& r = fam.pRows[i];
            if (r.status != OpStatus::LIVE)
                BOOST_CHECK_MESSAGE(r.nKiBWalkUnits == 0, fam.pszName << " " << r.pszName << ": not live, "
                                    << r.nKiBWalkUnits << " a KiB");
        }
        BOOST_CHECK(fam.pDefault->nKiBWalkUnits == 0);
    }
    // A tx of a given weight: OP_RETURN outputs padded to it (a weight unit is a non-witness byte x 4)
    auto TxOfWeight = [](size_t nWeight) {
        CMutableTransaction mtx;
        mtx.nVersion = TRANSACTION_NOTE_VERSION;
        mtx.vin.resize(1);
        mtx.vout.resize(1);
        mtx.vout[0].scriptPubKey = CScript() << OP_RETURN;
        const size_t nBase = (size_t)GetTransactionWeight(CTransaction(mtx));
        BOOST_REQUIRE(nWeight >= nBase + 4 * 3 && nWeight % 4 == 0);
        // Each byte added to the script adds 4; the script's length prefix grows from 1 to 3 bytes past 252
        size_t nAdd = (nWeight - nBase) / 4;
        mtx.vout[0].scriptPubKey = CScript() << OP_RETURN;
        while (true) {
            CScript script;
            script.resize(1 + nAdd);
            script[0] = OP_RETURN;
            mtx.vout[0].scriptPubKey = script;
            const size_t n = (size_t)GetTransactionWeight(CTransaction(mtx));
            if (n == nWeight)
                return CTransaction(mtx);
            BOOST_REQUIRE(n > nWeight && nAdd > 0);
            nAdd -= (n - nWeight) / 4;
        }
    };
    OpRule rule = GetOpRule(TRANSACTION_NOTE_VERSION, NOTE_OP_TRANSFER);
    const CTransaction tx4096 = TxOfWeight(4096), tx4100 = TxOfWeight(4100), txBig = TxOfWeight(400000);
    rule.nKiBWalkUnits = 0;
    BOOST_CHECK_EQUAL(TxKiBWalkUnits(rule, tx4096), 0U);
    rule.nKiBWalkUnits = 1;
    BOOST_CHECK_EQUAL(TxKiBWalkUnits(rule, tx4096), 1U);
    BOOST_CHECK_EQUAL(TxKiBWalkUnits(rule, tx4100), 2U);
    rule.nKiBWalkUnits = 153;
    BOOST_CHECK_EQUAL(TxKiBWalkUnits(rule, tx4096), 153U);
    BOOST_CHECK_EQUAL(TxKiBWalkUnits(rule, tx4100), 154U);   // ceil(153 x 4100 / 4096)
    BOOST_CHECK_EQUAL(TxKiBWalkUnits(rule, txBig), (153U * 400000 + 4095) / 4096);
    rule.nKiBWalkUnits = 65535;
    BOOST_CHECK_EQUAL(TxKiBWalkUnits(rule, txBig), (65535ULL * 400000 + 4095) / 4096);
    // The meter adds the table's own column (here each live row's, whatever it is) on top of the rest
    for (const OpFamilyRule& fam : GetOpFamilies())
        for (unsigned i = 0; i < fam.nRows; i++)
            if (fam.pRows[i].status == OpStatus::LIVE && fam.pRows[i].nKiBWalkUnits != 0)
                BOOST_TEST_MESSAGE("block cost: " << fam.pszName << " " << fam.pRows[i].pszName << ": "
                                   << fam.pRows[i].nKiBWalkUnits << " walk units a KiB");
}

// The base column at the template's edge (security 4): more MINTs than the walk budget holds, each at its own house (one
// approver, one reserve proof, one output), pooled. MINT carries the highest base of the live ops. The template, metered
// by BlockWalkMeter as ConnectBlock meters it, takes them up to the walk budget: its walk units within
// MAX_BLOCK_WALK_UNITS and one more MINT's past it, the weight far from full; and its block connects. The next template
// takes the rest, and nothing is left in the pool.
BOOST_AUTO_TEST_CASE(block_cost_base_template_edge)
{
    const CKey holder = OwnedKey(3000, 4);
    const Bytes vchHolder = ScV(holder.GetPubKey());
    uint16_t nTop = 0;
    for (const OpFamilyRule& fam : GetOpFamilies())
        for (unsigned i = 0; i < fam.nRows; i++)
            nTop = std::max(nTop, fam.pRows[i].nBaseWalkUnits);
    BOOST_REQUIRE_EQUAL(GetOpRule(TRANSACTION_NOTE_VERSION, NOTE_OP_MINT).nBaseWalkUnits, nTop);
    std::vector<CHouse> vHouse;
    std::map<uint32_t, std::vector<CKey>> mapKeys;
    auto fnSeed = [&](size_t k0, size_t k1) {
        LOCK(cs_main);
        for (size_t k = k0; k < k1; k++) {
            const uint32_t nID = 800000 + (uint32_t)k;
            vHouse.push_back(SeedHouse(nID, 1, 1, mapKeys[nID]));
            SeedRate(nID);
        }
    };
    auto fnTx = [&](size_t k) {
        LOCK(cs_main);
        const CHouse& h = vHouse[k];
        const std::vector<CKey>& vKey = mapKeys.at(h.nHouseID);
        NoteMint m;
        m.nHouseID = h.nHouseID;
        m.vUnits.assign(1, 1000);
        m.nAsOfHeight = (uint32_t)chainActive.Height() - 1;
        CAmount amountTill = 0;
        m.vReserveProofs = ReserveProofs(h.nHouseID, 1, h.houseID, m.nAsOfHeight, amountTill);
        m.vApproverIndex = ScIndices(vKey.size());
        m.vApproverSig = ScDummySigs(vKey.size());
        const uint256 houseID = h.houseID;
        return MakeTransactionRef(SignedOpTx(TRANSACTION_NOTE_VERSION, NOTE_OP_MINT, m, {},
            std::vector<CTxOut>(1, CTxOut(NOTE_DUST_VALUE, NoteScriptForPubKey(vchHolder))),
            [&](NoteMint& x, const CTransaction& tx) {
                x.vApproverSig = ScApprove(vKey, x.vApproverIndex, NoteMintSigHash(tx, houseID));
            }, NOTE_DUST_VALUE));
    };
    fnSeed(0, 1);
    MineEmpty(1);   // the rate in effect
    const CTransactionRef txProbe = fnTx(0);
    const uint64_t nOne = BaseBlockUnits({txProbe});
    const size_t nFit = MAX_BLOCK_WALK_UNITS / nOne;
    BOOST_REQUIRE_MESSAGE(nFit * GetTransactionWeight(*txProbe) < MAX_BLOCK_WEIGHT / 2,
                          strprintf("a MINT's %u walk units: the weight would bind first", nOne));
    fnSeed(1, nFit + 10);
    MineEmpty(1);
    std::vector<CTransactionRef> vtx;
    for (size_t k = 0; k < nFit + 10; k++)
        vtx.push_back(fnTx(k));
    for (const CTransactionRef& tx : vtx) {
        LOCK(cs_main);
        CValidationState state;
        BOOST_REQUIRE_MESSAGE(AcceptToMemoryPool(mempool, state, tx, nullptr, nullptr, true /* bypass_limits */, 0),
                              "a MINT wasn't pooled: " + FormatStateMessage(state));
    }
    CBlock block;
    std::string strError;
    BOOST_REQUIRE_MESSAGE(BlockAssembler(Params()).GenerateBMMBlock(block, strError, nullptr,
        std::vector<CMutableTransaction>(), uint256(), CScript() << OP_TRUE), strError);
    std::vector<CTransactionRef> vtxIn(block.vtx.begin() + 1, block.vtx.end());
    const uint64_t nUnits = BaseBlockUnits(vtxIn);
    BOOST_TEST_MESSAGE(strprintf("block cost base: the template's edge: %u MINTs of %u walk units (base %u), %u walk "
                                 "units, weight %u", vtxIn.size(), nOne, nTop, nUnits, GetBlockWeight(block)));
    BOOST_CHECK_EQUAL(vtxIn.size(), nFit);
    BOOST_CHECK(nUnits <= MAX_BLOCK_WALK_UNITS);
    BOOST_CHECK(nUnits + nOne > MAX_BLOCK_WALK_UNITS);
    BOOST_CHECK(GetBlockWeight(block) < MAX_BLOCK_WEIGHT / 2);
    {
        LOCK(cs_main);
        block.nTime = chainActive.Tip()->GetMedianTimePast() + 1;   // an old tip: a recent one latches IBD off
        block.hashMerkleRoot = BlockMerkleRoot(block);
    }
    sidechain_test::ProcessBlockWithoutMainchain(std::make_shared<const CBlock>(block));
    {
        LOCK(cs_main);
        BOOST_CHECK_MESSAGE(chainActive.Tip()->GetBlockHash() == block.GetHash(), "the template's block didn't connect");
        BOOST_CHECK_EQUAL(mempool.size(), 10U);
    }
    // The next template takes the rest and connects; nothing is left in the pool.
    CBlock blockNext;
    BOOST_REQUIRE_MESSAGE(BlockAssembler(Params()).GenerateBMMBlock(blockNext, strError, nullptr,
        std::vector<CMutableTransaction>(), uint256(), CScript() << OP_TRUE), strError);
    BOOST_CHECK_EQUAL(blockNext.vtx.size(), 11U);
    {
        LOCK(cs_main);
        blockNext.nTime = chainActive.Tip()->GetMedianTimePast() + 1;
        blockNext.hashMerkleRoot = BlockMerkleRoot(blockNext);
    }
    sidechain_test::ProcessBlockWithoutMainchain(std::make_shared<const CBlock>(blockNext));
    LOCK(cs_main);
    BOOST_CHECK_MESSAGE(chainActive.Tip()->GetBlockHash() == blockNext.GetHash(), "the next template didn't connect");
    BOOST_CHECK_EQUAL(mempool.size(), 0U);
}

// ---------------------------------------------------------------------------------------------------------------------
// The base sweep's shapes outside bills, note MINT and deposit ORIGINATE: one case a family. Each instance sits at its
// own records: houses 3,000,000 + 10,000 s + k for shape s (a pool's id is its house's), tokens and keys from ScKey(5000
// + s, ...). Each op at its smallest shape and at its largest payload or state.
// ---------------------------------------------------------------------------------------------------------------------
namespace {

/** A seeded house: nPartners partners (threshold nM), each pledging in nPledges coins of HOUSE_MIN_PLEDGE with a tranche
 *  for each from height 1 (partner 0 in nPledgesFirst, when set), nChange and nReserve coins on the CHANGE and RESERVE
 *  lists, nFlags among its flags. */
/** The house case's memory: every shape's houses are seeded before its first block, and each escrow coin seeded costs
 *  ~0.5 KB resident (its coin and its place in the house record or list). At six blocks a shape the case's peak passed
 *  8 GB, past the 7.7 GB of the shared machines the sweep runs on; these caps keep it under 5 GB. The one-approver
 *  shapes at a 64-partner house (the bases at the largest state with the smallest payload): at most
 *  BH_ONE_APPROVER_MAX instances a block (uncapped, ~2,000-3,200 houses a shape) and BH_ONE_APPROVER_BLOCKS blocks.
 *  The shapes whose houses hold thousands of escrow coins (4,096 pledges, or a list of 4,096): BH_HEAVY_BLOCKS full
 *  blocks (the note case's TOKEN_KEYSET and CLAIM_REGISTER at 64 partners of 64 coins too). */
static const size_t BH_ONE_APPROVER_MAX = 200, BH_ONE_APPROVER_BLOCKS = 2, BH_HEAVY_BLOCKS = 2;

struct BhSeed {
    size_t nPartners = 1;
    uint32_t nM = 1;
    size_t nPledges = 1;
    size_t nPledgesFirst = 0;   // 0: nPledges
    size_t nChange = 0;
    size_t nReserve = 0;
    uint8_t nFlags = 0;
    bool fMaxState = false;   // BhMaxState: the shared reads at their largest
};

/** 64 partners, each pledging in 64 coins: 4,096 tranches, the partner record at its largest without merged parts;
 *  the shared reads at their largest (BhMaxState). */
BhSeed BhLargest(uint32_t nM)
{
    BhSeed s;
    s.nPartners = MAX_HOUSE_PARTNERS;
    s.nM = nM;
    s.nPledges = MAX_HOUSE_PLEDGE_OUTPOINTS;
    s.fMaxState = true;
    return s;
}

/** House h's records at the largest state every op's fixed reads see: a header holding MAX_CHARTER_TOKENS attested
 *  tokens (the attestation SeedHouse made, so fresh) that exist, each counted at 0 so no figure an op checks changes;
 *  a charter of MAX_CHARTER_TOKENS entries (the first 7 tokens as native entries, then a chain-1 token as
 *  ScSetup::SeedCharter's) unless the house has one; both rate series posted; and the 31 day records of each series'
 *  30-day window, at the posted rate. cs_main held; h is written and read back. */
void BhMaxState(ScSetup& f, CHouse& h)
{
    const uint32_t nID = h.nHouseID;
    std::vector<uint256> vToken;
    for (uint32_t t = 0; t < MAX_CHARTER_TOKENS; t++)
        vToken.push_back(f.SeedToken(200000000 + 8 * (nID - 3000000) + t,
                                     t % 2 ? ISSUED_KIND_USD_CENTS : ISSUED_KIND_GOLD_MG, ScKey(nID, 700 + t), nullptr,
                                     1000000));
    const Consensus::GramParams& gp = Params().GetConsensus().GramAt(chainActive.Height() + 1);
    const CChainClock clock = f.TipClock();
    f.PutUnits([&](CUnitsView& v) {
        if (!v.Have(HouseCharterKey(nID))) {
            CHouseCharter charter;
            for (size_t t = 0; t + 1 < vToken.size(); t++) {
                CCharterToken tok;
                tok.nChainID = CHARTER_CHAIN_NATIVE;
                tok.vchContract = Bytes(vToken[t].begin(), vToken[t].end());
                tok.nGramsNum = 1;
                tok.nGramsDen = 1;
                tok.nAddedTime = 1;
                charter.vToken.push_back(tok);
            }
            CCharterToken tok;
            tok.nChainID = 1;
            tok.vchContract = Bytes(20, 0x44);
            tok.nDecimals = 18;
            tok.nGramsNum = 1;
            tok.nGramsDen = 1;
            tok.nAddedTime = 1;
            charter.vToken.push_back(tok);
            v.Put(HouseCharterKey(nID), charter);
        }
        if (!v.Have(HouseRateKey(nID, RATE_SERIES_USD))) {
            std::string strReject;
            BOOST_REQUIRE_MESSAGE(ApplyHouseRatePost(v, nID, 100000, 101000, (uint32_t)chainActive.Height(),
                                                     clock.nMonoTime, gp, strReject, -1, RATE_SERIES_USD),
                                  "setup: USD rate post refused: " + strReject);
        }
        const uint32_t nToday = RateDayOf(clock.nMonoTime);
        for (const uint8_t nSeries : {RATE_SERIES_ECX, RATE_SERIES_USD}) {
            for (uint32_t d = nToday >= 30 ? nToday - 30 : 0; d <= nToday; d++) {
                CRateDay day;
                day.nMaxBid = 100000;
                day.nMaxAsk = 101000;
                v.Put(RateDayKey(nID, d, nSeries), day);
            }
        }
    });
    h.vAttestTokens.clear();
    for (const uint256& token : vToken)
        h.vAttestTokens.emplace_back(token, 0);
    f.WriteHouse(h);
    BOOST_REQUIRE(phousetree->GetHouse(nID, h));
}

/** A USD choice of MAX_CHARTER_TOKENS tokens for house nID, each a live native entry of its charter (written here, so
 *  BhMaxState keeps it), old enough to choose; tokens seeded at tags from nTagBase. cs_main held. */
DemandTokenChoice BhChoiceCharter(ScSetup& f, uint32_t nID, uint32_t nTagBase)
{
    DemandTokenChoice choice;
    choice.nKind = ISSUED_KIND_USD_CENTS;
    for (uint32_t t = 0; t < MAX_CHARTER_TOKENS; t++)
        choice.vTokenID.push_back(f.SeedToken(nTagBase + 8 * (nID - 3000000) + t, ISSUED_KIND_USD_CENTS,
                                              ScKey(nID, 950 + t), nullptr, 1000000));
    std::sort(choice.vTokenID.begin(), choice.vTokenID.end());
    f.PutUnits([&](CUnitsView& v) {
        CHouseCharter charter;
        for (const uint256& id : choice.vTokenID) {
            CCharterToken tok;
            tok.nChainID = CHARTER_CHAIN_NATIVE;
            tok.vchContract = Bytes(id.begin(), id.end());
            tok.nGramsNum = 1;
            tok.nGramsDen = 1;
            tok.nAddedTime = 1;
            charter.vToken.push_back(tok);
        }
        v.Put(HouseCharterKey(nID), charter);
    });
    return choice;
}

/** n reserve proofs for house h that are token coins: P2PKH coins of fresh keys (seed a), 1,000 units each of h's first
 *  MAX_CHARTER_TOKENS - 1 attested tokens in turn (BhMaxState's native charter entries), each with a frozen-units record
 *  of 0 (so that read finds one), each challenge signed. cs_main held. */
std::vector<AttestProof> BhTokenProofs(ScSetup& f, uint32_t a, size_t n, const CHouse& h, uint32_t nAsOf)
{
    BOOST_REQUIRE(h.vAttestTokens.size() == MAX_CHARTER_TOKENS);
    const uint256 hashAsOf = chainActive[nAsOf]->GetBlockHash();
    std::vector<AttestProof> v;
    std::vector<COutPoint> vOut;
    for (size_t i = 0; i < n; i++) {
        const CKey key = ScKey(a, 3000 + (uint32_t)i);   // ReserveProofs' keys are 1000 +
        const COutPoint o = f.NewOut();
        Coin coin(CTxOut(ISSUED_COIN_VALUE, GetScriptForDestination(key.GetPubKey().GetID())), 1, false, false, false,
                  uint256());
        coin.SetIssued(h.vAttestTokens[i % (MAX_CHARTER_TOKENS - 1)].first, 1000, 0);
        pcoinsTip->AddCoin(o, std::move(coin), false);
        vOut.push_back(o);
        AttestProof proof;
        proof.outpoint = o;
        proof.vchPubKey = ScV(key.GetPubKey());
        proof.vchSig = ScSign(key, HouseAttestChallenge(h.houseID, nAsOf, hashAsOf, o));
        v.push_back(proof);
    }
    f.PutUnits([&](CUnitsView& u) {
        for (const COutPoint& o : vOut)
            u.Put(IssuedFrozenKey(o.hash, o.n), (uint64_t)0);
    });
    return v;
}

/** House nID seeded as seed says (ScSetup::SeedHouse, then the pledges and lists, then BhMaxState if asked). cs_main
 *  held. */
CHouse BhSeedHouse(ScSetup& f, uint32_t nID, const BhSeed& seed, std::vector<CKey>& vKey)
{
    CHouse h = f.SeedHouse(nID, seed.nPartners, seed.nM, vKey);
    if (seed.nPledges == 1 && seed.nPledgesFirst == 0 && seed.nChange == 0 && seed.nReserve == 0 && seed.nFlags == 0 &&
            !seed.fMaxState)
        return h;
    auto& vTranche = h.vEscrowTranche.Edit();
    vTranche.clear();
    for (uint32_t i = 0; i < seed.nPartners; i++) {
        const size_t n = i == 0 && seed.nPledgesFirst ? seed.nPledgesFirst : seed.nPledges;
        HousePartner& p = h.vPartner.Edit(i);
        for (const COutPoint& o : p.vOutPledge)
            pcoinsTip->SpendCoin(o);   // SeedHouse's pledge, replaced
        p.vOutPledge.clear();
        for (size_t j = 0; j < n; j++) {
            p.vOutPledge.push_back(f.Escrow(nID, h.houseID, HOUSE_MIN_PLEDGE));
            vTranche.emplace_back(i, HOUSE_MIN_PLEDGE, 1u);
        }
        std::sort(p.vOutPledge.begin(), p.vOutPledge.end());
        p.amountPledge = (CAmount)n * HOUSE_MIN_PLEDGE;
    }
    for (size_t c = 0; c < seed.nChange; c++)
        h.EscrowListAdd(HOUSE_ESCROW_LIST_CHANGE, f.Escrow(nID, h.houseID, COIN));
    for (size_t c = 0; c < seed.nReserve; c++)
        h.EscrowListAdd(HOUSE_ESCROW_LIST_RESERVE, f.Escrow(nID, h.houseID, COIN));
    h.nFlags |= seed.nFlags;
    f.WriteHouse(h);
    BOOST_REQUIRE(phousetree->GetHouse(nID, h));
    if (seed.fMaxState)
        BhMaxState(f, h);
    return h;
}

/** The id of shape s's instance k. */
uint32_t BhID(uint32_t s, size_t k) { return 3000000 + 10000 * s + (uint32_t)k; }

/** House nID attested a few blocks back, for the block built next: an op that reads the till (or DEFER) needs a fresh
 *  attestation, which the run's later blocks would age past HOUSE_ATTEST_STALENESS from the seeding. One of the last 60
 *  heights by id, so a block's houses read as many distinct clock records as fresh houses can. A stressed house's
 *  stress dates from that attestation (its cure window, else run out by a long run). cs_main held. */
void BhAttestRecent(ScSetup& f, uint32_t nID)
{
    CHouse h;
    BOOST_REQUIRE(phousetree->GetHouse(nID, h));
    h.nLastAttestHeight = (uint32_t)std::max(1, chainActive.Height() - (int)(nID % 60));
    if (h.nStressSinceHeight != 0)
        h.nStressSinceHeight = h.nLastAttestHeight;
    f.WriteHouse(h);
}

/** Failed house nID's failure (E, its no-cure height) moved to a few blocks back, for the block built next: an op that
 *  needs a claim window open (TOKEN_CLAIM's nTokenClaimWindow, CLAIM_REGISTER's nInsolventClaimWindow) would find it
 *  closed by the run's later blocks from the seeding. One of the last nSpread heights by id, so a block's houses read
 *  distinct clock records at E. cs_main held. */
void BhFailRecent(ScSetup& f, uint32_t nID, int nSpread)
{
    CHouse h;
    BOOST_REQUIRE(phousetree->GetHouse(nID, h));
    BOOST_REQUIRE(h.nNoCureHeight != 0);
    h.nNoCureHeight = (uint32_t)std::max(1, chainActive.Height() - 1 - (int)(nID % (uint32_t)nSpread));
    f.WriteHouse(h);
}

/** A house op's tx: one owned funding input (COIN + nFundExtra) and its change after vOutFirst, then vIn (unowned
 *  escrow coins), the payload p signed by fnSign over the finished tx. */
template <typename P, typename F>
CMutableTransaction BhTx(ScSetup& f, uint8_t nOp, P& p, const std::vector<COutPoint>& vIn,
                         const std::vector<CTxOut>& vOutFirst, const F& fnSign, CAmount nFundExtra = 0)
{
    CMutableTransaction mtx = f.HouseTx(nOp, vOutFirst, nFundExtra);
    for (const COutPoint& o : vIn)
        mtx.vin.push_back(CTxIn(o));
    mtx.vchHousePayload = ScEnc(p);
    fnSign(p, CTransaction(mtx));
    mtx.vchHousePayload = ScEnc(p);
    f.SignOwned(mtx);
    return mtx;
}

/** A REGISTER (or REGISTER_MO with nFlags) of nPartners founding partners, keys ScKey(a, b0 + i). */
CMutableTransaction BhRegister(ScSetup& f, uint8_t nOp, uint8_t nFlags, size_t nPartners, uint32_t a, uint32_t b0,
                               const std::string& strClass)
{
    const std::vector<CKey> vKey = [&] {
        std::vector<CKey> v;
        for (size_t i = 0; i < nPartners; i++)
            v.push_back(ScKey(a, b0 + (uint32_t)i));
        return v;
    }();
    HouseRegister reg;
    reg.nTier = nPartners > 1 ? HOUSE_TIER_MULTI_PARTNER : HOUSE_TIER_BONDED_SOLO;
    reg.nThresholdM = (uint32_t)std::min<size_t>(nPartners, MAX_HOUSE_THRESHOLD);
    reg.strClassID = strClass;
    reg.nDenomMgGold = 1000;
    reg.vchRedemptionDestPK = ScV(vKey[0].GetPubKey());
    for (const CKey& k : vKey) {
        reg.vPartnerPubKey.push_back(ScV(k.GetPubKey()));
        reg.vPledgeAmount.push_back(HOUSE_MIN_PLEDGE);
    }
    const uint256 declDigest = HouseDeclarationDigest(reg, nFlags);
    for (size_t n = 0; n < vKey.size(); n++)
        reg.vPartnerSig.push_back(ScSign(vKey[n], HouseRegisterSigHash(declDigest, (uint32_t)n, HOUSE_MIN_PLEDGE)));
    CMutableTransaction mtx;
    mtx.nVersion = TRANSACTION_HOUSE_VERSION;
    mtx.nHouseOp = nOp;
    mtx.vin.push_back(CTxIn(f.Fund(10 * COIN)));
    const CScript escrow = HouseEscrowScript(HouseIDFromDeclaration(reg, nFlags));
    for (size_t n = 0; n < vKey.size(); n++)
        mtx.vout.emplace_back(HOUSE_MIN_PLEDGE, escrow);
    mtx.vout.emplace_back(10 * COIN - (CAmount)vKey.size() * HOUSE_MIN_PLEDGE - 100000, ScP2PKH(0x7e));
    if (nOp == HOUSE_OP_REGISTER_MO) {
        HouseRegisterMO mo;
        mo.nFlags = nFlags;
        mo.reg = reg;
        mtx.vchHousePayload = ScEnc(mo);
    } else {
        mtx.vchHousePayload = ScEnc(reg);
    }
    f.SignOwned(mtx);
    return mtx;
}

} // namespace

// Condition 3 for the families below (security's terms for the bases): each op's state-dependent work, and how the
// budget covers it. "metered": charged by BlockWalkMeter per entry or KiB; "base": measured at its largest inside the
// op's base, in the shape named; "per entry": a term a counted entry (a partner, proof, key, coin, output, mark,
// claim), the slope between the op's smallest and largest payload at its largest state, the base its smallest's fixed
// part.
// The pieces many ops share:
// - the house record ('D', at most ~0.73 KB with MAX_CHARTER_TOKENS attested tokens): one point read of a side-DB block
//   (up to 4 KB) at any record size: base.
// - the partner record ('P'): metered (HousePartnersReadUnits, HousePartnersWriteUnits: a KiB of the block-start record).
// - the shortfall ledger: metered (LedgerReadUnits, LedgerWriteUnits, LedgerStoreUnits: by entries).
// - the status check's clock reads at a live house (up to ~4 point reads): base. Its deadline searches (ceil(log2 span)
//   reads) at an insolvent house, and PROTEST's at a live one: base at this chain's spans (a few thousand blocks: ~12
//   reads; ~20 at height 1M: not yet measured).
// - the 30-day rate window (the rate record, 31 day records, 1 or 2 clock reads): base (BaseRateDays on every live
//   house).
// - the till (both windows, each attested token's record and charter entry, the pending swaps), where an op reads one
//   house's: base, at a BhMaxState house (stressed REDEEM, SWAP and the discharges); a settlement's houses: metered.
// - a spent issued coin's frozen-units record: metered (IssuedFrozenUnits).
// - each key a block writes: its before-image read at commit, inside every op's timed connect.
// - REGISTERs earlier in the block (the new houses' linear scans): CPU only, inside the REGISTER shape's own block.
// The house family. Shape s seeds houses BhID(s, k), one an instance (each takes its house's slot); the largest state is
// a house of 64 partners pledging in 64 coins each (BhLargest), the largest payload 64 approvers (or the op's own most).
// Condition 3, beyond the shared pieces above: REGISTER, REGISTER_MO: the new partner record from the payload (up to
// ~10.3 KB) and the index reads: per entry (a founding partner: 1, 64). TOPUP, ADMIT: the partner record's tranche scan
// or key compare: metered ('P'). EXIT, a tail RECLAIM at a live house: the capital walk's clock read a distinct tranche
// height: the capital walk case's term. WINDDOWN, RECLAIM, RELEASE, CLOSE, ESCROW_MERGE: each escrow coin spent (its
// list or pledge entry read and dropped, its before-image at commit): metered by input (EscrowCoinSpendUnits); the
// pledge set and list walks: metered (TxWalkUnits); ESCROW_MERGE's pledge form, the tranche fold's clock read a
// tranche: base (the partner's most tranches, 64 + 14, each at its own height). CLOSE, the insolvent RECLAIM: the
// deadline searches and the first snapshot's clock reads: base (spans as above). ATTEST: per proof a coin, and for a
// token coin its token record, the charter and its frozen record: per entry (a token coin's proof: 1 proof and 63 token
// coins, each at a deferred house of 64 partners); a deferred house's recovery till: base (the one-proof shape there).
// DEFER: the till: base (BhMaxState). CHARTER: up to 8 entries and token records: base (a charter of 7, the 8th added).
// VAULT: the vault record (up to ~8.5 KB) read, rewritten and kept: base (7 entries of 1,024-byte signatures, the 8th
// added). MEMBER_ADD, MEMBER_REMOVE, MEMBER_PURGE: a member record a key: per entry (a key: 1 at 64 partners, 256).
// RATE: a POST's day fill (up to 93 day records a series, 186 for POST_USD): base (a POST and a POST_USD, the last
// posts RATE_DAY_FILL_MAX + 2 days back); SETKEY's 31-day windows: base. The block-end rewrite of a staged house ('D',
// the indexes, the partner record re-serialized and compared): base, at the largest house.
BOOST_AUTO_TEST_CASE(block_cost_base_sweep_house, *boost::unit_test::disabled())
{
    BaseSweep sweep(*this);
    sweep.Start();
    const size_t P = MAX_HOUSE_PARTNERS;
    std::map<uint32_t, std::vector<CKey>> mapKeys;
    uint32_t nShape = 0;
    std::vector<BaseShape> vShape;
    // A shape of op nOp whose instances are seeded houses (seed, then fnEdit, written again), the rates in effect.
    auto fnAdd = [&](uint8_t nOp, const std::string& strShape, const BhSeed& seed, size_t nMax,
                     const std::function<void(CHouse&)>& fnEdit,
                     const std::function<CTransactionRef(const CHouse&, const std::vector<CKey>&)>& fnTx) {
        const uint32_t s = nShape++;
        auto fnSetup = [this, s, seed, fnEdit, &mapKeys](size_t k0, size_t k1) {
            {
                LOCK(cs_main);
                for (size_t k = k0; k < k1; k++) {
                    const uint32_t nID = BhID(s, k);
                    CHouse h = BhSeedHouse(*this, nID, seed, mapKeys[nID]);
                    if (fnEdit) {
                        fnEdit(h);
                        WriteHouse(h);
                    }
                    SeedRate(nID);
                    BaseRateDays(*this, nID);
                }
            }
            MineEmpty(1);   // the rates in effect
        };
        vShape.push_back(BaseShape{TRANSACTION_HOUSE_VERSION, nOp, strShape, fnSetup, [s, fnTx, &mapKeys](size_t k) {
            // The house as the tree holds it when the block is built (no copy kept from the setup: one would name the
            // database it was read from, pEscrowSource, which the run's move of the side DB to disk replaces)
            CHouse h;
            {
                LOCK(cs_main);
                BOOST_REQUIRE(phousetree->GetHouse(BhID(s, k), h));
            }
            return fnTx(h, mapKeys.at(h.nHouseID));
        }, nMax, nMax == BH_ONE_APPROVER_MAX ? BH_ONE_APPROVER_BLOCKS : (size_t)0});
    };

    // REGISTER and REGISTER_MO: a new house each (its own class), 1 founding partner and 64
    for (const uint8_t nOp : {HOUSE_OP_REGISTER, HOUSE_OP_REGISTER_MO}) {
        for (const size_t n : {(size_t)1, P}) {
            const uint32_t s = nShape++;
            const uint8_t nFlags = nOp == HOUSE_OP_REGISTER_MO ? HOUSE_FLAG_MEMBERS_ONLY : 0;
            vShape.push_back(BaseShape{TRANSACTION_HOUSE_VERSION, nOp, strprintf("%u founding partners", n),
                                       [](size_t, size_t) {}, [this, s, n, nOp, nFlags](size_t k) {
                LOCK(cs_main);
                return MakeTransactionRef(BhRegister(*this, nOp, nFlags, n, 5000 + s, (uint32_t)(k * n),
                                                     strprintf("bb%ux%u", s, (unsigned)k)));
            }, 0});
        }
    }
    // TOPUP by partner 0: a solo house; and partner 0 of the largest house, at 63 coins (room for one more)
    {
        BhSeed big = BhLargest(1);
        big.nPledgesFirst = MAX_HOUSE_PLEDGE_OUTPOINTS - 1;
        for (const BhSeed& seed : {BhSeed(), big}) {
            fnAdd(HOUSE_OP_TOPUP, strprintf("%u partners, %u pledge coins each", seed.nPartners, seed.nPledges), seed, 0,
                  nullptr, [this](const CHouse& h, const std::vector<CKey>& vKey) {
                LOCK(cs_main);
                HouseTopup t;
                t.nHouseID = h.nHouseID;
                t.nPartnerIndex = 0;
                size_t nNewest = 0;   // a young newest tranche takes the new coin in (the sweep's clock: all are young)
                if (HouseTopupMergeRequired(h, 0, chainActive.Height() + 1, nNewest)) {
                    t.amountMergePrior = h.vEscrowTranche[nNewest].amount;
                    t.nMergePriorStart = h.vEscrowTranche[nNewest].nStartHeight;
                }
                t.vchSig = ScDummySigs(1)[0];
                return MakeTransactionRef(BhTx(*this, HOUSE_OP_TOPUP, t, {},
                                               {CTxOut(HOUSE_MIN_PLEDGE, HouseEscrowScript(h.houseID))},
                                               [&](HouseTopup& x, const CTransaction& tx) {
                    x.vchSig = ScSign(vKey[0], HouseTopupSigHash(tx, h.houseID));
                }, HOUSE_MIN_PLEDGE));
            });
            if (seed.nPartners == P)
                vShape.back().nBlocksMax = BH_HEAVY_BLOCKS;
        }
    }
    // ADMIT of a new partner: at 2 partners, 1 approver; at 63 partners of 64 coins each, 63 approvers
    {
        BhSeed small;
        small.nPartners = 2;
        BhSeed big = BhLargest((uint32_t)P - 1);
        big.nPartners = P - 1;
        for (const BhSeed& seed : {small, big}) {
            fnAdd(HOUSE_OP_ADMIT, strprintf("%u partners, %u pledge coins each, %u approvers", seed.nPartners,
                                            seed.nPledges, seed.nM), seed, 0, nullptr,
                  [this](const CHouse& h, const std::vector<CKey>& vKey) {
                LOCK(cs_main);
                const CKey keyNew = ScKey(h.nHouseID, (uint32_t)h.vPartner.size());
                HouseAdmit ad;
                ad.nHouseID = h.nHouseID;
                ad.vchNewPubKey = ScV(keyNew.GetPubKey());
                ad.nExpiryHeight = (uint32_t)chainActive.Height() + 10;
                ad.vApproverIndex = ScIndices(h.nThresholdM);
                const uint256 sighash = HouseAdmitSigHash(h.houseID, ad.vchNewPubKey, HOUSE_MIN_PLEDGE, ad.nExpiryHeight);
                ad.vchNewSig = ScSign(keyNew, sighash);
                ad.vApproverSig = ScApprove(vKey, ad.vApproverIndex, sighash);
                return MakeTransactionRef(BhTx(*this, HOUSE_OP_ADMIT, ad, {},
                                               {CTxOut(HOUSE_MIN_PLEDGE, HouseEscrowScript(h.houseID))},
                                               [](HouseAdmit&, const CTransaction&) {}, HOUSE_MIN_PLEDGE));
            });
            if (seed.nPartners > 2)
                vShape.back().nBlocksMax = BH_HEAVY_BLOCKS;
        }
    }
    // EXIT: voluntary, the last of 3 partners; by expulsion of the last of 3, 2 approvers. A normal house: the capital
    // walk's cost a tranche is the capital walk case's (block_cost_base_sweep_capital_walk)
    {
        BhSeed seed;
        seed.nPartners = 3;
        seed.nM = 2;
        for (const bool fExpel : {false, true}) {
            fnAdd(HOUSE_OP_EXIT, fExpel ? "expulsion, 3 partners, 2 approvers" : "voluntary, 3 partners",
                  seed, 0, nullptr, [this, fExpel](const CHouse& h, const std::vector<CKey>& vKey) {
                LOCK(cs_main);
                HouseExit ex;
                ex.nHouseID = h.nHouseID;
                ex.nPartnerIndex = (uint32_t)h.vPartner.size() - 1;
                if (fExpel) {
                    ex.nExpiryHeight = (uint32_t)chainActive.Height() + 10;
                    ex.vApproverIndex = ScIndices(h.vPartner.size() - 1);
                    ex.vApproverSig = ScDummySigs(ex.vApproverIndex.size());
                } else {
                    ex.vchPartnerSig = ScDummySigs(1)[0];
                }
                return MakeTransactionRef(BhTx(*this, HOUSE_OP_EXIT, ex, {}, {}, [&](HouseExit& x, const CTransaction& tx) {
                    const uint256 sighash = HouseExitSigHash(tx, h.houseID);
                    if (fExpel)
                        x.vApproverSig = ScApprove(vKey, x.vApproverIndex, sighash);
                    else
                        x.vchPartnerSig = ScSign(vKey[x.nPartnerIndex], sighash);
                }));
            });
        }
    }
    // WINDDOWN: a solo house, 1 approver; the largest house with 2,048 coins on each list, 64 approvers. It spends and
    // walks every listed coin (ESCROW_LIST_COIN_UNITS + ESCROW_LIST_WALK_UNITS each, with every stored pledge's
    // ESCROW_PLEDGE_COIN_UNITS): at lists of 4,096 one doesn't fit a block's walk budget (the large-list effect;
    // ESCROW_MERGEs shrink the lists first)
    {
        BhSeed big = BhLargest((uint32_t)P);
        big.nChange = big.nReserve = 2048;
        for (const BhSeed& seed : {BhSeed(), big}) {
            fnAdd(HOUSE_OP_WINDDOWN, strprintf("%u partners of %u pledge coins, lists of %u and %u, %u approvers",
                                               seed.nPartners, seed.nPledges, seed.nChange, seed.nReserve, seed.nM),
                  seed, 0, nullptr, [this](const CHouse& h, const std::vector<CKey>& vKey) {
                LOCK(cs_main);
                HouseWinddown wd;
                wd.nHouseID = h.nHouseID;
                wd.nExpiryHeight = (uint32_t)chainActive.Height() + 10;
                wd.vApproverIndex = ScIndices(h.nThresholdM);
                wd.vApproverSig = ScDummySigs(wd.vApproverIndex.size());
                // Every listed coin is spent: the CHANGE coins go to the partners by live pledge (vout[0..]), the
                // RESERVE coins to one output after them
                const std::vector<COutPoint> vChange = h.EscrowListLoad(HOUSE_ESCROW_LIST_CHANGE);
                const std::vector<COutPoint> vReserve = h.EscrowListLoad(HOUSE_ESCROW_LIST_RESERVE);
                std::vector<COutPoint> vIn = vChange;
                vIn.insert(vIn.end(), vReserve.begin(), vReserve.end());
                CAmount amountChange = 0, amountReserve = 0, amountPledgeSum = 0;
                for (const COutPoint& o : vChange)
                    amountChange += pcoinsTip->AccessCoin(o).out.nValue;
                for (const COutPoint& o : vReserve)
                    amountReserve += pcoinsTip->AccessCoin(o).out.nValue;
                for (const HousePartner& p : h.vPartner)
                    amountPledgeSum += p.amountPledge;
                std::vector<CTxOut> vOut;
                CAmount amountPaid = 0;
                for (const HousePartner& p : h.vPartner) {
                    const CAmount amountShare = HouseResidualShare(p.amountPledge, amountChange, amountPledgeSum);
                    if (amountShare > 0) {
                        vOut.emplace_back(amountShare, NoteScriptForPubKey(p.vchPubKey));
                        amountPaid += amountShare;
                    }
                }
                if (amountReserve + amountChange - amountPaid > 0)
                    vOut.emplace_back(amountReserve + amountChange - amountPaid, ScP2PKH(0x5d));
                return MakeTransactionRef(BhTx(*this, HOUSE_OP_WINDDOWN, wd, vIn, vOut,
                                               [&](HouseWinddown& x, const CTransaction& tx) {
                    x.vApproverSig = ScApprove(vKey, x.vApproverIndex, HouseWinddownSigHash(tx, h.houseID));
                }));
            });
        }
    }
    // RECLAIM by a tail partner (the last) of its pledge: 2 partners of 1 coin (a normal house: the capital walk case
    // measures the walk's cost a tranche)
    {
        BhSeed small;
        small.nPartners = 2;
        for (const BhSeed& seed : {small}) {
            fnAdd(HOUSE_OP_RECLAIM, strprintf("a tail partner, %u partners of %u pledge coins", seed.nPartners,
                                              seed.nPledges), seed, 0, [](CHouse& h) {
                HousePartner& p = h.vPartner.Edit(h.vPartner.size() - 1);
                p.status = HOUSE_PARTNER_TAIL;
                p.nTailUnlockHeight = 1;
            }, [this](const CHouse& h, const std::vector<CKey>& vKey) {
                LOCK(cs_main);
                const size_t i = h.vPartner.size() - 1;
                const HousePartner& p = h.vPartner[i];
                HouseReclaim rec;
                rec.nHouseID = h.nHouseID;
                rec.nPartnerIndex = (uint32_t)i;
                rec.vchSig = ScDummySigs(1)[0];
                CMutableTransaction mtx;
                mtx.nVersion = TRANSACTION_HOUSE_VERSION;
                mtx.nHouseOp = HOUSE_OP_RECLAIM;
                for (const COutPoint& o : p.vOutPledge)
                    mtx.vin.push_back(CTxIn(o));
                mtx.vin.push_back(CTxIn(Fund()));
                mtx.vout.emplace_back(p.amountPledge + COIN - SC_FEE, ScP2PKH(0x63));
                mtx.vchHousePayload = ScEnc(rec);
                rec.vchSig = ScSign(vKey[i], HouseReclaimSigHash(CTransaction(mtx), h.houseID));
                mtx.vchHousePayload = ScEnc(rec);
                SignOwned(mtx);
                return MakeTransactionRef(std::move(mtx));
            });
        }
    }
    // ATTEST: 1 reserve proof, 1 approver; 64 reserve proofs, 64 approvers; 64 token coins (the house's native charter
    // tokens), 64 approvers; the same at a deferred house (the recovery test: the till of the proofs' tokens, both rate
    // windows, each token's record and charter entry); 1 reserve proof, 1 approver of 64 partners at a deferred house
    // (the fixed part at the largest state, for the proofs' slope)
    for (const int nVariant : {0, 1, 2, 3, 4}) {
        const size_t n = (nVariant == 0 || nVariant == 4) ? 1 : P;   // proofs and approvers
        const bool fTokens = nVariant == 2 || nVariant == 3, fDeferred = nVariant >= 3;
        BhSeed seed;
        seed.nPartners = nVariant == 4 ? P : n;
        seed.nM = (uint32_t)n;
        seed.fMaxState = seed.nPartners == P;
        fnAdd(HOUSE_OP_ATTEST, strprintf("%u reserve proofs%s, %u approvers%s%s", n,
                                         fTokens ? " (63 token coins)" : "", n, nVariant == 4 ? " of 64 partners" : "",
                                         fDeferred ? ", a deferred house" : ""),
              seed, nVariant == 4 ? BH_ONE_APPROVER_MAX : 0,
              [fDeferred](CHouse& h) {
            h.nLastAttestHeight = (uint32_t)chainActive.Height() - 2;
            if (fDeferred) {
                h.nStressSinceHeight = (uint32_t)chainActive.Height() - 3;
                h.nDeferInvokedHeight = h.nDeferLastActivation = (uint32_t)chainActive.Height() - 2;
            }
        }, [this, n, fTokens](const CHouse& h, const std::vector<CKey>& vKey) {
            LOCK(cs_main);
            HouseAttest att;
            att.nHouseID = h.nHouseID;
            att.nSchemaVersion = 1;
            att.nAsOfHeight = (uint32_t)chainActive.Height() - 1;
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
            if (fTokens) {   // one sECX coin (a claim above 0 needs a proof), the rest token coins (units, not sats)
                att.vProofs = ReserveProofs(h.nHouseID, 1, h.houseID, att.nAsOfHeight, att.amountReserves);
                const std::vector<AttestProof> vToken = BhTokenProofs(*this, h.nHouseID, n - 1, h, att.nAsOfHeight);
                att.vProofs.insert(att.vProofs.end(), vToken.begin(), vToken.end());
            } else {
                att.vProofs = ReserveProofs(h.nHouseID, n, h.houseID, att.nAsOfHeight, att.amountReserves);
            }
            att.vApproverIndex = ScIndices(n);
            att.vApproverSig = ScDummySigs(n);
            return MakeTransactionRef(BhTx(*this, HOUSE_OP_ATTEST, att, {}, {}, [&](HouseAttest& a, const CTransaction& tx) {
                a.vApproverSig = ScApprove(vKey, a.vApproverIndex, HouseAttestSigHash(tx, h.houseID));
            }));
        });
    }
    // DEFER at a stressed house: 1 approver; 64; 1 approver of 64 partners (the approvers' slope apart from the
    // state's)
    for (const std::pair<size_t, size_t>& shape : std::vector<std::pair<size_t, size_t>>{{1, 1}, {P, P}, {P, 1}}) {
        const size_t n = shape.second;
        BhSeed seed;
        seed.nPartners = shape.first;
        seed.nM = (uint32_t)n;
        seed.fMaxState = shape.first == P;
        fnAdd(HOUSE_OP_DEFER, strprintf("a stressed house, %u approvers%s", n,
                                        shape.first != n ? " of 64 partners" : ""), seed,
              shape.first != n ? BH_ONE_APPROVER_MAX : 0, [](CHouse& h) {
            h.nStressSinceHeight = (uint32_t)chainActive.Height() - 1;
        }, [this, n](const CHouse& h, const std::vector<CKey>& vKey) {
            LOCK(cs_main);
            BhAttestRecent(*this, h.nHouseID);   // within HOUSE_ATTEST_CADENCE
            HouseDefer def;
            def.nHouseID = h.nHouseID;
            def.nPrevLastActivation = h.nDeferLastActivation;
            def.nPrevEpisodeAnchor = h.nEpisodeAnchor;
            def.nPrevEpisodeDeferBlocks = h.nEpisodeDeferBlocks;
            def.nPrevEpisodeFloorUsed = h.fEpisodeFloorUsed;
            def.nPrevDeferInEpisode = h.fDeferInEpisode;
            def.nExpiryHeight = (uint32_t)chainActive.Height() + 10;
            def.vApproverIndex = ScIndices(n);
            def.vApproverSig = ScDummySigs(n);
            return MakeTransactionRef(BhTx(*this, HOUSE_OP_DEFER, def, {}, {CTxOut(COIN, HouseEscrowScript(h.houseID))},
                                           [&](HouseDefer& d, const CTransaction& tx) {
                d.vApproverSig = ScApprove(vKey, d.vApproverIndex, HouseDeferSigHash(tx, h.houseID));
            }, COIN));
        });
    }
    // RELEASE of the locked till: 1 coin, 1 approver; 100 coins of a RESERVE list of 4,096, 64 approvers; 1 coin of a
    // list of 4,096, 1 approver of 64 partners (the fixed part at the largest state, for the coins' slope)
    for (const int nVariant : {0, 1, 2}) {
        const size_t n = nVariant == 1 ? P : 1;   // approvers
        BhSeed seed;
        seed.nPartners = nVariant == 0 ? 1 : P;
        seed.nM = (uint32_t)n;
        seed.fMaxState = seed.nPartners == P;
        seed.nReserve = nVariant == 0 ? 1 : 4096;
        const size_t nSpend = nVariant == 1 ? 100 : 1;
        // The one-coin shape at a list of 4,096: as many instances as the 100-coin shape's block holds (each house's
        // list is seeded)
        fnAdd(HOUSE_OP_RELEASE, strprintf("%u of a RESERVE list of %u, %u approvers%s", nSpend, seed.nReserve, n,
                                          nVariant == 2 ? " of 64 partners" : ""), seed, nVariant == 2 ? 108 : 0,
              nullptr, [this, nSpend](const CHouse& h, const std::vector<CKey>& vKey) {
            LOCK(cs_main);
            const std::vector<COutPoint> vList = h.EscrowListLoad(HOUSE_ESCROW_LIST_RESERVE);
            BOOST_REQUIRE(vList.size() >= nSpend);
            const std::vector<COutPoint> vIn(vList.begin(), vList.begin() + nSpend);
            HouseRelease rel;
            rel.nHouseID = h.nHouseID;
            rel.nExpiryHeight = (uint32_t)chainActive.Height() + 10;
            rel.vApproverIndex = ScIndices(h.nThresholdM);
            rel.vApproverSig = ScDummySigs(rel.vApproverIndex.size());
            return MakeTransactionRef(BhTx(*this, HOUSE_OP_RELEASE, rel, vIn, {CTxOut((CAmount)nSpend * COIN, ScP2PKH(0x52))},
                                           [&](HouseRelease& r, const CTransaction& tx) {
                r.vApproverSig = ScApprove(vKey, r.vApproverIndex, HouseReleaseSigHash(tx, h.houseID));
            }));
        });
        if (nVariant != 0)
            vShape.back().nBlocksMax = BH_HEAVY_BLOCKS;
    }
    // RATE: a POST by the rate key; a POST_USD; a SETKEY of 64 approvers; a SETKEY of 1 approver of 64 partners (the
    // approvers' slope apart from the state's)
    for (const int nVariant : {0, 1, 2, 3}) {
        const uint8_t nKind = nVariant == 0 ? HOUSE_RATE_POST : nVariant == 1 ? HOUSE_RATE_POST_USD : HOUSE_RATE_SETKEY;
        BhSeed seed;
        seed.fMaxState = true;
        if (nKind == HOUSE_RATE_SETKEY) {
            seed.nPartners = P;
            seed.nM = nVariant == 3 ? 1 : (uint32_t)P;
        }
        const char* pszKind = nVariant == 0 ? "POST" : nVariant == 1 ? "POST_USD"
                            : nVariant == 2 ? "SETKEY, 64 approvers" : "SETKEY, 1 approvers of 64 partners";
        fnAdd(HOUSE_OP_RATE, pszKind, seed, nVariant == 3 ? BH_ONE_APPROVER_MAX : 0, [this, nKind](CHouse& h) {
            if (nKind != HOUSE_RATE_SETKEY)
                PutUnits([&](CUnitsView& v) { v.Put(RateKeyKey(h.nHouseID), ScV(ScKey(h.nHouseID, 500).GetPubKey())); });
        }, [this, nKind](const CHouse& h, const std::vector<CKey>& vKey) {
            LOCK(cs_main);
            const CKey keyRate = ScKey(h.nHouseID, 500);
            uint64_t nKeySeq = 0, nPostSeq = 0;
            {
                CUnitsView v(punitsdb.get());
                v.Get(HouseRateKeySeqKey(h.nHouseID), nKeySeq);
                v.Get(HouseRatePostSeqKey(h.nHouseID), nPostSeq);
            }
            HouseRate rate;
            rate.nHouseID = h.nHouseID;
            rate.nKind = nKind;
            rate.houseID = h.houseID;
            if (nKind == HOUSE_RATE_SETKEY) {
                rate.vchRatePubKey = ScV(ScKey(h.nHouseID, 501).GetPubKey());
                rate.nPrevSeq = nKeySeq;
                rate.vApproverIndex = ScIndices(h.nThresholdM);
                rate.vApproverSig = ScDummySigs(rate.vApproverIndex.size());
            } else {
                rate.nBid = 100000;
                rate.nAsk = 101000;
                if (nKind == HOUSE_RATE_POST_USD) {
                    rate.nUsdBid = 100000;
                    rate.nUsdAsk = 101000;
                }
                rate.nPrevSeq = nPostSeq;
                rate.vchRateSig = ScDummySigs(1)[0];
            }
            return MakeTransactionRef(BhTx(*this, HOUSE_OP_RATE, rate, {}, {}, [&](HouseRate& r, const CTransaction& tx) {
                if (nKind == HOUSE_RATE_SETKEY)
                    r.vApproverSig = ScApprove(vKey, r.vApproverIndex, HouseRateSigHash(tx));
                else
                    r.vchRateSig = ScSign(keyRate, HouseRateSigHash(tx));
            }));
        });
    }
    // CHARTER ADD: an empty charter, 1 approver; a charter of 7 live tokens (the 8th the most), 64 approvers; the same
    // with 1 approver of 64 partners (the approvers' slope apart from the state's)
    for (const std::pair<size_t, size_t>& shape : std::vector<std::pair<size_t, size_t>>{{1, 1}, {P, P}, {P, 1}}) {
        const size_t n = shape.second;
        BhSeed seed;
        seed.nPartners = shape.first;
        seed.nM = (uint32_t)n;
        seed.fMaxState = shape.first == P;
        const size_t nHave = shape.first == 1 ? 0 : MAX_CHARTER_TOKENS - 1;
        fnAdd(HOUSE_OP_CHARTER, strprintf("ADD to a charter of %u, %u approvers%s", nHave, n,
                                          shape.first != n ? " of 64 partners" : ""), seed,
              shape.first != n ? BH_ONE_APPROVER_MAX : 0,
              [this, nHave](CHouse& h) {
            if (nHave == 0)
                return;
            PutUnits([&](CUnitsView& v) {
                CHouseCharter charter;
                for (size_t i = 0; i < nHave; i++) {
                    CCharterToken tok;
                    tok.nChainID = 1;
                    tok.vchContract = Bytes(20, (unsigned char)(0x60 + i));
                    tok.nDecimals = 18;
                    tok.nGramsNum = 1;
                    tok.nGramsDen = 1;
                    tok.nAddedTime = 1;
                    charter.vToken.push_back(tok);
                    charter.vRemoveActive.push_back(0);
                }
                v.Put(HouseCharterKey(h.nHouseID), charter);
            });
        }, [this](const CHouse& h, const std::vector<CKey>& vKey) {
            LOCK(cs_main);
            HouseCharter ch;
            ch.nHouseID = h.nHouseID;
            ch.nKind = HOUSE_CHARTER_ADD;
            ch.nChainID = 1;
            ch.vchContract = Bytes(20, 0x44);
            ch.nDecimals = 18;
            ch.nGramsNum = 1;
            ch.nGramsDen = 1;
            ch.nRelated = HOUSE_RELATED_NO;
            ch.nIndex = 0;
            ch.houseID = h.houseID;
            ch.nPrevSeq = 0;
            ch.vApproverIndex = ScIndices(h.nThresholdM);
            ch.vApproverSig = ScDummySigs(ch.vApproverIndex.size());
            return MakeTransactionRef(BhTx(*this, HOUSE_OP_CHARTER, ch, {}, {}, [&](HouseCharter& c, const CTransaction& tx) {
                c.vApproverSig = ScApprove(vKey, c.vApproverIndex, HouseCharterSigHash(tx));
            }));
        });
    }
    // VAULT ADD: an empty list, a 65-byte address signature, 1 approver; a list of 7 (the 8th the most), the signature
    // at its 1,024-byte bound, 64 approvers; a list of 7, a 65-byte signature, 1 approver of 64 partners (the fixed
    // part at the largest state)
    for (const int nVariant : {0, 1, 2}) {
        const size_t n = nVariant == 1 ? P : 1;   // approvers
        BhSeed seed;
        seed.nPartners = nVariant == 0 ? 1 : P;
        seed.nM = (uint32_t)n;
        seed.fMaxState = seed.nPartners == P;
        const size_t nHave = nVariant == 0 ? 0 : MAX_HOUSE_VAULT_ENTRIES - 1;
        const size_t nSig = nVariant == 1 ? MAX_HOUSE_VAULT_SIG : 65;
        fnAdd(HOUSE_OP_VAULT, strprintf("ADD to a list of %u, a %u-byte signature, %u approvers%s", nHave, nSig, n,
                                        nVariant == 2 ? " of 64 partners" : ""), seed,
              nVariant == 2 ? BH_ONE_APPROVER_MAX : 0,
              [this, nHave](CHouse& h) {
            if (nHave == 0)
                return;
            PutUnits([&](CUnitsView& v) {
                CHouseVault vault;
                for (size_t i = 0; i < nHave; i++) {
                    CHouseVaultEntry e;
                    e.nChainID = 1;
                    e.vchAddress = Bytes(20, (unsigned char)(0x70 + i));
                    e.vchAddressSig = Bytes(MAX_HOUSE_VAULT_SIG, 0x1b);
                    e.nAddedHeight = 1;
                    vault.vEntry.push_back(e);
                }
                v.Put(HouseVaultKey(h.nHouseID), vault);
            });
        }, [this, nSig](const CHouse& h, const std::vector<CKey>& vKey) {
            LOCK(cs_main);
            HouseVault v;
            v.nHouseID = h.nHouseID;
            v.nKind = HOUSE_VAULT_ADD;
            v.nChainID = 1;
            v.vchAddress = Bytes(20, 0x56);
            v.vchAddressSig = Bytes(nSig, 0x1b);
            v.nIndex = 0;
            v.houseID = h.houseID;
            v.nPrevSeq = 0;
            v.vApproverIndex = ScIndices(h.nThresholdM);
            v.vApproverSig = ScDummySigs(v.vApproverIndex.size());
            return MakeTransactionRef(BhTx(*this, HOUSE_OP_VAULT, v, {}, {}, [&](HouseVault& x, const CTransaction& tx) {
                x.vApproverSig = ScApprove(vKey, x.vApproverIndex, HouseVaultSigHash(tx));
            }));
        });
    }
    // ESCROW_MERGE of the CHANGE list: 2 coins of a list of 2; 500 coins (the most) of a list of 4,096
    for (const size_t n : {(size_t)2, MAX_HOUSE_ESCROW_MERGE_INPUTS}) {
        BhSeed seed;
        seed.fMaxState = n != 2;
        seed.nChange = n == 2 ? 2 : 4096;
        fnAdd(HOUSE_OP_ESCROW_MERGE, strprintf("CHANGE list, %u coins of %u", n, seed.nChange), seed, 0, nullptr,
              [n](const CHouse& h, const std::vector<CKey>&) {
            LOCK(cs_main);
            const std::vector<COutPoint> vList = h.EscrowListLoad(HOUSE_ESCROW_LIST_CHANGE);
            BOOST_REQUIRE(vList.size() >= n);
            HouseEscrowMerge m;
            m.nHouseID = h.nHouseID;
            m.nList = HOUSE_ESCROW_LIST_CHANGE;
            CMutableTransaction mtx;
            mtx.nVersion = TRANSACTION_HOUSE_VERSION;
            mtx.nHouseOp = HOUSE_OP_ESCROW_MERGE;
            mtx.vchHousePayload = ScEnc(m);
            for (size_t i = 0; i < n; i++)
                mtx.vin.push_back(CTxIn(vList[i]));
            mtx.vout.emplace_back((CAmount)n * COIN, HouseEscrowScript(h.houseID));
            return MakeTransactionRef(std::move(mtx));
        });
        if (n != 2)
            vShape.back().nBlocksMax = BH_HEAVY_BLOCKS;
    }
    // ESCROW_MERGE of one partner's pledge coins (the pledge form): 2 coins of a solo partner; the 64 coins (the most) of
    // the first of 64 partners of 64
    for (const bool fBig : {false, true}) {
        BhSeed seed = fBig ? BhLargest(1) : BhSeed();
        if (!fBig)
            seed.nPledges = 2;
        fnAdd(HOUSE_OP_ESCROW_MERGE, fBig ? "pledge form, 64 coins of the first of 64 partners of 64" : "pledge form, 2 coins of a solo partner",
              seed, 0, nullptr, [](const CHouse& h, const std::vector<CKey>&) {
            LOCK(cs_main);
            HouseEscrowMerge m;
            m.nHouseID = h.nHouseID;
            m.nList = HOUSE_ESCROW_LIST_PLEDGE;
            CMutableTransaction mtx;
            mtx.nVersion = TRANSACTION_HOUSE_VERSION;
            mtx.nHouseOp = HOUSE_OP_ESCROW_MERGE;
            mtx.vchHousePayload = ScEnc(m);
            CAmount nSum = 0;
            for (const COutPoint& o : h.vPartner[0].vOutPledge) {
                mtx.vin.push_back(CTxIn(o));
                nSum += pcoinsTip->AccessCoin(o).out.nValue;
            }
            mtx.vout.emplace_back(nSum, HouseEscrowScript(h.houseID));
            return MakeTransactionRef(std::move(mtx));
        });
        if (fBig)
            vShape.back().nBlocksMax = BH_HEAVY_BLOCKS;
    }
    // ESCROW_MERGE, pledge form, at the partner's most tranches: the first of 64 partners of 64 holding 64 coins, one of
    // them its merged coin (of 127 parts at distinct heights, the parts bound with the other coins' height), and
    // 64 + 14 tranches, each at a distinct height: 64 ramped (folded by the merge) and 14 young (inside the ramp,
    // RAMP_FULL periods of regtest's 1-block period; moved to the last blocks before each build, as the run ages them).
    {
        const size_t RAMPED = MAX_HOUSE_PLEDGE_OUTPOINTS, YOUNG = 14;
        fnAdd(HOUSE_OP_ESCROW_MERGE, strprintf("pledge form, 64 coins (a merged coin of 127 parts) of the first of 64 "
                                               "partners of 64, %u tranches at distinct heights (%u young)",
                                               RAMPED + YOUNG, YOUNG),
              BhLargest(1), 0, [this, RAMPED, YOUNG](CHouse& h) {
            HousePartner& p = h.vPartner.Edit(0);
            auto& vTranche = h.vEscrowTranche.Edit();
            std::vector<CEscrowTranche> vKeep;
            for (const CEscrowTranche& t : vTranche)
                if (t.nPartner != 0)
                    vKeep.push_back(t);
            for (size_t t = 0; t < RAMPED + YOUNG; t++)
                vKeep.emplace_back(0u, HOUSE_MIN_PLEDGE, (uint32_t)(2 + t));   // the young ones moved at each build
            vTranche = vKeep;
            // The coins: the last pledge coin replaced by the merged coin, holding the tranches the other 63 don't
            const CAmount nMerged = (CAmount)(RAMPED + YOUNG - (p.vOutPledge.size() - 1)) * HOUSE_MIN_PLEDGE;
            const COutPoint oMerged = Escrow(h.nHouseID, h.houseID, nMerged);
            pcoinsTip->SpendCoin(p.vOutPledge.back());
            p.vOutPledge.back() = oMerged;
            std::sort(p.vOutPledge.begin(), p.vOutPledge.end());
            p.amountPledge = (CAmount)(RAMPED + YOUNG) * HOUSE_MIN_PLEDGE;
            p.outMerged = oMerged;
            p.amountMergedFounding = 0;
            p.vMergedPart.clear();
            const size_t PARTS = MAX_HOUSE_PLEDGE_PARTS - 1;   // and the other coins' height (1)
            CAmount nRest = nMerged;
            for (size_t i = 0; i + 1 < PARTS; i++) {
                p.vMergedPart.emplace_back((uint32_t)(2 + i), (CAmount)1000);
                nRest -= 1000;
            }
            p.vMergedPart.emplace_back((uint32_t)(2 + PARTS - 1), nRest);
        }, [this, YOUNG](const CHouse& hSeeded, const std::vector<CKey>&) {
            LOCK(cs_main);
            CHouse h;   // the young tranches at the last YOUNG heights before the measured block (an empty block between)
            BOOST_REQUIRE(phousetree->GetHouse(hSeeded.nHouseID, h));
            auto& vTranche = h.vEscrowTranche.Edit();
            size_t j = 0;
            for (size_t t = vTranche.size() - YOUNG; t < vTranche.size(); t++, j++)
                vTranche[t].nStartHeight = (uint32_t)(chainActive.Height() - (int)YOUNG + 1 + (int)j);
            WriteHouse(h);
            HouseEscrowMerge m;
            m.nHouseID = h.nHouseID;
            m.nList = HOUSE_ESCROW_LIST_PLEDGE;
            CMutableTransaction mtx;
            mtx.nVersion = TRANSACTION_HOUSE_VERSION;
            mtx.nHouseOp = HOUSE_OP_ESCROW_MERGE;
            mtx.vchHousePayload = ScEnc(m);
            CAmount nSum = 0;
            for (const COutPoint& o : h.vPartner[0].vOutPledge) {
                mtx.vin.push_back(CTxIn(o));
                nSum += pcoinsTip->AccessCoin(o).out.nValue;
            }
            mtx.vout.emplace_back(nSum, HouseEscrowScript(h.houseID));
            return MakeTransactionRef(std::move(mtx));
        });
        vShape.back().nBlocksMax = BH_HEAVY_BLOCKS;
    }
    // RATE POST after the last post's day has passed RATE_DAY_FILL_MAX days ago: the post fills every day of the bound.
    // The house's one post is recorded as a post RATE_DAY_FILL_MAX + 2 days back leaves it (the chain's clock is hours
    // long): its height 0, so the post reads its stored time as the day it took effect (PostEffectiveDay) where a live
    // post's would read its block's clock record. The same for a POST_USD, both series' last posts that far back (it
    // fills both).
    for (const bool fUsd : {false, true}) {
        const uint32_t s = nShape++;
        auto pv = std::make_shared<std::vector<CHouse>>();
        auto fnSetup = [this, s, pv, &mapKeys, fUsd](size_t k0, size_t k1) {
            {
                LOCK(cs_main);
                if (pv->size() < k1)
                    pv->resize(k1);
                const Consensus::GramParams& gp = Params().GetConsensus().GramAt(chainActive.Height() + 1);
                for (size_t k = k0; k < k1; k++) {
                    const uint32_t nID = BhID(s, k);
                    (*pv)[k] = BhSeedHouse(*this, nID, BhSeed(), mapKeys[nID]);
                    PutUnits([&](CUnitsView& v) {
                        v.Put(RateKeyKey(nID), ScV(ScKey(nID, 500).GetPubKey()));
                        CChainClock clock;
                        BOOST_REQUIRE(GetChainClock(v, clock));
                        const int64_t nBack = clock.nMonoTime - (int64_t)(RATE_DAY_FILL_MAX + 2) * 86400;
                        for (const uint8_t nSeries : {RATE_SERIES_ECX, RATE_SERIES_USD}) {
                            if (nSeries == RATE_SERIES_USD && !fUsd)
                                continue;
                            std::string strReject;
                            BOOST_REQUIRE_MESSAGE(ApplyHouseRatePost(v, nID, 100000, 101000, 0, nBack, gp, strReject, -1,
                                                                     nSeries),
                                                  "setup: rate post refused: " + strReject);
                        }
                    });
                }
            }
            MineEmpty(1);
        };
        vShape.push_back(BaseShape{TRANSACTION_HOUSE_VERSION, HOUSE_OP_RATE,
                                   strprintf("%s, the last post%s %u days back", fUsd ? "POST_USD" : "POST",
                                             fUsd ? "s" : "", RATE_DAY_FILL_MAX + 2), fnSetup,
                                   [this, pv, fUsd](size_t k) {
            LOCK(cs_main);
            const CHouse& h = (*pv)[k];
            const CKey keyRate = ScKey(h.nHouseID, 500);
            uint64_t nPostSeq = 0;
            {
                CUnitsView v(punitsdb.get());
                v.Get(HouseRatePostSeqKey(h.nHouseID), nPostSeq);
            }
            HouseRate rate;
            rate.nHouseID = h.nHouseID;
            rate.nKind = fUsd ? HOUSE_RATE_POST_USD : HOUSE_RATE_POST;
            rate.houseID = h.houseID;
            rate.nBid = 100000;
            rate.nAsk = 101000;
            if (fUsd) {
                rate.nUsdBid = 100000;
                rate.nUsdAsk = 101000;
            }
            rate.nPrevSeq = nPostSeq;
            rate.vchRateSig = ScDummySigs(1)[0];
            return MakeTransactionRef(BhTx(*this, HOUSE_OP_RATE, rate, {}, {}, [&](HouseRate& r, const CTransaction& tx) {
                r.vchRateSig = ScSign(keyRate, HouseRateSigHash(tx));
            }));
        }, 0});
    }
    // MEMBER_ADD, MEMBER_REMOVE and MEMBER_PURGE at a members-only house: 1 key, 1 approver; 256 keys, 64 approvers; 1
    // key, 1 approver of 64 partners (the fixed part at the largest state, for the keys' slope).
    // REMOVE's and PURGE's houses get their keys by a connected ADD (and REMOVE, then MEMBER_REMOVE_DELAY blocks).
    for (const uint8_t nOp : {HOUSE_OP_MEMBER_ADD, HOUSE_OP_MEMBER_REMOVE, HOUSE_OP_MEMBER_PURGE}) {
        for (const std::pair<size_t, size_t>& shape : std::vector<std::pair<size_t, size_t>>{{1, 1}, {P, P}, {P, 1}}) {
            const size_t n = shape.second, nPartners = shape.first;   // approvers; partners
            const size_t nKeys = n == 1 ? 1 : MAX_HOUSE_MEMBER_BATCH;
            const uint32_t s = nShape++;
            auto pv = std::make_shared<std::vector<CHouse>>();
            // Each instance's ADD block and its removal height (its REMOVE's block + MEMBER_REMOVE_DELAY)
            auto pHeights = std::make_shared<std::vector<std::pair<uint32_t, uint32_t>>>();
            auto fnKeys = [nKeys](uint32_t nID) {
                std::vector<uint160> v;
                for (size_t i = 0; i < nKeys; i++) {
                    const std::string str = strprintf("base member %u %u", nID, (unsigned)i);
                    v.push_back(Hash160(str.begin(), str.end()));
                }
                return v;
            };
            // The op at house h: its keys' priors as the block before it leaves them
            auto fnOp = [this, n, fnKeys, pHeights, &mapKeys](uint8_t nOpNow, const CHouse& h, size_t k) {
                const std::vector<uint160> vMember = fnKeys(h.nHouseID);
                const std::vector<CKey>& vKey = mapKeys.at(h.nHouseID);
                HouseMemberPrior prior;
                uint32_t nPrevCount = 0;
                if (nOpNow != HOUSE_OP_MEMBER_ADD) {
                    prior.fPresent = 1;
                    prior.rec = CHouseMember((*pHeights)[k].first, nOpNow == HOUSE_OP_MEMBER_PURGE ? (*pHeights)[k].second : 0);
                    nPrevCount = (uint32_t)vMember.size();
                }
                HouseMemberOp op;
                op.nHouseID = h.nHouseID;
                op.vKeyID = vMember;
                op.vPrior.assign(vMember.size(), prior);
                op.nPrevCount = nPrevCount;
                op.vApproverIndex = ScIndices(n);
                op.vApproverSig = ScDummySigs(n);
                return BhTx(*this, nOpNow, op, {}, {}, [&](HouseMemberOp& o, const CTransaction& tx) {
                    o.vApproverSig = ScApprove(vKey, o.vApproverIndex, HouseMemberSigHash(tx, h.houseID));
                });
            };
            auto fnSetup = [this, s, n, nPartners, nOp, pv, pHeights, fnOp, &mapKeys](size_t k0, size_t k1) {
                {
                    LOCK(cs_main);
                    if (pv->size() < k1) {
                        pv->resize(k1);
                        pHeights->resize(k1);
                    }
                    BhSeed seed;
                    seed.nPartners = nPartners;
                    seed.nM = (uint32_t)n;
                    seed.nFlags = HOUSE_FLAG_MEMBERS_ONLY;
                    seed.fMaxState = nPartners == MAX_HOUSE_PARTNERS;
                    for (size_t k = k0; k < k1; k++) {
                        const uint32_t nID = BhID(s, k);
                        (*pv)[k] = BhSeedHouse(*this, nID, seed, mapKeys[nID]);
                    }
                }
                MineEmpty(1);
                // The earlier steps, connected: ADD (and REMOVE) for the instances, as many a block as fit
                std::vector<uint8_t> vStep;
                if (nOp != HOUSE_OP_MEMBER_ADD)
                    vStep.push_back(HOUSE_OP_MEMBER_ADD);
                if (nOp == HOUSE_OP_MEMBER_PURGE)
                    vStep.push_back(HOUSE_OP_MEMBER_REMOVE);
                for (const uint8_t nStep : vStep) {
                    std::vector<CTransactionRef> vtx;
                    std::vector<size_t> vInBlock;   // the instances in vtx
                    size_t nWeight = 0;
                    uint64_t nUnits = 0;   // walk units, each instance's alone (each at its own house)
                    auto fnFlush = [&] {
                        Connect(vtx, "member setup");
                        const uint32_t nAt = (uint32_t)Tip();
                        for (const size_t k : vInBlock) {
                            if (nStep == HOUSE_OP_MEMBER_ADD)
                                (*pHeights)[k].first = nAt;
                            else
                                (*pHeights)[k].second = nAt + MEMBER_REMOVE_DELAY;
                        }
                        vtx.clear();
                        vInBlock.clear();
                        nWeight = 0;
                        nUnits = 0;
                    };
                    for (size_t k = k0; k < k1; k++) {
                        CTransactionRef tx;
                        {
                            LOCK(cs_main);
                            tx = MakeTransactionRef(fnOp(nStep, (*pv)[k], k));
                        }
                        const uint64_t nTxUnits = BaseBlockUnits({tx});
                        if (nWeight + GetTransactionWeight(*tx) > MAX_BLOCK_WEIGHT - 40000 ||
                            nUnits + nTxUnits > MAX_BLOCK_WALK_UNITS)
                            fnFlush();
                        nWeight += GetTransactionWeight(*tx);
                        nUnits += nTxUnits;
                        vtx.push_back(tx);
                        vInBlock.push_back(k);
                    }
                    if (!vtx.empty())
                        fnFlush();
                }
                if (nOp == HOUSE_OP_MEMBER_PURGE)
                    MineEmpty(MEMBER_REMOVE_DELAY);
            };
            const std::string strShape = strprintf("%u keys, %u approvers%s", nKeys, n,
                                                   nPartners != n ? " of 64 partners" : "");
            vShape.push_back(BaseShape{TRANSACTION_HOUSE_VERSION, nOp, strShape, fnSetup,
                                       [this, nOp, pv, fnOp](size_t k) {
                LOCK(cs_main);
                return MakeTransactionRef(fnOp(nOp, (*pv)[k], k));
            }, nPartners != n ? BH_ONE_APPROVER_MAX : (size_t)0, nPartners != n ? BH_ONE_APPROVER_BLOCKS : (size_t)0});
        }
    }
    // A note TRANSFER at a members-only house, 1 note in and MAX_NOTE_OUTPUTS out, each output to a different member:
    // a member record read an output (CheckMembersOnlyOutputs). The members come by a connected MEMBER_ADD.
    {
        const uint32_t s = nShape++;
        const uint64_t U = 1000;
        auto pv = std::make_shared<std::vector<CHouse>>();
        auto fnMembers = [](uint32_t nID) {
            std::vector<uint160> v;
            for (size_t i = 0; i < MAX_NOTE_OUTPUTS; i++) {
                const std::string str = strprintf("base mo member %u %u", nID, (unsigned)i);
                v.push_back(Hash160(str.begin(), str.end()));
            }
            return v;
        };
        auto fnSetup = [this, s, U, pv, fnMembers, &mapKeys](size_t k0, size_t k1) {
            {
                LOCK(cs_main);
                if (pv->size() < k1)
                    pv->resize(k1);
                BhSeed seed;
                seed.nFlags = HOUSE_FLAG_MEMBERS_ONLY;
                for (size_t k = k0; k < k1; k++) {
                    const uint32_t nID = BhID(s, k);
                    CHouse h = BhSeedHouse(*this, nID, seed, mapKeys[nID]);
                    h.nMintedUnits = MAX_NOTE_OUTPUTS * U;
                    WriteHouse(h);
                    BOOST_REQUIRE(phousetree->GetHouse(nID, h));
                    (*pv)[k] = h;
                    SeedRate(nID);
                }
            }
            MineEmpty(1);
            std::vector<CTransactionRef> vtx;
            size_t nWeight = 0;
            uint64_t nUnits = 0;
            for (size_t k = k0; k < k1; k++) {
                CTransactionRef tx;
                {
                    LOCK(cs_main);
                    const CHouse& h = (*pv)[k];
                    const std::vector<CKey>& vKey = mapKeys.at(h.nHouseID);
                    HouseMemberOp op;
                    op.nHouseID = h.nHouseID;
                    op.vKeyID = fnMembers(h.nHouseID);
                    op.vPrior.assign(op.vKeyID.size(), HouseMemberPrior());
                    op.nPrevCount = 0;
                    op.vApproverIndex = ScIndices(1);
                    op.vApproverSig = ScDummySigs(1);
                    tx = MakeTransactionRef(BhTx(*this, HOUSE_OP_MEMBER_ADD, op, {}, {}, [&](HouseMemberOp& o, const CTransaction& t) {
                        o.vApproverSig = ScApprove(vKey, o.vApproverIndex, HouseMemberSigHash(t, h.houseID));
                    }));
                }
                const uint64_t nTxUnits = BaseBlockUnits({tx});   // each instance at its own house
                if (nWeight + GetTransactionWeight(*tx) > MAX_BLOCK_WEIGHT - 40000 ||
                    nUnits + nTxUnits > MAX_BLOCK_WALK_UNITS) {
                    Connect(vtx, "members-only setup");
                    vtx.clear();
                    nWeight = 0;
                    nUnits = 0;
                }
                nWeight += GetTransactionWeight(*tx);
                nUnits += nTxUnits;
                vtx.push_back(tx);
            }
            if (!vtx.empty())
                Connect(vtx, "members-only setup");
            MineEmpty(1);   // the members active
        };
        vShape.push_back(BaseShape{TRANSACTION_NOTE_VERSION, NOTE_OP_TRANSFER,
                                   strprintf("a members-only house, 1 note in, %u out to %u members", MAX_NOTE_OUTPUTS, MAX_NOTE_OUTPUTS),
                                   fnSetup, [this, U, pv, fnMembers](size_t k) {
            LOCK(cs_main);
            const CHouse& h = (*pv)[k];
            const CKey holder = OwnedKey(h.nHouseID, 900);
            NoteTransfer t;
            t.nHouseID = h.nHouseID;
            std::vector<CTxOut> vOut;
            for (const uint160& id : fnMembers(h.nHouseID)) {
                vOut.emplace_back(NOTE_DUST_VALUE, GetScriptForDestination(CKeyID(id)));
                t.vUnits.push_back(U);
            }
            t.nDemandHeight = 0;
            t.vchSenderPubKey = ScV(holder.GetPubKey());
            t.vchSenderSig = ScDummySigs(1)[0];
            return MakeTransactionRef(SignedOpTx(TRANSACTION_NOTE_VERSION, NOTE_OP_TRANSFER, t,
                                                 {OwnedCoin(holder, (CAmount)MAX_NOTE_OUTPUTS * NOTE_DUST_VALUE, [&](Coin& c) {
                                                     c.SetNote(h.nHouseID, MAX_NOTE_OUTPUTS * U, 0);   // the outputs' dust
                                                 })}, vOut,
                                                 [&](NoteTransfer& x, const CTransaction& tx) {
                x.vchSenderSig = ScSign(holder, NoteTransferSigHash(tx));
            }));
        }, 0});
    }
    // CLOSE of a failed house past its claim window (its snapshot taken), spending every live escrow coin: 1 partner's 1
    // coin and 2 change coins; the largest house's 4,096 coins and 64 change coins
    for (const bool fBig : {false, true}) {
        const uint32_t s = nShape++;
        auto pv = std::make_shared<std::vector<CHouse>>();
        auto fnSetup = [this, s, fBig, pv, &mapKeys](size_t k0, size_t k1) {
            {
                LOCK(cs_main);
                for (size_t k = k0; k < k1; k++)
                    SeedRate(BhID(s, k));   // below the failure: the snapshot prices at the 90 days' highest bid before it
            }
            const uint32_t nNoCure = (uint32_t)Tip() + 2;
            MineEmpty(3);
            MineEmpty((int)Params().GetConsensus().nInsolventClaimWindow + 2);   // a clock block a block
            LOCK(cs_main);
            if (pv->size() < k1)
                pv->resize(k1);
            BhSeed seed = fBig ? BhLargest(1) : BhSeed();
            seed.nChange = fBig ? 64 : 2;
            for (size_t k = k0; k < k1; k++) {
                const uint32_t nID = BhID(s, k);
                CHouse h = BhSeedHouse(*this, nID, seed, mapKeys[nID]);
                h.nLastAttestHeight = 1;
                h.nNoCureHeight = nNoCure;
                h.nMintedUnits = 1000000;
                BOOST_REQUIRE(MaterializeInsolvency(h, chainActive.Height() + 1, TipCoin, OpPath::BLOCK));
                WriteHouse(h);
                BOOST_REQUIRE(phousetree->GetHouse(nID, h));
                (*pv)[k] = h;
            }
        };
        vShape.push_back(BaseShape{TRANSACTION_HOUSE_VERSION, HOUSE_OP_CLOSE,
                                   fBig ? "64 partners of 64 pledge coins, 64 change coins" : "1 partner of 1 coin, 2 change coins",
                                   fnSetup, [this, pv](size_t k) {
            LOCK(cs_main);
            CHouse h;   // as the tree holds it now (the setup's copy names a database the run's move to disk replaces)
            BOOST_REQUIRE(phousetree->GetHouse((*pv)[k].nHouseID, h));
            const int nSpend = chainActive.Height() + 1;
            const uint32_t nCloses = HouseClaimWindowCloses(h, nSpend);
            BOOST_REQUIRE(nCloses != 0 && (uint32_t)nSpend >= nCloses);
            HouseClose cl;
            cl.nHouseID = h.nHouseID;
            CMutableTransaction close;
            close.nVersion = TRANSACTION_HOUSE_VERSION;
            close.nHouseOp = HOUSE_OP_CLOSE;
            close.vchHousePayload = ScEnc(cl);
            CAmount amountLive = 0;
            auto fnSpend = [&](const COutPoint& o) {
                close.vin.push_back(CTxIn(o));
                amountLive += pcoinsTip->AccessCoin(o).out.nValue;
            };
            for (const HousePartner& p : h.vPartner)
                for (const COutPoint& o : p.vOutPledge)
                    fnSpend(o);
            for (const COutPoint& o : h.EscrowListLoad(HOUSE_ESCROW_LIST_CHANGE))
                fnSpend(o);
            close.vin.push_back(CTxIn(Fund()));
            const CAmount amountSenior = SeniorSatsReserved(h.nInsolventUnits + h.nInsolventDepositPrincipal,
                                                            h.nInsolventGoldMg, h.amountInsolventPot, h.nInsolventSatsPerGram);
            const CAmount amountResidual = h.amountInsolventPot > amountSenior ? h.amountInsolventPot - amountSenior : 0;
            const CAmount amountResidualPaid = std::min(amountResidual, amountLive);
            std::vector<std::pair<size_t, CAmount>> vShare;
            CAmount amountShareSum = 0;
            HouseResidualShares(h, amountResidualPaid, vShare, amountShareSum);
            for (const auto& sh : vShare)
                close.vout.emplace_back(sh.second, NoteScriptForPubKey(h.vPartner[sh.first].vchPubKey));
            if (amountLive - amountShareSum > 0)
                close.vout.emplace_back(amountLive - amountShareSum, MutualFundScript());
            close.vout.emplace_back(COIN - SC_FEE, ScP2PKH(0x43));
            SignOwned(close);
            return MakeTransactionRef(std::move(close));
        }, 0});
    }
    // RECLAIM at a failed house with nothing owed: the partners' residual settle, which takes the snapshot (the house's
    // first op since it failed) and spends every live escrow coin, at CLOSE's two sizes: 1 partner's 1 coin and 2
    // change coins; the largest house's 4,096 coins and 64 change coins. Partner 0 signs.
    const size_t nSettleFirst = vShape.size();
    for (const bool fBig : {false, true}) {
        const uint32_t s = nShape++;
        auto fnSetup = [this, s, fBig, &mapKeys](size_t k0, size_t k1) {
            {
                LOCK(cs_main);
                for (size_t k = k0; k < k1; k++)
                    SeedRate(BhID(s, k));   // below the failure: the snapshot prices at the 90 days' highest bid before it
            }
            const uint32_t nNoCure = (uint32_t)Tip() + 2;
            MineEmpty(3);
            LOCK(cs_main);
            BhSeed seed = fBig ? BhLargest(1) : BhSeed();
            seed.nChange = fBig ? 64 : 2;
            for (size_t k = k0; k < k1; k++) {
                const uint32_t nID = BhID(s, k);
                CHouse h = BhSeedHouse(*this, nID, seed, mapKeys[nID]);
                h.nLastAttestHeight = 1;
                h.nNoCureHeight = nNoCure;
                h.nMintedUnits = 0;   // nothing owed: the partners may settle as soon as it fails
                WriteHouse(h);
            }
        };
        vShape.push_back(BaseShape{TRANSACTION_HOUSE_VERSION, HOUSE_OP_RECLAIM,
                                   strprintf("the partners' settle at a failed house, taking its snapshot, %s",
                                             fBig ? "64 partners of 64 pledge coins, 64 change coins"
                                                  : "1 partner of 1 coin, 2 change coins"),
                                   fnSetup, [this, s, &mapKeys](size_t k) {
            LOCK(cs_main);
            CHouse h;   // as the tree holds it now
            BOOST_REQUIRE(phousetree->GetHouse(BhID(s, k), h));
            const int nSpend = chainActive.Height() + 1;
            BOOST_REQUIRE(h.status != HOUSE_STATUS_INSOLVENT);   // no snapshot stored: the settle takes it
            BOOST_REQUIRE_EQUAL(HouseEffectiveStatus(h, nSpend), HOUSE_STATUS_INSOLVENT);
            CHouse c = h;   // the snapshot the settle will take, for its forced payouts
            BOOST_REQUIRE(MaterializeInsolvency(c, nSpend, TipCoin, OpPath::BLOCK));
            HouseReclaim rec;
            rec.nHouseID = h.nHouseID;
            rec.nPartnerIndex = 0;
            rec.vchSig = ScDummySigs(1)[0];
            CMutableTransaction mtx;
            mtx.nVersion = TRANSACTION_HOUSE_VERSION;
            mtx.nHouseOp = HOUSE_OP_RECLAIM;
            CAmount amountLive = 0;
            auto fnSpend = [&](const COutPoint& o) {
                mtx.vin.push_back(CTxIn(o));
                amountLive += pcoinsTip->AccessCoin(o).out.nValue;
            };
            for (const HousePartner& p : h.vPartner)
                for (const COutPoint& o : p.vOutPledge)
                    fnSpend(o);
            for (const COutPoint& o : h.EscrowListLoad(HOUSE_ESCROW_LIST_CHANGE))
                fnSpend(o);
            mtx.vin.push_back(CTxIn(Fund()));
            const CAmount amountSenior = SeniorSatsReserved(c.nInsolventUnits + c.nInsolventDepositPrincipal,
                                                            c.nInsolventGoldMg, c.amountInsolventPot, c.nInsolventSatsPerGram);
            const CAmount amountResidual = c.amountInsolventPot > amountSenior ? c.amountInsolventPot - amountSenior : 0;
            const CAmount amountToPartners = std::min(amountResidual, amountLive);
            std::vector<std::pair<size_t, CAmount>> vShare;
            CAmount amountShareSum = 0;
            HouseResidualShares(c, amountToPartners, vShare, amountShareSum);
            BOOST_REQUIRE(!vShare.empty());
            vShare.back().second += amountToPartners - amountShareSum;   // the last share sweeps the rounding
            for (const auto& sh : vShare)
                mtx.vout.emplace_back(sh.second, NoteScriptForPubKey(c.vPartner[sh.first].vchPubKey));
            if (amountLive > amountToPartners)
                mtx.vout.emplace_back(amountLive - amountToPartners, MutualFundScript());
            mtx.vout.emplace_back(COIN - SC_FEE, ScP2PKH(0x52));
            mtx.vchHousePayload = ScEnc(rec);
            rec.vchSig = ScSign(mapKeys.at(h.nHouseID)[0], HouseReclaimSigHash(CTransaction(mtx), h.houseID));
            mtx.vchHousePayload = ScEnc(rec);
            SignOwned(mtx);
            return MakeTransactionRef(std::move(mtx));
        }, 0});
    }
    // CLOSE's setups first: their claim window's run (hundreds of blocks) would age every house seeded before them; the
    // settles' next (3 blocks each)
    for (const BaseShape& shape : vShape)
        if (shape.nOp == HOUSE_OP_CLOSE)
            sweep.Add(shape);
    for (size_t i = nSettleFirst; i < vShape.size(); i++)
        sweep.Add(vShape[i]);
    for (size_t i = 0; i < nSettleFirst; i++)
        if (vShape[i].nOp != HOUSE_OP_CLOSE)
            sweep.Add(vShape[i]);
    sweep.Run();
}

// The pool family, note pools open. Shape s's instance k: house and pool BhID(s, k). CREATE at 1 approver and at the
// most the payload bound holds; ADD_LIQ; REMOVE_LIQ of 1 LP input and of 100 (the most); SWAP each way; RETIRE on the
// approval path (1 approver, the most) and by a partner of an insolvent house.
// Condition 3: CREATE: the house record and status (Open: no clock read), the pool record (a miss): base. ADD_LIQ,
// REMOVE_LIQ, SWAP: the pool record's read and rewrite (~110 B, fixed): base; REMOVE_LIQ's LP inputs: per entry (1,
// 100). RETIRE: the pool's erase and the house record: base; the partner path's status searches at an insolvent house
// not yet snapshotted: base (spans as above).
BOOST_AUTO_TEST_CASE(block_cost_base_sweep_pool, *boost::unit_test::disabled())
{
    BaseSweep sweep(*this);
    sweep.Start();
    const ScNotePoolsOpen open;
    const int PV = TRANSACTION_POOL_VERSION;
    const uint64_t X = 100000, S = 100000;
    const CAmount Y = 100000;
    std::map<uint32_t, std::vector<CKey>> mapKeys;
    uint32_t nShape = 0;
    std::vector<BaseShape> vShape;
    struct Inst {
        CHouse h;
        CPool pool;
    };
    // A shape whose instances are houses of nPartners (threshold nM), each with a pool of (nX, nY, nS) when nS > 0
    auto fnAdd = [&](uint8_t nOp, const std::string& strShape, size_t nPartners, uint32_t nM, uint64_t nX, CAmount nY,
                     uint64_t nS, uint64_t nMinted, const std::function<CTransactionRef(const Inst&, const std::vector<CKey>&)>& fnTx) {
        const uint32_t s = nShape++;
        auto pv = std::make_shared<std::vector<Inst>>();
        auto fnSetup = [this, s, nPartners, nM, nX, nY, nS, nMinted, pv, &mapKeys](size_t k0, size_t k1) {
            {
                LOCK(cs_main);
                if (pv->size() < k1)
                    pv->resize(k1);
                for (size_t k = k0; k < k1; k++) {
                    const uint32_t nID = BhID(s, k);
                    Inst& in = (*pv)[k];
                    in.h = SeedHouse(nID, nPartners, nM, mapKeys[nID]);
                    if (nMinted) {
                        in.h.nMintedUnits = nMinted;
                        WriteHouse(in.h);
                        BOOST_REQUIRE(phousetree->GetHouse(nID, in.h));
                    }
                    if (nS)
                        in.pool = SeedPool(nID, nX, nY, nS);
                    SeedRate(nID);
                    BaseRateDays(*this, nID);
                    if (nPartners == MAX_HOUSE_PARTNERS)   // the large shapes: the house record at its largest
                        BhMaxState(*this, in.h);
                }
            }
            MineEmpty(1);
        };
        vShape.push_back(BaseShape{PV, nOp, strShape, fnSetup, [pv, fnTx, &mapKeys](size_t k) {
            const Inst& in = (*pv)[k];
            return fnTx(in, mapKeys.at(in.h.nHouseID));
        }, 0});
    };
    // CREATE
    for (const bool fBig : {false, true}) {
        PoolCreate c0;
        c0.nFeeBps = POOL_FEE_BPS_DEFAULT;
        c0.vchCreatorPubKey = Bytes(33, 0x02);
        c0.vchCreatorSig = Bytes(72, 0x30);
        const size_t T = fBig ? ScFitApprovers(c0, MAX_POOL_PAYLOAD) : 1;
        fnAdd(POOL_OP_CREATE, strprintf("%u approvers and the creator", T), fBig ? MAX_HOUSE_PARTNERS : 1, (uint32_t)T, 0,
              0, 0, 0, [this, T](const Inst& in, const std::vector<CKey>& vKey) {
            LOCK(cs_main);
            const uint32_t H = in.h.nHouseID;
            const CKey keyCreator = OwnedKey(H, 900);
            PoolCreate c;
            c.nPoolID = H;
            c.nFeeBps = POOL_FEE_BPS_DEFAULT;
            c.nInitNoteUnits = 4000;
            c.amountInitBtx = 4000;
            c.nNoteChangeUnits = 0;
            c.vchCreatorPubKey = ScV(keyCreator.GetPubKey());
            c.vchCreatorSig = Bytes(72, 0x30);
            c.vApproverIndex = ScIndices(T);
            const uint256 houseID = in.h.houseID;
            return MakeTransactionRef(SignedOpTx(TRANSACTION_POOL_VERSION, POOL_OP_CREATE, c, {NoteCoin(keyCreator, H, 4000)},
                {CTxOut(POOL_DUST_VALUE, PoolEscrowScript(H)), CTxOut(4000, PoolEscrowScript(H)),
                 CTxOut(POOL_DUST_VALUE, PoolScriptForPubKey(c.vchCreatorPubKey))},
                [&](PoolCreate& x, const CTransaction& tx) {
                    const uint256 hash = PoolCreateSigHash(tx, houseID);
                    x.vApproverSig = ScApprove(vKey, x.vApproverIndex, hash);
                    x.vchCreatorSig = ScSign(keyCreator, hash);
                }, 4000 + 2 * POOL_DUST_VALUE));
        });
    }
    // ADD_LIQ of 1,000 / 1,000
    fnAdd(POOL_OP_ADD_LIQ, "1,000 notes and 1,000 sats to 100,000 / 100,000 / 100,000", 1, 1, X, Y, S, 0,
          [this, X, Y, S](const Inst& in, const std::vector<CKey>&) {
        LOCK(cs_main);
        const uint32_t H = in.h.nHouseID;
        const CKey keyProv = OwnedKey(H, 901);
        const Bytes vchProv = ScV(keyProv.GetPubKey());
        PoolAddLiq a;
        a.nPoolID = H;
        a.nPriorNoteReserve = X;
        a.amountPriorBtxReserve = Y;
        a.nPriorLpSupply = S;
        a.nAddNoteUnits = 1000;
        a.amountAddBtx = 1000;
        BOOST_REQUIRE(PoolLpMintProportional(a.nAddNoteUnits, a.amountAddBtx, X, Y, S, a.nLpMinted));
        a.nNoteChangeUnits = 0;
        a.vchProviderPubKey = vchProv;
        return MakeTransactionRef(SignedOpTx(TRANSACTION_POOL_VERSION, POOL_OP_ADD_LIQ, a,
            {in.pool.outNote, in.pool.outBtx, NoteCoin(keyProv, H, 1000)},
            {CTxOut(POOL_DUST_VALUE, PoolEscrowScript(H)), CTxOut(Y + 1000, PoolEscrowScript(H)),
             CTxOut(POOL_DUST_VALUE, PoolScriptForPubKey(vchProv))},
            [&](PoolAddLiq& x, const CTransaction& tx) { x.vchProviderSig = ScSign(keyProv, PoolAddLiqSigHash(tx)); },
            1000 + POOL_DUST_VALUE));
    });
    // REMOVE_LIQ of 1 LP input and of the most
    for (const size_t nLp : {(size_t)1, MAX_POOL_LP_INPUTS}) {
        fnAdd(POOL_OP_REMOVE_LIQ, strprintf("%u LP inputs", nLp), 1, 1, X, Y, S, 0,
              [this, nLp, X, Y, S](const Inst& in, const std::vector<CKey>&) {
            LOCK(cs_main);
            const uint32_t H = in.h.nHouseID;
            const CKey keyProv = OwnedKey(H, 902);
            const Bytes vchProv = ScV(keyProv.GetPubKey());
            PoolRemoveLiq r;
            r.nPoolID = H;
            r.nPriorNoteReserve = X;
            r.amountPriorBtxReserve = Y;
            r.nPriorLpSupply = S;
            r.nBurnLp = 500;
            BOOST_REQUIRE(PoolLpRedeemAmounts(r.nBurnLp, X, Y, S, r.nNoteOut, r.amountBtxOut));
            BOOST_REQUIRE(r.nNoteOut > 0 && r.amountBtxOut > 0);
            r.nLpChangeUnits = 0;
            r.vchProviderPubKey = vchProv;
            std::vector<COutPoint> vIn{in.pool.outNote, in.pool.outBtx};
            for (size_t i = 0; i < nLp; i++) {
                const uint64_t nUnits = 500 / nLp + (i < 500 % nLp ? 1 : 0);
                vIn.push_back(OwnedCoin(keyProv, POOL_DUST_VALUE, [&](Coin& c) { c.SetLpShare(H, nUnits); }));
            }
            return MakeTransactionRef(SignedOpTx(TRANSACTION_POOL_VERSION, POOL_OP_REMOVE_LIQ, r, vIn,
                {CTxOut(POOL_DUST_VALUE, PoolEscrowScript(H)), CTxOut(Y - r.amountBtxOut, PoolEscrowScript(H)),
                 CTxOut(POOL_DUST_VALUE, PoolScriptForPubKey(vchProv)), CTxOut(r.amountBtxOut, PoolScriptForPubKey(vchProv))},
                [&](PoolRemoveLiq& x, const CTransaction& tx) { x.vchProviderSig = ScSign(keyProv, PoolRemoveLiqSigHash(tx)); }));
        });
    }
    // SWAP, notes in and sats in
    for (const uint8_t nDir : {POOL_SWAP_NOTE_TO_BTX, POOL_SWAP_BTX_TO_NOTE}) {
        fnAdd(POOL_OP_SWAP, nDir == POOL_SWAP_NOTE_TO_BTX ? "1,000 notes in" : "1,000 sats in", 1, 1, X, Y, S, 0,
              [this, nDir, X, Y, S](const Inst& in, const std::vector<CKey>&) {
            LOCK(cs_main);
            const uint32_t H = in.h.nHouseID;
            const CKey keyProv = OwnedKey(H, 903);
            const Bytes vchProv = ScV(keyProv.GetPubKey());
            PoolSwap w;
            w.nPoolID = H;
            w.nPriorNoteReserve = X;
            w.amountPriorBtxReserve = Y;
            w.nPriorLpSupply = S;
            w.nDirection = nDir;
            w.nAmountIn = 1000;
            w.nNoteChangeUnits = 0;
            w.vchTraderPubKey = vchProv;
            std::vector<COutPoint> vIn{in.pool.outNote, in.pool.outBtx};
            std::vector<CTxOut> vOut;
            CAmount nFundExtra = 0;
            if (nDir == POOL_SWAP_NOTE_TO_BTX) {
                BOOST_REQUIRE(PoolSwapOut(w.nAmountIn, X, (uint64_t)Y, POOL_FEE_BPS_DEFAULT, w.nAmountOut));
                vIn.push_back(NoteCoin(keyProv, H, 1000));
                vOut = {CTxOut(POOL_DUST_VALUE, PoolEscrowScript(H)), CTxOut(Y - (CAmount)w.nAmountOut, PoolEscrowScript(H)),
                        CTxOut((CAmount)w.nAmountOut, PoolScriptForPubKey(vchProv))};
            } else {
                BOOST_REQUIRE(PoolSwapOut(w.nAmountIn, (uint64_t)Y, X, POOL_FEE_BPS_DEFAULT, w.nAmountOut));
                vOut = {CTxOut(POOL_DUST_VALUE, PoolEscrowScript(H)), CTxOut(Y + 1000, PoolEscrowScript(H)),
                        CTxOut(POOL_DUST_VALUE, PoolScriptForPubKey(vchProv))};
                nFundExtra = 1000 + POOL_DUST_VALUE;
            }
            w.nMinOut = w.nAmountOut;
            return MakeTransactionRef(SignedOpTx(TRANSACTION_POOL_VERSION, POOL_OP_SWAP, w, vIn, vOut,
                [&](PoolSwap& x, const CTransaction& tx) { x.vchTraderSig = ScSign(keyProv, PoolSwapSigHash(tx)); },
                nFundExtra));
        });
    }
    // RETIRE at the floor on the approval path: 1 approver, and the most the payload bound holds
    for (const bool fBig : {false, true}) {
        PoolRetire r0;
        r0.nFeeBps = POOL_FEE_BPS_DEFAULT;
        const size_t T = fBig ? ScFitApprovers(r0, MAX_POOL_PAYLOAD) : 1;
        fnAdd(POOL_OP_RETIRE, strprintf("at the floor, %u approvers", T), fBig ? MAX_HOUSE_PARTNERS : 1, (uint32_t)T, 1000,
              1000, POOL_MIN_LIQUIDITY, 1000, [this, T](const Inst& in, const std::vector<CKey>& vKey) {
            LOCK(cs_main);
            PoolRetire r;
            r.nPoolID = in.h.nHouseID;
            r.nPriorNoteReserve = 1000;
            r.amountPriorBtxReserve = 1000;
            r.nPriorLpSupply = POOL_MIN_LIQUIDITY;
            r.nFeeBps = POOL_FEE_BPS_DEFAULT;
            r.nCreateHeight = 1;
            r.nTriggerPartnerIndex = 0;
            r.vApproverIndex = ScIndices(T);
            const uint256 houseID = in.h.houseID;
            return MakeTransactionRef(SignedOpTx(TRANSACTION_POOL_VERSION, POOL_OP_RETIRE, r, {in.pool.outNote, in.pool.outBtx},
                {CTxOut(1000, PoolScriptForPubKey(in.h.vchRedemptionDestPK))},
                [&](PoolRetire& x, const CTransaction& tx) {
                    x.vApproverSig = ScApprove(vKey, x.vApproverIndex, PoolRetireSigHash(tx, houseID));
                }));
        });
    }
    // RETIRE at the floor by one partner of an insolvent house (its rate posted below the failure)
    {
        const uint32_t s = nShape++;
        auto pv = std::make_shared<std::vector<Inst>>();
        auto fnSetup = [this, s, pv](size_t k0, size_t k1) {
            {
                LOCK(cs_main);
                for (size_t k = k0; k < k1; k++)
                    SeedRate(BhID(s, k));
            }
            MineEmpty(3);
            {
                LOCK(cs_main);
                if (pv->size() < k1)
                    pv->resize(k1);
                for (size_t k = k0; k < k1; k++) {
                    Inst& in = (*pv)[k];
                    in.h = SeedInsolvent(BhID(s, k), (uint32_t)chainActive.Height() - 1, 1000);
                    BhMaxState(*this, in.h);
                    in.pool = SeedPool(in.h.nHouseID, 1000, 1000, POOL_MIN_LIQUIDITY);
                }
            }
            MineEmpty(1);
        };
        vShape.push_back(BaseShape{PV, POOL_OP_RETIRE, "at the floor, a partner of an insolvent house", fnSetup,
                                   [this, pv](size_t k) {
            LOCK(cs_main);
            const Inst& in = (*pv)[k];
            const uint32_t H = in.h.nHouseID;
            PoolRetire r;
            r.nPoolID = H;
            r.nPriorNoteReserve = 1000;
            r.amountPriorBtxReserve = 1000;
            r.nPriorLpSupply = POOL_MIN_LIQUIDITY;
            r.nFeeBps = POOL_FEE_BPS_DEFAULT;
            r.nCreateHeight = 1;
            r.nTriggerPartnerIndex = 0;
            r.vchTriggerSig = Bytes(72, 0x30);
            const uint256 houseID = in.h.houseID;
            return MakeTransactionRef(SignedOpTx(TRANSACTION_POOL_VERSION, POOL_OP_RETIRE, r, {in.pool.outNote, in.pool.outBtx},
                {CTxOut(1000, PoolScriptForPubKey(in.h.vchRedemptionDestPK))},
                [&](PoolRetire& x, const CTransaction& tx) { x.vchTriggerSig = ScSign(ScKey(H, 0), PoolRetireSigHash(tx, houseID)); }));
        }, 0});
    }
    for (const BaseShape& shape : vShape)
        sweep.Add(shape);
    sweep.Run();
}

// The per-input reference: blocks of plain spends (version 2, no op) of 1 coin and of 100, to 1 output and to 100, each
// coin cold and distinct. A credit op's inputs carry no script signature, so these coins don't either (an OP_TRUE
// output, spent by an empty script): what is left is the coin's read, spend and undo, which weight prices. An op's
// per-input need less this one's is its side-DB work per input. The P2PKH shape shows a legacy signature hash's cost.
BOOST_AUTO_TEST_CASE(block_cost_base_sweep_plain, *boost::unit_test::disabled())
{
    BaseSweep sweep(*this);
    sweep.Start();
    std::vector<BaseShape> vShape;
    uint32_t nShape = 0;
    struct PlainShape {
        size_t nIn, nOut;
        bool fP2PKH;
    };
    for (const PlainShape& ps : std::vector<PlainShape>{{1, 1, false}, {100, 1, false}, {100, 100, false}, {100, 1, true}}) {
        const size_t nIn = ps.nIn, nOut = ps.nOut;
        const bool fP2PKH = ps.fP2PKH;
        const uint32_t s = nShape++;
        auto pv = std::make_shared<std::vector<std::vector<COutPoint>>>();
        auto fnSetup = [this, s, nIn, fP2PKH, pv](size_t k0, size_t k1) {
            {
                LOCK(cs_main);
                if (pv->size() < k1)
                    pv->resize(k1);
                const CScript scriptTrue = CScript() << OP_TRUE;
                for (size_t k = k0; k < k1; k++) {
                    const CKey key = OwnedKey(3900000 + s, (uint32_t)k);
                    for (size_t i = 0; i < nIn; i++) {
                        if (fP2PKH) {
                            (*pv)[k].push_back(OwnedCoin(key, COIN));
                        } else {
                            const COutPoint o = NewOut();
                            pcoinsTip->AddCoin(o, Coin(CTxOut(COIN, scriptTrue), 1, false, false, false, uint256()), false);
                            (*pv)[k].push_back(o);
                        }
                    }
                }
            }
            MineEmpty(1);
        };
        vShape.push_back(BaseShape{2, 0, strprintf("plain: %u %s coins in, %u out", nIn, fP2PKH ? "P2PKH" : "OP_TRUE", nOut),
                                   fnSetup, [this, nIn, nOut, pv](size_t k) {
            LOCK(cs_main);
            CMutableTransaction mtx;
            mtx.nVersion = 2;
            for (const COutPoint& o : (*pv)[k])
                mtx.vin.push_back(CTxIn(o));
            const CAmount nEach = ((CAmount)nIn * COIN - SC_FEE) / (CAmount)nOut;
            for (size_t i = 0; i < nOut; i++)
                mtx.vout.push_back(CTxOut(nEach, scriptFund));
            SignOwned(mtx);
            return MakeTransactionRef(std::move(mtx));
        }, 0});
    }
    for (const BaseShape& shape : vShape)
        sweep.Add(shape);
    sweep.Run();
}

// The settle family. Shape s's instance k: houses BhID(s, H k + i) for its H houses, each open, attested, with a till far
// above its notes and a rate. EXCHANGE at 1 approver a house and at the most the payload bound holds; NET of 3 houses
// (1 approver, 64) and of 100 (relay policy's most; 1 approver): consensus bounds NET's houses only by the tx's size.
// Condition 3 (security's terms for the bases: each piece of state-dependent work metered, or measured at its largest
// inside the base). Per house in the round (EXCHANGE's two, NET's every one): its record, its rate record, the till (both
// 30-day windows, each attested token's record and charter entry, the pending swaps), its record's rewrite: metered,
// SETTLE_HOUSE_UNITS a house (SettleHouseUnits), measured at BhMaxState houses. Its ledger and partner record: metered.
// The round's own sums and bundles: payload, at the shapes' largest.
BOOST_AUTO_TEST_CASE(block_cost_base_sweep_settle, *boost::unit_test::disabled())
{
    BaseSweep sweep(*this);
    sweep.Start();
    const uint64_t U = 1000;
    std::map<uint32_t, std::vector<CKey>> mapKeys;
    uint32_t nShape = 0;
    std::vector<BaseShape> vShape;
    // House nID of nPartners partners (threshold nM) that may settle at par, its shared reads at their largest
    // (BhMaxState: the per-house work of a settlement at its worst). cs_main held.
    auto fnHouse = [this, U](uint32_t nID, size_t nPartners, uint32_t nM, std::vector<CKey>& vKey) {
        CHouse h = SeedHouse(nID, nPartners, nM, vKey);
        h.nMintedUnits = 10 * U;
        h.amountLastAttestReserves = 10 * COIN;
        WriteHouse(h);
        SeedRate(nID);
        BaseRateDays(*this, nID);
        BOOST_REQUIRE(phousetree->GetHouse(nID, h));
        BhMaxState(*this, h);
        PutUnits([&](CUnitsView& v) { v.Put(SwapPendingKey(nID), (uint64_t)1000); });   // a pending swap: the till's read
        return h;
    };
    // EXCHANGE of 1 g each way
    for (const bool fBig : {false, true}) {
        size_t T = 1;
        if (fBig) {
            SettleExchange x;
            x.vchPresentKeyOfANotes = x.vchPresentKeyOfBNotes = Bytes(33, 0x02);
            x.vchPresentSigOfANotes = x.vchPresentSigOfBNotes = Bytes(72, 0x30);
            for (T = MAX_HOUSE_PARTNERS; T > 0; T--) {
                x.vApproverIndexA = x.vApproverIndexB = ScIndices(T);
                x.vApproverSigA = x.vApproverSigB = std::vector<Bytes>(T, Bytes(72, 0x30));
                if (ScEnc(x).size() <= MAX_SETTLE_PAYLOAD)
                    break;
            }
        }
        const uint32_t s = nShape++;
        auto pv = std::make_shared<std::vector<std::pair<CHouse, CHouse>>>();
        auto fnSetup = [this, s, T, fBig, pv, fnHouse, &mapKeys](size_t k0, size_t k1) {
            {
                LOCK(cs_main);
                if (pv->size() < k1)
                    pv->resize(k1);
                for (size_t k = k0; k < k1; k++) {
                    const uint32_t nA = BhID(s, 2 * k), nB = BhID(s, 2 * k + 1);
                    const size_t nPartners = fBig ? MAX_HOUSE_PARTNERS : 1;
                    (*pv)[k] = {fnHouse(nA, nPartners, (uint32_t)T, mapKeys[nA]), fnHouse(nB, nPartners, (uint32_t)T, mapKeys[nB])};
                }
            }
            MineEmpty(1);
        };
        vShape.push_back(BaseShape{TRANSACTION_SETTLE_VERSION, SETTLE_OP_EXCHANGE,
                                   strprintf("2 x %u approvers, 2 presenters", T), fnSetup, [this, T, U, pv, &mapKeys](size_t k) {
            LOCK(cs_main);
            const CHouse& hA = (*pv)[k].first;
            const CHouse& hB = (*pv)[k].second;
            BhAttestRecent(*this, hA.nHouseID);   // par-eligible: a fresh attestation's till
            BhAttestRecent(*this, hB.nHouseID);
            const std::vector<CKey>& vKeyA = mapKeys.at(hA.nHouseID);
            const std::vector<CKey>& vKeyB = mapKeys.at(hB.nHouseID);
            const CKey keyA = OwnedKey(hA.nHouseID, 900), keyB = OwnedKey(hB.nHouseID, 900);
            const COutPoint oA = NoteCoin(keyA, hA.nHouseID, U), oB = NoteCoin(keyB, hB.nHouseID, U);
            SettleExchange x;
            x.nHouseA = hA.nHouseID;
            x.nHouseB = hB.nHouseID;
            x.nMode = 0;
            x.nUnitsANotes = x.nUnitsBNotes = U;
            x.nCountANotes = x.nCountBNotes = 1;
            x.vchPresentKeyOfANotes = ScV(keyA.GetPubKey());
            x.vchPresentKeyOfBNotes = ScV(keyB.GetPubKey());
            x.vchPresentSigOfANotes = x.vchPresentSigOfBNotes = Bytes(72, 0x30);
            x.nPrevMintedUnitsA = hA.nMintedUnits;
            x.nPrevMintedUnitsB = hB.nMintedUnits;
            x.nPrevLastSettleHeightA = hA.nLastSettleHeight;
            x.nPrevLastSettleHeightB = hB.nLastSettleHeight;
            x.nExpiryHeight = (uint32_t)chainActive.Height() + 10;
            x.vApproverIndexA = x.vApproverIndexB = ScIndices(T);
            x.vApproverSigA = x.vApproverSigB = ScDummySigs(T);
            const uint256 housesID = SettleHousesID({hA.houseID, hB.houseID});
            return MakeTransactionRef(SignedOpTx(TRANSACTION_SETTLE_VERSION, SETTLE_OP_EXCHANGE, x, {oA, oB}, {},
                                                 [&](SettleExchange& y, const CTransaction& tx) {
                const uint256 sighash = SettleExchangeSigHash(tx, housesID);
                y.vApproverSigA = ScApprove(vKeyA, y.vApproverIndexA, sighash);
                y.vApproverSigB = ScApprove(vKeyB, y.vApproverIndexB, sighash);
                y.vchPresentSigOfANotes = ScSign(keyA, sighash);
                y.vchPresentSigOfBNotes = ScSign(keyB, sighash);
            }));
        }, 0});
    }
    // NET of H houses in a ring (each presents the next's notes; every position nets to nothing)
    for (const std::pair<size_t, size_t>& hn : std::vector<std::pair<size_t, size_t>>{{3, 1}, {3, MAX_HOUSE_PARTNERS}, {MAX_SETTLE_NET_HOUSES_POLICY, 1}}) {
        const size_t H = hn.first, T = hn.second;
        const uint32_t s = nShape++;
        auto pv = std::make_shared<std::vector<std::vector<CHouse>>>();
        auto fnSetup = [this, s, H, T, pv, fnHouse, &mapKeys](size_t k0, size_t k1) {
            {
                LOCK(cs_main);
                if (pv->size() < k1)
                    pv->resize(k1);
                for (size_t k = k0; k < k1; k++) {
                    (*pv)[k].clear();
                    for (size_t i = 0; i < H; i++) {
                        const uint32_t nID = BhID(s, H * k + i);
                        (*pv)[k].push_back(fnHouse(nID, T, (uint32_t)T, mapKeys[nID]));
                    }
                }
            }
            MineEmpty(1);
        };
        vShape.push_back(BaseShape{TRANSACTION_SETTLE_VERSION, SETTLE_OP_NET,
                                   strprintf("%u houses x (%u approvers + a presenter)", H, T), fnSetup,
                                   [this, H, T, U, pv, &mapKeys](size_t k) {
            LOCK(cs_main);
            const std::vector<CHouse>& vHouse = (*pv)[k];
            for (const CHouse& h : vHouse)
                BhAttestRecent(*this, h.nHouseID);   // par-eligible: a fresh attestation's till
            std::vector<CKey> vPresenter;
            SettleNet n;
            std::vector<COutPoint> vIn;
            std::vector<uint256> vCanonical;
            for (size_t i = 0; i < H; i++) {
                vPresenter.push_back(OwnedKey(vHouse[i].nHouseID, 900));
                n.vHouseID.push_back(vHouse[i].nHouseID);
                n.vReceive.push_back(0);
                n.vPrevMintedUnits.push_back(vHouse[i].nMintedUnits);
                n.vPrevLastSettleHeight.push_back(vHouse[i].nLastSettleHeight);
                n.vPresentKey.push_back(ScV(vPresenter[i].GetPubKey()));
                n.vPresentSig.push_back(Bytes(72, 0x30));
                n.vApproverIndex.push_back(ScIndices(T));
                n.vApproverSig.push_back(ScDummySigs(T));
                vCanonical.push_back(vHouse[i].houseID);
            }
            // Bundles ascending by (presenter, issuer): house i presents house i+1's notes (the last, the first's)
            for (size_t i = 0; i < H; i++) {
                SettleNetBundle b;
                b.nPresenter = vHouse[i].nHouseID;
                b.nIssuer = vHouse[(i + 1) % H].nHouseID;
                b.nUnits = U;
                b.nCount = 1;
                n.vBundle.push_back(b);
                vIn.push_back(NoteCoin(vPresenter[i], b.nIssuer, U));
            }
            n.nExpiryHeight = (uint32_t)chainActive.Height() + 10;
            const uint256 housesID = SettleHousesID(vCanonical);
            return MakeTransactionRef(SignedOpTx(TRANSACTION_SETTLE_VERSION, SETTLE_OP_NET, n, vIn, {},
                                                 [&](SettleNet& y, const CTransaction& tx) {
                const uint256 sighash = SettleNetSigHash(tx, housesID);
                for (size_t i = 0; i < H; i++) {
                    y.vApproverSig[i] = ScApprove(mapKeys.at(vHouse[i].nHouseID), y.vApproverIndex[i], sighash);
                    y.vPresentSig[i] = ScSign(vPresenter[i], sighash);
                }
            }));
        }, 0});
    }
    for (const BaseShape& shape : vShape)
        sweep.Add(shape);
    sweep.Run();
}

// The token family (version 18). Shape s's instance k: token tag BhID(s, k) (its own token, pool and keys ScKey(tag,
// 0-3)). Each op at its smallest shape and at its largest payload or state: coins in and out at many (TRANSFER, BURN_V2,
// MINT), records present wherever the op reads one (frozen records under every spent coin, a burn chain to extend).
// CREATE and BURN, valid only below the gold and USD switch, run with it off, last.
// Condition 3: every op's token record (at most ~280 B) read and rewritten: base. MINT reads it twice (the so-far and
// block-start views): base. BURN, BURN_V2: the previous burn record and a new one: base (a chain extended). FREEZE,
// UNFREEZE: up to 64 coins they don't spend, read (scripts up to MAX_SCRIPT_SIZE bytes), and 64 records written: per
// entry (a coin at a 10,000-byte script: 1 coin, and 64 of such scripts). Coins in and out (TRANSFER, BURN, BURN_V2,
// MINT): per entry (an input or output: 1 and the most). The pool ops: the pool record and the LP record: base. CREATE,
// CREATE_V2: a miss on the new id: base. Issued inputs' frozen records: metered.
BOOST_AUTO_TEST_CASE(block_cost_base_sweep_token, *boost::unit_test::disabled())
{
    BaseSweep sweep(*this);
    sweep.Start();
    const int V = TRANSACTION_TOKEN_VERSION;
    uint32_t nShape = 0;
    std::vector<BaseShape> vShape;
    struct Inst {
        std::vector<uint256> vToken;   // the instance's tokens (the first is its token)
        CKey keyIssuer, keyFreeze, keyNew, keyHolder;
    };
    auto fnKeys = [this](uint32_t nTag, Inst& in) {
        in.keyIssuer = OwnedKey(nTag, 0);
        in.keyFreeze = OwnedKey(nTag, 1);
        in.keyNew = OwnedKey(nTag, 2);
        in.keyHolder = OwnedKey(nTag, 3);
    };
    size_t nMaxNext = 0;   // the next shape's instances a block at most (0: as many as fit)
    // A shape whose instances get keys and fnSeed's tokens (cs_main held), the records written before the next block
    auto fnAdd = [&](uint8_t nOp, const std::string& strShape, const std::function<void(uint32_t, Inst&)>& fnSeed,
                     const std::function<CTransactionRef(const Inst&)>& fnTx) {
        const uint32_t s = nShape++;
        auto pv = std::make_shared<std::vector<Inst>>();
        auto fnSetup = [this, s, pv, fnSeed, fnKeys](size_t k0, size_t k1) {
            {
                LOCK(cs_main);
                if (pv->size() < k1)
                    pv->resize(k1);
                for (size_t k = k0; k < k1; k++) {
                    Inst& in = (*pv)[k];
                    fnKeys(BhID(s, k), in);
                    if (fnSeed)
                        fnSeed(BhID(s, k), in);
                }
            }
            MineEmpty(1);
        };
        vShape.push_back(BaseShape{V, nOp, strShape, fnSetup, [pv, fnTx](size_t k) { return fnTx((*pv)[k]); }, nMaxNext});
        nMaxNext = 0;
    };
    const CAmount nCreateFee = Params().GetConsensus().GramAt(Tip() + 1).nCreateFeeSats;
    const CTxOut outBurnFee(nCreateFee, CreationBurnScript());
    // A gold token of the instance's (tag), freeze key if fFreeze
    auto fnToken = [this](uint32_t nTag, const Inst& in, bool fFreeze, uint64_t nSupply, uint64_t nFrozen) {
        return SeedToken(nTag, ISSUED_KIND_GOLD_MG, in.keyIssuer, fFreeze ? &in.keyFreeze : nullptr, nSupply, nFrozen);
    };
    // Coins of a token, each with a frozen record of nFrozen (when nFrozen > 0). cs_main held.
    auto fnCoins = [this](const CKey& key, const uint256& token, size_t n, uint64_t nUnits, uint64_t nFrozen) {
        std::vector<COutPoint> v;
        for (size_t i = 0; i < n; i++)
            v.push_back(TokenCoin(key, token, nUnits, nFrozen));
        if (nFrozen)
            PutUnits([&](CUnitsView& u) {
                for (const COutPoint& o : v)
                    u.Put(IssuedFrozenKey(o.hash, o.n), nFrozen);
            });
        return v;
    };

    // CREATE_V2: no freeze key, the shortest strings; a freeze key and every string at its bound
    for (const bool fBig : {false, true}) {
        fnAdd(ISSUED_OP_CREATE_V2, fBig ? "a freeze key, every string at its bound" : "no freeze key, the shortest strings",
              nullptr, [this, fBig, nCreateFee, outBurnFee](const Inst& in) {
            LOCK(cs_main);
            IssuedCreateV2 c;   // a gold token names no unit; the largest record is a general token's, its unit at the bound
            c.nKind = fBig ? ISSUED_KIND_GENERAL : ISSUED_KIND_GOLD_MG;
            c.strTicker = fBig ? std::string(ASSET_TICKER_MAX, 'G') : "G";
            if (fBig) {
                c.strUnitName = std::string(ISSUED_UNIT_NAME_MAX, 'g');
                c.nDecimals = ISSUED_DECIMALS_MAX;
            }
            c.vchIssuerKey = ScV(in.keyIssuer.GetPubKey());
            if (fBig)
                c.vchFreezeKey = ScV(in.keyFreeze.GetPubKey());
            c.nBackingForm = ISSUED_BACKING_OFFCHAIN;
            c.strBackingStatement = fBig ? std::string(ISSUED_STATEMENT_MAX, 's') : "s";
            c.nBurnForms = ISSUED_BURN_FORMS_ALL;
            c.nBurnMinUnits = IssuedBurnMinFloor(c.nKind);
            c.strUpstream = fBig ? std::string(ISSUED_UPSTREAM_MAX, 'u') : "u";
            return MakeTransactionRef(SignedOpTx(TRANSACTION_TOKEN_VERSION, ISSUED_OP_CREATE_V2, c, {}, {outBurnFee},
                [&](IssuedCreateV2& x, const CTransaction& tx) {
                    x.vchIssuerSig = ScSign(in.keyIssuer, IssuedSigHash(tx));
                    if (fBig)
                        x.vchFreezeKeySig = ScSign(in.keyFreeze, IssuedSigHash(tx));
                }, nCreateFee));
        });
    }
    // MINT to 1 output and to MAX_ISSUED_OUTS (the annex's bound)
    for (const size_t nOut : {(size_t)1, MAX_ISSUED_OUTS}) {
        fnAdd(ISSUED_OP_MINT, strprintf("%u outputs", nOut), [fnToken](uint32_t nTag, Inst& in) {
            in.vToken = {fnToken(nTag, in, true, 10000000, 0)};
        }, [this, nOut](const Inst& in) {
            LOCK(cs_main);
            const CScript scriptHolder = GetScriptForDestination(in.keyHolder.GetPubKey().GetID());
            IssuedMint m;
            m.tokenID = in.vToken[0];
            m.nUnits = 1000 * nOut;
            std::vector<CTxOut> vOut;
            std::vector<CIssuedOut> vAnnex;
            for (size_t i = 0; i < nOut; i++) {
                vOut.emplace_back(ISSUED_COIN_VALUE, scriptHolder);
                vAnnex.push_back(ScOut((uint32_t)i, m.tokenID, 1000, 0));
            }
            return MakeTransactionRef(SignedOpTx(TRANSACTION_TOKEN_VERSION, ISSUED_OP_MINT, m, {}, vOut,
                [&](IssuedMint& x, const CTransaction& tx) { x.vchIssuerSig = ScSign(in.keyIssuer, IssuedSigHash(tx)); },
                (CAmount)nOut * ISSUED_COIN_VALUE, vAnnex));
        });
    }
    // BURN_V2: 1 coin, Ethereum form, the token's first burn; 100 coins (frozen records under none: frozen units can't
    // burn), the reference form, extending a burn chain
    for (const bool fBig : {false, true}) {
        fnAdd(ISSUED_OP_BURN_V2, fBig ? "100 coins, the reference form, a burn chain extended" : "1 coin, Ethereum form, the first burn",
              [this, fBig, fnToken](uint32_t nTag, Inst& in) {
            in.vToken = {fnToken(nTag, in, false, 10000000, 0)};
            if (fBig)
                PutUnits([&](CUnitsView& u) {
                    CIssuedToken t;
                    BOOST_REQUIRE(u.Get(IssuedTokenKey(in.vToken[0]), t));
                    CIssuedBurn b;
                    b.nUnits = ISSUED_BURN_MIN_UNITS;
                    b.vchDest = Bytes(ISSUED_BURN_REF_SIZE, 0x22);
                    b.nForm = ISSUED_BURN_OFFCHAIN;
                    b.nHeight = 1;
                    b.nCumUnits = ISSUED_BURN_MIN_UNITS;
                    u.Put(IssuedBurnKey(in.vToken[0], 0), b);
                    t.nBurnSeq = 1;
                    u.Put(IssuedTokenKey(in.vToken[0]), t);
                });
        }, [this, fBig](const Inst& in) {
            LOCK(cs_main);
            const size_t n = fBig ? 100 : 1;
            IssuedBurnV2 b;
            b.tokenID = in.vToken[0];
            b.nUnits = ISSUED_BURN_MIN_UNITS * n;
            b.nForm = fBig ? ISSUED_BURN_OFFCHAIN : ISSUED_BURN_ETHEREUM;
            b.vchDest = fBig ? Bytes(ISSUED_BURN_REF_SIZE, 0x33) : Bytes(20, 0x11);
            std::vector<COutPoint> vIn;
            for (size_t i = 0; i < n; i++)
                vIn.push_back(TokenCoin(in.keyHolder, b.tokenID, ISSUED_BURN_MIN_UNITS));
            return MakeTransactionRef(SignedOpTx(TRANSACTION_TOKEN_VERSION, ISSUED_OP_BURN_V2, b, vIn, {}, ScNoSign()));
        });
    }
    // TRANSFER (no payload): 1 coin in, 1 out; 8 tokens (the most) x 100 coins in, each under a frozen record, one
    // output a token
    for (const bool fBig : {false, true}) {
        fnAdd(ISSUED_OP_TRANSFER, fBig ? "8 tokens x 100 coins in, frozen records under each, 8 out" : "1 coin in, 1 out",
              [fnToken, fBig](uint32_t nTag, Inst& in) {
            const size_t nTokens = fBig ? MAX_ISSUED_TOKENS_PER_TX : 1;
            in.vToken.clear();
            for (size_t t = 0; t < nTokens; t++)
                in.vToken.push_back(fnToken(8 * nTag + (uint32_t)t, in, true, 10000000, fBig ? 5000 : 0));   // tags 8 x tag + t
        }, [this, fBig, fnCoins](const Inst& in) {
            LOCK(cs_main);
            const size_t nCoins = fBig ? 100 : 1;
            const uint64_t nFrozen = fBig ? 50 : 0;
            const CScript scriptHolder = GetScriptForDestination(in.keyHolder.GetPubKey().GetID());
            CMutableTransaction mtx;
            mtx.nVersion = TRANSACTION_TOKEN_VERSION;
            mtx.nIssuedOp = ISSUED_OP_TRANSFER;
            for (size_t t = 0; t < in.vToken.size(); t++) {
                for (const COutPoint& o : fnCoins(in.keyHolder, in.vToken[t], nCoins, 100, nFrozen))
                    mtx.vin.push_back(CTxIn(o));
                mtx.vout.emplace_back(ISSUED_COIN_VALUE, scriptHolder);
                mtx.vIssuedOut.push_back(ScOut((uint32_t)t, in.vToken[t], 100 * nCoins, nFrozen * nCoins));
            }
            mtx.vin.push_back(CTxIn(Fund()));
            mtx.vout.emplace_back(COIN - SC_FEE, ScP2PKH(0x5f));
            SignOwned(mtx);
            return MakeTransactionRef(std::move(mtx));
        });
    }
    // FREEZE and UNFREEZE: 1 coin, no record before; 64 coins (the most), each with a record before; and 64 coins of the
    // longest script a coin carrying units may have (MAX_SCRIPT_SIZE bytes: the op reads coins it doesn't spend, so its
    // own weight doesn't price their size), each with a record before.
    // A script of MAX_SCRIPT_SIZE bytes: OP_TRUE, then one push of the rest (no larger script carries units).
    CScript scriptLongest;
    {
        scriptLongest << OP_TRUE;
        const size_t nPush = MAX_SCRIPT_SIZE - 1 - 3;   // OP_PUSHDATA2 and its 2-byte length
        scriptLongest << std::vector<unsigned char>(nPush, 0x5a);
        BOOST_REQUIRE_EQUAL(scriptLongest.size(), (size_t)MAX_SCRIPT_SIZE);
    }
    for (const uint8_t nOp : {ISSUED_OP_FREEZE, ISSUED_OP_UNFREEZE}) {
        for (const int nForm : {0, 1, 2}) {
            const size_t n = nForm == 0 ? 1 : MAX_ISSUED_FREEZE_OUTPOINTS;
            const bool fFreeze = nOp == ISSUED_OP_FREEZE;
            const bool fRecords = n > 1;
            const bool fLong = nForm == 2;
            if (fLong)
                nMaxNext = 16;   // 64 coins of 10 KB an instance: the per-op figure, not a full block of them in memory
            fnAdd(nOp, strprintf("%u coins%s%s", n, fLong ? strprintf(" of %u-byte scripts", MAX_SCRIPT_SIZE) : "",
                                 fRecords ? ", a record under each" : ""),
                  [fnToken, fFreeze, n](uint32_t nTag, Inst& in) {
                in.vToken = {fnToken(nTag, in, true, 100000, fFreeze ? (n > 1 ? 10 * n : 0) : 50 * n)};
            }, [this, fFreeze, fRecords, fLong, n, fnCoins, scriptLongest](const Inst& in) {
                LOCK(cs_main);
                // FREEZE: from 10 (a record) or 0 (none) to 50; UNFREEZE: from 50 (a record, or the coin's own) to 0
                const uint64_t nBefore = fFreeze ? (fRecords ? 10 : 0) : 50;
                std::vector<COutPoint> vCoin;
                if (fLong) {
                    for (size_t i = 0; i < n; i++)
                        vCoin.push_back(ScriptCoin(scriptLongest, ISSUED_COIN_VALUE,
                                                   [&](Coin& c) { c.SetIssued(in.vToken[0], 100, nBefore); }));
                    PutUnits([&](CUnitsView& u) {
                        for (const COutPoint& o : vCoin)
                            u.Put(IssuedFrozenKey(o.hash, o.n), nBefore);
                    });
                } else {
                    vCoin = fRecords ? fnCoins(in.keyHolder, in.vToken[0], n, 100, nBefore)
                                     : std::vector<COutPoint>{TokenCoin(in.keyHolder, in.vToken[0], 100, nBefore)};
                }
                IssuedFreeze f;
                f.tokenID = in.vToken[0];
                for (const COutPoint& o : vCoin) {
                    f.vOutpoint.push_back(o);
                    f.vFrozen.push_back(fFreeze ? 50 : 0);
                }
                return MakeTransactionRef(SignedOpTx(TRANSACTION_TOKEN_VERSION, fFreeze ? ISSUED_OP_FREEZE : ISSUED_OP_UNFREEZE,
                    f, {}, {}, [&](IssuedFreeze& x, const CTransaction& tx) { x.vchFreezeSig = ScSign(in.keyFreeze, IssuedSigHash(tx)); }));
            });
        }
    }
    // ROTATE_ISSUER; ROTATE_FREEZE to a new key, and its removal
    fnAdd(ISSUED_OP_ROTATE_ISSUER, "a new issuer key", [fnToken](uint32_t nTag, Inst& in) {
        in.vToken = {fnToken(nTag, in, true, 1000000, 0)};
    }, [this](const Inst& in) {
        LOCK(cs_main);
        IssuedRotateIssuer r;
        r.tokenID = in.vToken[0];
        r.vchNewKey = ScV(in.keyNew.GetPubKey());
        return MakeTransactionRef(SignedOpTx(TRANSACTION_TOKEN_VERSION, ISSUED_OP_ROTATE_ISSUER, r, {}, {},
            [&](IssuedRotateIssuer& x, const CTransaction& tx) {
                x.vchIssuerSig = ScSign(in.keyIssuer, IssuedSigHash(tx));
                x.vchNewKeySig = ScSign(in.keyNew, IssuedSigHash(tx));
            }));
    });
    for (const bool fRemove : {false, true}) {
        fnAdd(ISSUED_OP_ROTATE_FREEZE, fRemove ? "the freeze key removed" : "a new freeze key", [fnToken](uint32_t nTag, Inst& in) {
            in.vToken = {fnToken(nTag, in, true, 1000000, 0)};
        }, [this, fRemove](const Inst& in) {
            LOCK(cs_main);
            IssuedRotateFreeze r;
            r.tokenID = in.vToken[0];
            if (!fRemove)
                r.vchNewKey = ScV(in.keyNew.GetPubKey());
            return MakeTransactionRef(SignedOpTx(TRANSACTION_TOKEN_VERSION, ISSUED_OP_ROTATE_FREEZE, r, {}, {},
                [&](IssuedRotateFreeze& x, const CTransaction& tx) {
                    x.vchIssuerSig = ScSign(in.keyIssuer, IssuedSigHash(tx));
                    x.vchFreezeSig = ScSign(in.keyFreeze, IssuedSigHash(tx));
                    if (!fRemove)
                        x.vchNewKeySig = ScSign(in.keyNew, IssuedSigHash(tx));
                }));
        });
    }
    // The pool ops on a gold token with no freeze key: CREATE; ADD, REMOVE and SWAP (each way) on a pool of 600,000
    // units and 66,000,000 sats
    const uint64_t U = 600000;
    const CAmount Ssats = 66000000;
    uint64_t nLpOut = 0, S = 0;
    BOOST_REQUIRE(PoolLpMintInitial(U, Ssats, nLpOut, S));
    fnAdd(ISSUED_OP_POOL_CREATE, "600,000 units and 66,000,000 sats", [fnToken](uint32_t nTag, Inst& in) {
        in.vToken = {fnToken(nTag, in, false, 10000000, 0)};
    }, [this, U, Ssats, nLpOut, nCreateFee, outBurnFee](const Inst& in) {
        LOCK(cs_main);
        const uint256& tokenP = in.vToken[0];
        const CScript scriptPool = TokenPoolScript(tokenP);
        const CScript scriptHolder = GetScriptForDestination(in.keyHolder.GetPubKey().GetID());
        IssuedPoolCreate c;
        c.tokenID = tokenP;
        c.nFeeBps = POOL_FEE_BPS_DEFAULT;
        c.nInitUnits = U;
        c.nInitSats = Ssats;
        c.nLpOut = nLpOut;
        return MakeTransactionRef(SignedOpTx(TRANSACTION_TOKEN_VERSION, ISSUED_OP_POOL_CREATE, c,
            {TokenCoin(in.keyHolder, tokenP, U)},
            {CTxOut(ISSUED_COIN_VALUE, scriptPool), CTxOut(Ssats, scriptPool), CTxOut(ISSUED_COIN_VALUE, scriptHolder), outBurnFee},
            ScNoSign(), Ssats + ISSUED_COIN_VALUE + nCreateFee, {ScOut(0, tokenP, U, 0), ScOut(2, LpTokenID(tokenP), nLpOut, 0)}));
    });
    auto pPools = std::make_shared<std::map<uint256, CTokenPool>>();
    // The instance's pool (its token's), its custody pair and LP token written. cs_main held.
    auto fnPool = [this, U, Ssats, S, nLpOut, pPools, fnToken](uint32_t nTag, Inst& in) {
        in.vToken = {fnToken(nTag, in, false, 10000000, 0)};
        const uint256& tokenP = in.vToken[0];
        const CScript scriptPool = TokenPoolScript(tokenP);
        CTokenPool pool;
        pool.tokenID = tokenP;
        pool.nFeeBps = POOL_FEE_BPS_DEFAULT;
        pool.nLpSupply = S;
        pool.nUnits = U;
        pool.nSats = Ssats;
        pool.outToken = ScriptCoin(scriptPool, ISSUED_COIN_VALUE, [&](Coin& c) {
            c.SetIssued(tokenP, U, 0);
            c.SetCustody();
        });
        pool.outSats = ScriptCoin(scriptPool, Ssats, [&](Coin& c) { c.SetCustody(); });
        pool.nCreateHeight = 1;
        CIssuedToken lp;
        lp.tokenID = LpTokenID(tokenP);
        lp.nKind = ISSUED_KIND_POOL_LP;
        lp.strTicker = "LP";
        lp.nCreateHeight = 1;
        lp.nSupply = nLpOut;
        PutUnits([&](CUnitsView& v) {
            v.Put(TokenPoolKey(tokenP), pool);
            v.Put(IssuedTokenKey(lp.tokenID), lp);
        });
        (*pPools)[tokenP] = pool;
    };
    fnAdd(ISSUED_OP_POOL_ADD, "1% of the pool added", fnPool, [this, U, Ssats, S, pPools](const Inst& in) {
        LOCK(cs_main);
        const uint256& tokenP = in.vToken[0];
        const CTokenPool& pool = pPools->at(tokenP);
        const CScript scriptPool = TokenPoolScript(tokenP);
        const CScript scriptHolder = GetScriptForDestination(in.keyHolder.GetPubKey().GetID());
        IssuedPoolAdd a;
        a.tokenID = tokenP;
        a.nPriorLpSupply = S;
        a.nAddUnits = U / 100;
        a.nAddSats = Ssats / 100;
        BOOST_REQUIRE(PoolLpMintProportional(a.nAddUnits, a.nAddSats, U, Ssats, S, a.nLpMinted));
        return MakeTransactionRef(SignedOpTx(TRANSACTION_TOKEN_VERSION, ISSUED_OP_POOL_ADD, a,
            {pool.outToken, pool.outSats, TokenCoin(in.keyHolder, tokenP, a.nAddUnits)},
            {CTxOut(ISSUED_COIN_VALUE, scriptPool), CTxOut(Ssats + a.nAddSats, scriptPool), CTxOut(ISSUED_COIN_VALUE, scriptHolder)},
            ScNoSign(), a.nAddSats, {ScOut(0, tokenP, U + a.nAddUnits, 0), ScOut(2, LpTokenID(tokenP), a.nLpMinted, 0)}));
    });
    fnAdd(ISSUED_OP_POOL_REMOVE, "half the LP supply out", fnPool, [this, U, Ssats, S, nLpOut, pPools](const Inst& in) {
        LOCK(cs_main);
        const uint256& tokenP = in.vToken[0];
        const CTokenPool& pool = pPools->at(tokenP);
        const CScript scriptPool = TokenPoolScript(tokenP);
        const CScript scriptHolder = GetScriptForDestination(in.keyHolder.GetPubKey().GetID());
        IssuedPoolRemove r;
        r.tokenID = tokenP;
        r.nPriorLpSupply = S;
        r.nBurnLp = nLpOut / 2;
        BOOST_REQUIRE(PoolLpRedeemAmounts(r.nBurnLp, U, Ssats, S, r.nUnitsOut, r.nSatsOut));
        return MakeTransactionRef(SignedOpTx(TRANSACTION_TOKEN_VERSION, ISSUED_OP_POOL_REMOVE, r,
            {pool.outToken, pool.outSats, TokenCoin(in.keyHolder, LpTokenID(tokenP), r.nBurnLp)},
            {CTxOut(ISSUED_COIN_VALUE, scriptPool), CTxOut(Ssats - r.nSatsOut, scriptPool), CTxOut(ISSUED_COIN_VALUE, scriptHolder),
             CTxOut(r.nSatsOut, scriptHolder)},
            ScNoSign(), 0, {ScOut(0, tokenP, U - r.nUnitsOut, 0), ScOut(2, tokenP, r.nUnitsOut, 0)}));
    });
    for (const bool fSell : {true, false}) {
        fnAdd(ISSUED_OP_POOL_SWAP, fSell ? "units in" : "sats in", fnPool, [this, fSell, U, Ssats, pPools](const Inst& in) {
            LOCK(cs_main);
            const uint256& tokenP = in.vToken[0];
            const CTokenPool& pool = pPools->at(tokenP);
            const CScript scriptPool = TokenPoolScript(tokenP);
            const CScript scriptHolder = GetScriptForDestination(in.keyHolder.GetPubKey().GetID());
            IssuedPoolSwap w;
            w.tokenID = tokenP;
            w.fSellTokens = fSell ? 1 : 0;
            if (fSell) {
                w.nAmountIn = 10000;
                BOOST_REQUIRE(PoolSwapOut(w.nAmountIn, U, (uint64_t)Ssats, POOL_FEE_BPS_DEFAULT, w.nAmountOut));
                return MakeTransactionRef(SignedOpTx(TRANSACTION_TOKEN_VERSION, ISSUED_OP_POOL_SWAP, w,
                    {pool.outToken, pool.outSats, TokenCoin(in.keyHolder, tokenP, w.nAmountIn)},
                    {CTxOut(ISSUED_COIN_VALUE, scriptPool), CTxOut(Ssats - (CAmount)w.nAmountOut, scriptPool),
                     CTxOut((CAmount)w.nAmountOut, scriptHolder)},
                    ScNoSign(), 0, {ScOut(0, tokenP, U + w.nAmountIn, 0)}));
            }
            w.nAmountIn = 1000000;
            BOOST_REQUIRE(PoolSwapOut(w.nAmountIn, (uint64_t)Ssats, U, POOL_FEE_BPS_DEFAULT, w.nAmountOut));
            return MakeTransactionRef(SignedOpTx(TRANSACTION_TOKEN_VERSION, ISSUED_OP_POOL_SWAP, w, {pool.outToken, pool.outSats},
                {CTxOut(ISSUED_COIN_VALUE, scriptPool), CTxOut(Ssats + (CAmount)w.nAmountIn, scriptPool),
                 CTxOut(ISSUED_COIN_VALUE, scriptHolder)},
                ScNoSign(), (CAmount)w.nAmountIn + ISSUED_COIN_VALUE,
                {ScOut(0, tokenP, U - w.nAmountOut, 0), ScOut(2, tokenP, w.nAmountOut, 0)}));
        });
    }
    for (const BaseShape& shape : vShape)
        sweep.Add(shape);
    sweep.Run();
}

// The token family's first forms, valid only below the gold and USD switch (the run's shapes with it off): CREATE (a
// freeze key named) and BURN. Shape s's instance k: token tag BhID(s, k), keys ScKey(tag, 0-3).
BOOST_AUTO_TEST_CASE(block_cost_base_sweep_token_early, *boost::unit_test::disabled())
{
    BaseSweep sweep(*this);
    sweep.Start();
    sweep.NativeTokens(false);
    const int V = TRANSACTION_TOKEN_VERSION;
    uint32_t nShape = 0;
    std::vector<BaseShape> vShape;
    struct Inst {
        std::vector<uint256> vToken;
        CKey keyIssuer, keyFreeze, keyNew, keyHolder;
    };
    auto fnKeys = [this](uint32_t nTag, Inst& in) {
        in.keyIssuer = OwnedKey(nTag, 0);
        in.keyFreeze = OwnedKey(nTag, 1);
        in.keyNew = OwnedKey(nTag, 2);
        in.keyHolder = OwnedKey(nTag, 3);
    };
    auto fnAdd = [&](uint8_t nOp, const std::string& strShape, const std::function<void(uint32_t, Inst&)>& fnSeed,
                     const std::function<CTransactionRef(const Inst&)>& fnTx) {
        const uint32_t s = nShape++;
        auto pv = std::make_shared<std::vector<Inst>>();
        auto fnSetup = [this, s, pv, fnSeed, fnKeys](size_t k0, size_t k1) {
            {
                LOCK(cs_main);
                if (pv->size() < k1)
                    pv->resize(k1);
                for (size_t k = k0; k < k1; k++) {
                    Inst& in = (*pv)[k];
                    fnKeys(BhID(s, k), in);
                    if (fnSeed)
                        fnSeed(BhID(s, k), in);
                }
            }
            MineEmpty(1);
        };
        vShape.push_back(BaseShape{V, nOp, strShape, fnSetup, [pv, fnTx](size_t k) { return fnTx((*pv)[k]); }, 0});
    };
    const CAmount nCreateFee = Params().GetConsensus().GramAt(Tip() + 1).nCreateFeeSats;
    const CTxOut outBurnFee(nCreateFee, CreationBurnScript());
    fnAdd(ISSUED_OP_CREATE, "a freeze key named, every string at its bound", nullptr, [this, nCreateFee, outBurnFee](const Inst& in) {
        LOCK(cs_main);
        IssuedCreate c;
        c.nKind = ISSUED_KIND_USD_CENTS;
        c.strTicker = std::string(ASSET_TICKER_MAX, 'A');
        c.vchIssuerKey = ScV(in.keyIssuer.GetPubKey());
        c.vchFreezeKey = ScV(in.keyFreeze.GetPubKey());
        c.vchBackingContract = Bytes(20, 0xaa);
        c.vchBackingAddress = Bytes(20, 0xbc);
        c.strUpstream = std::string(ISSUED_UPSTREAM_MAX, 'u');
        return MakeTransactionRef(SignedOpTx(TRANSACTION_TOKEN_VERSION, ISSUED_OP_CREATE, c, {}, {outBurnFee},
            [&](IssuedCreate& x, const CTransaction& tx) { x.vchIssuerSig = ScSign(in.keyIssuer, IssuedSigHash(tx)); }, nCreateFee));
    });
    for (const bool fBig : {false, true}) {
        fnAdd(ISSUED_OP_BURN, fBig ? "100 coins, a burn chain extended" : "1 coin, the first burn", [this, fBig](uint32_t nTag, Inst& in) {
            in.vToken = {SeedToken(nTag, ISSUED_KIND_USD_CENTS, in.keyIssuer, nullptr, 10000000)};
            if (fBig)
                PutUnits([&](CUnitsView& u) {
                    CIssuedToken t;
                    BOOST_REQUIRE(u.Get(IssuedTokenKey(in.vToken[0]), t));
                    CIssuedBurn b;
                    b.nUnits = ISSUED_BURN_MIN_UNITS;
                    b.vchDest = Bytes(20, 0x22);
                    b.nForm = ISSUED_BURN_ETHEREUM;
                    b.nHeight = 1;
                    b.nCumUnits = ISSUED_BURN_MIN_UNITS;
                    u.Put(IssuedBurnKey(in.vToken[0], 0), b);
                    t.nBurnSeq = 1;
                    u.Put(IssuedTokenKey(in.vToken[0]), t);
                });
        }, [this, fBig](const Inst& in) {
            LOCK(cs_main);
            const size_t n = fBig ? 100 : 1;
            IssuedBurn b;
            b.tokenID = in.vToken[0];
            b.nUnits = ISSUED_BURN_MIN_UNITS * n;
            b.vchEthDest = Bytes(20, 0x11);
            std::vector<COutPoint> vIn;
            for (size_t i = 0; i < n; i++)
                vIn.push_back(TokenCoin(in.keyHolder, b.tokenID, ISSUED_BURN_MIN_UNITS));
            return MakeTransactionRef(SignedOpTx(TRANSACTION_TOKEN_VERSION, ISSUED_OP_BURN, b, vIn, {}, ScNoSign()));
        });
    }
    for (const BaseShape& shape : vShape)
        sweep.Add(shape);
    sweep.Run();
}

namespace {
/** A shape of a note or deposit op whose instances are houses BhID(s, k): fnSeed seeds instance k's house (cs_main held;
 *  it may write more records and returns the house as written), fnTx builds its tx (cs_main held). bRateFirst: the
 *  houses' rates posted, then 3 blocks mined, before fnSeed (for houses fnSeed fails: the snapshot prices at the
 *  highest bid before the failure). */
struct BhFamily {
    ScSetup& f;
    BaseSweep& sweep;
    int nVersion;
    uint32_t nShape = 0;
    std::map<uint32_t, std::vector<CKey>> mapKeys;
    std::vector<BaseShape> vShape;

    using Seed = std::function<CHouse(uint32_t nID, std::vector<CKey>& vKey)>;
    using Tx = std::function<CMutableTransaction(const CHouse& h, const std::vector<CKey>& vKey)>;

    BhFamily(ScSetup& fIn, BaseSweep& sweepIn, int nVersionIn) : f(fIn), sweep(sweepIn), nVersion(nVersionIn) {}

    /** nClockAfter: after the seeding, the chain clock run that many clock blocks (the sweep's blocks are a clock
     *  block apart: a term, a demand's window), then every instance seeded so far attested and rated afresh unless
     *  fRateFirst (a failed house). A live house's 30-day window full (BaseRateDays). */
    void Add(uint8_t nOp, const std::string& strShape, bool fRateFirst, const Seed& fnSeed, const Tx& fnTx, size_t nMax = 0,
             uint64_t nClockAfter = 0)
    {
        const uint32_t s = nShape++;
        auto pv = std::make_shared<std::vector<CHouse>>();
        ScSetup* pf = &f;
        auto* pKeys = &mapKeys;
        auto fnSetup = [pf, s, fRateFirst, fnSeed, pv, pKeys, nClockAfter](size_t k0, size_t k1) {
            if (fRateFirst) {
                {
                    LOCK(cs_main);
                    for (size_t k = k0; k < k1; k++)
                        pf->SeedRate(BhID(s, k));
                }
                pf->MineEmpty(3);
            }
            {
                LOCK(cs_main);
                if (pv->size() < k1)
                    pv->resize(k1);
                for (size_t k = k0; k < k1; k++) {
                    const uint32_t nID = BhID(s, k);
                    (*pv)[k] = fnSeed(nID, (*pKeys)[nID]);
                    if (!fRateFirst) {
                        pf->SeedRate(nID);
                        BaseRateDays(*pf, nID);
                    }
                }
            }
            if (nClockAfter > 0) {
                pf->MineEmpty((int)nClockAfter);
                LOCK(cs_main);
                for (size_t k = 0; k < k1 && !fRateFirst; k++) {
                    CHouse& h = (*pv)[k];
                    BOOST_REQUIRE(phousetree->GetHouse(h.nHouseID, h));
                    h.nLastAttestHeight = (uint32_t)chainActive.Height();
                    pf->WriteHouse(h);
                    BOOST_REQUIRE(phousetree->GetHouse(h.nHouseID, h));
                    pf->SeedRate(h.nHouseID);
                }
            }
            pf->MineEmpty(1);   // the rates in effect
        };
        vShape.push_back(BaseShape{nVersion, nOp, strShape, fnSetup, [pv, fnTx, pKeys](size_t k) {
            LOCK(cs_main);
            const CHouse& h = (*pv)[k];
            return MakeTransactionRef(fnTx(h, pKeys->at(h.nHouseID)));
        }, nMax});
    }
    void Run()
    {
        for (const BaseShape& shape : vShape)
            sweep.Add(shape);
        sweep.Run();
    }
};

/** House nID, nPartners partners (threshold nM), nMinted units out (and nTokenUnits locked). cs_main held. */
CHouse BhNoteHouse(ScSetup& f, uint32_t nID, size_t nPartners, uint32_t nM, uint64_t nMinted, std::vector<CKey>& vKey,
                   uint64_t nTokenUnits = 0)
{
    CHouse h = f.SeedHouse(nID, nPartners, nM, vKey);
    h.nMintedUnits = nMinted;
    h.nTokenUnits = nTokenUnits;
    f.WriteHouse(h);
    BOOST_REQUIRE(phousetree->GetHouse(nID, h));
    return h;
}
} // namespace

// The note family but MINT (version 13; CLAIM is refused from the switch). Shape s's instance k: house BhID(s, k), its
// holder key OwnedKey(BhID, 900) and other keys from ScKey(BhID, 900+). Each op at its smallest shape and at its largest
// payload or state: 100 note outputs (MAX_NOTE_OUTPUTS) where the op takes units lists, 64 approvers, the most entries
// (400 discharges, 2,000 marks, 64 token claims, 100 collections), a house of 64 partners pledging in 64 coins each
// where the op reads the partner record.
// Condition 3: the notes and coins in and out (TRANSFER, REDEEM, UNLOCK, DEMAND, PROTEST): per entry (1 and 100).
// TRANSFER, LOCK, UNLOCK, DEMAND: the house record and status: base; at a members-only house one member record an
// output: per entry (the house case's members-only TRANSFER); DEMAND's choice form: the charter, 8 token records and
// the USD rate: base (8 charter tokens). REDEEM: plain: the till at a stressed house: base (BhMaxState); the discharge:
// per entry a bid read a demand height: metered per entry (the slope of 1, 100 and 400 entries, each demand at its own
// height); the till at a stressed house: base (BhMaxState, the one-entry shape); its choice form: per token-paid entry
// a token record, a USD bid and the in-time clock reads: metered per such entry (the 400-entry choice form, 64 paid a
// token of a choice of 8, less the plain 400); the house's token coins' frozen records: metered per issued input (the
// issued-input term). PROTEST, SWAP_PROTEST: the demand's lapse search and the last episode's cure search: base (spans
// as above). TOKEN_KEYSET: the house's partner record: metered. TOKEN_POST: up to 2,000 mark reads and records: per
// entry (1, 2,000). TOKEN_CLAIM: each entry's keyset record (~1.9 KB, read once an id) and its reads: per entry (at 4
// tries: 1, 64). TOKEN_COLLECT, CLAIM_COLLECT: up to 100 claim records and the status searches: per entry (1, 100).
// SWAP: the till at a stressed house: base (BhMaxState). The swap ops: the swap record (~0.25 KB) and the rate record:
// base; SWAP_PAY's and SWAP_CLAIM's ledger rewrite: metered. CLAIM_REGISTER: the partner record: metered; the claim
// record and the block-end header rewrite: base.
BOOST_AUTO_TEST_CASE(block_cost_base_sweep_note, *boost::unit_test::disabled())
{
    // The 400-entry discharge puts each demand at its own height below the tip: room for them, however few shapes run
    // (before the ledger reference's seeding, which the blocks would age)
    if (Tip() < (int)MAX_NOTE_DISCHARGE_ENTRIES + 20)
        MineEmpty((int)MAX_NOTE_DISCHARGE_ENTRIES + 20 - Tip());
    BaseSweep sweep(*this);
    sweep.Start();
    const size_t P = MAX_HOUSE_PARTNERS;
    const int N = TRANSACTION_NOTE_VERSION;
    const uint64_t U = 1000;
    BhFamily fam(*this, sweep, N);
    auto fnHolder = [this](const CHouse& h) { return OwnedKey(h.nHouseID, 900); };

    // TRANSFER by the holder: 1 note in, 1 out; 100 in, 100 out
    for (const size_t n : {(size_t)1, MAX_NOTE_OUTPUTS}) {
        fam.Add(NOTE_OP_TRANSFER, strprintf("%u notes in, %u out", n, n), false, [this, n, U](uint32_t nID, std::vector<CKey>& vKey) {
            return BhNoteHouse(*this, nID, 1, 1, n * U, vKey);
        }, [this, n, U, fnHolder](const CHouse& h, const std::vector<CKey>&) {
            const CKey holder = fnHolder(h);
            std::vector<COutPoint> vIn;
            std::vector<CTxOut> vOut;
            NoteTransfer t;
            t.nHouseID = h.nHouseID;
            for (size_t i = 0; i < n; i++) {
                vIn.push_back(NoteCoin(holder, h.nHouseID, U));
                vOut.emplace_back(NOTE_DUST_VALUE, ScP2PKH(0x60));
                t.vUnits.push_back(U);
            }
            t.nDemandHeight = 0;
            t.vchSenderPubKey = ScV(holder.GetPubKey());
            t.vchSenderSig = ScDummySigs(1)[0];
            return SignedOpTx(TRANSACTION_NOTE_VERSION, NOTE_OP_TRANSFER, t, vIn, vOut, [&](NoteTransfer& x, const CTransaction& tx) {
                x.vchSenderSig = ScSign(holder, NoteTransferSigHash(tx));
            });
        });
    }
    // REDEEM, plain: 1 note; 100 notes
    for (const size_t n : {(size_t)1, MAX_NOTE_OUTPUTS}) {
        fam.Add(NOTE_OP_REDEEM, strprintf("plain, %u notes", n), false, [this, n, U](uint32_t nID, std::vector<CKey>& vKey) {
            return BhNoteHouse(*this, nID, 1, 1, n * U, vKey);
        }, [this, n, U, fnHolder](const CHouse& h, const std::vector<CKey>&) {
            const CKey holder = fnHolder(h);
            std::vector<COutPoint> vIn;
            for (size_t i = 0; i < n; i++)
                vIn.push_back(NoteCoin(holder, h.nHouseID, U));
            NoteRedeem r;
            r.nHouseID = h.nHouseID;
            r.vchHolderPubKey = ScV(holder.GetPubKey());
            r.vchHolderSig = ScDummySigs(1)[0];
            return SignedOpTx(TRANSACTION_NOTE_VERSION, NOTE_OP_REDEEM, r, vIn, {}, [&](NoteRedeem& x, const CTransaction& tx) {
                x.vchHolderSig = ScSign(holder, NoteRedeemSigHash(tx));
            });
        });
    }
    // REDEEM, plain, 1 note, at a stressed house whose shared reads are at their largest (BhMaxState: the gold till's
    // token half)
    fam.Add(NOTE_OP_REDEEM, "plain, 1 note, a stressed house of 8 attested tokens", false, [this, U](uint32_t nID, std::vector<CKey>& vKey) {
        CHouse h = BhNoteHouse(*this, nID, 1, 1, 10 * U, vKey);
        h.nStressSinceHeight = (uint32_t)chainActive.Height() - 1;
        h.amountLastAttestReserves = 10 * COIN;   // a till above the floor: no spread owed, the till still read in full
        WriteHouse(h);
        BOOST_REQUIRE(phousetree->GetHouse(nID, h));
        BhMaxState(*this, h);
        PutUnits([&](CUnitsView& v) { v.Put(SwapPendingKey(nID), (uint64_t)1000); });   // a pending swap: the till's read
        return h;
    }, [this, U, fnHolder](const CHouse& h, const std::vector<CKey>&) {
        BhAttestRecent(*this, h.nHouseID);   // the till read in full
        const CKey holder = fnHolder(h);
        NoteRedeem r;
        r.nHouseID = h.nHouseID;
        r.vchHolderPubKey = ScV(holder.GetPubKey());
        r.vchHolderSig = ScDummySigs(1)[0];
        return SignedOpTx(TRANSACTION_NOTE_VERSION, NOTE_OP_REDEEM, r, {NoteCoin(holder, h.nHouseID, U)}, {},
                          [&](NoteRedeem& x, const CTransaction& tx) { x.vchHolderSig = ScSign(holder, NoteRedeemSigHash(tx)); });
    });
    // REDEEM as a discharge of pre-authorized demands, authorized by the house's rate key: 1 entry at an open house; 1,
    // 100 and 400 (the most) at its largest state: each demand at its own height with its bid recorded (a bid read a
    // height), at a stressed house whose shared reads are at their largest (BhMaxState: the till read in full, no spread
    // owed). The three at the largest state give the per-entry slope; the one-entry shape there, the fixed part.
    for (const std::pair<size_t, bool>& shape : std::vector<std::pair<size_t, bool>>{
             {1, false}, {1, true}, {100, true}, {MAX_NOTE_DISCHARGE_ENTRIES, true}}) {
        const size_t E = shape.first;
        const bool fMost = shape.second;
        fam.Add(NOTE_OP_REDEEM, strprintf("a discharge of %u, house-authorized%s", E,
                                          fMost ? ", each demand at its own height, a stressed house of 8 attested tokens" : ""),
                false, [this, E, U, fMost](uint32_t nID, std::vector<CKey>& vKey) {
            CHouse h = BhNoteHouse(*this, nID, 1, 1, E * U, vKey);
            PutUnits([&](CUnitsView& v) { v.Put(RateKeyKey(nID), ScV(ScKey(nID, 901).GetPubKey())); });
            if (fMost) {
                h.nStressSinceHeight = (uint32_t)chainActive.Height() - 1;
                h.amountLastAttestReserves = 10 * COIN;   // a till above the floor: no spread owed, the till still read
                WriteHouse(h);
                BOOST_REQUIRE(phousetree->GetHouse(nID, h));
                BhMaxState(*this, h);
                PutUnits([&](CUnitsView& v) { v.Put(SwapPendingKey(nID), (uint64_t)1000); });
            }
            return h;
        }, [this, E, U, fMost](const CHouse& h, const std::vector<CKey>&) {
            if (fMost)
                BhAttestRecent(*this, h.nHouseID);   // the till read in full
            const CKey keyRate = ScKey(h.nHouseID, 901);
            // Entry k's demand height: the parent's, or (the largest state) k blocks before it, each with its bid recorded
            auto fnDemandH = [fMost](size_t k) { return (uint32_t)chainActive.Height() - 1 - (fMost ? (uint32_t)k : 0); };
            if (fMost)
                PutUnits([&](CUnitsView& v) {
                    for (size_t k = 0; k < E; k++)
                        v.Put(DemandBidKey(h.nHouseID, fnDemandH(k)), (uint64_t)100000);
                });
            std::map<uint256, uint32_t> mapTag;   // entry demand id -> its coin's demand tag
            std::vector<NoteDischargeEntry> vEntry;
            for (size_t k = 0; k < E; k++) {
                const CKey key = ScKey(h.nHouseID, 2000 + (uint32_t)k);
                NoteDischargeEntry e;
                const std::string strID = strprintf("base discharge %u %u", h.nHouseID, (unsigned)k);
                e.demandId = Hash(strID.begin(), strID.end());
                e.vchHolderPubKey = ScV(key.GetPubKey());
                e.vPreAuthUnits = {U};
                const CScript payout = ScP2PKH((uint8_t)(1 + k % 200));
                e.vchPayoutScript = Bytes(payout.begin(), payout.end());
                e.vchPreAuthSig = ScSign(key, NotePreAuthSigHash(h.nHouseID, e.vPreAuthUnits, e.vchPayoutScript, e.demandId,
                                                                 DemandTokenChoice()));
                mapTag[e.demandId] = NoteDemandTag(fnDemandH(k), NOTE_DEMAND_MODE_PREAUTH);
                vEntry.push_back(e);
            }
            std::sort(vEntry.begin(), vEntry.end(),
                      [](const NoteDischargeEntry& x, const NoteDischargeEntry& y) { return x.demandId < y.demandId; });
            std::vector<COutPoint> vIn;
            std::vector<CTxOut> vOut;
            const CAmount amountPay = NOTE_DUST_VALUE + 101000;   // the dust back and 1 g at above the bid
            for (const NoteDischargeEntry& e : vEntry) {
                const uint32_t nTag = mapTag[e.demandId];
                vIn.push_back(ScriptCoin(NoteDemandCustodyScript(e.vchHolderPubKey, e.demandId), NOTE_DUST_VALUE,
                                         [&](Coin& c) { c.SetNote(h.nHouseID, U, nTag); }));
                vOut.emplace_back(amountPay, CScript(e.vchPayoutScript.begin(), e.vchPayoutScript.end()));
            }
            NoteRedeem r;
            r.nHouseID = h.nHouseID;
            r.fPreAuthDischarge = 1;
            r.vDischarge = vEntry;
            r.nRateNamed = 100000;
            r.vchHolderPubKey = ScV(keyRate.GetPubKey());
            r.vchHolderSig = ScDummySigs(1)[0];
            const uint256 houseID = h.houseID;
            return SignedOpTx(TRANSACTION_NOTE_VERSION, NOTE_OP_REDEEM, r, vIn, vOut, [&](NoteRedeem& x, const CTransaction& tx) {
                x.vchHolderSig = ScSign(keyRate, NoteDischargeHouseSigHash(tx, houseID));
            }, (CAmount)E * amountPay);
        });
    }
    // REDEEM's choice form (a discharge restating each demand's token choice, NOTE_DISCHARGE_CHOICE): 64 entries; 400.
    // The first 64 (the annex's most, MAX_ISSUED_OUTS), each demand made within the hour (its bids recorded), with a USD
    // choice of 8 tokens (a transaction's most, MAX_ISSUED_TOKENS_PER_TX) and paid 1 unit of one (a token record, a USD
    // bid and the in-time clock reads an entry), from 8 coins of the house's (their frozen records read), at a stressed
    // house of 8 attested tokens. The 336 others restate no choice (8 tokens for each of 400 entries would pass the
    // payload's bound, 100,000 bytes) and are paid their sECX, each demand at its own height with its bid recorded, as
    // the plain discharge's 400: the 400 here less that one gives the token-paid entries' term, and the 64 checks it.
    for (const size_t E : {MAX_ISSUED_OUTS, MAX_NOTE_DISCHARGE_ENTRIES}) {
        const size_t T = MAX_ISSUED_TOKENS_PER_TX, N = MAX_ISSUED_OUTS;
        auto pTokens = std::make_shared<std::map<uint32_t, std::vector<uint256>>>();   // house -> its 8 USD tokens
        fam.Add(NOTE_OP_REDEEM, strprintf("a choice discharge of %u, house-authorized, %u paid a token of a USD choice of "
                                          "%u, a stressed house of 8 attested tokens", E, N, T),
                false, [this, E, T, U, pTokens](uint32_t nID, std::vector<CKey>& vKey) {
            CHouse h = BhNoteHouse(*this, nID, 1, 1, E * U, vKey);
            PutUnits([&](CUnitsView& v) { v.Put(RateKeyKey(nID), ScV(ScKey(nID, 901).GetPubKey())); });
            h.nStressSinceHeight = (uint32_t)chainActive.Height() - 1;
            h.amountLastAttestReserves = 10 * COIN;
            WriteHouse(h);
            BOOST_REQUIRE(phousetree->GetHouse(nID, h));
            BhMaxState(*this, h);
            PutUnits([&](CUnitsView& v) { v.Put(SwapPendingKey(nID), (uint64_t)1000); });
            std::vector<uint256>& vToken = (*pTokens)[nID];
            for (uint32_t t = 0; t < T; t++)
                vToken.push_back(SeedToken(300000000 + 8 * (nID - 3000000) + t, ISSUED_KIND_USD_CENTS,
                                           ScKey(nID, 3000 + t), nullptr, 1000000));
            std::sort(vToken.begin(), vToken.end());
            return h;
        }, [this, E, T, N, U, pTokens](const CHouse& h, const std::vector<CKey>&) {
            BhAttestRecent(*this, h.nHouseID);
            const CKey keyRate = ScKey(h.nHouseID, 901);
            const std::vector<uint256>& vToken = (*pTokens)[h.nHouseID];
            // Entry k's demand: a choice's, k % 3 blocks before the tip (within the hour when its block connects, two
            // blocks on); the others' each at its own height below those
            auto fnDemandH = [N](size_t k) {
                return (uint32_t)chainActive.Height() - (uint32_t)(k < N ? k % 3 : 3 + (k - N));
            };
            PutUnits([&](CUnitsView& v) {
                for (size_t k = 0; k < 3; k++)
                    v.Put(DemandUsdBidKey(h.nHouseID, fnDemandH(k)), (uint64_t)9000);
                for (size_t k = 0; k < E; k++)
                    v.Put(DemandBidKey(h.nHouseID, fnDemandH(k)), (uint64_t)100000);
            });
            std::vector<NoteDischargeEntry> vEntry;
            std::vector<CKey> vHolder;
            for (size_t k = 0; k < E; k++) {
                const CKey key = ScKey(h.nHouseID, 2000 + (uint32_t)k);
                NoteDischargeEntry e;
                const std::string strID = strprintf("base choice discharge %u %u", h.nHouseID, (unsigned)k);
                e.demandId = Hash(strID.begin(), strID.end());
                e.vchHolderPubKey = ScV(key.GetPubKey());
                e.vPreAuthUnits = {U};
                const CScript payout = ScP2PKH((uint8_t)(1 + k % 200));
                e.vchPayoutScript = Bytes(payout.begin(), payout.end());
                vEntry.push_back(e);
                vHolder.push_back(key);
            }
            std::vector<size_t> vOrder(E);   // the entries in demand id order, each with its holder key
            for (size_t k = 0; k < E; k++)
                vOrder[k] = k;
            std::sort(vOrder.begin(), vOrder.end(),
                      [&](size_t x, size_t y) { return vEntry[x].demandId < vEntry[y].demandId; });
            std::vector<NoteDischargeEntry> vSorted;
            std::vector<DemandTokenChoice> vChoice;
            std::vector<COutPoint> vIn;
            std::vector<CTxOut> vOut;
            std::vector<CIssuedOut> vAnnex;
            const CAmount amountPay = NOTE_DUST_VALUE + 101000;
            for (size_t k = 0; k < E; k++) {
                NoteDischargeEntry e = vEntry[vOrder[k]];
                DemandTokenChoice choice;   // none past the first N
                if (k < N) {
                    choice.nKind = ISSUED_KIND_USD_CENTS;
                    choice.vTokenID = vToken;
                    vAnnex.push_back(ScOut((uint32_t)k, vToken[k % T], 1, 0));
                }
                e.vchPreAuthSig = ScSign(vHolder[vOrder[k]], NotePreAuthSigHash(h.nHouseID, e.vPreAuthUnits,
                                                                                e.vchPayoutScript, e.demandId, choice));
                const uint32_t nTag = NoteDemandTag(fnDemandH(k), k < N ? NOTE_DEMAND_MODE_PREAUTH_CHOICE
                                                                       : NOTE_DEMAND_MODE_PREAUTH);
                vIn.push_back(ScriptCoin(NoteDemandCustodyScript(e.vchHolderPubKey, e.demandId), NOTE_DUST_VALUE,
                                         [&](Coin& c) { c.SetNote(h.nHouseID, U, nTag); }));
                vOut.emplace_back(amountPay, CScript(e.vchPayoutScript.begin(), e.vchPayoutScript.end()));
                vSorted.push_back(e);
                vChoice.push_back(choice);
            }
            // The house's token coins: N / T units of each token, each with a frozen-units record of 0 (so the checks'
            // frozen read finds one)
            for (size_t t = 0; t < T; t++) {
                const COutPoint o = TokenCoin(OwnedKey(h.nHouseID, 3100 + (uint32_t)t), vToken[t], N / T);
                PutUnits([&](CUnitsView& v) { v.Put(IssuedFrozenKey(o.hash, o.n), (uint64_t)0); });
                vIn.push_back(o);
            }
            NoteRedeem r;
            r.nHouseID = h.nHouseID;
            r.fPreAuthDischarge = NOTE_DISCHARGE_CHOICE;
            r.vDischarge = vSorted;
            r.vDischargeChoice = vChoice;
            r.nRateNamed = 100000;
            r.vchHolderPubKey = ScV(keyRate.GetPubKey());
            r.vchHolderSig = ScDummySigs(1)[0];
            const uint256 houseID = h.houseID;
            return SignedOpTx(TRANSACTION_NOTE_VERSION, NOTE_OP_REDEEM, r, vIn, vOut, [&](NoteRedeem& x, const CTransaction& tx) {
                x.vchHolderSig = ScSign(keyRate, NoteDischargeHouseSigHash(tx, houseID));
            }, (CAmount)E * amountPay, vAnnex);
        });
    }
    // LOCK: the holder's signature and 1 approver; 64
    for (const size_t T : {(size_t)1, P}) {
        fam.Add(NOTE_OP_LOCK, strprintf("%u approvers", T), false, [this, T, U](uint32_t nID, std::vector<CKey>& vKey) {
            return BhNoteHouse(*this, nID, T, (uint32_t)T, U, vKey);
        }, [this, U, fnHolder](const CHouse& h, const std::vector<CKey>& vKey) {
            const CKey holder = fnHolder(h);
            const COutPoint oNote = NoteCoin(holder, h.nHouseID, U);
            NoteLock l;
            l.nHouseID = h.nHouseID;
            l.nUnits = U;
            l.vchHolderPubKey = ScV(holder.GetPubKey());
            l.vchHolderSig = ScDummySigs(1)[0];
            l.vApproverIndex = ScIndices(h.nThresholdM);
            l.vApproverSig = ScDummySigs(h.nThresholdM);
            const uint256 houseID = h.houseID;
            return SignedOpTx(TRANSACTION_NOTE_VERSION, NOTE_OP_LOCK, l, {oNote}, {}, [&](NoteLock& x, const CTransaction& tx) {
                const uint256 sighash = NoteLockSigHash(tx, houseID);
                x.vchHolderSig = ScSign(holder, sighash);
                x.vApproverSig = ScApprove(vKey, x.vApproverIndex, sighash);
            });
        });
    }
    // UNLOCK: 1 approver, 1 output; 64 approvers, 100 outputs; 1 approver, 100 outputs (the outputs' slope apart from
    // the approvers')
    for (const std::pair<size_t, size_t>& shape : std::vector<std::pair<size_t, size_t>>{
             {1, 1}, {P, MAX_NOTE_OUTPUTS}, {1, MAX_NOTE_OUTPUTS}}) {
        const size_t T = shape.first, n = shape.second;
        fam.Add(NOTE_OP_UNLOCK, strprintf("%u approvers, %u outputs", T, n), false, [this, T, n, U](uint32_t nID, std::vector<CKey>& vKey) {
            return BhNoteHouse(*this, nID, T, (uint32_t)T, n * U, vKey, n * U);
        }, [this, n, U, fnHolder](const CHouse& h, const std::vector<CKey>& vKey) {
            const Bytes vchHolder = ScV(fnHolder(h).GetPubKey());
            NoteUnlock u;
            u.nHouseID = h.nHouseID;
            std::vector<CTxOut> vOut;
            for (size_t i = 0; i < n; i++) {
                u.vUnits.push_back(U);
                vOut.emplace_back(NOTE_DUST_VALUE, NoteScriptForPubKey(vchHolder));
            }
            u.vApproverIndex = ScIndices(h.nThresholdM);
            u.vApproverSig = ScDummySigs(h.nThresholdM);
            const uint256 houseID = h.houseID;
            return SignedOpTx(TRANSACTION_NOTE_VERSION, NOTE_OP_UNLOCK, u, {}, vOut, [&](NoteUnlock& x, const CTransaction& tx) {
                x.vApproverSig = ScApprove(vKey, x.vApproverIndex, NoteUnlockSigHash(tx, houseID));
            }, (CAmount)n * NOTE_DUST_VALUE);
        });
    }
    // DEMAND with a pre-authorized payout: 1 note; 100 notes in, 100 custody outputs
    for (const size_t n : {(size_t)1, MAX_NOTE_OUTPUTS}) {
        fam.Add(NOTE_OP_DEMAND, strprintf("pre-authorized, %u notes", n), false, [this, n, U](uint32_t nID, std::vector<CKey>& vKey) {
            return BhNoteHouse(*this, nID, 1, 1, n * U, vKey);
        }, [this, n, U, fnHolder](const CHouse& h, const std::vector<CKey>&) {
            const CKey holder = fnHolder(h);
            const Bytes vchHolder = ScV(holder.GetPubKey());
            NoteDemand d;
            d.nHouseID = h.nHouseID;
            d.vchHolderPubKey = vchHolder;
            d.fPreAuth = NOTE_DEMAND_MODE_PREAUTH;
            const CScript payout = ScP2PKH(0x61);
            d.vchPayoutScript = Bytes(payout.begin(), payout.end());
            d.nBidHeight = (uint32_t)chainActive.Height();
            CMutableTransaction mtx;
            mtx.nVersion = TRANSACTION_NOTE_VERSION;
            for (size_t i = 0; i < n; i++) {
                mtx.vin.push_back(CTxIn(NoteCoin(holder, h.nHouseID, U)));
                d.vUnits.push_back(U);
            }
            mtx.vin.push_back(CTxIn(Fund()));
            const uint256 demandId = NoteDemandId(CTransaction(mtx), d.vUnits, d.vchPayoutScript, DemandTokenChoice(), d.nBidHeight);
            for (size_t i = 0; i < n; i++)
                mtx.vout.emplace_back(NOTE_DUST_VALUE, NoteDemandCustodyScript(vchHolder, demandId));
            mtx.vout.emplace_back(COIN - SC_FEE, ScP2PKH(0x62));
            d.vchPreAuthSig = ScSign(holder, NotePreAuthSigHash(d.nHouseID, d.vUnits, d.vchPayoutScript, demandId, DemandTokenChoice()));
            d.vchHolderSig = ScDummySigs(1)[0];
            ScSetOp(mtx, NOTE_OP_DEMAND, ScEnc(d));
            d.vchHolderSig = ScSign(holder, NoteDemandSigHash(CTransaction(mtx)));
            ScSetOp(mtx, NOTE_OP_DEMAND, ScEnc(d));
            SignOwned(mtx);
            return mtx;
        });
    }
    // DEMAND's choice form: 1 note of 10 g (a choice's least), a USD choice of 8 tokens, each a live native entry of the
    // house's charter (the charter, 8 token records and the USD rate read), at a house of 8 attested tokens
    {
        auto pChoice = std::make_shared<std::map<uint32_t, DemandTokenChoice>>();
        fam.Add(NOTE_OP_DEMAND, strprintf("pre-authorized, 1 note of 10 g, a USD choice of %u charter tokens", MAX_CHARTER_TOKENS),
                false, [this, pChoice](uint32_t nID, std::vector<CKey>& vKey) {
            CHouse h = BhNoteHouse(*this, nID, 1, 1, NOTE_SWAP_MIN_MG, vKey);   // the choice's least, 10 g
            (*pChoice)[nID] = BhChoiceCharter(*this, nID, 500000000);
            BhMaxState(*this, h);
            return h;
        }, [this, fnHolder, pChoice](const CHouse& h, const std::vector<CKey>&) {
            const uint64_t U = NOTE_SWAP_MIN_MG;
            const CKey holder = fnHolder(h);
            const Bytes vchHolder = ScV(holder.GetPubKey());
            NoteDemand d;
            d.nHouseID = h.nHouseID;
            d.vchHolderPubKey = vchHolder;
            d.fPreAuth = NOTE_DEMAND_MODE_PREAUTH_CHOICE;
            d.choice = (*pChoice)[h.nHouseID];
            const CScript payout = ScP2PKH(0x61);
            d.vchPayoutScript = Bytes(payout.begin(), payout.end());
            d.nBidHeight = (uint32_t)chainActive.Height();
            d.vUnits.push_back(U);
            CMutableTransaction mtx;
            mtx.nVersion = TRANSACTION_NOTE_VERSION;
            mtx.vin.push_back(CTxIn(NoteCoin(holder, h.nHouseID, U)));
            mtx.vin.push_back(CTxIn(Fund()));
            const uint256 demandId = NoteDemandId(CTransaction(mtx), d.vUnits, d.vchPayoutScript, d.choice, d.nBidHeight);
            mtx.vout.emplace_back(NOTE_DUST_VALUE, NoteDemandCustodyScript(vchHolder, demandId));
            mtx.vout.emplace_back(COIN - SC_FEE, ScP2PKH(0x62));
            d.vchPreAuthSig = ScSign(holder, NotePreAuthSigHash(d.nHouseID, d.vUnits, d.vchPayoutScript, demandId, d.choice));
            d.vchHolderSig = ScDummySigs(1)[0];
            ScSetOp(mtx, NOTE_OP_DEMAND, ScEnc(d));
            d.vchHolderSig = ScSign(holder, NoteDemandSigHash(CTransaction(mtx)));
            ScSetOp(mtx, NOTE_OP_DEMAND, ScEnc(d));
            SignOwned(mtx);
            return mtx;
        });
    }
    // PROTEST of a lapsed pre-authorized demand: 1 coin; 100
    for (const size_t n : {(size_t)1, MAX_NOTE_OUTPUTS}) {
        fam.Add(NOTE_OP_PROTEST, strprintf("%u coins of a lapsed demand", n), false, [this, n, U](uint32_t nID, std::vector<CKey>& vKey) {
            return BhNoteHouse(*this, nID, 1, 1, n * U, vKey);
        }, [this, n, U, fnHolder](const CHouse& h, const std::vector<CKey>&) {
            const CKey holder = fnHolder(h);
            const Bytes vchHolder = ScV(holder.GetPubKey());
            const uint32_t nDemandH = (uint32_t)chainActive.Height() - Params().GetConsensus().nDemandWindow - 2;
            const uint32_t nTag = NoteDemandTag(nDemandH, NOTE_DEMAND_MODE_PREAUTH);
            const uint256 id = Hash(vchHolder.begin(), vchHolder.end());
            const CScript scriptCustody = NoteDemandCustodyScript(vchHolder, id);
            std::vector<COutPoint> vIn;
            std::vector<CTxOut> vOut;
            NoteProtest pr;
            pr.nHouseID = h.nHouseID;
            for (size_t i = 0; i < n; i++) {
                vIn.push_back(ScriptCoin(scriptCustody, NOTE_DUST_VALUE, [&](Coin& c) { c.SetNote(h.nHouseID, U, nTag); }));
                vOut.emplace_back(NOTE_DUST_VALUE, scriptCustody);
                pr.vUnits.push_back(U);
            }
            pr.vchHolderPubKey = vchHolder;
            pr.vchHolderSig = ScDummySigs(1)[0];
            pr.nDemandTag = nTag | NOTE_DEMAND_PROTESTED_BIT;
            pr.nPrevProtestOpen = h.nProtestOpen;
            pr.nPrevProtestHeight = h.nProtestHeight;
            pr.nPrevProtestDemandHeight = h.nProtestDemandHeight;
            return SignedOpTx(TRANSACTION_NOTE_VERSION, NOTE_OP_PROTEST, pr, vIn, vOut, [&](NoteProtest& x, const CTransaction& tx) {
                x.vchHolderSig = ScSign(holder, NoteProtestSigHash(tx));
            });
        }, 0, 6 * ((uint64_t)Params().GetConsensus().nDemandWindow + 4));
    }
    // TOKEN_KEYSET of 51 keys: 1 approver at a solo house; 64 approvers at a house of 64 partners pledging in 64 coins
    // each (the partner record it reads at its largest)
    for (const bool fBig : {false, true}) {
        fam.Add(NOTE_OP_TOKEN_KEYSET, fBig ? "51 keys, 64 approvers, 64 partners of 64 pledge coins" : "51 keys, 1 approver",
                false, [this, fBig](uint32_t nID, std::vector<CKey>& vKey) {
            return fBig ? BhSeedHouse(*this, nID, BhLargest(MAX_HOUSE_PARTNERS), vKey) : BhNoteHouse(*this, nID, 1, 1, 0, vKey);
        }, [this](const CHouse& h, const std::vector<CKey>& vKey) {
            NoteTokenKeyset ks;
            ks.nHouseID = h.nHouseID;
            ks.vchPostingPubKey = ScV(ScKey(h.nHouseID, 902).GetPubKey());
            for (uint8_t e = 0; e <= MAX_TOKEN_AMOUNT_EXP; e++)
                ks.vKey.emplace_back(e, ScV(ScKey(h.nHouseID, 1000 + e).GetPubKey()));
            ks.vApproverIndex = ScIndices(h.nThresholdM);
            ks.vApproverSig = ScDummySigs(h.nThresholdM);
            const uint256 houseID = h.houseID;
            return SignedOpTx(TRANSACTION_NOTE_VERSION, NOTE_OP_TOKEN_KEYSET, ks, {}, {}, [&](NoteTokenKeyset& x, const CTransaction& tx) {
                x.vApproverSig = ScApprove(vKey, x.vApproverIndex, TokenKeysetSigHash(tx, houseID));
            });
        });
        if (fBig)
            fam.vShape.back().nBlocksMax = BH_HEAVY_BLOCKS;   // 4,096 escrow coins a house (BH_HEAVY_BLOCKS)
    }
    // TOKEN_POST by the keyset's posting key: 1 mark; 2,000 (the most)
    for (const size_t n : {(size_t)1, MAX_TOKEN_POST_ENTRIES}) {
        fam.Add(NOTE_OP_TOKEN_POST, strprintf("%u marks", n), false, [this](uint32_t nID, std::vector<CKey>& vKey) {
            const CHouse h = BhNoteHouse(*this, nID, 1, 1, 0, vKey);
            CTokenKeyset rec;
            rec.nHeight = (uint32_t)chainActive.Height() - 1;
            rec.vchPostingPubKey = ScV(ScKey(nID, 902).GetPubKey());
            for (uint8_t e = 0; e <= MAX_TOKEN_AMOUNT_EXP; e++)
                rec.vKey.emplace_back(e, ScV(ScKey(nID, 1000 + e).GetPubKey()));
            TokenEffects eff;
            eff.mapKeyset[std::make_pair(nID, TokenKeysetID(rec.vKey))] = rec;
            PutTokens(h, eff);
            return h;
        }, [this, n](const CHouse& h, const std::vector<CKey>&) {
            const CKey keyPost = ScKey(h.nHouseID, 902);
            std::vector<TokenKey> vKeys;
            for (uint8_t e = 0; e <= MAX_TOKEN_AMOUNT_EXP; e++)
                vKeys.emplace_back(e, ScV(ScKey(h.nHouseID, 1000 + e).GetPubKey()));
            NoteTokenPost post;
            post.nHouseID = h.nHouseID;
            post.nKeysetID = TokenKeysetID(vKeys);
            for (size_t i = 0; i < n; i++)
                post.vIssued.emplace_back(ScV(ScKey(h.nHouseID, 5000 + (uint32_t)i).GetPubKey()), 1);
            post.vchSig = ScDummySigs(1)[0];
            return SignedOpTx(TRANSACTION_NOTE_VERSION, NOTE_OP_TOKEN_POST, post, {}, {}, [&](NoteTokenPost& x, const CTransaction& tx) {
                x.vchSig = ScSign(keyPost, TokenPostSigHash(tx));
            });
        });
    }
    // TOKEN_CLAIM at an insolvent house: 1 token, 1 try; 64 tokens (the most), each secret taking 4 tries
    for (const size_t n : {(size_t)1, MAX_TOKEN_CLAIM_ENTRIES}) {
        const uint64_t nTries = n == 1 ? 1 : 4;
        auto pClaim = std::make_shared<std::map<uint32_t, NoteTokenClaim>>();
        fam.Add(NOTE_OP_TOKEN_CLAIM, strprintf("%u tokens, %u tries each", n, nTries), true,
                [this, n, nTries, pClaim](uint32_t nID, std::vector<CKey>&) {
            const uint32_t nE = (uint32_t)chainActive.Height() - 1;
            const CHouse h = SeedInsolvent(nID, nE, 1000);
            // Keys and secrets from tag 100,000,000 + 100 (BhID - 3,000,000): TokenClaimOf takes tag + 2 and tag + entry
            (*pClaim)[nID] = TokenClaimOf(h, nE, 100000000 + 100 * (nID - 3000000), std::vector<uint64_t>(n, nTries));
            return h;
        }, [this, pClaim](const CHouse& h, const std::vector<CKey>&) {
            BhFailRecent(*this, h.nHouseID, 10);   // the token claim window open (its keyset and marks before E still)
            NoteTokenClaim claim = pClaim->at(h.nHouseID);
            return SignedOpTx(TRANSACTION_NOTE_VERSION, NOTE_OP_TOKEN_CLAIM, claim, {}, {}, ScNoSign());
        });
    }
    // TOKEN_COLLECT of claims after the window, owed nothing (no payout): 1 claim; 100 (the most)
    for (const size_t n : {(size_t)1, MAX_TOKEN_COLLECT_ENTRIES}) {
        fam.Add(NOTE_OP_TOKEN_COLLECT, strprintf("%u claims after the window, owed nothing", n), true,
                [this, n](uint32_t nID, std::vector<CKey>&) {
            const uint32_t nE = (uint32_t)chainActive.Height() - 1;   // above its rate; the window runs after (nClockAfter)
            const CHouse h = SeedInsolvent(nID, nE, 1024 * n, [n](CHouse& x) {
                x.nTokenUnits = 1024 * n;
                x.nTokenClaimed = 1024 * n;
                x.nTokenClaims = (uint32_t)n;
            });
            TokenEffects eff;
            const CScript payout = ScP2PKH(0x4a);
            for (size_t i = 0; i < n; i++) {
                CTokenClaim rec;
                rec.nAmount = 1024;
                rec.vchPayoutScript = Bytes(payout.begin(), payout.end());
                rec.nHeight = nE + 1;
                const std::string str = strprintf("base y %u %u", nID, (unsigned)i);
                eff.mapClaim[std::make_pair(nID, Hash(str.begin(), str.end()))] = rec;
            }
            PutTokens(h, eff);
            return h;
        }, [this, n](const CHouse& h, const std::vector<CKey>&) {
            NoteTokenCollect col;
            col.nHouseID = h.nHouseID;
            for (size_t i = 0; i < n; i++) {
                const std::string str = strprintf("base y %u %u", h.nHouseID, (unsigned)i);
                col.vY.push_back(Hash(str.begin(), str.end()));
            }
            std::sort(col.vY.begin(), col.vY.end());
            return SignedOpTx(TRANSACTION_NOTE_VERSION, NOTE_OP_TOKEN_COLLECT, col, {}, {}, ScNoSign());
        }, 0, (uint64_t)Params().GetConsensus().nTokenClaimWindow + 6);
    }
    // SWAP of 10 g by the holder at an open house; at a stressed house whose shared reads are at their largest
    // (BhMaxState: the gold till's token half, a full charter)
    auto fnSwapTx = [this, fnHolder](const CHouse& h, const std::vector<CKey>&) {
        BhAttestRecent(*this, h.nHouseID);   // a stressed house's till read in full
        const CKey holder = fnHolder(h);
        const COutPoint oNote = NoteCoin(holder, h.nHouseID, NOTE_SWAP_MIN_MG);
        NoteSwap sw;
        sw.nHouseID = h.nHouseID;
        sw.nUnits = NOTE_SWAP_MIN_MG;
        sw.vchHolderPubKey = ScV(holder.GetPubKey());
        sw.vchHolderSig = ScDummySigs(1)[0];
        sw.nChainID = 1;
        sw.vchContract = Bytes(20, 0x44);
        sw.vchEthAddress = Bytes(20, 0x45);
        const std::string strPre = strprintf("base swap %u", h.nHouseID);
        const uint256 pre = Hash(strPre.begin(), strPre.end());
        CSHA256().Write(pre.begin(), 32).Finalize(sw.hashLock.begin());
        sw.nRateNamed = 100000;
        const CScript payout = ScP2PKH(0x47);
        sw.vchPayoutScript = Bytes(payout.begin(), payout.end());
        return SignedOpTx(TRANSACTION_NOTE_VERSION, NOTE_OP_SWAP, sw, {oNote}, {}, [&](NoteSwap& x, const CTransaction& tx) {
            x.vchHolderSig = ScSign(holder, NoteSwapSigHash(tx));
        });
    };
    fam.Add(NOTE_OP_SWAP, "10 g at an open house", false, [this](uint32_t nID, std::vector<CKey>& vKey) {
        const CHouse h = BhNoteHouse(*this, nID, 1, 1, NOTE_SWAP_MIN_MG, vKey);
        SeedCharter(nID);
        return h;
    }, fnSwapTx);
    fam.Add(NOTE_OP_SWAP, "10 g at a stressed house of 8 attested tokens", false, [this](uint32_t nID, std::vector<CKey>& vKey) {
        CHouse h = BhNoteHouse(*this, nID, 1, 1, 10 * NOTE_SWAP_MIN_MG, vKey);
        h.nStressSinceHeight = (uint32_t)chainActive.Height() - 1;
        h.amountLastAttestReserves = 10 * COIN;   // a till above the floor: no spread owed, the till still read in full
        WriteHouse(h);
        BOOST_REQUIRE(phousetree->GetHouse(nID, h));
        BhMaxState(*this, h);
        PutUnits([&](CUnitsView& v) { v.Put(SwapPendingKey(nID), (uint64_t)1000); });   // a pending swap: the till's read
        return h;
    }, fnSwapTx);
    // The swap's later steps on a recorded swap (no signatures): DONE before the deadline; PAY, EXPIRE and PROTEST past
    // it. The house's shortfall ledger empty (the ledger reference is SWAP_PAY at full ledgers).
    // A swap record of house h's, locked by the hash of preimage vchPre, its deadline nDeadline (active time). cs_main held.
    auto fnSwap = [this](const CHouse& h, uint8_t nTag, int64_t nDeadline, Bytes& vchPre) {
        const std::string str = strprintf("base swap %u %u", h.nHouseID, nTag);
        const uint256 pre = Hash(str.begin(), str.end());
        vchPre = Bytes(pre.begin(), pre.end());
        const CScript payout = ScP2PKH(0x48);
        CSwapRecord r;
        r.nHouseID = h.nHouseID;
        r.nUnits = NOTE_SWAP_MIN_MG;
        r.nChainID = 1;
        r.vchContract = Bytes(20, 0x44);
        r.vchEthAddress = Bytes(20, 0x45);
        r.vchPayoutScript = Bytes(payout.begin(), payout.end());
        r.nBid0 = 100000;
        r.nDemandHeight = (uint32_t)chainActive.Height() - 1;
        r.nDeadlineActive = nDeadline;
        uint256 hashLock;
        CSHA256().Write(vchPre.data(), vchPre.size()).Finalize(hashLock.begin());
        PutUnits([&](CUnitsView& v) { v.Put(SwapKey(hashLock), r); });
        return hashLock;
    };
    auto pLock = std::make_shared<std::map<uint32_t, std::pair<uint256, Bytes>>>();
    for (const uint8_t nOp : {NOTE_OP_SWAP_DONE, NOTE_OP_SWAP_PAY, NOTE_OP_SWAP_EXPIRE, NOTE_OP_SWAP_PROTEST}) {
        const bool fPast = nOp != NOTE_OP_SWAP_DONE;
        fam.Add(nOp, fPast ? "a recorded swap past its deadline, the ledger empty" : "a recorded swap before its deadline", false,
                [this, nOp, fPast, fnSwap, pLock](uint32_t nID, std::vector<CKey>& vKey) {
            const CHouse h = BhNoteHouse(*this, nID, 1, 1, NOTE_SWAP_MIN_MG, vKey);
            const int64_t nActive = TipClock().nActiveTime;
            Bytes vchPre;
            // (before: past every block of the run, the sweep's blocks 600 s apart)
            const uint256 hashLock = fnSwap(h, nOp, fPast ? nActive - 100000 : nActive + 100000000, vchPre);
            (*pLock)[nID] = {hashLock, vchPre};
            return h;
        }, [this, nOp, pLock](const CHouse& h, const std::vector<CKey>&) {
            const std::pair<uint256, Bytes>& lock = pLock->at(h.nHouseID);
            if (nOp == NOTE_OP_SWAP_DONE) {
                NoteSwapDone d;
                d.nHouseID = h.nHouseID;
                d.hashLock = lock.first;
                d.vchPreimage = lock.second;
                return SignedOpTx(TRANSACTION_NOTE_VERSION, nOp, d, {}, {}, ScNoSign());
            }
            if (nOp == NOTE_OP_SWAP_PAY) {
                NoteSwapPay pay;
                pay.nHouseID = h.nHouseID;
                pay.hashLock = lock.first;
                pay.nRateNamed = 100000;
                return SignedOpTx(TRANSACTION_NOTE_VERSION, nOp, pay, {}, {CTxOut(COIN / 2, ScP2PKH(0x48))}, ScNoSign(), COIN / 2);
            }
            if (nOp == NOTE_OP_SWAP_EXPIRE) {
                NoteSwapExpire ex;
                ex.nHouseID = h.nHouseID;
                ex.hashLock = lock.first;
                ex.nRateNamed = 100000;
                return SignedOpTx(TRANSACTION_NOTE_VERSION, nOp, ex, {}, {}, ScNoSign());
            }
            NoteSwapProtest pr;
            pr.nHouseID = h.nHouseID;
            pr.hashLock = lock.first;
            pr.nPrevProtestOpen = h.nProtestOpen;
            pr.nPrevProtestHeight = h.nProtestHeight;
            pr.nPrevProtestDemandHeight = h.nProtestDemandHeight;
            return SignedOpTx(TRANSACTION_NOTE_VERSION, nOp, pr, {}, {}, ScNoSign());
        });
    }
    // SWAP_CLAIM of a swap past its deadline at an insolvent house, owed nothing (the escrow passes through whole)
    auto pEscrow = std::make_shared<std::map<uint32_t, COutPoint>>();
    fam.Add(NOTE_OP_SWAP_CLAIM, "past its deadline, owed nothing", true, [this, fnSwap, pLock, pEscrow](uint32_t nID, std::vector<CKey>&) {
        COutPoint oEscrow;
        const CHouse h = SeedInsolvent(nID, (uint32_t)chainActive.Height() - 1, NOTE_SWAP_MIN_MG, [&](CHouse& x) {
            oEscrow = Escrow(x.nHouseID, x.houseID, COIN);
            x.EscrowListAdd(HOUSE_ESCROW_LIST_CHANGE, oEscrow);
        });
        (*pEscrow)[nID] = oEscrow;
        Bytes vchPre;
        const uint256 hashLock = fnSwap(h, 0x55, TipClock().nActiveTime - 100000, vchPre);
        (*pLock)[nID] = {hashLock, vchPre};
        return h;
    }, [this, pLock, pEscrow](const CHouse& h, const std::vector<CKey>&) {
        NoteSwapClaim c;
        c.nHouseID = h.nHouseID;
        c.hashLock = pLock->at(h.nHouseID).first;
        c.fEscrowChange = 1;
        return SignedOpTx(TRANSACTION_NOTE_VERSION, NOTE_OP_SWAP_CLAIM, c, {pEscrow->at(h.nHouseID)},
                          {CTxOut(1000, ScP2PKH(0x48)), CTxOut(COIN, HouseEscrowScript(h.houseID))}, ScNoSign(), 1000);
    });
    // CLAIM_REGISTER by a holder, burning a note: at a solo house; at a house of 64 partners pledging in 64 coins each
    // (the partner record it reads at its largest)
    for (const bool fBig : {false, true}) {
        fam.Add(NOTE_OP_CLAIM_REGISTER, fBig ? "64 partners of 64 pledge coins" : "a solo house", true,
                [this, fBig](uint32_t nID, std::vector<CKey>& vKey) {
            if (!fBig)
                return SeedInsolvent(nID, (uint32_t)chainActive.Height() - 1, 1000);
            CHouse h = BhSeedHouse(*this, nID, BhLargest(1), vKey);
            h.nNoCureHeight = (uint32_t)chainActive.Height() - 1;
            h.nMintedUnits = 1000;
            BOOST_REQUIRE(MaterializeInsolvency(h, chainActive.Height() + 1, TipCoin, OpPath::BLOCK));
            h.amountInsolventPot = 0;
            WriteHouse(h);
            BOOST_REQUIRE(phousetree->GetHouse(nID, h));
            return h;
        }, [this, fnHolder](const CHouse& h, const std::vector<CKey>&) {
            BhFailRecent(*this, h.nHouseID, 60);   // the claim window open
            const CKey holder = fnHolder(h);
            const COutPoint oNote = NoteCoin(holder, h.nHouseID, 1000);
            const CScript payout = ScP2PKH(0x4c);
            FailedClaimRegister r;
            r.nHouseID = h.nHouseID;
            r.vchHolderPubKey = ScV(holder.GetPubKey());
            r.vchPayoutScript = Bytes(payout.begin(), payout.end());
            r.vchHolderSig = ScDummySigs(1)[0];
            return SignedOpTx(TRANSACTION_NOTE_VERSION, NOTE_OP_CLAIM_REGISTER, r, {oNote},
                              {CTxOut(FAILED_CLAIM_REGISTER_BURN, CScript() << OP_RETURN)},
                              [&](FailedClaimRegister& x, const CTransaction& tx) { x.vchHolderSig = ScSign(holder, NoteClaimRegisterSigHash(tx)); });
        });
        if (fBig)
            fam.vShape.back().nBlocksMax = BH_HEAVY_BLOCKS;   // 4,096 escrow coins a house (BH_HEAVY_BLOCKS)
    }
    // CLAIM_COLLECT of registered claims, owed nothing (no payout, no escrow moves): 1 claim; 100 (the most)
    for (const size_t n : {(size_t)1, MAX_FAILED_CLAIM_COLLECT_ENTRIES}) {
        fam.Add(NOTE_OP_CLAIM_COLLECT, strprintf("%u claims, owed nothing", n), true, [this, n](uint32_t nID, std::vector<CKey>&) {
            const CHouse h = SeedInsolvent(nID, (uint32_t)chainActive.Height() - 1, 1000 * n, [n](CHouse& x) {
                x.nFailedClaimRegs = (uint32_t)n;
            });
            const CScript payout = ScP2PKH(0x4d);
            TokenEffects eff;
            for (size_t i = 0; i < n; i++) {
                CFailedClaim rec;
                rec.nKind = FAILED_CLAIM_NOTE;
                rec.nAmount = 1000;
                rec.vchPayoutScript = Bytes(payout.begin(), payout.end());
                rec.nHeight = (uint32_t)chainActive.Height();
                const std::string str = strprintf("base claim %u %u", nID, (unsigned)i);
                eff.mapFailedClaim[std::make_pair(nID, COutPoint(Hash(str.begin(), str.end()), 0))] = rec;
            }
            PutTokens(h, eff);
            return h;
        }, [this, n](const CHouse& h, const std::vector<CKey>&) {
            FailedClaimCollect col;
            col.nHouseID = h.nHouseID;
            for (size_t i = 0; i < n; i++) {
                const std::string str = strprintf("base claim %u %u", h.nHouseID, (unsigned)i);
                col.vClaim.push_back(COutPoint(Hash(str.begin(), str.end()), 0));
            }
            std::sort(col.vClaim.begin(), col.vClaim.end());
            return SignedOpTx(TRANSACTION_NOTE_VERSION, NOTE_OP_CLAIM_COLLECT, col, {}, {}, ScNoSign());
        });
    }
    fam.Run();
}

// The deposit family but ORIGINATE (version 14; CLAIM is refused from the switch). Shape s's instance k: house BhID(s,
// k), its holder key OwnedKey(BhID, 900). A receipt of 1,000 units at 500 bps, long matured. DISCHARGE at 1 entry, and
// at 1, 100 and 400 (the most) at its largest state; its choice form at 64 and 400; CLAIM_REGISTER at a solo house and
// at a house of 64 partners pledging in 64 coins each.
// Condition 3: TRANSFER: the house record: base; at a members-only house one member record: per entry (as the note
// TRANSFER's). WITHDRAW, DEMAND: the house record, the term's search from the origination (spans as above), the rate
// record: base; DEMAND's choice form: the charter, 8 token records and the USD rate: base (8 charter tokens). PROTEST:
// the demand's lapse search and the last episode's cure search: base. DISCHARGE: per entry a clock read an origination
// height and a bid read a demand height: metered per entry (the slope of 1, 100 and 400 receipts, each at its own
// heights); the till at a stressed house: base (BhMaxState, the one-receipt shape). Its choice form: per token-paid
// entry a token record, a USD bid and the in-time clock reads: metered per such entry (the 400-receipt choice form, 64
// paid a token of a choice of 8, less the plain 400); the house's token coins' frozen records: metered per issued input
// (the issued-input term). CLAIM_REGISTER:
// the partner record: metered; the status searches at an insolvent house, the claim record and the block-end header
// rewrite: base.
BOOST_AUTO_TEST_CASE(block_cost_base_sweep_deposit, *boost::unit_test::disabled())
{
    // The 400-receipt discharge puts each origination and demand at its own height below the tip: room for them,
    // however few shapes run (before the ledger reference's seeding, which the blocks would age)
    if (Tip() < (int)MAX_DEPOSIT_DISCHARGE_ENTRIES + 20)
        MineEmpty((int)MAX_DEPOSIT_DISCHARGE_ENTRIES + 20 - Tip());
    BaseSweep sweep(*this);
    sweep.Start();
    const uint64_t U = 1000;
    const uint32_t nRate = 500, nOrig = 2, nMat = 3;
    BhFamily fam(*this, sweep, TRANSACTION_DEPOSIT_VERSION);
    auto fnHolder = [this](const CHouse& h) { return OwnedKey(h.nHouseID, 900); };
    // A house with n receipts' units out. cs_main held.
    auto fnHouse = [this, U](uint32_t nID, std::vector<CKey>& vKey, size_t n) {
        CHouse h = SeedHouse(nID, 1, 1, vKey);
        h.nDepositUnits = n * U;
        h.SetDepositWtMaturity((unsigned __int128)n * U * 1000);
        WriteHouse(h);
        BOOST_REQUIRE(phousetree->GetHouse(nID, h));
        return h;
    };
    auto fnOwnedReceipt = [this, U, nRate, nMat, nOrig](const CKey& key, uint32_t nHouse) {
        return OwnedCoin(key, DEPOSIT_DUST_VALUE, [&](Coin& c) { c.SetDeposit(nHouse, U, nRate, nMat, nOrig); });
    };
    auto fnReceipt = [this, U, nRate, nMat, nOrig](uint32_t nHouse, const CScript& script, uint32_t nTag) {
        return ScriptCoin(script, DEPOSIT_DUST_VALUE, [&](Coin& c) {
            c.SetDeposit(nHouse, U, nRate, nMat, nOrig);
            c.nDemandHeight = nTag;
        });
    };
    const CScript payout = ScP2PKH(0x56);
    const Bytes vchPayout(payout.begin(), payout.end());

    fam.Add(DEPOSIT_OP_TRANSFER, "a receipt", false, [fnHouse](uint32_t nID, std::vector<CKey>& vKey) { return fnHouse(nID, vKey, 1); },
            [this, U, nRate, nMat, nOrig, fnHolder, fnOwnedReceipt](const CHouse& h, const std::vector<CKey>&) {
        const CKey holder = fnHolder(h);
        DepositTransfer t;
        t.nHouseID = h.nHouseID;
        t.nPrincipal = U;
        t.nRateBps = nRate;
        t.nMaturityHeight = nMat;
        t.nOriginationHeight = nOrig;
        t.vchSenderPubKey = ScV(holder.GetPubKey());
        t.vchSenderSig = ScDummySigs(1)[0];
        return SignedOpTx(TRANSACTION_DEPOSIT_VERSION, DEPOSIT_OP_TRANSFER, t, {fnOwnedReceipt(holder, h.nHouseID)},
                          {CTxOut(DEPOSIT_DUST_VALUE, DepositScriptForPubKey(ScV(ScKey(h.nHouseID, 909).GetPubKey())))},
                          [&](DepositTransfer& x, const CTransaction& tx) { x.vchSenderSig = ScSign(holder, DepositTransferSigHash(tx)); });
    });
    fam.Add(DEPOSIT_OP_WITHDRAW, "a matured receipt", false, [fnHouse](uint32_t nID, std::vector<CKey>& vKey) { return fnHouse(nID, vKey, 1); },
            [this, fnHolder, fnOwnedReceipt](const CHouse& h, const std::vector<CKey>&) {
        const CKey holder = fnHolder(h);
        const Bytes vchHolder = ScV(holder.GetPubKey());
        DepositWithdraw w;
        w.nHouseID = h.nHouseID;
        w.vchHolderPubKey = vchHolder;
        w.vchHolderSig = ScDummySigs(1)[0];
        w.nRateNamed = 100000;
        return SignedOpTx(TRANSACTION_DEPOSIT_VERSION, DEPOSIT_OP_WITHDRAW, w, {fnOwnedReceipt(holder, h.nHouseID)},
                          {CTxOut(COIN / 100, DepositScriptForPubKey(vchHolder))},
                          [&](DepositWithdraw& x, const CTransaction& tx) { x.vchHolderSig = ScSign(holder, DepositWithdrawSigHash(tx)); },
                          COIN / 100);
    }, 0, 10);
    fam.Add(DEPOSIT_OP_DEMAND, "a matured receipt, pre-authorized", false,
            [fnHouse](uint32_t nID, std::vector<CKey>& vKey) { return fnHouse(nID, vKey, 1); },
            [this, U, nRate, nMat, nOrig, vchPayout, fnHolder, fnOwnedReceipt](const CHouse& h, const std::vector<CKey>&) {
        const CKey holder = fnHolder(h);
        const Bytes vchHolder = ScV(holder.GetPubKey());
        const COutPoint oReceipt = fnOwnedReceipt(holder, h.nHouseID);
        DepositDemand d;
        d.nHouseID = h.nHouseID;
        d.nPrincipal = U;
        d.nRateBps = nRate;
        d.nMaturityHeight = nMat;
        d.nOriginationHeight = nOrig;
        d.vchHolderPubKey = vchHolder;
        d.vchPayoutScript = vchPayout;
        d.nBidHeight = (uint32_t)chainActive.Height();
        const uint256 id = DepositDemandId(oReceipt, d);
        d.vchPreAuthSig = ScSign(holder, DepositPreAuthSigHash(d.nHouseID, U, nRate, nMat, nOrig, vchPayout, id, d.choice));
        return SignedOpTx(TRANSACTION_DEPOSIT_VERSION, DEPOSIT_OP_DEMAND, d, {oReceipt},
                          {CTxOut(DEPOSIT_DUST_VALUE, NoteDemandCustodyScript(vchHolder, id))}, ScNoSign());
    }, 0, 10);
    // DEMAND's choice form: a receipt of 10 g (a choice's least), a USD choice of 8 tokens, each a live native entry of the
    // house's charter (the charter, 8 token records and the USD rate read), at a house of 8 attested tokens
    {
        auto pChoice = std::make_shared<std::map<uint32_t, DemandTokenChoice>>();
        fam.Add(DEPOSIT_OP_DEMAND, strprintf("a matured receipt of 10 g, pre-authorized, a USD choice of %u charter tokens",
                                             MAX_CHARTER_TOKENS), false,
                [this, fnHouse, pChoice](uint32_t nID, std::vector<CKey>& vKey) {
            CHouse h = fnHouse(nID, vKey, NOTE_SWAP_MIN_MG / U);   // a receipt of the choice's least, 10 g
            (*pChoice)[nID] = BhChoiceCharter(*this, nID, 600000000);
            BhMaxState(*this, h);
            return h;
        }, [this, nRate, nMat, nOrig, vchPayout, fnHolder, pChoice](const CHouse& h, const std::vector<CKey>&) {
            const uint64_t U = NOTE_SWAP_MIN_MG;
            const CKey holder = fnHolder(h);
            const Bytes vchHolder = ScV(holder.GetPubKey());
            const COutPoint oReceipt = OwnedCoin(holder, DEPOSIT_DUST_VALUE, [&](Coin& c) {
                c.SetDeposit(h.nHouseID, U, nRate, nMat, nOrig);
            });
            DepositDemand d;
            d.nHouseID = h.nHouseID;
            d.nPrincipal = U;
            d.nRateBps = nRate;
            d.nMaturityHeight = nMat;
            d.nOriginationHeight = nOrig;
            d.vchHolderPubKey = vchHolder;
            d.vchPayoutScript = vchPayout;
            d.choice = (*pChoice)[h.nHouseID];
            d.nBidHeight = (uint32_t)chainActive.Height();
            const uint256 id = DepositDemandId(oReceipt, d);
            d.vchPreAuthSig = ScSign(holder, DepositPreAuthSigHash(d.nHouseID, U, nRate, nMat, nOrig, vchPayout, id, d.choice));
            return SignedOpTx(TRANSACTION_DEPOSIT_VERSION, DEPOSIT_OP_DEMAND, d, {oReceipt},
                              {CTxOut(DEPOSIT_DUST_VALUE, NoteDemandCustodyScript(vchHolder, id))}, ScNoSign());
        }, 0, 10);
    }
    fam.Add(DEPOSIT_OP_PROTEST, "a lapsed demand", false, [fnHouse](uint32_t nID, std::vector<CKey>& vKey) { return fnHouse(nID, vKey, 1); },
            [this, U, nRate, nMat, nOrig, vchPayout, fnHolder, fnReceipt](const CHouse& h, const std::vector<CKey>&) {
        const CKey holder = fnHolder(h);
        const Bytes vchHolder = ScV(holder.GetPubKey());
        const uint32_t nDemandH = (uint32_t)chainActive.Height() - Params().GetConsensus().nDemandWindow - 2;
        const uint32_t nTag = NoteDemandTag(nDemandH, NOTE_DEMAND_MODE_PREAUTH);
        const std::string strPrior = strprintf("base deposit demand %u", h.nHouseID);
        const uint256 idPrior = Hash(strPrior.begin(), strPrior.end());
        const COutPoint oReceipt = fnReceipt(h.nHouseID, NoteDemandCustodyScript(vchHolder, idPrior), nTag);
        DepositProtest pr;
        pr.nHouseID = h.nHouseID;
        pr.nPrincipal = U;
        pr.nRateBps = nRate;
        pr.nMaturityHeight = nMat;
        pr.nOriginationHeight = nOrig;
        pr.nDemandTag = nTag;
        pr.vchHolderPubKey = vchHolder;
        pr.nPrevProtestOpen = h.nProtestOpen;
        pr.nPrevProtestHeight = h.nProtestHeight;
        pr.nPrevProtestDemandHeight = h.nProtestDemandHeight;
        pr.vchPayoutScript = vchPayout;
        const uint256 idNew = DepositProtestDemandId(idPrior, vchPayout, pr.choice);
        pr.vchPreAuthSig = ScSign(holder, DepositPreAuthSigHash(h.nHouseID, U, nRate, nMat, nOrig, vchPayout, idNew, pr.choice));
        pr.vchHolderSig = ScDummySigs(1)[0];
        return SignedOpTx(TRANSACTION_DEPOSIT_VERSION, DEPOSIT_OP_PROTEST, pr, {oReceipt},
                          {CTxOut(DEPOSIT_DUST_VALUE, NoteDemandCustodyScript(vchHolder, idNew))},
                          [&](DepositProtest& x, const CTransaction& tx) { x.vchHolderSig = ScSign(holder, DepositProtestSigHash(tx)); });
    }, 0, 6 * ((uint64_t)Params().GetConsensus().nDemandWindow + 4));
    // DISCHARGE of pre-authorized receipts, authorized by the house's rate key: 1 at an open house; 1, 100 and 400 (the
    // most) at its largest state: each receipt originated at its own height and demanded at its own height with its bid
    // recorded (a clock read and a bid read an entry), at a stressed house with notes out whose shared reads are at their
    // largest (BhMaxState: the till read in full, no spread owed). The three at the largest state give the per-entry
    // slope; the one-entry shape there, the fixed part.
    for (const std::pair<size_t, bool>& shape : std::vector<std::pair<size_t, bool>>{
             {1, false}, {1, true}, {100, true}, {MAX_DEPOSIT_DISCHARGE_ENTRIES, true}}) {
        const size_t E = shape.first;
        const bool fMost = shape.second;
        fam.Add(DEPOSIT_OP_DISCHARGE, strprintf("%u receipts, house-authorized%s", E,
                                                fMost ? ", each at its own origination and demand heights, a stressed house "
                                                        "of 8 attested tokens" : ""),
                false, [this, E, U, fMost, fnHouse](uint32_t nID, std::vector<CKey>& vKey) {
            CHouse h = fnHouse(nID, vKey, E);
            PutUnits([&](CUnitsView& v) { v.Put(RateKeyKey(nID), ScV(ScKey(nID, 901).GetPubKey())); });
            if (fMost) {
                h.nMintedUnits = 10 * U;   // notes out: the spread's till read
                h.nStressSinceHeight = (uint32_t)chainActive.Height() - 1;
                h.amountLastAttestReserves = 10 * COIN;   // a till above the floor: no spread owed, the till still read
                WriteHouse(h);
                BOOST_REQUIRE(phousetree->GetHouse(nID, h));
                BhMaxState(*this, h);
                PutUnits([&](CUnitsView& v) { v.Put(SwapPendingKey(nID), (uint64_t)1000); });
            }
            return h;
        }, [this, E, U, nRate, nMat, nOrig, fMost](const CHouse& h, const std::vector<CKey>&) {
            if (fMost)
                BhAttestRecent(*this, h.nHouseID);   // the till read in full
            const CKey keyRate = ScKey(h.nHouseID, 901);
            // Entry i's demand height: the parent's, or (the largest state) i blocks before it, each with its bid
            // recorded; its origination: nOrig, or (the largest state) 2 + i, matured the block after
            auto fnDemandH = [fMost](size_t i) { return (uint32_t)chainActive.Height() - 1 - (fMost ? (uint32_t)i : 0); };
            auto fnOrig = [fMost, nOrig](size_t i) { return fMost ? (uint32_t)(2 + i) : nOrig; };
            auto fnMat = [fMost, nMat](size_t i) { return fMost ? (uint32_t)(3 + i) : nMat; };
            if (fMost)
                PutUnits([&](CUnitsView& v) {
                    for (size_t i = 0; i < E; i++)
                        v.Put(DemandBidKey(h.nHouseID, fnDemandH(i)), (uint64_t)100000);
                });
            DepositDischarge dc;
            dc.nHouseID = h.nHouseID;
            dc.nPrevProtestOpen = h.nProtestOpen;
            dc.nRateNamed = 100000;
            std::vector<COutPoint> vIn;
            std::vector<CTxOut> vOut;
            const CAmount amountPay = COIN / 500;   // well above 1 g and its interest at the bid, and the dust
            for (size_t i = 0; i < E; i++) {
                const CKey key = ScKey(h.nHouseID, 2000 + (uint32_t)i);
                const Bytes vchKey = ScV(key.GetPubKey());
                const std::string strID = strprintf("base deposit discharge %u %u", h.nHouseID, (unsigned)i);
                const uint256 id = Hash(strID.begin(), strID.end());
                const uint32_t nTag = NoteDemandTag(fnDemandH(i), NOTE_DEMAND_MODE_PREAUTH);
                const uint32_t nO = fnOrig(i), nM = fnMat(i);
                vIn.push_back(ScriptCoin(NoteDemandCustodyScript(vchKey, id), DEPOSIT_DUST_VALUE, [&](Coin& c) {
                    c.SetDeposit(h.nHouseID, U, nRate, nM, nO);
                    c.nDemandHeight = nTag;
                }));
                DepositDischargeEntry e;
                e.vchHolderPubKey = vchKey;
                const CScript script = ScP2PKH((uint8_t)(1 + i % 200));
                e.vchPayoutScript = Bytes(script.begin(), script.end());
                e.vchPreAuthSig = ScSign(key, DepositPreAuthSigHash(h.nHouseID, U, nRate, nM, nO, e.vchPayoutScript, id,
                                                                    DemandTokenChoice()));
                dc.vEntries.push_back(e);
                vOut.emplace_back(amountPay, script);
            }
            dc.vchHousePubKey = ScV(keyRate.GetPubKey());
            dc.vchHouseSig = ScDummySigs(1)[0];
            const uint256 houseID = h.houseID;
            return SignedOpTx(TRANSACTION_DEPOSIT_VERSION, DEPOSIT_OP_DISCHARGE, dc, vIn, vOut,
                              [&](DepositDischarge& x, const CTransaction& tx) { x.vchHouseSig = ScSign(keyRate, DepositDischargeHouseSigHash(tx, houseID)); },
                              (CAmount)E * amountPay);
        });
    }
    // DISCHARGE's choice form (each receipt's token choice restated): 64 receipts; 400, each originated at its own
    // height. The first 64 (the annex's most), each demanded within the hour (its bids recorded), with a USD choice of 8
    // tokens (a transaction's most) and paid 1 unit of one (a token record, a USD bid and the in-time clock reads an
    // entry), from 8 coins of the house's (their frozen records read), at a stressed house of 8 attested tokens with notes
    // out. The 336 others restate no choice (8 tokens for each of 400 entries would pass the payload's bound) and are paid
    // their sECX, each demanded at its own height with its bid recorded, as the plain discharge's 400: the 400 here less
    // that one gives the token-paid entries' term, and the 64 checks it.
    for (const size_t E : {MAX_ISSUED_OUTS, MAX_DEPOSIT_DISCHARGE_ENTRIES}) {
        const size_t T = MAX_ISSUED_TOKENS_PER_TX, N = MAX_ISSUED_OUTS;
        auto pTokens = std::make_shared<std::map<uint32_t, std::vector<uint256>>>();
        fam.Add(DEPOSIT_OP_DISCHARGE, strprintf("a choice discharge of %u receipts, house-authorized, each at its own "
                                                "origination height, %u paid a token of a USD choice of %u, a stressed "
                                                "house of 8 attested tokens", E, N, T),
                false, [this, E, T, U, pTokens, fnHouse](uint32_t nID, std::vector<CKey>& vKey) {
            CHouse h = fnHouse(nID, vKey, E);
            PutUnits([&](CUnitsView& v) { v.Put(RateKeyKey(nID), ScV(ScKey(nID, 901).GetPubKey())); });
            h.nMintedUnits = 10 * U;
            h.nStressSinceHeight = (uint32_t)chainActive.Height() - 1;
            h.amountLastAttestReserves = 10 * COIN;
            WriteHouse(h);
            BOOST_REQUIRE(phousetree->GetHouse(nID, h));
            BhMaxState(*this, h);
            PutUnits([&](CUnitsView& v) { v.Put(SwapPendingKey(nID), (uint64_t)1000); });
            std::vector<uint256>& vToken = (*pTokens)[nID];
            for (uint32_t t = 0; t < T; t++)
                vToken.push_back(SeedToken(400000000 + 8 * (nID - 3000000) + t, ISSUED_KIND_USD_CENTS,
                                           ScKey(nID, 3000 + t), nullptr, 1000000));
            std::sort(vToken.begin(), vToken.end());
            return h;
        }, [this, E, T, N, U, nRate, pTokens](const CHouse& h, const std::vector<CKey>&) {
            BhAttestRecent(*this, h.nHouseID);
            const CKey keyRate = ScKey(h.nHouseID, 901);
            const std::vector<uint256>& vToken = (*pTokens)[h.nHouseID];
            // Entry i's demand: a choice's, i % 3 blocks before the tip; the others' each at its own height below those
            auto fnDemandH = [N](size_t i) {
                return (uint32_t)chainActive.Height() - (uint32_t)(i < N ? i % 3 : 3 + (i - N));
            };
            PutUnits([&](CUnitsView& v) {
                for (size_t i = 0; i < 3; i++)
                    v.Put(DemandUsdBidKey(h.nHouseID, fnDemandH(i)), (uint64_t)9000);
                for (size_t i = 0; i < E; i++)
                    v.Put(DemandBidKey(h.nHouseID, fnDemandH(i)), (uint64_t)100000);
            });
            DepositDischarge dc;
            dc.nHouseID = h.nHouseID;
            dc.nPrevProtestOpen = h.nProtestOpen;
            dc.nRateNamed = 100000;
            std::vector<COutPoint> vIn;
            std::vector<CTxOut> vOut;
            std::vector<CIssuedOut> vAnnex;
            const CAmount amountPay = COIN / 500;
            for (size_t i = 0; i < E; i++) {
                const CKey key = ScKey(h.nHouseID, 2000 + (uint32_t)i);
                const Bytes vchKey = ScV(key.GetPubKey());
                const std::string strID = strprintf("base deposit choice discharge %u %u", h.nHouseID, (unsigned)i);
                const uint256 id = Hash(strID.begin(), strID.end());
                DemandTokenChoice choice;   // none past the first N
                if (i < N) {
                    choice.nKind = ISSUED_KIND_USD_CENTS;
                    choice.vTokenID = vToken;
                    vAnnex.push_back(ScOut((uint32_t)i, vToken[i % T], 1, 0));
                }
                const uint32_t nTag = NoteDemandTag(fnDemandH(i), i < N ? NOTE_DEMAND_MODE_PREAUTH_CHOICE
                                                                       : NOTE_DEMAND_MODE_PREAUTH);
                const uint32_t nO = (uint32_t)(2 + i), nM = (uint32_t)(3 + i);
                vIn.push_back(ScriptCoin(NoteDemandCustodyScript(vchKey, id), DEPOSIT_DUST_VALUE, [&](Coin& c) {
                    c.SetDeposit(h.nHouseID, U, nRate, nM, nO);
                    c.nDemandHeight = nTag;
                }));
                DepositDischargeEntry e;
                e.vchHolderPubKey = vchKey;
                const CScript script = ScP2PKH((uint8_t)(1 + i % 200));
                e.vchPayoutScript = Bytes(script.begin(), script.end());
                e.vchPreAuthSig = ScSign(key, DepositPreAuthSigHash(h.nHouseID, U, nRate, nM, nO, e.vchPayoutScript, id, choice));
                dc.vEntries.push_back(e);
                dc.vChoice.push_back(choice);
                vOut.emplace_back(amountPay, script);
            }
            for (size_t t = 0; t < T; t++) {
                const COutPoint o = TokenCoin(OwnedKey(h.nHouseID, 3100 + (uint32_t)t), vToken[t], N / T);
                PutUnits([&](CUnitsView& v) { v.Put(IssuedFrozenKey(o.hash, o.n), (uint64_t)0); });
                vIn.push_back(o);
            }
            dc.vchHousePubKey = ScV(keyRate.GetPubKey());
            dc.vchHouseSig = ScDummySigs(1)[0];
            const uint256 houseID = h.houseID;
            return SignedOpTx(TRANSACTION_DEPOSIT_VERSION, DEPOSIT_OP_DISCHARGE, dc, vIn, vOut,
                              [&](DepositDischarge& x, const CTransaction& tx) { x.vchHouseSig = ScSign(keyRate, DepositDischargeHouseSigHash(tx, houseID)); },
                              (CAmount)E * amountPay, vAnnex);
        });
    }
    // CLAIM_REGISTER of a receipt at an insolvent house (its term on heights with clock records): a solo house; a house
    // of 64 partners pledging in 64 coins each (the partner record it reads at its largest)
    for (const bool fBig : {false, true}) {
        fam.Add(DEPOSIT_OP_CLAIM_REGISTER, fBig ? "64 partners of 64 pledge coins" : "a solo house", true,
                [this, fBig, U](uint32_t nID, std::vector<CKey>& vKey) {
            CHouse h = fBig ? BhSeedHouse(*this, nID, BhLargest(1), vKey) : SeedHouse(nID, 1, 1, vKey);
            h.nNoCureHeight = (uint32_t)chainActive.Height() - 1;
            h.nMintedUnits = 0;
            h.nDepositUnits = U;
            h.SetDepositWtMaturity((unsigned __int128)U * 1000);
            BOOST_REQUIRE(MaterializeInsolvency(h, chainActive.Height() + 1, TipCoin, OpPath::BLOCK));
            h.amountInsolventPot = 0;
            WriteHouse(h);
            BOOST_REQUIRE(phousetree->GetHouse(nID, h));
            return h;
        }, [this, U, nRate, fnHolder](const CHouse& h, const std::vector<CKey>&) {
            BhFailRecent(*this, h.nHouseID, 60);   // the claim window open
            const CKey holder = fnHolder(h);
            const uint32_t nOrigClock = (uint32_t)chainActive.Height() - 10, nMatClock = (uint32_t)chainActive.Height() - 5;
            const COutPoint oReceipt = OwnedCoin(holder, DEPOSIT_DUST_VALUE, [&](Coin& c) {
                c.SetDeposit(h.nHouseID, U, nRate, nMatClock, nOrigClock);
            });
            const CScript payoutR = ScP2PKH(0x5d);
            FailedClaimRegister r;
            r.nHouseID = h.nHouseID;
            r.vchHolderPubKey = ScV(holder.GetPubKey());
            r.vchPayoutScript = Bytes(payoutR.begin(), payoutR.end());
            r.vchHolderSig = ScDummySigs(1)[0];
            return SignedOpTx(TRANSACTION_DEPOSIT_VERSION, DEPOSIT_OP_CLAIM_REGISTER, r, {oReceipt},
                              {CTxOut(FAILED_CLAIM_REGISTER_BURN, CScript() << OP_RETURN)},
                              [&](FailedClaimRegister& x, const CTransaction& tx) { x.vchHolderSig = ScSign(holder, DepositClaimRegisterSigHash(tx)); });
        });
    }
    fam.Run();
}

// The base column's table: each live row's base walk units and walk units a KiB as the base sweep measured them
// (blockcost.md, "The per-op base column": 20 runs of each block_cost_base_sweep_* case, then
// test/blockcost/base_sweep.py --cpp), with the shape that set the base and that shape's second-highest need net of
// what the row's walk units a KiB pay at it. A live row without an entry fails block_cost_base_column, so a new op needs
// its measured base before it lands.
struct BaseTableRow {
    int nVersion;
    const char* pszOp;
    uint16_t nBase;
    uint16_t nKiB;   // its walk units a KiB (the highest units a KiB over its entry kinds), 0 where none
    double fNeed2;   // the deciding shape's second-highest need of 20 runs, less what nKiB pays at that shape
    const char* pszShape;
};
const BaseTableRow kBaseTable[] = {
    // A row of base 0, 0 a KiB, need 0 and no shape carries no measured figure yet
    {TRANSACTION_BILL_VERSION, "ISSUE", 148, 0, 128.5, "a body of 4096 bytes"},
    {TRANSACTION_BILL_VERSION, "ENDORSE", 114, 0, 98.9, "45 links before, a body of 4096 bytes"},
    {TRANSACTION_BILL_VERSION, "RETIRE", 147, 0, 127.6, "46 links, a body of 4096 bytes"},
    {TRANSACTION_BILL_VERSION, "CLAIM", 63, 0, 54.1, "46 links, a body of 4096 bytes"},
    {TRANSACTION_BILL_VERSION, "DISCOUNT", 1219, 0, 1059.5, "64 approvers, 64 reserve proofs (8 plain, 56 of the 8 till tokens), 0 links before, a body of 0 bytes"},
    {TRANSACTION_BILL_VERSION, "RECOURSE", 154, 0, 133.7, "46 links, a body of 4096 bytes"},
    {TRANSACTION_BILL_VERSION, "HRETIRE", 191, 0, 165.4, "46 links, a body of 4096 bytes"},
    {TRANSACTION_BILL_VERSION, "HCLAIM", 255, 0, 221.7, "52 approvers, 46 links, a body of 4096 bytes"},
    {TRANSACTION_BILL_VERSION, "HRETIRE_NOTES", 179, 0, 154.8, "46 links, a body of 4096 bytes"},
    {TRANSACTION_BILL_VERSION, "HRETIRE_ESCROW", 221, 0, 191.9, "46 links, a body of 4096 bytes"},
    {TRANSACTION_BILL_VERSION, "HCLAIM_ESCROW", 149, 0, 129.0, "46 links, a body of 4096 bytes"},
    {TRANSACTION_BILL_VERSION, "TITLE_RELEASE", 100, 0, 86.7, "its HCLAIM house named, 46 links, a body of 4096 bytes"},
    {TRANSACTION_HOUSE_VERSION, "REGISTER", 65, 111, 56.0, "1 founding partners"},
    {TRANSACTION_HOUSE_VERSION, "TOPUP", 104, 0, 90.4, "1 partners, 1 pledge coins each"},
    {TRANSACTION_HOUSE_VERSION, "ADMIT", 119, 0, 103.2, "2 partners, 1 pledge coins each, 1 approvers"},
    {TRANSACTION_HOUSE_VERSION, "EXIT", 180, 0, 156.4, "expulsion, 3 partners, 2 approvers"},
    {TRANSACTION_HOUSE_VERSION, "WINDDOWN", 122, 0, 105.9, "1 partners of 1 pledge coins, lists of 0 and 0, 1 approvers"},
    {TRANSACTION_HOUSE_VERSION, "RECLAIM", 153, 0, 132.2, "a tail partner, 2 partners of 1 pledge coins"},
    {TRANSACTION_HOUSE_VERSION, "ATTEST", 1584, 0, 1377.2, "64 reserve proofs (63 token coins), 64 approvers, a deferred house"},
    {TRANSACTION_HOUSE_VERSION, "DEFER", 532, 0, 462.3, "a stressed house, 64 approvers"},
    {TRANSACTION_HOUSE_VERSION, "RELEASE", 125, 0, 108.2, "1 of a RESERVE list of 1, 1 approvers"},
    {TRANSACTION_HOUSE_VERSION, "REGISTER_MO", 73, 98, 63.3, "1 founding partners"},
    {TRANSACTION_HOUSE_VERSION, "MEMBER_ADD", 99, 194, 85.5, "1 keys, 1 approvers of 64 partners"},
    {TRANSACTION_HOUSE_VERSION, "MEMBER_REMOVE", 52, 237, 44.5, "1 keys, 1 approvers of 64 partners"},
    {TRANSACTION_HOUSE_VERSION, "MEMBER_PURGE", 25, 237, 20.9, "1 keys, 1 approvers"},
    {TRANSACTION_HOUSE_VERSION, "CLOSE", 0, 0, -276.1, "1 partner of 1 coin, 2 change coins"},
    {TRANSACTION_HOUSE_VERSION, "RATE", 1393, 0, 1210.5, "POST_USD, the last posts 93 days back"},
    {TRANSACTION_HOUSE_VERSION, "CHARTER", 318, 0, 276.0, "ADD to a charter of 7, 64 approvers"},
    {TRANSACTION_HOUSE_VERSION, "ESCROW_MERGE", 167, 0, 144.6, "CHANGE list, 2 coins of 2"},
    {TRANSACTION_HOUSE_VERSION, "VAULT", 588, 0, 510.8, "ADD to a list of 7, a 1024-byte signature, 64 approvers"},
    {TRANSACTION_NOTE_VERSION, "MINT", 1604, 0, 1394.3, "64 approvers, 64 reserve proofs (8 plain, 56 of the 8 till tokens), 100 outputs"},
    {TRANSACTION_NOTE_VERSION, "TRANSFER", 0, 179, -6.1, "1 notes in, 1 out"},
    {TRANSACTION_NOTE_VERSION, "REDEEM", 116, 260, 100.7, "plain, 1 note, a stressed house of 8 attested tokens"},
    {TRANSACTION_NOTE_VERSION, "LOCK", 80, 68, 69.0, "1 approvers"},
    {TRANSACTION_NOTE_VERSION, "UNLOCK", 56, 109, 48.6, "1 approvers, 1 outputs"},
    {TRANSACTION_NOTE_VERSION, "CLAIM", 0, 0, 0, ""},
    {TRANSACTION_NOTE_VERSION, "DEMAND", 0, 204, -28.3, "pre-authorized, 1 note of 10 g, a USD choice of 8 charter tokens"},
    {TRANSACTION_NOTE_VERSION, "PROTEST", 68, 89, 58.7, "1 coins of a lapsed demand"},
    {TRANSACTION_NOTE_VERSION, "TOKEN_KEYSET", 374, 0, 324.8, "51 keys, 1 approver"},
    {TRANSACTION_NOTE_VERSION, "TOKEN_POST", 0, 293, -1.3, "1 marks"},
    {TRANSACTION_NOTE_VERSION, "TOKEN_CLAIM", 144, 172, 124.9, "1 tokens, 1 tries each"},
    {TRANSACTION_NOTE_VERSION, "TOKEN_COLLECT", 0, 256, -11.2, "1 claims after the window, owed nothing"},
    {TRANSACTION_NOTE_VERSION, "SWAP", 322, 0, 279.4, "10 g at a stressed house of 8 attested tokens"},
    {TRANSACTION_NOTE_VERSION, "SWAP_DONE", 48, 0, 41.7, "a recorded swap before its deadline"},
    {TRANSACTION_NOTE_VERSION, "SWAP_PAY", 78, 0, 67.1, "a recorded swap past its deadline, the ledger empty"},
    {TRANSACTION_NOTE_VERSION, "SWAP_PROTEST", 95, 0, 81.8, "a recorded swap past its deadline, the ledger empty"},
    {TRANSACTION_NOTE_VERSION, "SWAP_EXPIRE", 48, 0, 41.1, "a recorded swap past its deadline, the ledger empty"},
    {TRANSACTION_NOTE_VERSION, "SWAP_CLAIM", 62, 0, 53.2, "past its deadline, owed nothing"},
    {TRANSACTION_NOTE_VERSION, "CLAIM_REGISTER", 132, 0, 114.1, "a solo house"},
    {TRANSACTION_NOTE_VERSION, "CLAIM_COLLECT", 0, 285, -15.3, "1 claims, owed nothing"},
    {TRANSACTION_DEPOSIT_VERSION, "ORIGINATE", 614, 0, 533.8, "64 approvers, 100 receipts (each its own maturity)"},
    {TRANSACTION_DEPOSIT_VERSION, "TRANSFER", 112, 0, 96.9, "a receipt"},
    {TRANSACTION_DEPOSIT_VERSION, "WITHDRAW", 141, 0, 122.1, "a matured receipt"},
    {TRANSACTION_DEPOSIT_VERSION, "CLAIM", 0, 0, 0, ""},
    {TRANSACTION_DEPOSIT_VERSION, "DEMAND", 172, 0, 149.4, "a matured receipt of 10 g, pre-authorized, a USD choice of 8 charter tokens"},
    {TRANSACTION_DEPOSIT_VERSION, "PROTEST", 135, 0, 116.8, "a lapsed demand"},
    {TRANSACTION_DEPOSIT_VERSION, "DISCHARGE", 242, 106, 210.3, "1 receipts, house-authorized, each at its own origination and demand heights, a stressed house of 8 attested tokens"},
    {TRANSACTION_DEPOSIT_VERSION, "CLAIM_REGISTER", 142, 0, 123.2, "a solo house"},
    {TRANSACTION_POOL_VERSION, "CREATE", 96, 0, 82.7, "51 approvers and the creator"},
    {TRANSACTION_POOL_VERSION, "ADD_LIQ", 70, 0, 60.7, "1,000 notes and 1,000 sats to 100,000 / 100,000 / 100,000"},
    {TRANSACTION_POOL_VERSION, "REMOVE_LIQ", 0, 153, -47.8, "1 LP inputs"},
    {TRANSACTION_POOL_VERSION, "SWAP", 90, 0, 77.7, "1,000 notes in"},
    {TRANSACTION_POOL_VERSION, "RETIRE", 72, 41, 61.9, "at the floor, 1 approvers"},
    {TRANSACTION_SETTLE_VERSION, "EXCHANGE", 0, 0, -6.0, "2 x 1 approvers, 2 presenters"},
    {TRANSACTION_SETTLE_VERSION, "NET", 0, 28, -150.2, "3 houses x (1 approvers + a presenter)"},
    {TRANSACTION_TOKEN_VERSION, "CREATE", 62, 0, 53.4, "a freeze key named, every string at its bound"},
    {TRANSACTION_TOKEN_VERSION, "MINT", 23, 60, 19.6, "1 outputs"},
    {TRANSACTION_TOKEN_VERSION, "BURN", 0, 153, -20.2, "1 coin, the first burn"},
    {TRANSACTION_TOKEN_VERSION, "TRANSFER", 28, 0, 24.3, "1 coin in, 1 out"},
    {TRANSACTION_TOKEN_VERSION, "FREEZE", 0, 1016, -295.0, "1 coins"},
    {TRANSACTION_TOKEN_VERSION, "UNFREEZE", 0, 1062, -308.1, "1 coins"},
    {TRANSACTION_TOKEN_VERSION, "POOL_CREATE", 98, 0, 84.6, "600,000 units and 66,000,000 sats"},
    {TRANSACTION_TOKEN_VERSION, "POOL_ADD", 92, 0, 80.0, "1% of the pool added"},
    {TRANSACTION_TOKEN_VERSION, "POOL_REMOVE", 114, 0, 99.0, "half the LP supply out"},
    {TRANSACTION_TOKEN_VERSION, "POOL_SWAP", 101, 0, 87.4, "sats in"},
    {TRANSACTION_TOKEN_VERSION, "CREATE_V2", 51, 0, 43.5, "a freeze key, every string at its bound"},
    {TRANSACTION_TOKEN_VERSION, "BURN_V2", 0, 153, -14.8, "1 coin, Ethereum form, the first burn"},
    {TRANSACTION_TOKEN_VERSION, "ROTATE_ISSUER", 53, 0, 45.7, "a new issuer key"},
    {TRANSACTION_TOKEN_VERSION, "ROTATE_FREEZE", 55, 0, 47.5, "a new freeze key"},
};

// Every live row has its measured base: its column is the table's figure, ceil(1.15 x the deciding shape's
// second-highest need), 0 where that need is 0 or less, and its walk units a KiB the table's; and no row that isn't
// live carries either.
BOOST_AUTO_TEST_CASE(block_cost_base_column)
{
    std::set<std::pair<int, std::string>> setSeen;
    for (const BaseTableRow& t : kBaseTable) {
        BOOST_CHECK_MESSAGE(setSeen.insert(std::make_pair(t.nVersion, std::string(t.pszOp))).second,
                            strprintf("%d %s twice in the table", t.nVersion, t.pszOp));
        const uint16_t nExpect = t.fNeed2 <= 0 ? 0 : (uint16_t)std::ceil(1.15 * t.fNeed2 - 1e-9);
        BOOST_CHECK_MESSAGE(t.nBase == nExpect, strprintf("%d %s: the table's base %u, ceil(1.15 x %.1f) is %u",
                                                          t.nVersion, t.pszOp, t.nBase, t.fNeed2, nExpect));
    }
    size_t nLive = 0;
    for (const OpFamilyRule& fam : GetOpFamilies()) {
        for (unsigned i = 0; i < fam.nRows; i++) {
            const OpRule& r = fam.pRows[i];
            if (r.status != OpStatus::LIVE) {
                BOOST_CHECK_MESSAGE(r.nBaseWalkUnits == 0 && r.nKiBWalkUnits == 0,
                                    strprintf("%s op %u isn't live but has a base", fam.pszName, r.nOp));
                continue;
            }
            nLive++;
            const BaseTableRow* pRow = nullptr;
            for (const BaseTableRow& t : kBaseTable)
                if (t.nVersion == fam.nVersion && std::string(t.pszOp) == r.pszName)
                    pRow = &t;
            if (!pRow) {
                BOOST_ERROR(strprintf("%s %s: no measured base (run the base sweep)", fam.pszName, r.pszName));
                continue;
            }
            BOOST_CHECK_MESSAGE(r.nBaseWalkUnits == pRow->nBase, strprintf("%s %s: the column %u, the table %u",
                                                                           fam.pszName, r.pszName, r.nBaseWalkUnits,
                                                                           pRow->nBase));
            BOOST_CHECK_MESSAGE(r.nKiBWalkUnits == pRow->nKiB, strprintf("%s %s: %u a KiB, the table %u", fam.pszName,
                                                                         r.pszName, r.nKiBWalkUnits, pRow->nKiB));
        }
        BOOST_CHECK(fam.pDefault->nBaseWalkUnits == 0 && fam.pDefault->nKiBWalkUnits == 0);
    }
    BOOST_CHECK_EQUAL(setSeen.size(), nLive);
}

BOOST_AUTO_TEST_SUITE_END()
