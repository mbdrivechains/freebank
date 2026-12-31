// Copyright (c) 2026 The FreeBank developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// R5-9, step R3 (D-2026-12-24-4; gateway docs/freebank/fr1/lifecycle.md §3.10): a failed house's claims paid in two
// steps, the COLLECT. Note op 20 pays up to 100 registered claims of one house, notes and deposits mixed, from its
// escrow at the snapshot's fixed amounts; it takes the house's slot and reads only confirmed records.
//  - FailedClaimEntitlement against the one-step claims' own bounds (the switch off), on random snapshots;
//  - the shape, CheckTxInputs' escrow rules and every CheckFailedClaimCollect refusal, with its score;
//  - the senior counters at payment (C2), the deposit book's exit, the records paid, the escrow change list;
//  - two groupings of the same claims give the same house; liveness on random holdings (all paid from the pot);
//  - the op-table traits, the escrow change tag and policy's dust waiver for the pinned outputs;
//  - real blocks: a same-block registration reads as unknown, in either order; a COLLECT beside registrations in every
//    order; paid once; undo; ATMP accepts a sub-dust pinned payout and refuses a sub-dust collector output.

#include <chainparams.h>
#include <coins.h>
#include <consensus/merkle.h>
#include <consensus_ops.h>
#include <consensus/tx_verify.h>
#include <consensus/validation.h>
#include <core_io.h>
#include <deposit.h>
#include <house.h>
#include <houserate.h>
#include <issued.h>
#include <key.h>
#include <keystore.h>
#include <miner.h>
#include <note.h>
#include <policy/policy.h>
#include <pool.h>   // validation_credit.h's types
#include <pubkey.h>
#include <random.h>
#include <script/sign.h>
#include <script/standard.h>
#include <streams.h>
#include <test/sidechain_test_util.h>
#include <test/sidedb_test_access.h>
#include <test/test_bitcoin.h>
#include <token.h>
#include <txdb.h>
#include <txmempool.h>
#include <units.h>
#include <util.h>
#include <utilstrencodings.h>
#include <validation.h>
#include <validation_credit.h>   // after the types it uses (its header's contract)

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <functional>
#include <limits>
#include <map>
#include <random>
#include <string>
#include <tuple>
#include <vector>

namespace {

const uint32_t FCC = 5;
const uint256 FCC_ID = uint256S("f00d");
const int FCC_H = 100;   // the height the unit cases run at: E = 1, the book empty, so collection is done

std::vector<unsigned char> FccV(const CPubKey& p) { return std::vector<unsigned char>(p.begin(), p.end()); }
std::vector<unsigned char> FccS(const CScript& s) { return std::vector<unsigned char>(s.begin(), s.end()); }
CScript FccP2PKH(unsigned char c) { return CScript() << OP_DUP << OP_HASH160 << std::vector<unsigned char>(20, c) << OP_EQUALVERIFY << OP_CHECKSIG; }
template <typename T>
std::vector<unsigned char> FccEnc(const T& p)
{
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << p;
    return std::vector<unsigned char>(ss.begin(), ss.end());
}

/** The family switch at height n for one test (restored after). */
struct FccSwitchAt {
    const int nBefore;
    explicit FccSwitchAt(int n) : nBefore(Params().GetConsensus().nFamilyRuleHeight) { UpdateFamilyRuleHeight(n); }
    ~FccSwitchAt() { UpdateFamilyRuleHeight(nBefore); }
};

/** House FCC, failed by a no-cure protest at height 1 and materialized, its snapshot set directly. */
CHouse FccHouse(CAmount pot, uint64_t nUnits, uint64_t nPrincipal, uint64_t nPrice, unsigned __int128 nWt)
{
    CHouse h;
    h.nHouseID = FCC;
    h.houseID = FCC_ID;
    h.nTier = HOUSE_TIER_BONDED_SOLO;
    h.nThresholdM = 1;
    h.strClassID = "fcc";
    h.nDenomMgGold = 1000;
    h.status = HOUSE_STATUS_INSOLVENT;
    h.nRegisteredHeight = 1;
    h.nLastAttestHeight = 1;
    h.nNoCureHeight = 1;
    h.nInsolventHeight = 2;
    h.nMintedUnits = nUnits;
    h.nDepositUnits = nPrincipal;
    h.SetDepositWtMaturity(nWt);
    h.nInsolventUnits = nUnits;
    h.amountInsolventPot = pot;
    h.nInsolventDepositPrincipal = nPrincipal;
    h.nInsolventSatsPerGram = nPrice;
    h.nInsolventGoldMg = 0;
    HousePartner p;
    p.vchPubKey = std::vector<unsigned char>(33, 0x02);
    p.amountPledge = 10 * COIN;
    p.status = HOUSE_PARTNER_ACTIVE;
    h.vPartner.Add(p);
    return h;
}

CFailedClaim FccRec(uint8_t nKind, uint64_t nAmount, uint64_t nWeight, const CScript& scriptPay, uint16_t nFeeBps = 0,
                    const CScript& scriptRelay = CScript())
{
    CFailedClaim c;
    c.nKind = nKind;
    c.nAmount = nAmount;
    c.nWeight = nWeight;
    c.vchPayoutScript = FccS(scriptPay);
    c.nFeeBps = nFeeBps;
    c.vchRelayerScript = FccS(scriptRelay);
    c.nHeight = 3;
    return c;
}

Coin FccEscrow(CAmount nValue, uint32_t nHouse = FCC, const uint256& id = FCC_ID)
{
    Coin c(CTxOut(nValue, HouseEscrowScript(id)), 1, false, false, false, uint256());
    c.SetHouseEscrow(nHouse);
    return c;
}

typedef std::vector<std::pair<COutPoint, CFailedClaim>> FccClaims;

/** A COLLECT of vClaim spending vEscrow (then vOtherIn), paying each claim exactly its split, with the escrow change at
 *  vout[0] when fChange (the escrow in less what is due), then vExtra. *pDue: the sum of the entitlements. */
CMutableTransaction FccCollect(const CHouse& h, const FccClaims& vClaim, const std::map<COutPoint, Coin>& mapCoin,
                               const std::vector<COutPoint>& vEscrow, bool fChange, const std::vector<CTxOut>& vExtra = {},
                               CAmount* pDue = nullptr)
{
    CMutableTransaction m;
    m.nVersion = TRANSACTION_NOTE_VERSION;
    m.nNoteOp = NOTE_OP_CLAIM_COLLECT;
    FailedClaimCollect c;
    c.nHouseID = h.nHouseID;
    c.fEscrowChange = fChange ? 1 : 0;
    CAmount amountIn = 0, amountDue = 0;
    for (const COutPoint& o : vEscrow) {
        m.vin.push_back(CTxIn(o));
        const auto it = mapCoin.find(o);
        if (it != mapCoin.end())
            amountIn += it->second.out.nValue;
    }
    std::vector<CTxOut> vPay;
    for (const auto& e : vClaim) {
        c.vClaim.push_back(e.first);
        const CAmount amountEnt = FailedClaimEntitlement(h, e.second);
        CAmount amountPay = 0, amountFee = 0;
        TokenCollectSplit(amountEnt, e.second.nFeeBps,
                          CScript(e.second.vchRelayerScript.begin(), e.second.vchRelayerScript.end()), amountPay, amountFee);
        if (amountPay > 0)
            vPay.push_back(CTxOut(amountPay, CScript(e.second.vchPayoutScript.begin(), e.second.vchPayoutScript.end())));
        if (amountFee > 0)
            vPay.push_back(CTxOut(amountFee, CScript(e.second.vchRelayerScript.begin(), e.second.vchRelayerScript.end())));
        amountDue += amountEnt;
    }
    if (fChange)
        m.vout.push_back(CTxOut(amountIn - amountDue, HouseEscrowScript(h.houseID)));
    m.vout.insert(m.vout.end(), vPay.begin(), vPay.end());
    m.vout.insert(m.vout.end(), vExtra.begin(), vExtra.end());
    m.vchNotePayload = FccEnc(c);
    if (pDue)
        *pDue = amountDue;
    return m;
}

void FccSetPayload(CMutableTransaction& m, const FailedClaimCollect& c) { m.vchNotePayload = FccEnc(c); }
FailedClaimCollect FccPayload(const CMutableTransaction& m)
{
    FailedClaimCollect c;
    BOOST_REQUIRE(DecodeNotePayload(m.vchNotePayload, c));
    return c;
}

struct FccOut {
    std::string r;
    int nDoS = 0;
    CHouse house;
    bool fChanged = false;
    TokenEffects eff;
    size_t nPinned = 0;
};

/** CheckFailedClaimCollect's verdict ("OK" or the reason), with its score, the house it gives, its effects and its pins. */
FccOut FccRun(const CMutableTransaction& m, int nHeight, const CHouse& h, const std::map<COutPoint, Coin>& mapCoin,
              const std::map<COutPoint, CFailedClaim>& mapRec, bool fMempool = false)
{
    LOCK(cs_main);   // the checks read through ReadViewScope, which asserts cs_main (D4-S1)
    FccOut o;
    const auto fnHouse = [&h](uint32_t id, CHouse& out) { if (id != h.nHouseID) return false; out = h; return true; };
    const auto fnCoin = [&mapCoin](const COutPoint& out, Coin& c) {
        const auto it = mapCoin.find(out);
        if (it == mapCoin.end())
            return false;
        c = it->second;
        return true;
    };
    const auto fnRec = [&mapRec, &h](uint32_t id, const COutPoint& out, CFailedClaim& r) {
        const auto it = mapRec.find(out);
        if (id != h.nHouseID || it == mapRec.end())
            return false;
        r = it->second;
        return true;
    };
    CValidationState state;
    const bool f = CheckFailedClaimCollect(CTransaction(m), state, nHeight, fnHouse, fnCoin, fnRec, o.eff, o.house,
                                           o.fChanged, fMempool ? OpPath::ATMP : OpPath::BLOCK, &o.nPinned);
    state.IsInvalid(o.nDoS);
    o.r = f ? "OK" : state.GetRejectReason();
    return o;
}

std::string FccShape(const CMutableTransaction& m, int* pnDoS = nullptr)
{
    CValidationState state;
    if (CheckTransaction(CTransaction(m), state, true))
        return "OK";
    int n = 0;
    state.IsInvalid(n);
    if (pnDoS)
        *pnDoS = n;
    return state.GetRejectReason();
}

/** The one-step claim's verdict (the switch off) paying vout[0] amountOut from one escrow coin of amountEscrow, the rest
 *  back to escrow at vout[1]: the note CLAIM (nUnits of notes in) or the deposit CLAIM (one receipt of nUnits). */
std::string FccOneStep(bool fNote, const CHouse& h, uint64_t nUnits, uint32_t nOrig, uint32_t nMat, CAmount amountEscrow,
                       CAmount amountOut)
{
    CKey key;
    key.MakeNewKey(true);
    const std::vector<unsigned char> vchKey = FccV(key.GetPubKey());
    const COutPoint esc(uint256S("e1"), 0), rcpt(uint256S("c1"), 0);
    std::map<COutPoint, Coin> mapCoin;
    mapCoin[esc] = FccEscrow(amountEscrow);
    {
        Coin c(CTxOut(1000, DepositScriptForPubKey(vchKey)), 1, false, false, false, uint256());
        c.SetDeposit(FCC, nUnits, 500, nMat, nOrig);
        mapCoin[rcpt] = c;
    }
    const auto fnHouse = [&h](uint32_t id, CHouse& out) { if (id != h.nHouseID) return false; out = h; return true; };
    const auto fnCoin = [&mapCoin](const COutPoint& out, Coin& c) {
        const auto it = mapCoin.find(out);
        if (it == mapCoin.end())
            return false;
        c = it->second;
        return true;
    };
    CMutableTransaction m;
    if (!fNote)
        m.vin.push_back(CTxIn(rcpt));
    m.vin.push_back(CTxIn(esc));
    m.vout.push_back(CTxOut(amountOut, FccP2PKH(0x41)));
    m.vout.push_back(CTxOut(amountEscrow - amountOut, HouseEscrowScript(FCC_ID)));
    CValidationState state;
    CHouse out;
    bool fChanged = false;
    bool f;
    if (fNote) {
        m.nVersion = TRANSACTION_NOTE_VERSION;
        m.nNoteOp = NOTE_OP_CLAIM;
        NoteClaim c;
        c.nHouseID = FCC;
        c.fEscrowChange = 1;
        c.vchHolderPubKey = vchKey;
        m.vchNotePayload = FccEnc(c);
        BOOST_REQUIRE(key.Sign(NoteClaimSigHash(CTransaction(m)), c.vchHolderSig));
        m.vchNotePayload = FccEnc(c);
        f = CheckNoteOperation(CTransaction(m), state, FCC_H, nUnits, fnHouse, fnCoin, fnCoin,
                               [](uint32_t, uint256&) { return false; }, out, fChanged, OpPath::BLOCK);
    } else {
        m.nVersion = TRANSACTION_DEPOSIT_VERSION;
        m.nDepositOp = DEPOSIT_OP_CLAIM;
        DepositClaim c;
        c.nHouseID = FCC;
        c.fEscrowChange = 1;
        c.vchHolderPubKey = vchKey;
        m.vchDepositPayload = FccEnc(c);
        BOOST_REQUIRE(key.Sign(DepositClaimSigHash(CTransaction(m)), c.vchHolderSig));
        m.vchDepositPayload = FccEnc(c);
        f = CheckDepositOperation(CTransaction(m), state, FCC_H, fnHouse, fnCoin, out, fChanged, OpPath::BLOCK);
    }
    return f ? "OK" : state.GetRejectReason();
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(failed_claim_collect_tests, BasicTestingSetup)

// FailedClaimEntitlement is the one-step claims' bound, for notes and for deposits: on random snapshots, the one-step
// CLAIM (the switch off) takes exactly the helper's amount from the escrow and not a sat more. Pots from 1 sat, prices
// that make par bind and ones that don't, senior reserves that leave the deposits nothing.
BOOST_AUTO_TEST_CASE(r3_entitlement_is_the_one_step_bound)
{
    std::mt19937_64 rng(0x7e3);
    int nNote = 0, nDep = 0, nParBinds = 0, nZeroJunior = 0;
    for (int i = 0; i < 160; i++) {
        const CAmount pot = i % 9 == 0 ? (CAmount)(1 + rng() % 1000) : (CAmount)(1000 + rng() % (50 * COIN));
        const uint64_t nUnits = 1 + rng() % 2000000000ULL, nPrincipal = 1 + rng() % 2000000000ULL;
        const uint64_t nPrice = 1 + rng() % (i % 3 == 0 ? 1000ULL : 100000000ULL);
        CHouse h = FccHouse(pot, nUnits, nPrincipal, nPrice, (unsigned __int128)nPrincipal * 100000);
        const uint64_t u = 1 + rng() % nUnits, p = 1 + rng() % nPrincipal;
        const CAmount amountNote = FailedClaimEntitlement(h, FccRec(FAILED_CLAIM_NOTE, u, 0, FccP2PKH(1)));
        const CAmount amountDep = FailedClaimEntitlement(h, FccRec(FAILED_CLAIM_DEPOSIT, p, 40, FccP2PKH(1)));
        BOOST_REQUIRE(amountNote >= 0 && amountNote <= pot && amountDep >= 0 && amountDep <= pot);
        if ((unsigned __int128)u * pot / nUnits > (unsigned __int128)u * nPrice / 1000)
            nParBinds++;
        if (amountDep == 0)
            nZeroJunior++;
        const CAmount amountEscrow = pot + 5000;
        if (amountNote > 0) {
            BOOST_CHECK_EQUAL(FccOneStep(true, h, u, 0, 0, amountEscrow, amountNote), "OK");
            BOOST_CHECK_EQUAL(FccOneStep(true, h, u, 0, 0, amountEscrow, amountNote + 1), "bad-note-claim-over-entitlement");
            nNote++;
        }
        if (amountDep > 0) {
            BOOST_CHECK_EQUAL(FccOneStep(false, h, p, 50, 90, amountEscrow, amountDep), "OK");
            BOOST_CHECK_EQUAL(FccOneStep(false, h, p, 50, 90, amountEscrow, amountDep + 1),
                              "bad-deposit-claim-over-entitlement");
            nDep++;
        }
    }
    BOOST_TEST_MESSAGE(strprintf("R3 parity: %d note and %d deposit cases, par bound %d, junior pot 0 in %d", nNote, nDep,
                                 nParBinds, nZeroJunior));
    BOOST_CHECK(nNote > 100 && nDep > 15 && nParBinds > 10 && nZeroJunior > 10);
    BOOST_CHECK_EQUAL(FailedClaimEntitlement(FccHouse(COIN, 1000, 1000, 1000, 0), FccRec(0, 10, 0, FccP2PKH(1))), 0);
}

// A COLLECT of a note claim (with a relayer's fee) and a deposit claim: the outputs it pins, the records paid at h, the
// senior counters moved only now (C2: units; principal and its clock-weighted maturity), the paid count, the escrow
// change list (the spent change coin out, the new one in). The mempool path gives the same.
BOOST_AUTO_TEST_CASE(r3_collect_pays_and_moves_the_counters)
{
    FccSwitchAt on(0);
    const unsigned __int128 nWt0 = (unsigned __int128)300000 * 60;
    CHouse h = FccHouse(12 * COIN, 1000000, 300000, 600000, nWt0);   // senior 6 coins, junior 6
    h.nFailedClaimRegs = 7;
    h.nFailedClaimPaid = 3;
    const COutPoint esc(uint256S("e1"), 0), a(uint256S("a1"), 0), d(uint256S("d1"), 0);
    h.EscrowListAdd(HOUSE_ESCROW_LIST_CHANGE, esc);
    std::map<COutPoint, Coin> mapCoin;
    mapCoin[esc] = FccEscrow(2 * COIN);
    const CScript payA = FccP2PKH(0x61), relay = FccP2PKH(0x62), payD = FccP2PKH(0x63);
    std::map<COutPoint, CFailedClaim> mapRec;
    mapRec[a] = FccRec(FAILED_CLAIM_NOTE, 10000, 0, payA, 250, relay);
    mapRec[d] = FccRec(FAILED_CLAIM_DEPOSIT, 70000, 40, payD);
    CAmount amountDue = 0;
    const CMutableTransaction m = FccCollect(h, {{a, mapRec[a]}, {d, mapRec[d]}}, mapCoin, {esc}, true, {}, &amountDue);
    BOOST_REQUIRE_EQUAL(m.vout.size(), 4U);   // the change, A's payout and fee, D's payout
    BOOST_CHECK_EQUAL(FccShape(m), "OK");
    for (const bool fMempool : {false, true}) {
        const FccOut o = FccRun(m, FCC_H, h, mapCoin, mapRec, fMempool);
        BOOST_REQUIRE_EQUAL(o.r, "OK");
        BOOST_CHECK(o.fChanged);
        BOOST_CHECK_EQUAL(o.nPinned, 4U);
        BOOST_CHECK_EQUAL(o.house.nMintedUnits, 1000000U - 10000);
        BOOST_CHECK_EQUAL(o.house.nDepositUnits, 300000U - 70000);
        BOOST_CHECK(o.house.DepositWtMaturity() == nWt0 - (unsigned __int128)70000 * 40);
        BOOST_CHECK_EQUAL(o.house.nFailedClaimRegs, 7U);
        BOOST_CHECK_EQUAL(o.house.nFailedClaimPaid, 5U);
        BOOST_CHECK(!o.house.EscrowListed(HOUSE_ESCROW_LIST_CHANGE, esc));
        BOOST_CHECK(o.house.EscrowListed(HOUSE_ESCROW_LIST_CHANGE, COutPoint(CTransaction(m).GetHash(), 0)));
        BOOST_REQUIRE_EQUAL(o.eff.mapFailedClaim.size(), 2U);
        for (const COutPoint& k : {a, d}) {
            CFailedClaim want = mapRec[k];
            want.nCollectHeight = FCC_H;
            const auto it = o.eff.mapFailedClaim.find(std::make_pair(FCC, k));
            BOOST_REQUIRE(it != o.eff.mapFailedClaim.end());
            BOOST_CHECK(it->second == want);
        }
        BOOST_CHECK(o.eff.mapFailedClaimTotals.empty());   // a COLLECT registers nothing
    }
    // The amounts: A's entitlement less the relayer's 2.5%, D's from the junior tranche.
    const CAmount entA = FailedClaimEntitlement(h, mapRec[a]), entD = FailedClaimEntitlement(h, mapRec[d]);
    BOOST_CHECK_EQUAL(amountDue, entA + entD);
    BOOST_CHECK_EQUAL(m.vout[2].nValue, TokenRelayerFee(entA, 250));
    BOOST_CHECK_EQUAL(m.vout[1].nValue + m.vout[2].nValue, entA);
    BOOST_CHECK_EQUAL(m.vout[3].nValue, entD);
    BOOST_CHECK(entA > 0 && entD > 0);
    // Outputs are lower bounds for a payout: more to the holder passes (from the collector's own coins).
    {
        CMutableTransaction m2 = m;
        m2.vout[1].nValue += 1000;
        BOOST_CHECK_EQUAL(FccRun(m2, FCC_H, h, mapCoin, mapRec).r, "OK");
    }
    // No escrow change: the escrow in may not exceed what is due.
    {
        const COutPoint esc2(uint256S("e2"), 0);
        std::map<COutPoint, Coin> mapCoin2 = mapCoin;
        mapCoin2[esc2] = FccEscrow(amountDue);
        const CMutableTransaction m2 = FccCollect(h, {{a, mapRec[a]}, {d, mapRec[d]}}, mapCoin2, {esc2}, false);
        const FccOut o = FccRun(m2, FCC_H, h, mapCoin2, mapRec);
        BOOST_CHECK_EQUAL(o.r, "OK");
        BOOST_CHECK_EQUAL(o.nPinned, 3U);
        BOOST_CHECK(o.house.EscrowListed(HOUSE_ESCROW_LIST_CHANGE, esc));   // not spent here, still listed
    }
}

// Every refusal once: the shape (CheckTransaction), the inputs (CheckTxInputs) and CheckFailedClaimCollect, each with
// its score; the mempool path scores 0.
BOOST_AUTO_TEST_CASE(r3_collect_refusals)
{
    const COutPoint esc(uint256S("e1"), 0), a(uint256S("a1"), 0), b(uint256S("b1"), 0), d(uint256S("d1"), 0),
                    fee(uint256S("f1"), 0), esc6(uint256S("e6"), 0), note(uint256S("a9"), 0);
    const unsigned __int128 nWt0 = (unsigned __int128)300000 * 60;
    const CHouse h = FccHouse(12 * COIN, 1000000, 300000, 600000, nWt0);
    std::map<COutPoint, Coin> mapCoin;
    mapCoin[esc] = FccEscrow(2 * COIN);
    mapCoin[fee] = Coin(CTxOut(COIN, FccP2PKH(0x0e)), 1, false, false, false, uint256());
    mapCoin[esc6] = FccEscrow(COIN, 6, uint256S("f006"));
    {
        CKey key;
        key.MakeNewKey(true);
        Coin c(CTxOut(1000, NoteScriptForPubKey(FccV(key.GetPubKey()))), 1, false, false, false, uint256());
        c.SetNote(FCC, 500, 0);
        mapCoin[note] = c;
    }
    std::map<COutPoint, CFailedClaim> mapRec;
    mapRec[a] = FccRec(FAILED_CLAIM_NOTE, 10000, 0, FccP2PKH(0x61), 250, FccP2PKH(0x62));
    mapRec[b] = FccRec(FAILED_CLAIM_NOTE, 2000, 0, FccP2PKH(0x64));
    mapRec[d] = FccRec(FAILED_CLAIM_DEPOSIT, 70000, 40, FccP2PKH(0x63));
    const FccClaims vAD = {{a, mapRec[a]}, {d, mapRec[d]}};
    const CMutableTransaction base = FccCollect(h, vAD, mapCoin, {esc}, true);
    BOOST_REQUIRE_EQUAL(FccShape(base), "OK");
    BOOST_REQUIRE_EQUAL(base.vout.size(), 4U);   // the change, A's payout and fee, D's payout

    // The shape: the payload decodes; 1 to 100 entries; the change flag 0 or 1. Scored 100.
    {
        int nDoS = 0;
        CMutableTransaction m = base;
        m.vchNotePayload.push_back(0);
        BOOST_CHECK_EQUAL(FccShape(m, &nDoS), "bad-note-collect-payload");
        BOOST_CHECK_EQUAL(nDoS, 100);
        FailedClaimCollect c = FccPayload(base);
        for (const size_t n : {(size_t)0, MAX_FAILED_CLAIM_COLLECT_ENTRIES + 1}) {
            FailedClaimCollect c2 = c;
            c2.vClaim.clear();
            for (size_t i = 0; i < n; i++)
                c2.vClaim.push_back(COutPoint(uint256S("cc"), (uint32_t)i));
            m = base;
            FccSetPayload(m, c2);
            nDoS = 0;
            BOOST_CHECK_EQUAL(FccShape(m, &nDoS), "bad-note-collect-shape");
            BOOST_CHECK_EQUAL(nDoS, 100);
        }
        c.vClaim.clear();
        for (size_t i = 0; i < MAX_FAILED_CLAIM_COLLECT_ENTRIES; i++)
            c.vClaim.push_back(COutPoint(uint256S("cc"), (uint32_t)i));
        m = base;
        FccSetPayload(m, c);
        BOOST_CHECK_EQUAL(FccShape(m), "OK");   // 100 entries
        c = FccPayload(base);
        c.fEscrowChange = 2;
        m = base;
        FccSetPayload(m, c);
        BOOST_CHECK_EQUAL(FccShape(m), "bad-note-collect-shape");
    }

    // The inputs: no notes; escrow only of the payload's house, and of one house.
    {
        CCoinsView viewDummy;
        CCoinsViewCache view(&viewDummy);
        for (const auto& kv : mapCoin)
            view.AddCoin(kv.first, Coin(kv.second), false);
        auto Inputs = [&view](const CMutableTransaction& m) {
            CValidationState state;
            CAmount nFee = 0;
            if (Consensus::CheckTxInputs(CTransaction(m), state, view, FCC_H, nFee))
                return std::string("OK");
            return state.GetRejectReason();
        };
        BOOST_CHECK_EQUAL(Inputs(FccCollect(h, vAD, mapCoin, {esc, fee}, true)), "OK");
        BOOST_CHECK_EQUAL(Inputs(FccCollect(h, vAD, mapCoin, {esc6, fee}, true)), "bad-note-collect-escrow-mismatch");
        BOOST_CHECK_EQUAL(Inputs(FccCollect(h, vAD, mapCoin, {esc, esc6}, true)), "bad-house-inputs-mixed");
        BOOST_CHECK_EQUAL(Inputs(FccCollect(h, vAD, mapCoin, {esc, note}, true)), "bad-txns-spend-note-coin");
    }

    // CheckFailedClaimCollect, in its order.
    FccSwitchAt on(0);
    BOOST_REQUIRE_EQUAL(FccRun(base, FCC_H, h, mapCoin, mapRec).r, "OK");
    auto Check = [&](const CMutableTransaction& m, const CHouse& hh, const std::map<COutPoint, CFailedClaim>& recs,
                     const std::string& want, int nWantDoS, int nHeight = FCC_H) {
        const FccOut o = FccRun(m, nHeight, hh, mapCoin, recs);
        BOOST_CHECK_MESSAGE(o.r == want, "want " + want + ", got " + o.r);
        BOOST_CHECK_MESSAGE(o.nDoS == nWantDoS, want + " scored " + std::to_string(o.nDoS));
        BOOST_CHECK(!o.fChanged);
        const FccOut p = FccRun(m, nHeight, hh, mapCoin, recs, true);
        BOOST_CHECK_MESSAGE(p.r == want && p.nDoS == 0, "mempool: " + want + " got " + p.r + " scored " + std::to_string(p.nDoS));
    };
    {
        CMutableTransaction m = base;
        m.vchNotePayload.push_back(0);
        Check(m, h, mapRec, "bad-note-collect-payload", 100);
    }
    {
        FccSwitchAt off(std::numeric_limits<int>::max());
        Check(base, h, mapRec, "bad-note-collect-not-active", 100);
    }
    {
        CHouse h7 = h;
        h7.nHouseID = 7;
        Check(base, h7, mapRec, "bad-note-unknown-house", 100);
    }
    {
        CHouse hOpen = h;
        hOpen.status = HOUSE_STATUS_OPEN;
        hOpen.nNoCureHeight = 0;
        hOpen.nLastAttestHeight = FCC_H;   // attested just now: no stress either
        BOOST_REQUIRE_EQUAL(HouseInsolventSince(hOpen, FCC_H), 0U);
        Check(base, hOpen, mapRec, "bad-note-collect-not-insolvent", 10);
    }
    {
        CHouse hClosed = h;
        hClosed.vPartner.Edit(0).status = HOUSE_PARTNER_SETTLED;
        Check(base, hClosed, mapRec, "bad-note-collect-house-closed", 10);
    }
    {
        CHouse hBook = h;
        hBook.nLoanBookFace = 1000;   // a bill still in the book holds every payout
        BOOST_REQUIRE(!HouseCollectionDone(hBook, FCC_H));
        Check(base, hBook, mapRec, "bad-note-collect-collecting", 10);
    }
    {
        FailedClaimCollect c = FccPayload(base);
        c.vClaim.clear();
        CMutableTransaction m = base;
        FccSetPayload(m, c);
        Check(m, h, mapRec, "bad-note-collect-shape", 100);   // the shape's bound, checked again
    }
    {
        CHouse hNoSnap = h;   // insolvent, not yet materialized, no price to snapshot at
        hNoSnap.status = HOUSE_STATUS_OPEN;
        hNoSnap.nInsolventSatsPerGram = 0;
        hNoSnap.amountInsolventPot = 0;
        BOOST_REQUIRE(HouseInsolventSince(hNoSnap, FCC_H) != 0);
        const uint64_t nRatePrev = g_nHouseRateTestOverride;
        g_nHouseRateTestOverride = 0;   // the test binary's rate for every house off: no rate was posted
        Check(base, hNoSnap, mapRec, "bad-note-collect-no-price", 0);
        g_nHouseRateTestOverride = nRatePrev;
    }
    // The entries.
    Check(FccCollect(h, {{a, mapRec[a]}, {a, mapRec[a]}}, mapCoin, {esc}, true), h, mapRec, "bad-note-collect-duplicate", 100);
    {
        std::map<COutPoint, CFailedClaim> recs = mapRec;
        recs.erase(d);
        Check(base, h, recs, "bad-note-collect-unknown", 10);
        recs = mapRec;
        recs[d].nCollectHeight = 50;
        Check(base, h, recs, "bad-note-collect-collected", 10);
    }
    {
        CMutableTransaction m = base;
        m.vout[1].nValue -= 1;   // A's payout a sat short
        Check(m, h, mapRec, "bad-note-collect-payout", 100);
        m = base;
        m.vout[1].scriptPubKey = FccP2PKH(0x6f);
        Check(m, h, mapRec, "bad-note-collect-payout", 100);
        m = base;
        m.vout.resize(1);   // the outputs missing
        Check(m, h, mapRec, "bad-note-collect-payout", 100);
        m = base;
        m.vout[2].nValue += 1;   // the relayer's fee is exact
        Check(m, h, mapRec, "bad-note-collect-fee", 100);
        m = base;
        std::swap(m.vout[1], m.vout[3]);   // entry order
        Check(m, h, mapRec, "bad-note-collect-payout", 100);
    }
    // The escrow.
    {
        const CMutableTransaction m = FccCollect(h, vAD, mapCoin, {esc, esc6}, true);
        const FccOut o = FccRun(m, FCC_H, h, mapCoin, mapRec);
        BOOST_CHECK_EQUAL(o.r, "bad-note-collect-other-escrow");
        BOOST_CHECK_EQUAL(o.nDoS, 100);
    }
    {
        CMutableTransaction m = base;
        m.vout[0].scriptPubKey = HouseEscrowScript(uint256S("f006"));
        Check(m, h, mapRec, "bad-note-collect-escrow-script", 100);
        m = base;
        m.vout.push_back(CTxOut(1000, HouseEscrowScript(FCC_ID)));   // a second escrow output
        Check(m, h, mapRec, "bad-note-collect-stray-escrow", 100);
        m = FccCollect(h, vAD, mapCoin, {esc}, false, {CTxOut(1000, HouseEscrowScript(FCC_ID))});
        Check(m, h, mapRec, "bad-note-collect-stray-escrow", 100);   // escrow with no change flag
        m = base;
        m.vout[0].nValue = 2 * COIN + 1;
        Check(m, h, mapRec, "bad-note-collect-escrow-inflation", 100);
        m = base;
        m.vout[0].nValue -= 1;   // a sat more out of the escrow than is due
        Check(m, h, mapRec, "bad-note-collect-over-entitlement", 100);
    }
    // The counters: no underflow, the deposit book's principal and weight together (the book untouched on refusal).
    {
        CHouse hLow = h;
        hLow.nMintedUnits = 9999;
        Check(base, hLow, mapRec, "bad-note-collect-underflow", 100);
        hLow = h;
        hLow.nDepositUnits = 69999;
        Check(base, hLow, mapRec, "bad-note-collect-underflow", 100);
        hLow = h;
        hLow.SetDepositWtMaturity((unsigned __int128)70000 * 40 - 1);
        Check(base, hLow, mapRec, "bad-note-collect-book-underflow", 100);
        hLow.SetDepositWtMaturity((unsigned __int128)70000 * 40);   // exactly the claim's weight: it leaves 0
        const FccOut o = FccRun(base, FCC_H, hLow, mapCoin, mapRec);
        BOOST_CHECK_EQUAL(o.r, "OK");
        BOOST_CHECK(o.house.DepositWtMaturity() == 0);
    }
}

// The snapshot's hold (S1X-5) at this seventh site: a house failed by the stress path, never materialized, with another
// holder's swap still pending shortly after the failure: the COLLECT, the first waterfall op, waits, scored 0. With no
// swap it goes on past the hold.
BOOST_AUTO_TEST_CASE(r3_collect_waits_for_swaps_pending_at_the_failure)
{
    BOOST_REQUIRE(g_fClockIsHeightForTests);
    FccSwitchAt on(0);
    CHouse house = FccHouse(0, 100000, 0, 0, 0);
    house.status = HOUSE_STATUS_OPEN;
    house.nNoCureHeight = 0;
    house.nRegisteredHeight = 100;
    house.nLastAttestHeight = 200;
    house.nStressSinceHeight = 200 + HOUSE_ATTEST_MISS_N * HOUSE_ATTEST_CADENCE + 1;
    house.amountLastAttestReserves = 100 * COIN;
    const uint32_t E = HouseInsolventSince(house, 1000000);
    BOOST_REQUIRE(E > 20);
    const uint32_t D = Params().GetConsensus().GramAt((int)E).nSwapDeadlineSecs;
    const int64_t nDeadline = (int64_t)(E - 10) * 600 + D + 234;
    const int h1 = (int)((nDeadline - 1) / 600);
    BOOST_REQUIRE(h1 >= (int)E && HouseEffectiveStatus(house, h1) == HOUSE_STATUS_INSOLVENT);
    const COutPoint a(uint256S("a1"), 0), esc(uint256S("e1"), 0);
    std::map<COutPoint, CFailedClaim> mapRec;
    mapRec[a] = FccRec(FAILED_CLAIM_NOTE, 1000, 0, FccP2PKH(0x61));
    std::map<COutPoint, Coin> mapCoin;
    mapCoin[esc] = FccEscrow(COIN);
    FailedClaimCollect c;
    c.nHouseID = FCC;
    c.vClaim = {a};
    CMutableTransaction m;
    m.nVersion = TRANSACTION_NOTE_VERSION;
    m.nNoteOp = NOTE_OP_CLAIM_COLLECT;
    m.vin.push_back(CTxIn(esc));
    m.vout.push_back(CTxOut(100, FccP2PKH(0x61)));
    FccSetPayload(m, c);
    auto Verdict = [&](bool fSwap, int& nDoS) {
        CUnitsView units(nullptr);
        CChainClock clock;
        clock.nHeight = (uint32_t)(h1 - 1);
        clock.nMonoTime = clock.nActiveTime = (int64_t)h1 * 600;
        units.Put(ChainClockKey(), clock);
        if (fSwap) {
            CSwapRecord r;
            r.nHouseID = FCC;
            r.nUnits = 20000;
            r.nBid0 = 1000;
            r.nDemandHeight = E - 10;
            r.nDeadlineActive = nDeadline;
            r.vchPayoutScript = ParseHex("76a914aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa88ac");
            SwapOpen(units, uint256S("5150"), r);
        }
        LOCK(cs_main);   // ReadViewScope asserts cs_main (D4-S1)
        ReadViewScope scope(&units);
        const FccOut o = FccRun(m, h1, house, mapCoin, mapRec);
        nDoS = o.nDoS;
        return o.r;
    };
    int nDoS = 0;
    BOOST_CHECK_EQUAL(Verdict(true, nDoS), "bad-note-collect-swaps-pending");
    BOOST_CHECK_EQUAL(nDoS, 0);
    const std::string strControl = Verdict(false, nDoS);
    BOOST_CHECK_MESSAGE(strControl != "bad-note-collect-swaps-pending" && strControl != "bad-note-collect-collecting",
                        "with no swap the COLLECT should pass the hold: " + strControl);
}

// Two groupings of the same four claims (one COLLECT of four; two of two, the second spending the first's escrow
// change) leave the same house: counters, paid count, the records paid. The order of payment doesn't matter.
BOOST_AUTO_TEST_CASE(r3_two_groupings_give_the_same_house)
{
    FccSwitchAt on(0);
    const CHouse h = FccHouse(9 * COIN, 800000, 400000, 500000, (unsigned __int128)400000 * 90);   // junior 5 coins
    const COutPoint esc(uint256S("e1"), 0), a(uint256S("a1"), 0), b(uint256S("b1"), 0), c(uint256S("c1"), 0),
                    d(uint256S("d1"), 0);
    std::map<COutPoint, Coin> mapCoin;
    mapCoin[esc] = FccEscrow(5 * COIN);
    std::map<COutPoint, CFailedClaim> mapRec;
    mapRec[a] = FccRec(FAILED_CLAIM_NOTE, 120000, 0, FccP2PKH(0x61), 100, FccP2PKH(0x71));
    mapRec[b] = FccRec(FAILED_CLAIM_DEPOSIT, 90000, 77, FccP2PKH(0x62));
    mapRec[c] = FccRec(FAILED_CLAIM_NOTE, 33333, 0, FccP2PKH(0x63));
    mapRec[d] = FccRec(FAILED_CLAIM_DEPOSIT, 10001, 13, FccP2PKH(0x64), 9, FccP2PKH(0x72));
    const FccClaims vAll = {{a, mapRec[a]}, {b, mapRec[b]}, {c, mapRec[c]}, {d, mapRec[d]}};

    CAmount amountOne = 0;
    const CMutableTransaction mOne = FccCollect(h, vAll, mapCoin, {esc}, true, {}, &amountOne);
    const FccOut one = FccRun(mOne, FCC_H, h, mapCoin, mapRec);
    BOOST_REQUIRE_EQUAL(one.r, "OK");

    // The second grouping, in reverse order: {d, c} then {b, a}.
    CAmount amount1 = 0, amount2 = 0;
    const CMutableTransaction m1 = FccCollect(h, {{d, mapRec[d]}, {c, mapRec[c]}}, mapCoin, {esc}, true, {}, &amount1);
    const FccOut first = FccRun(m1, FCC_H, h, mapCoin, mapRec);
    BOOST_REQUIRE_EQUAL(first.r, "OK");
    std::map<COutPoint, CFailedClaim> mapRec2 = mapRec;
    for (const auto& kv : first.eff.mapFailedClaim)
        mapRec2[kv.first.second] = kv.second;   // confirmed paid
    std::map<COutPoint, Coin> mapCoin2 = mapCoin;
    const COutPoint chg(CTransaction(m1).GetHash(), 0);
    mapCoin2[chg] = FccEscrow(m1.vout[0].nValue);
    const CMutableTransaction m2 = FccCollect(first.house, {{b, mapRec[b]}, {a, mapRec[a]}}, mapCoin2, {chg}, true, {}, &amount2);
    const FccOut second = FccRun(m2, FCC_H + 1, first.house, mapCoin2, mapRec2);
    BOOST_REQUIRE_EQUAL(second.r, "OK");
    // A paid record can't be paid again in the second COLLECT.
    BOOST_CHECK_EQUAL(FccRun(FccCollect(first.house, {{c, mapRec[c]}}, mapCoin2, {chg}, true), FCC_H + 1, first.house,
                             mapCoin2, mapRec2).r, "bad-note-collect-collected");

    BOOST_CHECK_EQUAL(amount1 + amount2, amountOne);
    BOOST_CHECK_EQUAL(second.house.nMintedUnits, one.house.nMintedUnits);
    BOOST_CHECK_EQUAL(second.house.nDepositUnits, one.house.nDepositUnits);
    BOOST_CHECK(second.house.DepositWtMaturity() == one.house.DepositWtMaturity());
    BOOST_CHECK_EQUAL(second.house.nFailedClaimPaid, one.house.nFailedClaimPaid);
    BOOST_CHECK_EQUAL(one.house.nFailedClaimPaid, 4U);
    BOOST_CHECK_EQUAL(m2.vout[0].nValue, mOne.vout[0].nValue);   // the same escrow left
    for (const COutPoint& k : {a, b, c, d}) {
        const auto it = one.eff.mapFailedClaim.find(std::make_pair(FCC, k));
        const auto it1 = first.eff.mapFailedClaim.find(std::make_pair(FCC, k));
        const auto it2 = second.eff.mapFailedClaim.find(std::make_pair(FCC, k));
        BOOST_REQUIRE(it != one.eff.mapFailedClaim.end());
        BOOST_REQUIRE((it1 != first.eff.mapFailedClaim.end()) != (it2 != second.eff.mapFailedClaim.end()));
        CFailedClaim r = it1 != first.eff.mapFailedClaim.end() ? it1->second : it2->second;
        r.nCollectHeight = it->second.nCollectHeight;   // the heights differ by grouping, nothing else
        BOOST_CHECK(r == it->second);
    }
}

// Liveness: on random snapshots, holdings that split every snapshot unit and every unit of principal among up to 250
// claimants are all paid, in COLLECTs of up to 100, from an escrow that starts at the pot: no COLLECT is refused, the
// escrow never goes below zero, and the book ends empty.
BOOST_AUTO_TEST_CASE(r3_liveness_on_random_holdings)
{
    FccSwitchAt on(0);
    std::mt19937_64 rng(0x11fe);
    for (int t = 0; t < 12; t++) {
        const CAmount pot = (CAmount)(1 + rng() % (40 * COIN));
        const size_t nNotes = 1 + rng() % 150, nDeps = rng() % 100;
        std::vector<uint64_t> vU(nNotes), vP(nDeps), vW(nDeps);
        uint64_t nUnits = 0, nPrincipal = 0;
        unsigned __int128 nWt = 0;
        for (uint64_t& u : vU) { u = 1 + rng() % 5000000; nUnits += u; }
        for (size_t i = 0; i < nDeps; i++) {
            vP[i] = 1 + rng() % 5000000;
            vW[i] = rng() % 2000;
            nPrincipal += vP[i];
            nWt += (unsigned __int128)vP[i] * vW[i];
        }
        const uint64_t nPrice = 1 + rng() % (t % 2 ? 100ULL : 100000000ULL);
        CHouse h = FccHouse(pot, nUnits, nPrincipal == 0 ? 0 : nPrincipal, nPrice, nWt);
        std::map<COutPoint, CFailedClaim> mapRec;
        FccClaims vAll;
        for (size_t i = 0; i < nNotes + nDeps; i++) {
            const COutPoint o(uint256S(strprintf("%x", 0x1000 + t * 1000 + (int)i)), 0);
            const bool fNote = i < nNotes;
            const uint16_t nBps = (uint16_t)(rng() % (TOKEN_FEE_BPS_MAX + 1));
            mapRec[o] = fNote ? FccRec(FAILED_CLAIM_NOTE, vU[i], 0, FccP2PKH(0x50), nBps, nBps ? FccP2PKH(0x51) : CScript())
                              : FccRec(FAILED_CLAIM_DEPOSIT, vP[i - nNotes], vW[i - nNotes], FccP2PKH(0x52));
            vAll.push_back({o, mapRec[o]});
        }
        std::shuffle(vAll.begin(), vAll.end(), rng);
        std::map<COutPoint, Coin> mapCoin;
        COutPoint escNow(uint256S(strprintf("%x", 0xe000 + t)), 0);
        mapCoin[escNow] = FccEscrow(pot);
        CAmount amountPaid = 0;
        int nHeight = FCC_H;
        for (size_t k = 0; k < vAll.size(); k += MAX_FAILED_CLAIM_COLLECT_ENTRIES) {
            const FccClaims vBatch(vAll.begin() + k, vAll.begin() + std::min(vAll.size(), k + MAX_FAILED_CLAIM_COLLECT_ENTRIES));
            CAmount amountDue = 0;
            const CMutableTransaction m = FccCollect(h, vBatch, mapCoin, {escNow}, true, {}, &amountDue);
            BOOST_REQUIRE_MESSAGE(m.vout[0].nValue >= 0, strprintf("case %d: the escrow ran out at batch %u", t, (unsigned)k));
            const FccOut o = FccRun(m, nHeight, h, mapCoin, mapRec);
            BOOST_REQUIRE_MESSAGE(o.r == "OK", strprintf("case %d batch %u: %s", t, (unsigned)k, o.r));
            for (const auto& kv : o.eff.mapFailedClaim)
                mapRec[kv.first.second] = kv.second;
            h = o.house;
            amountPaid += amountDue;
            escNow = COutPoint(CTransaction(m).GetHash(), 0);
            mapCoin[escNow] = FccEscrow(m.vout[0].nValue);
            nHeight++;
        }
        BOOST_CHECK(amountPaid <= pot);
        BOOST_CHECK_EQUAL(h.nMintedUnits, 0U);
        BOOST_CHECK_EQUAL(h.nDepositUnits, 0U);
        BOOST_CHECK(h.DepositWtMaturity() == 0);
        BOOST_CHECK_EQUAL(h.nFailedClaimPaid, (uint32_t)vAll.size());
    }
}

// §3.3's op-table traits (TOKEN_COLLECT's row): the house's slot at byte 0, protective, the clock lane, no status read,
// no keys, apply TK|HS; the escrow change at vout[0] carries the house's escrow tag when connected, and nothing else is
// tagged.
BOOST_AUTO_TEST_CASE(r3_op_table_traits_and_the_change_tag)
{
    const COutPoint esc(uint256S("e1"), 0), a(uint256S("a1"), 0);
    const CHouse h = FccHouse(12 * COIN, 1000000, 300000, 50000000, 0);
    std::map<COutPoint, Coin> mapCoin;
    mapCoin[esc] = FccEscrow(2 * COIN);
    for (const bool fChange : {true, false}) {
        const CTransaction tx(FccCollect(h, {{a, FccRec(FAILED_CLAIM_NOTE, 1000, 0, FccP2PKH(0x61))}}, mapCoin, {esc},
                                         fChange));
        const OpRule& r = GetOpRule(tx);
        BOOST_CHECK_EQUAL(std::string(r.pszName), "CLAIM_COLLECT");
        BOOST_CHECK(r.status == OpStatus::LIVE);
        BOOST_CHECK(r.slot == OpSlot::BYTE0);
        BOOST_CHECK(r.protect == OpProtect::YES);
        BOOST_CHECK(!r.fStatusReader);
        BOOST_CHECK(r.fClock);
        BOOST_CHECK_EQUAL(r.apply, APPLY_TOKEN | APPLY_HOUSE_SET);
        std::vector<uint32_t> vHouse;
        BOOST_CHECK(GetHouseSlotSet(tx, vHouse) && vHouse == std::vector<uint32_t>{FCC});
        BOOST_CHECK(IsHouseSlotProtective(tx, 1000));
        uint32_t nReader = 0;
        BOOST_CHECK(!GetHouseStatusReaderID(tx, nReader));
        BOOST_CHECK(IsClockTx(tx));
        std::vector<uint256> vKeys, vIds;
        TokenSlotKeys(tx, vKeys);
        PooledIdentityKeys(tx, vIds);
        BOOST_CHECK(vKeys.empty() && vIds.empty());
        for (uint32_t n = 0; n < tx.vout.size(); n++) {
            Coin c(tx.vout[n], 1, false, false, false, uint256());
            ApplyNoteCoinTags(tx, n, c, true, 200);
            const bool fTagged = fChange && n == 0;
            BOOST_CHECK_MESSAGE(c.fHouseEscrow == fTagged && (!fTagged || c.nHouseID == FCC), strprintf("output %u", n));
            BOOST_CHECK(!c.fNote && !c.fDeposit);
        }
    }
    BOOST_CHECK_EQUAL(CreditOpName(TRANSACTION_NOTE_VERSION, NOTE_OP_CLAIM_COLLECT), "claim_collect");
}

// Policy's dust waiver (MP1-13's form): a COLLECT's pinned outputs (the count its check reports) skip the dust rule when
// they are house-payable; the collector's own outputs after them don't; no other op gets the waiver.
BOOST_AUTO_TEST_CASE(r3_dust_waiver_for_the_pinned_outputs)
{
    CMutableTransaction m;
    m.nVersion = TRANSACTION_NOTE_VERSION;
    m.nNoteOp = NOTE_OP_CLAIM_COLLECT;
    m.vin.push_back(CTxIn(COutPoint(uint256S("e1"), 0)));
    m.vout.push_back(CTxOut(100, FccP2PKH(0x61)));      // a sub-dust payout
    m.vout.push_back(CTxOut(50000, FccP2PKH(0x62)));    // the collector's change
    FailedClaimCollect c;
    c.nHouseID = FCC;
    c.vClaim = {COutPoint(uint256S("a1"), 0)};
    FccSetPayload(m, c);
    auto Std = [](const CMutableTransaction& mm, size_t nPinned) {
        std::string strReason;
        return AreFreeBankOutputsStandard(CTransaction(mm), strReason, nPinned) ? std::string("OK") : strReason;
    };
    BOOST_CHECK_EQUAL(Std(m, 1), "OK");
    BOOST_CHECK_EQUAL(Std(m, 0), "dust");
    {
        CMutableTransaction m2 = m;
        m2.vout[1].nValue = 100;   // a sub-dust collector output, after the pinned one
        BOOST_CHECK_EQUAL(Std(m2, 1), "dust");
        BOOST_CHECK_EQUAL(Std(m2, 2), "OK");
    }
    {
        CMutableTransaction m2 = m;
        m2.vout[0].scriptPubKey = CScript() << OP_TRUE;   // not house-payable: no waiver
        BOOST_CHECK_EQUAL(Std(m2, 1), "dust");
    }
    {
        CMutableTransaction m2 = m;
        m2.nNoteOp = NOTE_OP_TOKEN_COLLECT;   // a TOKEN_COLLECT's pinned outputs skip the dust rule too
        BOOST_CHECK_EQUAL(Std(m2, 1), "OK");
        BOOST_CHECK_EQUAL(Std(m2, 0), "dust");
    }
    {
        CMutableTransaction m2 = m;
        m2.nNoteOp = NOTE_OP_TOKEN_POST;   // another token op gets no waiver
        BOOST_CHECK_EQUAL(Std(m2, 1), "dust");
    }
}

BOOST_AUTO_TEST_SUITE_END()

// ---- real blocks ---------------------------------------------------------------------------------------------------

namespace {

const uint32_t FCC_HOUSE = 21;

Coin FccNoteCoin(uint32_t nHouse, uint64_t nUnits, const CScript& script)
{
    Coin c(CTxOut(1000, script), 1, false, false, false, uint256());
    c.SetNote(nHouse, nUnits, 0);
    return c;
}
Coin FccReceipt(uint32_t nHouse, uint64_t nPrincipal, const CScript& script, uint32_t nOrig, uint32_t nMat)
{
    Coin c(CTxOut(1000, script), 1, false, false, false, uint256());
    c.SetDeposit(nHouse, nPrincipal, 500, nMat, nOrig);
    return c;
}

/** failed_claim_register_tests' chain fixture, trimmed: house FCC_HOUSE failed and materialized, the switch on. */
struct FccChain : public TestChain100Setup {
    sidechain_test::RegtestFamilyScope family;
    sidechain_test::SideDBScope sideDBs;
    sidechain_test::BlockCheckedRecorder checked;
    FccSwitchAt sw{0};
    uint32_t nNext = 0;
    CBasicKeyStore keystore;
    std::map<COutPoint, CTxOut> mapOwned;
    CKey keyFund, keyHolder, keyPartner;
    CScript scriptFund;
    std::vector<unsigned char> vchHolder;
    CHouse house;
    COutPoint outPledge, outC1, outC2;

    FccChain()
    {
        keyFund.MakeNewKey(true);
        keyHolder.MakeNewKey(true);
        keystore.AddKey(keyFund);
        keystore.AddKey(keyHolder);
        scriptFund = GetScriptForDestination(keyFund.GetPubKey().GetID());
        vchHolder = FccV(keyHolder.GetPubKey());
        MineEmpty(3);
    }

    int Tip()
    {
        LOCK(cs_main);
        return chainActive.Height();
    }

    std::string Mine(const std::vector<CTransactionRef>& vtx)
    {
        CBlock block;
        std::string strError;
        BOOST_REQUIRE_MESSAGE(BlockAssembler(Params()).GenerateBMMBlock(block, strError, nullptr,
            std::vector<CMutableTransaction>(), uint256(), CScript() << OP_TRUE), strError);
        BOOST_REQUIRE_EQUAL(block.vtx.size(), 1U);
        {
            LOCK(cs_main);
            block.nTime = chainActive.Tip()->GetMedianTimePast() + 1;
        }
        for (const CTransactionRef& tx : vtx)
            block.vtx.push_back(tx);
        const int nCommit = GetWitnessCommitmentIndex(block);
        if (nCommit != -1) {
            CMutableTransaction cb(*block.vtx[0]);
            cb.vout.erase(cb.vout.begin() + nCommit);
            block.vtx[0] = MakeTransactionRef(std::move(cb));
            LOCK(cs_main);
            GenerateCoinbaseCommitment(block, chainActive.Tip(), Params().GetConsensus());
        }
        block.hashMerkleRoot = BlockMerkleRoot(block);
        const std::shared_ptr<const CBlock> pblock = std::make_shared<const CBlock>(block);
        sidechain_test::ProcessBlockWithoutMainchain(pblock);
        const std::string r = checked.Reason(pblock->GetHash());
        if (r.empty()) {
            LOCK(cs_main);
            BOOST_REQUIRE(chainActive.Tip()->GetBlockHash() == pblock->GetHash());
        }
        return r;
    }
    void MineEmpty(int n)
    {
        for (int i = 0; i < n; i++)
            BOOST_REQUIRE_EQUAL(Mine({}), "");
    }
    void Undo()
    {
        CValidationState state;
        LOCK(cs_main);
        CBlockIndex* pindex = chainActive.Tip();
        BOOST_REQUIRE_MESSAGE(InvalidateBlock(state, Params(), pindex), "Undo: " + FormatStateMessage(state));
        BOOST_REQUIRE(chainActive.Tip() == pindex->pprev);
        mempool.clear();
    }

    COutPoint NewOut() { return COutPoint(uint256S(strprintf("%x", 0x5c310000 + ++nNext)), 0); }
    COutPoint Fund(CAmount nValue = COIN)
    {
        const COutPoint o = NewOut();
        LOCK(cs_main);
        pcoinsTip->AddCoin(o, Coin(CTxOut(nValue, scriptFund), 1, false, false, false, uint256()), false);
        mapOwned[o] = CTxOut(nValue, scriptFund);
        return o;
    }
    COutPoint Escrow(CAmount nValue)
    {
        const COutPoint o = NewOut();
        Coin coin(CTxOut(nValue, HouseEscrowScript(house.houseID)), 1, false, false, false, uint256());
        coin.SetHouseEscrow(FCC_HOUSE);
        pcoinsTip->AddCoin(o, std::move(coin), false);
        return o;
    }
    COutPoint Note(uint64_t nUnits)
    {
        const COutPoint o = NewOut();
        const CScript script = NoteScriptForPubKey(vchHolder);
        LOCK(cs_main);
        pcoinsTip->AddCoin(o, FccNoteCoin(FCC_HOUSE, nUnits, script), false);
        mapOwned[o] = CTxOut(1000, script);
        return o;
    }
    COutPoint Receipt(uint64_t nPrincipal, uint32_t nOrig, uint32_t nMat)
    {
        const COutPoint o = NewOut();
        const CScript script = DepositScriptForPubKey(vchHolder);
        LOCK(cs_main);
        pcoinsTip->AddCoin(o, FccReceipt(FCC_HOUSE, nPrincipal, script, nOrig, nMat), false);
        mapOwned[o] = CTxOut(1000, script);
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

    /** As failed_claim_register_tests' SeedHouse: failed at height 1 and materialized, a 10-coin pledge, two 1-coin
     *  change coins, a 1,000,000-unit note book (plus nTokenUnits), 300,000 of receipts with their clock weights. */
    void SeedHouse(uint64_t nTokenUnits = 0)
    {
        LOCK(cs_main);
        keyPartner.MakeNewKey(true);
        CHouse h;
        h.nHouseID = FCC_HOUSE;
        const std::string strClass = "fcchouse";
        h.houseID = Hash(strClass.begin(), strClass.end());
        house.houseID = h.houseID;
        h.nTier = HOUSE_TIER_BONDED_SOLO;
        h.nThresholdM = 1;
        h.strClassID = strClass;
        h.nDenomMgGold = 1000;
        h.vchRedemptionDestPK = FccV(keyPartner.GetPubKey());
        h.status = HOUSE_STATUS_OPEN;
        h.nRegisteredHeight = 1;
        h.nLastAttestHeight = 1;
        h.nNoCureHeight = 1;
        h.nMintedUnits = 1000000 + nTokenUnits;
        h.nDepositUnits = 300000;
        h.SetDepositWtMaturity((unsigned __int128)300000 * 1000);
        h.nTokenUnits = nTokenUnits;
        HousePartner p;
        p.vchPubKey = FccV(keyPartner.GetPubKey());
        p.status = HOUSE_PARTNER_ACTIVE;
        outPledge = Escrow(10 * COIN);
        p.vOutPledge.push_back(outPledge);
        p.amountPledge = 10 * COIN;
        h.vEscrowTranche.Edit().emplace_back(0u, 10 * COIN, 1u);
        h.vPartner.Add(p);
        outC1 = Escrow(COIN);
        outC2 = Escrow(COIN);
        h.EscrowListAdd(HOUSE_ESCROW_LIST_CHANGE, outC1);
        h.EscrowListAdd(HOUSE_ESCROW_LIST_CHANGE, outC2);
        const int nSpend = chainActive.Height() + 1;
        BOOST_REQUIRE(MaterializeInsolvency(h, nSpend, TipCoin, OpPath::BLOCK));
        BOOST_REQUIRE(SideDBTestAccess::WriteHouse(*phousetree, h));
        BOOST_REQUIRE(phousetree->GetHouse(FCC_HOUSE, house));
        BOOST_REQUIRE(HouseInsolventSince(house, nSpend) != 0 && HouseCollectionDone(house, nSpend) && !HouseClosed(house));
    }

    CTransactionRef Register(bool fNote, const std::vector<COutPoint>& vIn, const CScript& scriptPay)
    {
        FailedClaimRegister r;
        r.nHouseID = FCC_HOUSE;
        r.vchHolderPubKey = vchHolder;
        r.vchPayoutScript = FccS(scriptPay);
        CMutableTransaction m;
        m.nVersion = fNote ? TRANSACTION_NOTE_VERSION : TRANSACTION_DEPOSIT_VERSION;
        if (fNote)
            m.nNoteOp = NOTE_OP_CLAIM_REGISTER;
        else
            m.nDepositOp = DEPOSIT_OP_CLAIM_REGISTER;
        for (const COutPoint& o : vIn)
            m.vin.push_back(CTxIn(o));
        m.vout.push_back(CTxOut(FAILED_CLAIM_REGISTER_BURN, CScript() << OP_RETURN));
        auto Set = [&]() { if (fNote) m.vchNotePayload = FccEnc(r); else m.vchDepositPayload = FccEnc(r); };
        Set();
        const CTransaction tx(m);
        BOOST_REQUIRE(keyHolder.Sign(fNote ? NoteClaimRegisterSigHash(tx) : DepositClaimRegisterSigHash(tx), r.vchHolderSig));
        Set();
        SignOwned(m);
        return MakeTransactionRef(m);
    }

    /** A COLLECT of the confirmed records keyed vKey, from escrow coin outEscrow (change back at vout[0]), the fee from
     *  a plain coin, the collector's change last (nCollectorChange). */
    CTransactionRef Collect(const std::vector<COutPoint>& vKey, const COutPoint& outEscrow, CAmount amountEscrow,
                            CAmount nCollectorChange = COIN - 10000)
    {
        const CHouse h = ReadHouse();
        FccClaims v;
        for (const COutPoint& k : vKey) {
            CFailedClaim c;
            BOOST_REQUIRE(ReadClaim(k, c));
            v.push_back({k, c});
        }
        std::map<COutPoint, Coin> mapCoin;
        mapCoin[outEscrow] = Coin(CTxOut(amountEscrow, HouseEscrowScript(house.houseID)), 1, false, false, false, uint256());
        const COutPoint fee = Fund();
        CMutableTransaction m = FccCollect(h, v, mapCoin, {outEscrow, fee}, true, {CTxOut(nCollectorChange, scriptFund)});
        SignOwned(m);
        return MakeTransactionRef(m);
    }

    CHouse ReadHouse()
    {
        LOCK(cs_main);
        CHouse h;
        BOOST_REQUIRE(phousetree->GetHouse(FCC_HOUSE, h));
        return h;
    }
    bool ReadClaim(const COutPoint& o, CFailedClaim& c)
    {
        LOCK(cs_main);
        return phousetree->GetFailedClaim(FCC_HOUSE, o, c);
    }
    std::string Snapshot(const std::vector<COutPoint>& vKey)
    {
        std::string s;
        {
            LOCK(cs_main);
            size_t nRecords = 0, nLeftOut = 0;
            s += phousetree->HashAllRecords(nRecords, nullptr, std::string("NuZ"), &nLeftOut).GetHex() + " ";
        }
        for (const COutPoint& o : vKey) {
            CFailedClaim c;
            s += ReadClaim(o, c) ? HexStr(FccEnc(c)) + " " : std::string("(none) ");
        }
        const CHouse h = ReadHouse();
        s += strprintf("regs=%u paid=%u minted=%u deposits=%u", h.nFailedClaimRegs, h.nFailedClaimPaid, h.nMintedUnits,
                       h.nDepositUnits);
        return s;
    }
};

} // namespace

BOOST_AUTO_TEST_SUITE(failed_claim_collect_block_tests)

// A registration and a COLLECT naming it in one block: refused in either order (the COLLECT reads confirmed records
// only). Next block the COLLECT pays it and the deposit beside it: records paid, counters moved; a second COLLECT of a
// paid claim is refused; undone, the side DB is as before.
BOOST_FIXTURE_TEST_CASE(r3_block_same_block_registration_is_unknown_then_paid, FccChain)
{
    SeedHouse();
    const COutPoint a1 = Note(10000), c1 = Receipt(70000, 50, 90);
    const CTransactionRef regA = Register(true, {a1}, FccP2PKH(0x61)), regC = Register(false, {c1}, FccP2PKH(0x63));
    // Same block: the records aren't confirmed yet.
    {
        CMutableTransaction m;
        m.nVersion = TRANSACTION_NOTE_VERSION;
        m.nNoteOp = NOTE_OP_CLAIM_COLLECT;
        m.vin.push_back(CTxIn(outC1));
        m.vin.push_back(CTxIn(Fund()));
        m.vout.push_back(CTxOut(COIN - 1000, HouseEscrowScript(house.houseID)));
        m.vout.push_back(CTxOut(1000, FccP2PKH(0x61)));
        m.vout.push_back(CTxOut(COIN - 10000, scriptFund));
        FailedClaimCollect c;
        c.nHouseID = FCC_HOUSE;
        c.fEscrowChange = 1;
        c.vClaim = {a1};
        FccSetPayload(m, c);
        SignOwned(m);
        const CTransactionRef col = MakeTransactionRef(m);
        BOOST_CHECK_EQUAL(Mine({regA, col}), "bad-note-collect-unknown");
        BOOST_CHECK_EQUAL(Mine({col, regA}), "bad-note-collect-unknown");
    }
    BOOST_REQUIRE_EQUAL(Mine({regA, regC}), "");
    const std::string strBefore = Snapshot({a1, c1});
    const CHouse h0 = ReadHouse();
    BOOST_CHECK_EQUAL(h0.nFailedClaimRegs, 2U);
    const CTransactionRef col = Collect({a1, c1}, outC1, COIN);
    BOOST_REQUIRE_EQUAL(Mine({col}), "");
    const CHouse h1 = ReadHouse();
    BOOST_CHECK_EQUAL(h1.nFailedClaimPaid, 2U);
    BOOST_CHECK_EQUAL(h1.nMintedUnits, h0.nMintedUnits - 10000);
    BOOST_CHECK_EQUAL(h1.nDepositUnits, h0.nDepositUnits - 70000);
    BOOST_CHECK(h1.DepositWtMaturity() == h0.DepositWtMaturity() - (unsigned __int128)70000 * TermClockMaturity(50, 90).Value());
    CFailedClaim c;
    BOOST_REQUIRE(ReadClaim(a1, c));
    BOOST_CHECK_EQUAL(c.nCollectHeight, (uint32_t)Tip());
    BOOST_REQUIRE(ReadClaim(c1, c));
    BOOST_CHECK_EQUAL(c.nCollectHeight, (uint32_t)Tip());
    {
        LOCK(cs_main);
        const Coin& chg = pcoinsTip->AccessCoin(COutPoint(col->GetHash(), 0));
        BOOST_CHECK(chg.fHouseEscrow && chg.nHouseID == FCC_HOUSE);   // the change re-tagged from the payload
        BOOST_CHECK(h1.EscrowListed(HOUSE_ESCROW_LIST_CHANGE, COutPoint(col->GetHash(), 0)));
        BOOST_CHECK(!h1.EscrowListed(HOUSE_ESCROW_LIST_CHANGE, outC1));
    }
    // Paid once.
    {
        CMutableTransaction m;
        m.nVersion = TRANSACTION_NOTE_VERSION;
        m.nNoteOp = NOTE_OP_CLAIM_COLLECT;
        m.vin.push_back(CTxIn(outC2));
        m.vin.push_back(CTxIn(Fund()));
        m.vout.push_back(CTxOut(COIN - 1000, HouseEscrowScript(house.houseID)));
        m.vout.push_back(CTxOut(1000, FccP2PKH(0x61)));
        m.vout.push_back(CTxOut(COIN - 10000, scriptFund));
        FailedClaimCollect fc;
        fc.nHouseID = FCC_HOUSE;
        fc.fEscrowChange = 1;
        fc.vClaim = {a1};
        FccSetPayload(m, fc);
        SignOwned(m);
        BOOST_CHECK_EQUAL(Mine({MakeTransactionRef(m)}), "bad-note-collect-collected");
    }
    Undo();
    BOOST_CHECK_EQUAL(Snapshot({a1, c1}), strBefore);
}

// A COLLECT of confirmed claims beside two new registrations of the same house, in every order: each order connects,
// with the same side DB, records and counts.
BOOST_FIXTURE_TEST_CASE(r3_block_collect_beside_registrations_every_order, FccChain)
{
    SeedHouse();
    const COutPoint a1 = Note(4000), c1 = Receipt(60000, 40, 80);
    BOOST_REQUIRE_EQUAL(Mine({Register(true, {a1}, FccP2PKH(0x61)), Register(false, {c1}, FccP2PKH(0x62))}), "");
    const COutPoint b1 = Note(2500), d1 = Receipt(9000, 45, 95);
    const std::vector<CTransactionRef> vtx = {Collect({a1, c1}, outC1, COIN), Register(true, {b1}, FccP2PKH(0x63)),
                                              Register(false, {d1}, FccP2PKH(0x64))};
    const std::vector<COutPoint> vKey = {a1, c1, b1, d1};
    std::vector<size_t> idx = {0, 1, 2};
    std::string strFirst;
    int nOrders = 0;
    do {
        std::vector<CTransactionRef> v;
        for (size_t i : idx)
            v.push_back(vtx[i]);
        const std::string r = Mine(v);
        BOOST_REQUIRE_MESSAGE(r.empty(), strprintf("order %u%u%u refused: %s", idx[0], idx[1], idx[2], r));
        const std::string s = Snapshot(vKey);
        if (strFirst.empty()) {
            strFirst = s;
            const CHouse h = ReadHouse();
            BOOST_CHECK_EQUAL(h.nFailedClaimRegs, 4U);
            BOOST_CHECK_EQUAL(h.nFailedClaimPaid, 2U);
        }
        BOOST_CHECK_MESSAGE(s == strFirst, strprintf("order %u%u%u: %s\nfirst order: %s", idx[0], idx[1], idx[2], s, strFirst));
        nOrders++;
        Undo();
    } while (std::next_permutation(idx.begin(), idx.end()));
    BOOST_CHECK_EQUAL(nOrders, 6);
}

// ATMP and the dust waiver: a claim small enough that its payout is below dust is pooled with the collector's change
// above dust; with the collector's change below dust it is refused ("dust").
BOOST_FIXTURE_TEST_CASE(r3_atmp_accepts_a_sub_dust_payout_not_a_sub_dust_collector_output, FccChain)
{
    SeedHouse(10000000);   // a large book, so a few units are worth less than dust
    const CScript payTiny = FccP2PKH(0x65);
    const CAmount amountDust = GetDustThreshold(CTxOut(0, payTiny), ::dustRelayFee);
    uint64_t u = 0;
    for (uint64_t k = 1; k <= 1000; k++) {
        const CAmount e = FailedClaimEntitlement(house, FccRec(FAILED_CLAIM_NOTE, k, 0, payTiny));
        if (e > 0 && e < amountDust)
            u = k;
    }
    BOOST_REQUIRE_MESSAGE(u != 0, "no sub-dust claim size below 1,000 units at this snapshot");
    const COutPoint a1 = Note(u);
    BOOST_REQUIRE_EQUAL(Mine({Register(true, {a1}, payTiny)}), "");
    const CTransactionRef ok = Collect({a1}, outC1, COIN);
    BOOST_REQUIRE(ok->vout[1].nValue < amountDust);
    {
        LOCK(cs_main);
        CValidationState state;
        BOOST_CHECK_MESSAGE(AcceptToMemoryPool(mempool, state, ok, nullptr, nullptr, false, 0),
                            "ATMP refused the sub-dust payout: " + FormatStateMessage(state));
        mempool.clear();
    }
    const CTransactionRef bad = Collect({a1}, outC1, COIN, 100);
    {
        LOCK(cs_main);
        CValidationState state;
        BOOST_CHECK(!AcceptToMemoryPool(mempool, state, bad, nullptr, nullptr, false, 0));
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "dust");
    }
}

BOOST_AUTO_TEST_SUITE_END()
